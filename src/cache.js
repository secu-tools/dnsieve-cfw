// SPDX-License-Identifier: MIT
// dnsieve-cfw - Cache key construction and response caching
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Cache key design - unified name+type format for all request types:
//   https://doh-cache.internal/{profileId}/json/{name}/{type}
//
// Wire GET (?dns=) and wire POST share one key, so DO=0/DO=1 clients and both
// wire request forms for the same query hit one entry (the proxy always
// requests DO=1 upstream, so cached responses always contain DNSSEC records).
//
// JSON GET is keyed separately. The stored body is whatever format the first
// requester asked for, and a cache hit is replayed without conversion, so a
// shared entry hands a wire stub a JSON body (or the reverse) -- unparseable,
// for the whole entry lifetime. Cross-format sharing only ever worked when
// every client used the same format, in which case this partition costs
// nothing.
//
// Every key must describe exactly what the upstream is asked, or one client
// can bind an answer to a name another client then looks up:
//   - Wire: the question name keeps its raw octets with ASCII-only case folding
//     (wireQueryKey); queries the name+type key cannot fully describe fall back
//     to a key over their exact bytes (SHA-256 for POST, the ?dns= value for GET).
//   - JSON: jsonQuery interprets the parameters once, and the upstream query is
//     built from that same reading.
// DNS transaction ID is always 0 in cached messages (RFC 8484 SS.4.1).

import { asciiLower, toASCII, normalizeType, stripBase64Padding, extractMinTtlWire, extractMinTtl, wireQueryKey, extractHeaderFlags, base64urlToBytes, bytesToHex } from "./dns.js";
import {
  WORKER_CACHE_TTL_SECONDS,
  WORKER_BLOCKED_CACHE_TTL_SECONDS,
  MAX_CACHE_LIFETIME_SECONDS,
  CACHE_RENEW_PERCENT,
} from "./config.js";

// Canonical form of a JSON ?name= value: no trailing dot, IDNs as punycode.
// jsonQuery forwards this exact string upstream, so the key and the query
// always name the same domain whatever the upstream does with Unicode.
//
// toASCII resolves IDNs via URL parsing, which truncates at "/", "?", "#" and
// discards everything before "@" -- so distinct DNS names could map onto one
// key. A label may legally contain any octet, so anything that does not round
// trip is kept verbatim (ASCII case aside) rather than being silently rewritten.
function canonicalJsonName(rawName) {
  const stripped = rawName.replace(/\.$/, "") || ".";
  if (/[/?#@%\\:]/.test(stripped)) return asciiLower(stripped);
  const folded = toASCII(stripped);
  return isLosslessFold(stripped, folded) ? folded : asciiLower(stripped);
}

// True when `folded` is a faithful IDNA encoding of `name` rather than a lossy
// rewrite of it.
//
// toASCII runs the name through URL parsing, and UTS-46 mapping is many-to-one:
// it deletes ignorable code points (U+00AD, U+200B, U+FEFF ...) and maps
// compatibility forms (U+3002, U+FF0E) onto ".". Those are distinct DNS names,
// so folding them together would answer a query for one with the other's
// records -- and cache that answer under the other's key.
//
// A genuine IDN label always comes back punycode-encoded, so require that: same
// label count, and each label either unchanged ASCII or an "xn--" encoding.
// Anything else is keyed verbatim.
function isLosslessFold(name, folded) {
  const a = name.split(".");
  const b = folded.split(".");
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (ASCII_LABEL_RE.test(a[i])) {
      if (b[i] !== a[i].toLowerCase()) return false;
    } else if (!b[i].startsWith("xn--")) {
      return false;
    }
  }
  return true;
}

const ASCII_LABEL_RE = /^[\x00-\x7f]*$/;

// Builds the cache key for a canonical name and type. Both segments are
// percent-encoded: JSON clients supply them as arbitrary strings, and a raw "/"
// or "../" would let a crafted value collide with (and poison) another key.
// suffix namespaces non-standard queries and the JSON format (see below).
function keyRequest(profileId, name, type, suffix) {
  return new Request(
    `https://doh-cache.internal/${profileId}/json/${encodeURIComponent(name)}/${encodeURIComponent(type)}${suffix}`,
    { method: "GET" }
  );
}

// Suffix separating JSON-format entries from wire-format ones. Lower-case, so
// it cannot collide with the upper-cased type segment, and empty for wire so
// existing wire keys are unchanged.
const JSON_FORMAT_VARIANT = "!fjson";

// True for every spelling of a boolean flag (?cd=, ?do=) that an upstream JSON
// API accepts. Matching only "1" would let ?cd=true reach the upstream with
// validation disabled while the answer is keyed as a standard query -- the
// exact partition queryFlagsVariant exists to enforce.
function isJsonFlagSet(value) {
  if (value === null || value === undefined) return false;
  const v = String(value).trim().toLowerCase();
  return v === "1" || v === "true" || v === "t" || v === "yes";
}

/**
 * The single interpretation of a JSON DoH request's parameters. The cache key,
 * the upstream query (queryUpstream) and the client-facing flags (handler) are
 * all built from it, so no spelling of a parameter -- a repeated key, "true"
 * for "1", a Unicode name, "1abc" as a type -- can mean one thing to the key
 * and another upstream. Repeated parameters resolve to their first occurrence.
 *
 * @param {URL} url
 * @returns {{ name: string, type: string, cd: boolean, do: boolean }}
 */
export function jsonQuery(url) {
  const p = url.searchParams;
  return {
    name: canonicalJsonName(p.get("name") || "."),
    type: normalizeType(p.get("type")),
    cd: isJsonFlagSet(p.get("cd")),
    do: isJsonFlagSet(p.get("do")),
  };
}

// Cache-key suffix isolating non-standard queries in their own namespace.
//
// Header flags that change what the upstream returns must partition the
// cache: a CD=1 query bypasses upstream DNSSEC validation (RFC 4035 S3.2.2),
// so sharing its entry would let one client poison others. The opcode is
// always 0 in practice (others get NOTIMP first) but stays in the key. RD is
// not part of it: upstreams are always asked with RD=1 ("r1").
//
// Standard queries (opcode QUERY, CD=0) return "". The lower-case suffix
// cannot collide with the upper-cased type segment.
function queryFlagsVariant(opcode, cd) {
  if (opcode === 0 && !cd) return "";
  return `!o${opcode}r1c${cd ? 1 : 0}`;
}

// Extracts the flags variant from a wire-format query header.
function wireFlagsVariant(buf) {
  const flags = extractHeaderFlags(buf);
  return flags ? queryFlagsVariant(flags.opcode, flags.cd) : "";
}

// Cache-key suffix for the client subnet ECS forward mode sends upstream
// ("" when none is). Answers from ECS-aware upstreams are tailored to that
// subnet, so RFC 7871 Section 7.3 caches them per subnet: without this one
// client's answer, and its subnet in the reply, would be served to all. The
// lower-case "e" keeps it apart from the upper-cased type segment and from the
// other suffixes.
function ecsVariant(ecsSubnet) {
  return ecsSubnet ? `!e${encodeURIComponent(ecsSubnet)}` : "";
}

// Name+type key for a plain wire query, or null when wireQueryKey says the
// query carries more than name and type describe.
function wireNameKey(profileId, buf, ecsSubnet) {
  const meta = wireQueryKey(buf);
  return meta && keyRequest(profileId, meta.name, normalizeType(String(meta.qtype)), wireFlagsVariant(buf) + ecsVariant(ecsSubnet));
}

// Builds the cache lookup key for a request.
// wireGetBytes: optional pre-decoded ?dns= payload (the handler already
// base64url-decodes wire GET requests; passing it here avoids a second decode).
// ecsSubnet: the subnet ECS forward mode sends upstream, or null (see
// ecsVariant). The byte-level fallback keys already cover the client's ECS.
// Returns a Request for synchronous paths (JSON GET, plain wire queries and the
// wire GET fallback) or a Promise<Request> for the wire POST fallback (SHA-256).
export function buildCacheKey(profileId, url, bodyBytes, wireGetBytes = null, ecsSubnet = null) {
  // Wire POST: name+type for plain queries, else a hash of the exact bytes.
  if (bodyBytes) {
    return wireNameKey(profileId, bodyBytes, ecsSubnet) || buildCacheKeyAsync(profileId, bodyBytes);
  }

  // Wire GET: use pre-decoded bytes when supplied, otherwise decode base64url
  if (url.searchParams.has("dns")) {
    let buf = wireGetBytes;
    if (!buf) {
      try {
        buf = base64urlToBytes(url.searchParams.get("dns") || "");
      } catch { buf = null; }
    }
    const key = buf && wireNameKey(profileId, buf, ecsSubnet);
    if (key) return key;
    // Fallback: use stripped base64url directly as the key segment
    return new Request(
      `https://doh-cache.internal/${profileId}/wire/${encodeURIComponent(stripBase64Padding(url.searchParams.get("dns") || ""))}`,
      { method: "GET" }
    );
  }

  // JSON GET. The JSON API has no opcode/RD equivalent (always QUERY with
  // recursion), but ?cd= is sent upstream as the CD bit and must partition
  // the cache like a wire client's CD bit does.
  const q = jsonQuery(url);
  return keyRequest(profileId, q.name, q.type, queryFlagsVariant(0, q.cd) + ecsVariant(ecsSubnet) + JSON_FORMAT_VARIANT);
}

async function buildCacheKeyAsync(profileId, bodyBytes) {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bodyBytes));
  return new Request(`https://doh-cache.internal/${profileId}/wire/${bytesToHex(hash)}`, { method: "GET" });
}

// The lowest record TTL of a result's answer and authority sections, or null.
function lowestTtl(result) {
  return result.wire ? extractMinTtlWire(result.raw) : (result.json ? extractMinTtl(result.json) : null);
}

/**
 * How long the edge cache keeps an outcome, in seconds: a block for
 * WORKER_BLOCKED_CACHE_TTL_SECONDS, an answer for its lowest record TTL (at
 * most MAX_CACHE_LIFETIME_SECONDS) but at least WORKER_CACHE_TTL_SECONDS.
 *
 * @param {object} result - The upstream result the response was built from
 * @param {boolean} isBlocked
 * @param {object} [cfg]
 * @returns {number}
 */
export function cacheLifetime(result, isBlocked, cfg) {
  if (isBlocked) return cfg ? cfg.WORKER_BLOCKED_CACHE_TTL_SECONDS : WORKER_BLOCKED_CACHE_TTL_SECONDS;
  const floor = cfg ? cfg.WORKER_CACHE_TTL_SECONDS : WORKER_CACHE_TTL_SECONDS;
  return Math.max(Math.min(lowestTtl(result) ?? 0, MAX_CACHE_LIFETIME_SECONDS), floor);
}

/**
 * How long after it expires an outcome may still be served stale (RFC 8767),
 * in seconds: STALE_MAX_AGE with serve-stale on, else 0. An answer that had a
 * record with a 0-second TTL is never served stale (RFC 8767 Section 7: such
 * data is meant to be used once).
 *
 * @param {object} result
 * @param {boolean} isBlocked
 * @param {object} cfg
 * @returns {number}
 */
export function staleLifetime(result, isBlocked, cfg) {
  if (!cfg || !cfg.SERVE_STALE) return 0;
  if (!isBlocked && lowestTtl(result) === 0) return 0;
  return cfg.STALE_MAX_AGE;
}

// Writes a response clone to the edge cache, fresh for ttl seconds and kept
// staleFor seconds longer for serve-stale. A zero lifetime means do not cache:
// the write is skipped.
export async function putCache(cache, key, response, ttl, staleFor = 0) {
  const wTtl = Math.floor(ttl);
  if (!(wTtl > 0)) return;
  const stale = Math.max(0, Math.floor(staleFor) || 0);
  try {
    const headers = new Headers(response.headers);
    headers.set("Cache-Control", `public, max-age=${wTtl + stale}`);
    headers.set("X-Worker-Cache-TTL", String(wTtl));
    headers.set("X-Cache-Inserted-At", String(Math.floor(Date.now() / 1000)));
    if (stale) headers.set("X-Worker-Stale-TTL", String(stale));
    await cache.put(key, new Response(response.body, { status: response.status, headers }));
  } catch {}
}

// The age and worker TTL of a cached entry, from the bookkeeping headers
// putCache sets, or null for a response without them.
function entryClock(headers) {
  const insertedAt = Number(headers.get("x-cache-inserted-at"));
  const total = Number(headers.get("x-worker-cache-ttl"));
  if (!Number.isFinite(insertedAt) || insertedAt <= 0 || !Number.isFinite(total) || total <= 0) return null;
  return { age: Math.floor(Date.now() / 1000) - insertedAt, total };
}

/**
 * Where a cached entry stands now: "fresh" while its worker TTL lasts,
 * "stale" after that while it may still be served stale, else "expired" (the
 * edge cache drops such an entry itself; a test cache may not). An entry
 * without the bookkeeping headers counts as fresh. maxStale bounds the stale
 * window by the current settings (0 with serve-stale off), so an entry stored
 * under a longer STALE_MAX_AGE, or before serve-stale was turned off, is not
 * served stale past what the operator now allows.
 *
 * @param {Headers} headers
 * @param {number} [maxStale]
 * @returns {"fresh"|"stale"|"expired"}
 */
export function cacheState(headers, maxStale = Infinity) {
  const clock = entryClock(headers);
  if (!clock || clock.age < clock.total) return "fresh";
  const stale = Math.min(Number(headers.get("x-worker-stale-ttl")) || 0, maxStale);
  return clock.age < clock.total + stale ? "stale" : "expired";
}

// Returns true when the cached response should trigger a background upstream refresh.
// The check compares remaining TTL against CACHE_RENEW_PERCENT of the total worker TTL.
// Returns false when the feature is disabled (CACHE_RENEW_PERCENT = 0) or when the
// required timing headers are absent (e.g. entries cached before this feature was added).
export function shouldRenewCache(response, cfg) {
  const renewPercent = cfg ? cfg.CACHE_RENEW_PERCENT : CACHE_RENEW_PERCENT;
  if (!renewPercent || renewPercent <= 0) return false;
  const clock = entryClock(response.headers);
  if (!clock) return false;
  const remaining = clock.total - clock.age;
  return remaining > 0 && remaining < clock.total * renewPercent / 100;
}

/**
 * Seconds a cached entry has left (X-Worker-Cache-TTL minus its age), at
 * least 1, or null for a response that did not come from the edge cache. A
 * client is never given a record TTL above it.
 *
 * @param {Headers} headers
 * @returns {number|null}
 */
export function cacheTimeLeft(headers) {
  const clock = entryClock(headers);
  return clock ? Math.max(1, clock.total - Math.max(0, clock.age)) : null;
}

// Removes the bookkeeping headers putCache adds. They describe the edge cache,
// which is shared by every client on a profile, so an insertion timestamp would
// reveal when somebody else first looked up that domain.
export function stripCacheBookkeeping(headers) {
  headers.delete("X-Cache-Inserted-At");
  headers.delete("X-Worker-Cache-TTL");
  headers.delete("X-Worker-Stale-TTL");
}

/**
 * The edge cache key of a name's block (BLOCK_ALL_TYPES): the name, the CD bit
 * and the ECS subnet sent upstream, but no record type. Null for a query the
 * name+type key cannot fully describe (see wireQueryKey), which never takes
 * part in name blocks.
 *
 * @param {string} profileId
 * @param {URL} url
 * @param {Uint8Array|null} wire - The client's wire query, or null for JSON
 * @param {string|null} ecsSubnet
 * @returns {Request|null}
 */
export function buildNameBlockKey(profileId, url, wire, ecsSubnet = null) {
  let name;
  let cd;
  if (wire) {
    const meta = wireQueryKey(wire);
    const flags = extractHeaderFlags(wire);
    if (!meta || !flags || flags.opcode !== 0) return null;
    name = meta.name;
    cd = flags.cd;
  } else {
    const q = jsonQuery(url);
    name = q.name;
    cd = q.cd;
  }
  // "!" starts the suffixes, and encodeURIComponent leaves it as is: escaped
  // in the name, so a name such as "a.com!c1" cannot share the key of "a.com"
  // with CD=1 and lift that partition's block.
  const nameSegment = encodeURIComponent(name).replaceAll("!", "%21");
  return new Request(
    `https://doh-cache.internal/${profileId}/name/${nameSegment}${cd ? "!c1" : ""}${ecsVariant(ecsSubnet)}`,
    { method: "GET" }
  );
}
