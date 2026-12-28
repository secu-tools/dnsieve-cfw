// SPDX-License-Identifier: MIT
// dnsieve-cfw - Core request handler
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Implements:
//   - RFC 8484  (DNS Queries over HTTPS)
//   - RFC 8484 SS.4.1 (DNS ID MUST be 0; client ID preserved and restored on reply)
//   - RFC 8484 SS.4.2.1 (HTTP status codes; SERVFAIL returned as HTTP 200 per spec)
//   - RFC 8484 SS.4.2.1 (Content-Type, cache headers)
//   - RFC 5891 / IDNA 2008 (IDNs in JSON queries)
//   - Google/Cloudflare JSON DoH API convention

import {
  GENERAL_PROFILE_ID,
  getConfig,
} from "./config.js";
import { bytesToHex, hasDoBit, hasNsidRequest, injectNsidToResponse, injectEdeToResponse, stripDnssecFromWire, stripDnssecFromJson, restampReply, respellJsonName, jsonQtype, buildJsonWireQuery, extractQueryNameType, buildBlockedResponse, buildErrorResponse, queryRejection, queryScreen, shapeTtlsWire, shapeTtlsJson, base64urlToBytes, forwardedEcsSubnet, forwardedJsonEcsSubnet, blockedSoaData, padMessage, queryHasPadding, wireToJson, RESPONSE_PADDING_BLOCK } from "./dns.js";
import { askUpstreams, readCapped } from "./upstream.js";
import { buildCacheKey, buildNameBlockKey, jsonQuery, putCache, cacheLifetime, staleLifetime, cacheState, cacheTimeLeft, shouldRenewCache, stripCacheBookkeeping } from "./cache.js";
import { localAnswer, minimalAnyAnswer } from "./localzone.js";
import { VERSION } from "./version.js";

// ---------------------------------------------------------------------------
// Profile ID extraction
// ---------------------------------------------------------------------------

const PROFILE_RE = /\/p-([0-9a-fA-F]{6})(?:[/?#]|$)/;

export function extractProfileId(url, defaultProfileId = GENERAL_PROFILE_ID) {
  const m = url.pathname.match(PROFILE_RE);
  return m ? m[1].toLowerCase() : defaultProfileId;
}

// ---------------------------------------------------------------------------
// Response header helpers
// ---------------------------------------------------------------------------

function dohJsonHeaders(extra) {
  return { "Content-Type": "application/dns-json", "Access-Control-Allow-Origin": "*", "Vary": "Accept", ...extra };
}

function dohWireHeaders(extra) {
  return { "Content-Type": "application/dns-message", "Access-Control-Allow-Origin": "*", "Vary": "Accept", ...extra };
}

// HTTP-level errors are never cached and always carry CORS, so they share one shape.
function errorResponse(status, message, extra) {
  return new Response(message, {
    status,
    headers: { "Content-Type": "text/plain", "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*", ...extra },
  });
}

// A locally generated DNS error (SERVFAIL, NOTIMP, ...): HTTP 200 per RFC 8484
// S4.2.1, and Cache-Control: no-store so it is never cached (RFC 2308).
// headersFor is dohJsonHeaders or dohWireHeaders.
function dnsErrorResponse(body, headersFor, profileId) {
  const extra = { "Cache-Control": "no-store", "X-Profile-Id": profileId, "X-Worker-Version": VERSION };
  return new Response(body, { status: 200, headers: headersFor(extra) });
}

// ---------------------------------------------------------------------------
// Response builder
// ---------------------------------------------------------------------------

export function buildResponse(result, profileId, isBlocked, allResponded) {
  // The body keeps the upstream record TTLs: the same message is also stored in
  // the edge cache and replayed, and a record TTL is a countdown from now.
  // applyClientEdns shapes the TTLs, and sets Cache-Control, at egress.
  const extra = {
    "X-Profile-Id": profileId,
    "X-Blocked": String(isBlocked),
    "X-Upstream-Index": String(result.index),
    "X-All-Responded": String(allResponded),
    "X-Worker-Version": VERSION,
  };

  if (result.wire) {
    return new Response(result.raw, { status: 200, headers: dohWireHeaders(extra) });
  }
  return new Response(JSON.stringify(result.json), { status: 200, headers: dohJsonHeaders(extra) });
}

/**
 * Fit a response to the client it is sent to. Fresh, cached and blocked
 * replies alike may have been built from another client's query, so this runs
 * on every one: DNSSEC stripping for non-DO clients (RFC 4035 Section
 * 3.1.4.1, see stripDnssecFromWire), the client's own header bits, question
 * spelling and EDNS (restampReply, respellJsonName), NSID injection (substitute
 * mode; nsidValue is null when not needed), the client TTL policy (see
 * clientTtlPolicy), response padding for a padded query (RFC 7830) and the DNS
 * transaction ID. A single body-read covers all wire operations; each step is a
 * no-op when it has nothing to change.
 *
 * @param {Response} response
 * @param {number} dnsId
 * @param {Uint8Array|null} clientQuery - The client's wire query (null for JSON)
 * @param {string|null} jsonName - The name as a JSON client spells it (null for wire)
 * @param {string|null} nsidValue
 * @param {boolean} clientWantsDo
 * @param {number} queryQtype
 * @param {object} cfg
 * @returns {Promise<Response>}
 */
async function applyClientEdns(response, dnsId, clientQuery, jsonName, nsidValue, clientWantsDo, queryQtype, cfg) {
  const ct = response.headers.get("content-type") || "";
  const policy = clientTtlPolicy(response.headers, clientWantsDo, cfg);
  const init = { status: response.status, headers: null };

  if (ct.includes("dns-message")) {
    let buf = new Uint8Array(await response.arrayBuffer());
    if (!clientWantsDo) buf = stripDnssecFromWire(buf, queryQtype);
    // Done here rather than before caching: one cached entry serves every
    // client, EDNS or not, DO or not, whatever case it spells the name in.
    buf = restampReply(buf, clientQuery);
    // A client asking for NSID has an OPT record, which restampReply kept.
    if (nsidValue !== null) buf = injectNsidToResponse(buf, nsidValue);
    let maxAge = null;
    if (policy) {
      const shaped = shapeTtlsWire(buf, policy);
      buf = shaped.buf;
      maxAge = httpMaxAge(policy, shaped, buf.length >= 4 ? buf[3] & 0x0f : -1);
    }
    // RFC 7830 Section 3: a padded query gets a padded response; done last,
    // once nothing else changes the size.
    if (queryHasPadding(clientQuery)) buf = padMessage(buf, RESPONSE_PADDING_BLOCK);
    if (dnsId !== 0 && buf.length >= 2) { buf[0] = (dnsId >> 8) & 0xff; buf[1] = dnsId & 0xff; }
    init.headers = clientHeaders(response.headers, maxAge, cfg.DEBUG);
    return new Response(buf, init);
  }

  if (ct.includes("dns-json")) {
    let json = await response.json();
    respellJsonName(json, jsonName);
    if (!clientWantsDo) json = stripDnssecFromJson(json, queryQtype);
    let maxAge = null;
    if (policy) {
      const shaped = shapeTtlsJson(json, policy);
      json = shaped.json;
      maxAge = httpMaxAge(policy, shaped, json && typeof json.Status === "number" ? json.Status : -1);
    }
    init.headers = clientHeaders(response.headers, maxAge, cfg.DEBUG);
    return new Response(JSON.stringify(json), init);
  }
  init.headers = clientHeaders(response.headers, null, cfg.DEBUG);
  return new Response(response.body, init);
}

/**
 * The client TTL policy for a response (see shapeTtlsWire), or null for one
 * that is not an answer (a locally generated error), which is left as built.
 *
 * An answer carries X-Blocked, set by buildResponse or
 * buildBlockedResponseForClient and kept in the edge-cache copy. A blocked
 * reply was built with CLIENT_BLOCKED_CACHE_TTL_SECONDS and is only capped at
 * the time its cached entry has left; any other answer gets the record floor
 * (MIN_CACHE_TTL_FLOOR) and the negative-caching minimum (MIN_NEGATIVE_TTL).
 * The SOA MINIMUM is raised only for clients without DNSSEC: it is covered by
 * the SOA's signature. A stale answer, and one some upstream did not confirm,
 * get STALE_TTL instead: exactly, and at most.
 */
function clientTtlPolicy(headers, clientWantsDo, cfg) {
  // A local answer (local zone, minimal ANY) keeps the TTLs it was built with.
  if (headers.get("X-Local") === "true") {
    return { cap: null, floor: 0, negMin: 0, negMinimum: false, blocked: false };
  }
  const verdict = headers.get("X-Blocked");
  if (verdict === null) return null;
  // RFC 8767 Section 4: every record of a stale answer carries STALE_TTL.
  if (headers.get("X-Stale") === "true") {
    const t = cfg.STALE_TTL;
    return { cap: t, floor: t, negMin: 0, negMinimum: false, blocked: verdict === "true" };
  }
  // An answer that must not be cached here (see selectOutcome) is only good
  // until the next lookup, which may find a block: no minimum applies to it.
  if (headers.get("X-Cacheable") === "false") {
    return { cap: cfg.STALE_TTL, floor: 0, negMin: 0, negMinimum: false, blocked: false };
  }
  const cap = cacheTimeLeft(headers);
  if (verdict === "true") {
    // The floor is the blocked TTL itself (capped at the time left), so it
    // changes nothing for a reply built with it. It does for one cached by an
    // earlier version, which stored record TTLs of 0 and stamped them at
    // egress: served as stored, that would be TTL=0 for up to a day.
    const blockedTtl = Math.max(0, Math.floor(cfg.CLIENT_BLOCKED_CACHE_TTL_SECONDS) || 0);
    const floor = cap === null ? blockedTtl : Math.min(blockedTtl, cap);
    return { cap, floor, negMin: floor, negMinimum: false, blocked: true };
  }
  return {
    cap,
    floor: cfg.MIN_CACHE_TTL_FLOOR,
    negMin: cfg.MIN_NEGATIVE_TTL,
    negMinimum: !clientWantsDo,
    blocked: false,
  };
}

/**
 * HTTP Cache-Control max-age for a shaped answer (RFC 8484 S.5.1): the lowest
 * answer or authority TTL the client was given and, for a reply with no
 * answers, at most the authority SOA's MINIMUM, so an HTTP cache never keeps
 * the reply longer than the client's DNS cache would.
 * A reply with no such record (a blocked REFUSED, an empty NOERROR) falls back
 * to the blocked TTL or the record floor, never past the time the cached entry
 * has left. A non-blocked reply that is neither NOERROR nor NXDOMAIN gets null
 * (no-store).
 *
 * @param {object} policy - From clientTtlPolicy
 * @param {{ minTtl: number|null, soaMinimum: number|null }} shaped - From shapeTtlsWire or shapeTtlsJson
 * @param {number} rcode
 * @returns {number|null}
 */
function httpMaxAge(policy, shaped, rcode) {
  if (!policy.blocked && rcode !== 0 && rcode !== 3) return null;
  const { minTtl, soaMinimum } = shaped;
  if (minTtl !== null) return soaMinimum === null ? minTtl : Math.min(minTtl, soaMinimum);
  const ttl = Math.max(0, Math.floor(policy.floor || 0));
  return policy.cap === null ? ttl : Math.min(ttl, policy.cap);
}

// Headers for a response leaving the worker. putCache stores entries with the
// worker-side Cache-Control, so every reply sets the client value here, from
// the same TTLs it carries. maxAge null means no-store.
function clientHeaders(headers, maxAge, debug) {
  const out = new Headers(headers);

  stripCacheBookkeeping(out);

  // Diagnostic headers are ~44% of a response on the wire, against a DNS answer
  // of well under 100 bytes. Clients never read them, and this proxy is used on
  // metered mobile and IoT links, so they are emitted only under DEBUG. They are
  // still written to the cached copy, which is where clientTtlPolicy reads
  // the verdict back from.
  if (!debug) {
    for (const name of DIAGNOSTIC_HEADERS) out.delete(name);
  }

  if (maxAge === null) {
    out.set("Cache-Control", "no-store");
  } else {
    out.set("Cache-Control", `public, max-age=${maxAge}`);
    if (debug) out.set("X-Client-Cache-TTL", String(maxAge));
  }
  return out;
}

// Response headers that carry diagnostics rather than protocol meaning.
const DIAGNOSTIC_HEADERS = [
  "X-Blocked",
  "X-Stale",
  "X-Local",
  "X-Block-Source",
  "X-Block-Signal",
  "X-Blocking-Mode",
  "X-Upstream-Index",
  "X-All-Responded",
  "X-Cacheable",
  "X-Client-Cache-TTL",
  "X-Profile-Id",
  "X-Worker-Version",
];

// ---------------------------------------------------------------------------
// DNSSEC preference - upstream result selection (hardcoded, always enabled)
// ---------------------------------------------------------------------------

/**
 * Pick the best non-blocked upstream result.
 * A DNSSEC-signed response (AD flag or RRSIG records) from any upstream is
 * always preferred over an unsigned response from a higher-priority upstream.
 * Falls back to the highest-priority (lowest index) clean result.
 *
 * @param {Array} results - Array of upstream results
 * @returns {object|null} Best result, or null if none are ok
 */
function pickBestResult(results) {
  let bestDnssec = null;
  let bestPlain = null;
  for (let i = 0; i < results.length; i++) {
    const r = results[i];
    if (!r || !r.ok || r.blocked) continue;
    if (r.hasDnssec && !bestDnssec) bestDnssec = r;
    if (!bestPlain) bestPlain = r;
  }
  return bestDnssec || bestPlain;
}

// ---------------------------------------------------------------------------
// Blocked response builder (with configurable blocking mode)
// ---------------------------------------------------------------------------


// text as a header value: header values are byte strings, so a name with a
// character outside printable ASCII (an upstream name may be any UTF-8) is
// percent-encoded rather than make the Response constructor throw.
function headerText(text) {
  return /[^\x20-\x7e]/.test(text) ? encodeURIComponent(text) : text;
}

// The JSON Question of a JSON request.
function jsonQuestion(rq) {
  return [{ name: rq.jsonName, type: rq.queryQtype }];
}

/**
 * Build a client-facing response for a blocked domain using the configured
 * blocking mode. For wire-format clients, generates a local DNS response from
 * the original query (the handler has already rejected queries shorter than a
 * DNS header). For JSON clients, builds a JSON response matching the mode.
 *
 * @param {{ index: number, signal: string, source: string }} block - What
 *   made the block: the upstream result, or a name block read from the cache
 * @param {object} rq - Request context (see handleRequest)
 * @param {object} [moreHeaders] - Further response headers
 * @returns {Response}
 */
function buildBlockedResponseForClient(block, rq, moreHeaders = {}) {
  const cfg = rq.cfg;
  const mode = cfg.BLOCKING_MODE;
  const ttl = cfg.CLIENT_BLOCKED_CACHE_TTL_SECONDS;
  const extra = {
    "X-Profile-Id": rq.profileId,
    "X-Blocked": "true",
    "X-Block-Signal": block.signal || "",
    "X-Block-Source": headerText(block.source || ""),
    "X-Upstream-Index": String(block.index),
    "X-Blocking-Mode": mode,
    "X-Worker-Version": VERSION,
    ...moreHeaders,
  };
  // Both forms carry the blocked TTL in their records and SOA. A cache hit is
  // capped at the time the entry has left (see clientTtlPolicy).

  if (rq.isJsonGet) {
    const json = buildBlockedJson(jsonQuestion(rq), mode, rq.clientCd, ttl, cfg.BLOCKING_IPV4, cfg.BLOCKING_IPV6);
    return new Response(JSON.stringify(json), { status: 200, headers: dohJsonHeaders(extra) });
  }

  // {source} in the EDE text is the upstream's name, or else the address of
  // the server that answered, as in dnsieve. An address with a profile ID in
  // it (https://dns.nextdns.io/{PROFILE_ID}) shows the ID, so such an
  // upstream should be given a name.
  const edeCode = cfg.BLOCKING_EDE_CODE;
  const edeText = edeCode ? cfg.BLOCKING_EDE_TEXT.replaceAll("{source}", block.source || "unknown") : "";
  const wireResp = buildBlockedResponse(rq.wire, mode, {
    ttl, ipv4: cfg.BLOCKING_IPV4_BYTES, ipv6: cfg.BLOCKING_IPV6_BYTES, edeCode, edeText,
  });
  return new Response(wireResp, { status: 200, headers: dohWireHeaders(extra) });
}

/**
 * Build a JSON blocked response matching the configured blocking mode.
 */
function buildBlockedJson(question, mode, clientCd, ttl, ipv4, ipv6) {
  // RFC 2308: the same synthesized SOA the wire form carries (see
  // buildBlockedResponse), with the blocked TTL as its TTL and MINIMUM.
  const authority = question.length
    ? [{ name: question[0].name, type: 6, TTL: ttl, data: blockedSoaData(ttl) }]
    : undefined;
  const reply = (Status) => ({ Status, TC: false, RD: true, RA: true, AD: false, CD: clientCd, Question: question });

  switch (mode) {
    case "nxdomain":
      return { ...reply(3), Authority: authority };
    case "nodata":
      return { ...reply(0), Authority: authority };
    case "refused":
      return reply(5);
    case "null":
    default: {
      if (question.length === 0) return reply(0);
      const qtype = question[0].type;
      if (qtype === 28) return { ...reply(0), Answer: [{ name: question[0].name, type: 28, TTL: ttl, data: ipv6 }] };
      if (qtype === 1 || !qtype) return { ...reply(0), Answer: [{ name: question[0].name, type: 1, TTL: ttl, data: ipv4 }] };
      // NODATA for every other type, with the SOA nodata mode sends.
      return { ...reply(0), Authority: authority };
    }
  }
}

// ---------------------------------------------------------------------------
// Local answers (local zones, minimal ANY)
// ---------------------------------------------------------------------------

// A reply the worker made itself, in the client's format. Never cached: it
// costs less to build again than to look up.
function localResponse(buf, rq) {
  const extra = { "X-Local": "true", "X-Profile-Id": rq.profileId, "X-Worker-Version": VERSION };
  if (rq.isJsonGet) {
    const json = wireToJson(buf);
    if (json) json.CD = rq.clientCd;
    return new Response(JSON.stringify(json), { status: 200, headers: dohJsonHeaders(extra) });
  }
  return new Response(buf, { status: 200, headers: dohWireHeaders(extra) });
}

// ---------------------------------------------------------------------------
// Upstream fan-out and outcome
// ---------------------------------------------------------------------------

// Asks every upstream concurrently: one promise per upstream, in priority
// order. askUpstreams reports failures as { ok: false } rather than rejecting;
// the server queries still running when it settles go to rq.stragglers.
function fanOut(rq) {
  const req = {
    method: rq.method,
    url: rq.url,
    bodyBytes: rq.bodyBytes,
    wireGetBytes: rq.wireGetBytes,
    clientWantsJson: rq.isJsonGet,
    profileId: rq.profileId,
  };
  return askUpstreams(rq.cfg.UPSTREAMS, req, rq.cfg, rq.stragglers);
}

// True when every upstream answered.
function allResponded(results) {
  return results.every(r => r && r.ok);
}

// True when the upstreams disagree on whether the name exists: some say
// NXDOMAIN and some do not. Which answer the client gets then depends on which
// upstream won, so it is served but not cached. Only asked of a complete
// fan-out, where every result is an answer.
function hasNxdomainDisagreement(results) {
  return results.some(r => r.nxdomain) && results.some(r => !r.nxdomain);
}

// The outcome of a set of upstream results:
//   1. A block from any upstream wins (lowest index first), and is cacheable
//      whatever the others did.
//   2. Otherwise the best clean answer (see pickBestResult); cacheable when
//      every upstream answered and they agree on NXDOMAIN.
// A partial fan-out never caches a clean answer: a transient failure of the
// blocking upstream would otherwise un-block the domain for every client. For
// the same reason the client may keep one for a short time only (see
// clientTtlPolicy).
// Returns null when no upstream produced a usable answer.
function selectOutcome(results, rq) {
  const blocked = results.find(r => r && r.ok && r.blocked);
  if (blocked) {
    return { result: blocked, isBlocked: true, cacheable: true, resp: buildBlockedResponseForClient(blocked, rq) };
  }
  const best = pickBestResult(results);
  if (!best) return null;
  const complete = allResponded(results);
  const cacheable = complete && !hasNxdomainDisagreement(results);
  const resp = buildResponse(best, rq.profileId, false, complete);
  if (!cacheable) resp.headers.set("X-Cacheable", "false");
  return { result: best, isBlocked: false, cacheable, resp };
}

/**
 * Fan out to every upstream and decide the outcome.
 *
 * Waits for the first block or for every upstream to settle, whichever comes
 * first. A block seen while upstreams are still pending is returned at once,
 * whenever it arrives, and cached, since one upstream's block is decisive.
 * Otherwise selectOutcome decides once every upstream has settled.
 *
 * @param {object} rq - Request context (see handleRequest)
 * @returns {Promise<{result: object, isBlocked: boolean, cacheable: boolean, resp: Response, pending?: Promise}|null>}
 *   null when no upstream answered; every server query has then ended. An
 *   early block carries `pending`, which settles once the remaining upstreams
 *   have.
 */
async function resolveUpstreams(rq) {
  const promises = fanOut(rq);
  const n = promises.length;
  const arrived = new Array(n).fill(null);
  let settled = 0;
  const blockSeen = await new Promise(resolve => {
    if (n === 0) resolve(false);
    promises.forEach((p, i) => {
      p.then(r => { arrived[i] = r; }, () => {}).finally(() => {
        settled++;
        if (arrived[i] && arrived[i].ok && arrived[i].blocked) resolve(true);
        else if (settled === n) resolve(false);
      });
    });
  });
  // One result per upstream, in priority order; one that has not answered (or
  // failed) counts as a failure.
  const snapshot = () => arrived.map((r, i) => r || { index: i, ok: false });

  if (blockSeen && settled < n) {
    return { ...selectOutcome(snapshot(), rq), pending: Promise.allSettled(promises) };
  }

  return selectOutcome(snapshot(), rq);
}

// ---------------------------------------------------------------------------
// Name blocks (BLOCK_ALL_TYPES)
// ---------------------------------------------------------------------------

// The record types whose block applies to the whole name: filtering providers
// block names, not types, and these are the ones every browser looks up.
const NAME_BLOCK_TYPES = new Set([1, 28, 65]); // A, AAAA, HTTPS

/**
 * The block of a name read from the edge cache, or null when there is none
 * or it has expired.
 *
 * @param {Cache} cache
 * @param {Request|null} key - From buildNameBlockKey
 * @returns {Promise<{ type: number, signal: string, source: string, index: number, headers: Headers }|null>}
 */
async function readNameBlock(cache, key) {
  if (!key) return null;
  let hit;
  try {
    hit = await cache.match(key);
  } catch {
    return null;
  }
  if (!hit || cacheState(hit.headers) !== "fresh") return null;
  const type = Number(hit.headers.get("X-Name-Block-Type"));
  if (!Number.isInteger(type) || type <= 0) return null;
  return {
    type,
    signal: hit.headers.get("X-Block-Signal") || "",
    source: decodeSource(hit.headers.get("X-Block-Source")),
    index: Number(hit.headers.get("X-Upstream-Index")) || 0,
    headers: hit.headers,
  };
}

// The source stored with a name block (see updateNameBlock).
function decodeSource(stored) {
  try { return decodeURIComponent(stored || ""); } catch { return ""; }
}

// The blocked reply to rq from a name block. It carries the block's
// bookkeeping headers, so the client is never given a TTL past the time the
// block has left (see clientTtlPolicy).
function nameBlockedResponse(nameBlock, rq) {
  const bookkeeping = {};
  for (const h of ["X-Cache-Inserted-At", "X-Worker-Cache-TTL"]) {
    const v = nameBlock.headers.get(h);
    if (v !== null) bookkeeping[h] = v;
  }
  return buildBlockedResponseForClient(nameBlock, rq, bookkeeping);
}

/**
 * Keeps the block of rq's name in step with an outcome for its type: a
 * cacheable block of A, AAAA or HTTPS stores (or renews) it for
 * WORKER_BLOCKED_CACHE_TTL_SECONDS; a complete, unblocked answer for the type
 * that made it removes it. The other types keep it: they were answered from
 * it, not asked. Per data centre, as the edge cache is.
 *
 * @param {Cache} cache
 * @param {object} rq
 * @param {object} outcome
 * @param {object|null} current - The name block read for this request
 */
async function updateNameBlock(cache, rq, outcome, current) {
  if (!rq.nameKey || !outcome.cacheable) return;
  const qtype = rq.queryQtype;
  if (outcome.isBlocked) {
    if (!NAME_BLOCK_TYPES.has(qtype)) return;
    const r = outcome.result;
    const headers = {
      "X-Name-Block-Type": String(qtype),
      "X-Block-Signal": r.signal || "",
      // Percent-encoded: the entry is internal, and the source may be any
      // UTF-8 (see headerText); readNameBlock decodes it.
      "X-Block-Source": encodeURIComponent(r.source || ""),
      "X-Upstream-Index": String(r.index),
    };
    await putCache(cache, rq.nameKey, new Response(null, { status: 200, headers }), rq.cfg.WORKER_BLOCKED_CACHE_TTL_SECONDS);
  } else if (current && current.type === qtype) {
    try { await cache.delete(rq.nameKey); } catch { /* best-effort */ }
  }
}

// ---------------------------------------------------------------------------
// Serve-stale (RFC 8767)
// ---------------------------------------------------------------------------
//
// With SERVE_STALE on, a cached entry is kept for STALE_MAX_AGE after it
// expires. It is only ever a fallback: a query whose entry has expired still
// goes to the upstreams first, and gets the stale answer only when
//
//   - no upstream gives an answer (all fail, time out or answer with a
//     response code other than NOERROR or NXDOMAIN),
//   - the upstreams have not answered within STALE_CLIENT_TIMEOUT_MS of the
//     query's arrival (Section 5); the lookup then carries on in the
//     background and its result is cached, or
//   - an earlier lookup for the entry failed less than STALE_RECHECK ago (the
//     failure recheck timer, Section 5): the upstreams are not asked again
//     until it runs out.
//
// A stale answer carries STALE_TTL on every record (Section 4), AD=0 and an
// Extended DNS Error (RFC 8914 code 3, or 19 for NXDOMAIN). It is never given
// to a query without RD (Section 5) and never built from an answer that had a
// 0-second TTL (Section 7). A blocked entry stays blocked when stale.

/**
 * When each cache key's failure recheck timer runs out (epoch ms). Per worker
 * instance; exported so tests can inspect and reset it.
 */
export const STALE_RECHECK_UNTIL = new Map();

/**
 * When each cache key may be refreshed in the background again (epoch ms),
 * after a refresh that did not update the cache: the upstreams failed, not all
 * of them answered, they disagreed, or the cache write failed. Unlike
 * STALE_RECHECK_UNTIL it says nothing about stale answers. Per worker instance;
 * exported for tests.
 */
export const REFRESH_PAUSED_UNTIL = new Map();

/**
 * The lookups no upstream answered, by cache key: { until, hold }, both in ms
 * (RFC 9520 Section 3.2). One is remembered for FAILURE_TTL, twice as long
 * after each further failure in a row, and never longer than STALE_RECHECK.
 * Per worker instance; exported for tests.
 */
export const FAILED_LOOKUPS = new Map();

// Bounds each of these maps; the oldest key goes first.
const MAX_REMEMBERED = 4096;

function remember(map, key, value) {
  map.delete(key);
  if (map.size >= MAX_REMEMBERED) map.delete(map.keys().next().value);
  map.set(key, value);
}

// Whether the timer of key in map is still running.
function running(map, key) {
  const until = map.get(key);
  if (until === undefined) return false;
  if (Date.now() < until) return true;
  map.delete(key);
  return false;
}

// Records that no upstream answered the lookup of key. The failure follows the
// one before in a row unless that was forgotten more than STALE_RECHECK ago. One
// that comes while the last is remembered is of a lookup made at the same time,
// and changes nothing.
function markLookupFailed(key, cfg) {
  const now = Date.now();
  const limit = cfg.STALE_RECHECK * 1000;
  remember(STALE_RECHECK_UNTIL, key, now + limit);
  const last = FAILED_LOOKUPS.get(key);
  if (last !== undefined && now < last.until) return;
  const inARow = last !== undefined && now < last.until + limit;
  const hold = Math.min(inARow ? 2 * last.hold : cfg.FAILURE_TTL * 1000, limit);
  remember(FAILED_LOOKUPS, key, { until: now + hold, hold });
}

// Whether the lookup of key failed so recently that it must not be repeated yet.
function failedRecently(key) {
  const last = FAILED_LOOKUPS.get(key);
  return last !== undefined && Date.now() < last.until;
}

// The stale reply built from a cached entry: AD cleared and, for wire, the
// stale EDE added alongside any other; X-Stale makes clientTtlPolicy give
// every record STALE_TTL.
async function staleResponse(cached) {
  const headers = new Headers(cached.headers);
  headers.set("X-Stale", "true");
  const ct = headers.get("content-type") || "";
  if (ct.includes("dns-message")) {
    let buf = new Uint8Array(await cached.arrayBuffer());
    if (buf.length >= 12) {
      buf[3] &= 0xdf; // AD=0
      // RFC 8914 Section 4.4 and 4.20: Stale Answer, Stale NXDOMAIN Answer.
      buf = injectEdeToResponse(buf, (buf[3] & 0x0f) === 3 ? 19 : 3);
    }
    return new Response(buf, { status: 200, headers });
  }
  if (ct.includes("dns-json")) {
    const json = await cached.json();
    if (json && typeof json === "object") json.AD = false;
    return new Response(JSON.stringify(json), { status: 200, headers });
  }
  return new Response(cached.body, { status: 200, headers });
}

// ---------------------------------------------------------------------------
// Cache writes and background refresh
// ---------------------------------------------------------------------------

// Stores an outcome: its answer when cacheable (fresh for cacheLifetime, then
// stale for staleLifetime; one with no lifetime removes the entry it replaces),
// and the name block it makes or lifts; then waits
// for the slower upstreams and servers (their cookies and health are still
// learnt). The response is copied at once, so the caller may send it. Resolves
// to whether the cache entry was updated; a name block that could not be stored
// does not count, as the entry itself was.
function commitOutcome(cache, key, rq, outcome, nameBlock) {
  const copy = outcome.cacheable ? outcome.resp.clone() : null;
  FAILED_LOOKUPS.delete(key.url);
  return (async () => {
    let updated = false;
    if (copy) {
      STALE_RECHECK_UNTIL.delete(key.url);
      REFRESH_PAUSED_UNTIL.delete(key.url);
      updated = await putCache(cache, key, copy, cacheLifetime(outcome.result, outcome.isBlocked, rq.cfg), staleLifetime(outcome.result, outcome.isBlocked, rq.cfg));
    }
    await updateNameBlock(cache, rq, outcome, nameBlock);
    if (outcome.pending) await outcome.pending;
    await Promise.allSettled(rq.stragglers);
    return updated;
  })();
}

// Cache keys with a background refresh already running in this isolate.
//
// Without this guard every request served from cache during the renewal window
// (the last CACHE_RENEW_PERCENT of the worker TTL) starts its own full upstream
// fan-out. A domain queried even a few times per second therefore produces
// hundreds of redundant refreshes -- and N times that many upstream
// subrequests -- where one would do.
// Scope note: this is per-isolate, and a colo runs many isolates, so a very hot
// key can still produce one refresh per isolate rather than one globally. That
// is a large constant-factor win over one per request and needs no coordination;
// cross-isolate coalescing would require a cache-backed sentinel.
//
// Exported so tests can inspect and reset it between cases, matching
// COOKIE_STORE in upstream.js.
export const INFLIGHT_REFRESH = new Set();

// Starts a background refresh for the given cache key unless one is already
// running or one that did not update the cache (run resolves to false) ended
// less than STALE_RECHECK ago. Returns true when a refresh was started.
function startBackgroundRefresh(ctx, key, cfg, run) {
  if (INFLIGHT_REFRESH.has(key) || running(REFRESH_PAUSED_UNTIL, key)) return false;
  INFLIGHT_REFRESH.add(key);
  ctx.waitUntil((async () => {
    let updated = false;
    try { updated = await run(); } catch { /* best-effort */ }
    finally {
      if (!updated) remember(REFRESH_PAUSED_UNTIL, key, Date.now() + cfg.STALE_RECHECK * 1000);
      INFLIGHT_REFRESH.delete(key);
    }
  })());
  return true;
}

// Re-queries all upstreams and writes the outcome back to the edge cache under
// the same rules as a cache miss, early blocks and name blocks included:
// without that a newly blocked domain would never be refreshed into the cache.
// Called via ctx.waitUntil() after a cached response nearing its end has
// already been returned to the client. Resolves to whether the cache was
// updated.
async function backgroundRefreshCache(cache, cacheKeyReq, rq) {
  const outcome = await resolveUpstreams(rq);
  if (!outcome) {
    markLookupFailed(cacheKeyReq.url, rq.cfg);
    return false;
  }
  // A fresh read: the block may have changed since the request read it.
  return commitOutcome(cache, cacheKeyReq, rq, outcome, await readNameBlock(cache, rq.nameKey));
}

// ---------------------------------------------------------------------------
// Main handler
// ---------------------------------------------------------------------------

// What a race against the client response timer resolves to when the timer
// wins.
const TIMED_OUT = Symbol("timed out");

export async function handleRequest(request, env, ctx) {
  const arrival = Date.now();
  const cfg = getConfig(env);
  const url = new URL(request.url);

  // CORS preflight
  if (request.method === "OPTIONS") {
    return new Response(null, {
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept",
        "Access-Control-Max-Age": "86400",
      },
    });
  }

  // An invalid setting (an unknown block signal, say) is not run with guessed
  // values; config.js logged every error when it compiled the settings.
  if (cfg.CONFIG_ERRORS.length) {
    return errorResponse(500, "Server misconfigured. See the worker logs.");
  }

  if (request.method !== "GET" && request.method !== "POST") {
    return errorResponse(405, "Method not allowed. DoH supports GET and POST only.", { "Allow": "GET, POST, OPTIONS" });
  }

  const profileId = extractProfileId(url, cfg.GENERAL_PROFILE_ID);

  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (request.method === "POST" && !ct.includes("application/dns-message")) {
    return errorResponse(415, "Unsupported Media Type. POST must use Content-Type: application/dns-message.");
  }

  // Every POST reaching here is application/dns-message (checked above).
  const isWirePost = request.method === "POST";
  const isWireGet  = request.method === "GET" && url.searchParams.has("dns");
  // Wire GET takes priority over JSON GET when both ?dns and ?name are present (RFC 8484 SS.4.2).
  const isJsonGet  = request.method === "GET" && url.searchParams.has("name") && !isWireGet;

  if (cfg.DEBUG) {
    const qinfo = isJsonGet
      ? ` name=${url.searchParams.get("name")} type=${url.searchParams.get("type") || "A"}`
      : isWireGet ? " dns=<base64url>" : "";
    console.log(`[DoH] ${request.method} profileId=${profileId} isWirePost=${isWirePost} isWireGet=${isWireGet} isJsonGet=${isJsonGet}${qinfo}`);
  }

  if (!isWirePost && !isWireGet && !isJsonGet) {
    return errorResponse(400,
      JSON.stringify({ error: "Invalid DoH request. Use ?name=&type= (JSON), ?dns= (wire GET), or POST with application/dns-message." }),
      { "Content-Type": "application/json" });
  }

  let bodyBytes = null;
  let clientDnsId = 0;
  // Decoded wire bytes from a GET ?dns= request. Kept separate from bodyBytes
  // so buildCacheKey (which keys wire GET off these decoded bytes) is not
  // confused with the POST path.
  let wireGetQueryBytes = null;
  // Whether the client requested DNSSEC records; when false, DNSSEC RRs are
  // stripped from responses (RFC 4035 S3.1.4.1). Upstreams always get DO=1.
  let clientWantsDo = false;
  // Checking Disabled (RFC 4035 S3.1.6): preserved in the wire bytes for wire
  // requests; sourced from ?cd= for JSON DoH.
  let clientCd = false;
  // Numeric DNS type of the first question: the DNSSEC strip exception keeps
  // this type in Answer even for non-DO clients (e.g. ?type=RRSIG).
  let queryQtype = 1; // default A
  let jsonName = null; // the name as a JSON client spells it
  let jsonWire = null; // a JSON client's query in wire form

  if (isJsonGet) {
    // JSON DoH has no wire header: ?do= and ?cd= stand in for the DO and CD
    // bits, read exactly as the cache key and the upstream query read them.
    const q = jsonQuery(url);
    clientWantsDo = q.do;
    clientCd = q.cd;
    jsonName = q.shown;
    queryQtype = jsonQtype(q.type);
    // Upstreams are asked over wire format, so a name or type with no wire
    // form cannot be asked at all.
    if (queryQtype !== null) jsonWire = buildJsonWireQuery(q.name, queryQtype, q.cd);
    if (!jsonWire) {
      return errorResponse(400,
        JSON.stringify({ error: "Invalid DoH request. ?name= must be a valid domain name and ?type= a DNS type (name, number or TYPEnnn)." }),
        { "Content-Type": "application/json" });
    }
  } else {
    let wire;
    try {
      // Both stop at the size limit, before a larger message is buffered.
      wire = isWirePost
        ? await readCapped(request, cfg.MAX_DNS_MESSAGE_SIZE)
        : base64urlToBytes(url.searchParams.get("dns") || "", cfg.MAX_DNS_MESSAGE_SIZE);
    } catch (e) {
      if (e instanceof RangeError) return errorResponse(413, "Content Too Large.");
      if (isWirePost) throw e;
      // RFC 8484 Section 6: the ?dns= value is base64url without padding;
      // a complete padding is tolerated (see base64urlToBytes).
      return errorResponse(400, "Bad Request. Invalid base64url encoding in ?dns= parameter.");
    }
    // A valid DNS message requires at least a 12-byte header; a shorter one is
    // always malformed and would only draw HTTP 4xx/5xx errors from upstreams.
    if (wire.length < 12) {
      return errorResponse(400, isWirePost
        ? "Bad Request. DNS message body too short."
        : "Bad Request. DNS message in ?dns= parameter is too short.");
    }
    clientDnsId = (wire[0] << 8) | wire[1];
    // RFC 8484 SS.4.1: zero the DNS ID for upstream and cache key -- cached
    // messages must never carry one client's transaction ID; applyClientEdns
    // restores the original ID on the direct reply.
    wire[0] = 0; wire[1] = 0;
    clientWantsDo = hasDoBit(wire);
    queryQtype = extractQueryNameType(wire)?.qtype ?? 1;
    if (isWirePost) bodyBytes = wire; else wireGetQueryBytes = wire;
    if (cfg.DEBUG) {
      const n = Math.min(wire.length, 40);
      console.log(`[DoH] wire query: ${wire.length}B  hex[0:${n}]=${bytesToHex(wire.subarray(0, n))}  clientDnsId=${clientDnsId}  clientWantsDo=${clientWantsDo}  queryQtype=${queryQtype}`);
    }
  }

  const clientWire = bodyBytes || wireGetQueryBytes;
  // The query in wire form, whichever way the client asked it.
  const query = clientWire || jsonWire;

  // A query claiming more records than any real query carries is refused
  // before anything else reads it, with no OPT record in the reply.
  const screenRcode = isJsonGet ? null : queryScreen(clientWire);
  if (screenRcode !== null) {
    if (cfg.DEBUG) console.log(`[DoH] Query screened rcode=${screenRcode} profileId=${profileId}`);
    const buf = buildErrorResponse(clientWire, screenRcode);
    if (clientDnsId !== 0) { buf[0] = (clientDnsId >> 8) & 0xff; buf[1] = clientDnsId & 0xff; }
    const resp = dnsErrorResponse(buf, dohWireHeaders, profileId);
    return new Response(resp.body, { status: 200, headers: clientHeaders(resp.headers, null, cfg.DEBUG) });
  }

  // NSID substitute mode answers a client's NSID request itself (RFC 5001).
  // Only wire requests can carry one: JSON mode has no EDNS OPT record.
  const nsidValue = cfg.PRIVACY_NSID_MODE === "substitute" && hasNsidRequest(clientWire)
    ? cfg.PRIVACY_NSID_VALUE
    : null;
  const reply = (resp) => applyClientEdns(resp, clientDnsId, clientWire, jsonName, nsidValue, clientWantsDo, queryQtype, cfg);

  // Locally generated wire error for this query (never cached),
  // fitted to the client like any reply: a query with an OPT record in its
  // additional section gets one back, FORMERR included (RFC 6891 Sections
  // 6.1.1 and 7), with its DO bit (RFC 3225 Section 3) and, when it asked,
  // padding (RFC 7830 Section 4). An OPT record that cannot be read at all
  // (cut short) gets none: there is no DO bit to copy.
  const wireError = (rcode) =>
    reply(dnsErrorResponse(buildErrorResponse(clientWire, rcode), dohWireHeaders, profileId));

  // Queries the proxy does not forward are answered before the cache: they
  // never reach an upstream, so there is nothing to look up or store.
  const rejectRcode = isJsonGet ? null : queryRejection(clientWire);
  if (rejectRcode !== null) {
    if (cfg.DEBUG) console.log(`[DoH] Query rejected locally rcode=${rejectRcode} profileId=${profileId}`);
    return wireError(rejectRcode);
  }

  // In ECS forward mode the client's own subnet goes upstream and shapes the
  // answer, so the answer is cached under that subnet (RFC 7871 Section 7.3)
  // and only served to clients that send the same one. A subnet that is not
  // forwarded (private, malformed, or another mode) leaves the key unchanged.
  const ecsSubnet = cfg.PRIVACY_ECS_MODE !== "forward" ? null
    : isJsonGet ? forwardedJsonEcsSubnet(url.searchParams.get("edns_client_subnet"))
    : forwardedEcsSubnet(clientWire);

  // Everything the fan-out, outcome and refresh paths need about this request.
  const rq = {
    method: request.method,
    url,
    bodyBytes,
    wireGetBytes: wireGetQueryBytes,
    wire: clientWire,
    isJsonGet,
    jsonName,
    clientCd,
    queryQtype,
    profileId,
    cfg,
    // The key of the name's block (BLOCK_ALL_TYPES), or null.
    nameKey: cfg.BLOCK_ALL_TYPES && cfg.WORKER_BLOCKED_CACHE_TTL_SECONDS > 0
      ? buildNameBlockKey(profileId, query, ecsSubnet)
      : null,
    // Server queries still running when their upstream settled.
    stragglers: [],
  };

  // Special-use and locally served names are answered here, before the
  // cache, and never reach an upstream.
  if (cfg.LOCAL_ZONES_ENABLED) {
    const local = localAnswer(query, cfg.LOCAL_ZONE_SET);
    if (local) {
      if (cfg.DEBUG) console.log(`[DoH] Local zone answer rcode=${local[3] & 0x0f} profileId=${profileId}`);
      return reply(localResponse(local, rq));
    }
  }

  const cache = caches.default;
  // The name's block, read once whichever step needs it first.
  let nameBlockRead = null;
  const nameBlockOf = () => (nameBlockRead ??= readNameBlock(cache, rq.nameKey));

  // ANY queries (RFC 8482) get one synthesized HINFO record, unless the name
  // is known to be blocked: the blocked reply answers those. "minimal_udp"
  // applies to UDP only, which DoH never is.
  if (cfg.ANY_QUERIES === "minimal" && queryQtype === 255) {
    const nameBlock = await nameBlockOf();
    if (nameBlock) return reply(nameBlockedResponse(nameBlock, rq));
    const any = minimalAnyAnswer(query, cfg.ANY_TTL);
    if (any) {
      if (cfg.DEBUG) console.log(`[DoH] Minimal ANY answer (RFC 8482) profileId=${profileId}`);
      return reply(localResponse(any, rq));
    }
  }

  const cacheKey = await buildCacheKey(profileId, url, bodyBytes, wireGetQueryBytes, ecsSubnet);
  // A failed cache read counts as a miss.
  const [cached, nameBlock] = await Promise.all([cache.match(cacheKey).catch(() => undefined), nameBlockOf()]);

  // A block of the name from a lookup of another record type comes before this
  // type's own entry, which it is newer than: an answer to that type's lookup
  // would have removed it only if that type had made the block.
  if (nameBlock && nameBlock.type !== queryQtype) {
    if (cfg.DEBUG) console.log(`[DoH] Name blocked (by type ${nameBlock.type})  profileId=${profileId}`);
    return reply(nameBlockedResponse(nameBlock, rq));
  }

  const state = cached ? cacheState(cached.headers, cfg.SERVE_STALE ? cfg.STALE_MAX_AGE : 0) : null;
  if (state === "fresh") {
    if (cfg.DEBUG) console.log(`[DoH] Cache HIT  profileId=${profileId}`);
    // Refresh in the background when the remaining TTL is low.
    if (cfg.CACHE_RENEW_PERCENT > 0 && shouldRenewCache(cached, cfg)) {
      const started = startBackgroundRefresh(ctx, cacheKey.url, cfg, () => backgroundRefreshCache(cache, cacheKey, rq));
      if (cfg.DEBUG) console.log(`[DoH] Cache renew ${started ? "triggered" : "skipped (already in flight, or one just failed)"}  profileId=${profileId}`);
    }
    return reply(cached);
  }

  // An expired entry that may still be served stale; never to a query without
  // RD (RFC 8767 Section 5).
  const rd = isJsonGet || !!(clientWire[2] & 0x01);
  const stale = state === "stale" && rd ? cached : null;
  if (stale && running(STALE_RECHECK_UNTIL, cacheKey.url)) {
    if (cfg.DEBUG) console.log(`[DoH] Stale answer (recent failure)  profileId=${profileId}`);
    return reply(await staleResponse(stale));
  }

  // SERVFAIL, built from the original query. It leaves through reply(), like
  // every other answer, so the diagnostic headers are dropped unless DEBUG is
  // on.
  const servfail = () => {
    if (!isJsonGet) return wireError(2);
    const json = { Status: 2, TC: false, RD: true, RA: true, AD: false, CD: clientCd, Question: jsonQuestion(rq) };
    return reply(dnsErrorResponse(JSON.stringify(json), dohJsonHeaders, profileId));
  };
  if (failedRecently(cacheKey.url)) {
    if (cfg.DEBUG) console.log(`[DoH] SERVFAIL (recent failure)  profileId=${profileId}`);
    return servfail();
  }
  if (cfg.DEBUG) console.log(`[DoH] Cache ${stale ? "STALE" : "MISS"} - querying ${cfg.UPSTREAM_COUNT} upstreams`);

  const lookup = resolveUpstreams(rq);
  let outcome;
  if (stale && cfg.STALE_CLIENT_TIMEOUT_MS > 0) {
    let timer;
    const left = Math.max(0, arrival + cfg.STALE_CLIENT_TIMEOUT_MS - Date.now());
    const raced = await Promise.race([lookup, new Promise(r => { timer = setTimeout(() => r(TIMED_OUT), left); })]);
    clearTimeout(timer);
    if (raced === TIMED_OUT) {
      // The lookup carries on and its result is cached (RFC 8767 Section 7).
      if (cfg.DEBUG) console.log(`[DoH] Stale answer (client response timer)  profileId=${profileId}`);
      ctx.waitUntil(lookup.then(o => {
        if (o) return commitOutcome(cache, cacheKey, rq, o, nameBlock);
        markLookupFailed(cacheKey.url, cfg);
      }).catch(() => {}));
      return reply(await staleResponse(stale));
    }
    outcome = raced;
  } else {
    outcome = await lookup;
  }

  if (outcome) {
    if (cfg.DEBUG) {
      const r = outcome.result;
      console.log(`[DoH] ${outcome.isBlocked ? `BLOCKED (${r.signal}) by` : "OK from"} upstream[${r.index}] (${r.server})  hasDnssec=${!!r.hasDnssec}  early=${!!outcome.pending}  cacheable=${outcome.cacheable}`);
    }
    ctx.waitUntil(commitOutcome(cache, cacheKey, rq, outcome, nameBlock));
    return reply(outcome.resp);
  }

  // No upstream answered: the stale answer when there is one, else SERVFAIL.
  markLookupFailed(cacheKey.url, cfg);
  if (stale) {
    if (cfg.DEBUG) console.log(`[DoH] Stale answer (upstreams failed)  profileId=${profileId}`);
    return reply(await staleResponse(stale));
  }
  if (cfg.DEBUG) console.log(`[DoH] All ${cfg.UPSTREAM_COUNT} upstreams failed profileId=${profileId}`);
  return servfail();
}
