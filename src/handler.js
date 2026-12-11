// SPDX-License-Identifier: MIT
// dnsieve-cfw - Core request handler
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Implements:
//   - RFC 8484  (DNS Queries over HTTPS)
//   - RFC 8484 SS.4.1 (DNS ID MUST be 0; client ID preserved and restored on reply)
//   - RFC 8484 SS.4.2.1 (HTTP status codes; SERVFAIL returned as HTTP 200 per spec)
//   - RFC 8484 SS.4.2.1 (Content-Type, cache headers)
//   - RFC 5891 / IDNA 2008 (IDN normalisation via toASCII)
//   - WHATWG URL Standard SS.3.3 (IDN toASCII)
//   - Google/Cloudflare JSON DoH API convention

import {
  GENERAL_PROFILE_ID,
  getConfig,
} from "./config.js";
import { bytesToHex, hasNsidRequest, injectNsidToResponse, parseOpt, stripDnssecFromWire, stripDnssecFromJson, restampReply, jsonQtype, buildJsonWireQuery, extractQueryNameType, buildBlockedResponse, buildErrorResponse, queryRejection, shapeTtlsWire, shapeTtlsJson, base64urlToBytes, forwardedEcsSubnet, forwardedJsonEcsSubnet, blockedSoaData, padMessage, queryHasPadding, RESPONSE_PADDING_BLOCK } from "./dns.js";
import { buildUpstreamUrl, queryUpstream } from "./upstream.js";
import { buildCacheKey, jsonQuery, putCache, cacheLifetime, cacheTimeLeft, shouldRenewCache, stripCacheBookkeeping } from "./cache.js";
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
 * spelling and EDNS (restampReply), NSID injection (substitute mode; nsidValue
 * is null when not needed), the client TTL policy (see clientTtlPolicy),
 * response padding for a padded query (RFC 7830) and the DNS transaction ID. A single body-read covers all wire operations; each
 * step is a no-op when it has nothing to change.
 *
 * @param {Response} response
 * @param {number} dnsId
 * @param {Uint8Array|null} clientQuery - The client's wire query (null for JSON)
 * @param {string|null} nsidValue
 * @param {boolean} clientWantsDo
 * @param {number} queryQtype
 * @param {object} cfg
 * @returns {Promise<Response>}
 */
async function applyClientEdns(response, dnsId, clientQuery, nsidValue, clientWantsDo, queryQtype, cfg) {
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
 * the SOA's signature.
 */
function clientTtlPolicy(headers, clientWantsDo, cfg) {
  const verdict = headers.get("X-Blocked");
  if (verdict === null) return null;
  const cap = cacheTimeLeft(headers);
  if (verdict === "true") {
    // The floor is the blocked TTL itself (capped at the time left), so it
    // changes nothing for a reply built with it. It does for one cached by an
    // earlier version, which stored record TTLs of 0 and stamped them at
    // egress: served as stored, that would be TTL=0 for up to a day.
    const blockedTtl = Math.max(0, Math.floor(cfg.CLIENT_BLOCKED_CACHE_TTL_SECONDS) || 0);
    const floor = cap === null ? blockedTtl : Math.min(blockedTtl, cap);
    return { cap, floor, negMin: floor, negMinimum: false, blocked: true, emptyTtl: blockedTtl };
  }
  return {
    cap,
    floor: cfg.MIN_CACHE_TTL_FLOOR,
    negMin: cfg.MIN_NEGATIVE_TTL,
    negMinimum: !clientWantsDo,
    blocked: false,
    emptyTtl: cfg.MIN_CACHE_TTL_FLOOR,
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
  const ttl = Math.max(0, Math.floor(policy.emptyTtl || 0));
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
  "X-Block-Signal",
  "X-Blocking-Mode",
  "X-Upstream-Index",
  "X-All-Responded",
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

// Hostname of an upstream URL, for client-facing diagnostics. Falls back to
// the empty string rather than echoing an unparseable value.
function upstreamHost(rawUrl) {
  if (!rawUrl) return "";
  try {
    return new URL(rawUrl).hostname;
  } catch {
    return "";
  }
}

/**
 * Build a client-facing response for a blocked domain using the configured
 * blocking mode. For wire-format clients, generates a local DNS response from
 * the original query (the handler has already rejected queries shorter than a
 * DNS header). For JSON clients, builds a JSON response matching the mode.
 *
 * @param {object} blockedResult - The upstream result that detected the block
 * @param {object} rq - Request context (see handleRequest)
 * @returns {Response}
 */
function buildBlockedResponseForClient(blockedResult, rq) {
  const mode = rq.cfg.BLOCKING_MODE || "null";
  const ttl = rq.cfg.CLIENT_BLOCKED_CACHE_TTL_SECONDS;
  const extra = {
    "X-Profile-Id": rq.profileId,
    "X-Blocked": "true",
    "X-Block-Signal": blockedResult.signal,
    "X-Upstream-Index": String(blockedResult.index),
    "X-Blocking-Mode": mode,
    "X-Worker-Version": VERSION,
  };
  // Both forms carry the blocked TTL in their records and SOA. A cache hit is
  // capped at the time the entry has left (see clientTtlPolicy).

  if (rq.isJsonGet) {
    const json = buildBlockedJson(blockedResult, mode, rq.clientCd, ttl);
    return new Response(JSON.stringify(json), { status: 200, headers: dohJsonHeaders(extra) });
  }

  // EDE text names the blocking upstream by host only (RFC 8914 info code 15).
  // The full URL would disclose its path to every client that trips a block,
  // and an upstream template such as https://dns.nextdns.io/{PROFILE_ID} puts
  // the operator's profile id -- effectively a bearer secret -- in that path.
  const edeText = `Blocked (${upstreamHost(rq.upstreamUrls[blockedResult.index])})`;
  const wireResp = buildBlockedResponse(rq.bodyBytes || rq.wireGetBytes, mode, { edeText, ttl });
  return new Response(wireResp, { status: 200, headers: dohWireHeaders(extra) });
}

/**
 * Build a JSON blocked response matching the configured blocking mode.
 */
function buildBlockedJson(blockedResult, mode, clientCd = false, ttl = 0) {
  const question = (blockedResult.json && blockedResult.json.Question) || [];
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
      // Determine query type for appropriate null answer
      const answers = [];
      if (question.length > 0) {
        const qtype = question[0].type;
        if (qtype === 28) {
          answers.push({ name: question[0].name, type: 28, TTL: ttl, data: "::" });
        } else if (qtype === 1 || !qtype) {
          answers.push({ name: question[0].name, type: 1, TTL: ttl, data: "0.0.0.0" });
        }
      }
      return { ...reply(0), Answer: answers.length ? answers : undefined };
    }
  }
}

// ---------------------------------------------------------------------------
// Upstream fan-out and outcome
// ---------------------------------------------------------------------------

// Queries every upstream concurrently: one promise per upstream, in priority
// order. queryUpstream reports failures as { ok: false } rather than rejecting.
function fanOut(rq) {
  return rq.upstreamUrls.map((u, i) =>
    queryUpstream(i, u, rq.method, rq.url, rq.bodyBytes, rq.isJsonGet, rq.cfg, rq.wireGetBytes));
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
//   1. A block from any upstream wins (lowest index first); cacheable when
//      every upstream answered.
//   2. Otherwise the best clean answer (see pickBestResult); cacheable when
//      every upstream answered and they agree on NXDOMAIN.
// A partial fan-out never caches a clean answer: a transient failure of the
// blocking upstream would otherwise un-block the domain for every client.
// Returns null when no upstream produced a usable answer.
function selectOutcome(results, rq) {
  const complete = allResponded(results);
  const blocked = results.find(r => r && r.ok && r.blocked);
  if (blocked) {
    return { result: blocked, isBlocked: true, cacheable: complete, resp: buildBlockedResponseForClient(blocked, rq) };
  }
  const best = pickBestResult(results);
  if (!best) return null;
  return {
    result: best,
    isBlocked: false,
    cacheable: complete && !hasNxdomainDisagreement(results),
    resp: buildResponse(best, rq.profileId, false, complete),
  };
}

/**
 * Fan out to every upstream and decide the outcome.
 *
 * Phase 1 waits for the first block, the minimum wait window or every
 * upstream to settle, whichever comes first. A block seen while upstreams are
 * still pending is returned at once and cached, since one upstream's block is
 * decisive. Otherwise phase 2 waits for every upstream and applies
 * selectOutcome.
 *
 * @param {object} rq - Request context (see handleRequest)
 * @returns {Promise<{result: object, isBlocked: boolean, cacheable: boolean, resp: Response, pending?: Promise}|null>}
 *   null when no upstream answered. An early block carries `pending`, which
 *   settles once the remaining upstreams have.
 */
async function resolveUpstreams(rq) {
  const promises = fanOut(rq);
  const n = promises.length;
  const arrived = new Array(n).fill(null);
  let settled = 0;
  const blockOrDone = new Promise(resolve => {
    if (n === 0) resolve(false);
    promises.forEach((p, i) => {
      p.then(r => { arrived[i] = r; }, () => {}).finally(() => {
        settled++;
        if (arrived[i] && arrived[i].ok && arrived[i].blocked) resolve(true);
        else if (settled === n) resolve(false);
      });
    });
  });
  let timer;
  const minWait = new Promise(r => { timer = setTimeout(() => r(false), rq.cfg.MIN_WAIT_MS); });
  const blockSeen = await Promise.race([blockOrDone, minWait]);
  clearTimeout(timer);
  // One result per upstream, in priority order; one that has not answered (or
  // failed) counts as a failure.
  const snapshot = () => arrived.map((r, i) => r || { index: i, ok: false });

  if (blockSeen && settled < n) {
    return { ...selectOutcome(snapshot(), rq), cacheable: true, pending: Promise.allSettled(promises) };
  }

  // arrived is complete here: its handlers were attached before allSettled's.
  await Promise.allSettled(promises);
  return selectOutcome(snapshot(), rq);
}

// ---------------------------------------------------------------------------
// Background cache refresh (stale-while-revalidate)
// ---------------------------------------------------------------------------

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
// running. Returns true when a refresh was started.
function startBackgroundRefresh(ctx, key, run) {
  if (INFLIGHT_REFRESH.has(key)) return false;
  INFLIGHT_REFRESH.add(key);
  ctx.waitUntil((async () => {
    try { await run(); } catch { /* best-effort */ }
    finally { INFLIGHT_REFRESH.delete(key); }
  })());
  return true;
}

// Re-queries all upstreams and writes the outcome back to the edge cache under
// the same rules as a cache miss, early blocks included: without that a newly
// blocked domain would never be refreshed into the cache. Called via
// ctx.waitUntil() after a stale-but-valid cached response has already been
// returned to the client.
async function backgroundRefreshCache(cache, cacheKeyReq, rq) {
  const outcome = await resolveUpstreams(rq);
  if (outcome && outcome.cacheable) await putCache(cache, cacheKeyReq, outcome.resp, cacheLifetime(outcome.result, outcome.isBlocked, rq.cfg));
  if (outcome && outcome.pending) await outcome.pending;
}

// ---------------------------------------------------------------------------
// Main handler
// ---------------------------------------------------------------------------

export async function handleRequest(request, env, ctx) {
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

  // An invalid upstream list (an unknown block signal, say) is not run with
  // guessed settings; config.js logged every error when it compiled the list.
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

  if (isJsonGet) {
    // JSON DoH has no wire header: ?do= and ?cd= stand in for the DO and CD
    // bits, read exactly as the cache key and the upstream query read them.
    const q = jsonQuery(url);
    clientWantsDo = q.do;
    clientCd = q.cd;
    queryQtype = jsonQtype(q.type);
    // Upstreams are asked over wire format, so a name or type with no wire
    // form cannot be asked at all.
    if (queryQtype === null || !buildJsonWireQuery(q.name, queryQtype, false)) {
      return errorResponse(400,
        JSON.stringify({ error: "Invalid DoH request. ?name= must be a valid domain name and ?type= a DNS type (name, number or TYPEnnn)." }),
        { "Content-Type": "application/json" });
    }
  } else {
    let wire;
    if (isWirePost) {
      wire = new Uint8Array(await request.arrayBuffer());
      if (wire.length > cfg.MAX_DNS_MESSAGE_SIZE) return errorResponse(413, "Content Too Large.");
    } else {
      try {
        // Same size gate as POST, applied before the output buffer is allocated.
        wire = base64urlToBytes(url.searchParams.get("dns") || "", cfg.MAX_DNS_MESSAGE_SIZE);
      } catch (e) {
        if (e instanceof RangeError) return errorResponse(413, "Content Too Large.");
        // RFC 8484 Section 6: the ?dns= value is base64url without padding;
        // a complete padding is tolerated (see base64urlToBytes).
        return errorResponse(400, "Bad Request. Invalid base64url encoding in ?dns= parameter.");
      }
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
    const opt = parseOpt(wire);
    clientWantsDo = !!opt && opt.doBit;
    queryQtype = extractQueryNameType(wire)?.qtype ?? 1;
    if (isWirePost) bodyBytes = wire; else wireGetQueryBytes = wire;
    if (cfg.DEBUG) {
      const n = Math.min(wire.length, 40);
      console.log(`[DoH] wire query: ${wire.length}B  hex[0:${n}]=${bytesToHex(wire.subarray(0, n))}  clientDnsId=${clientDnsId}  clientWantsDo=${clientWantsDo}  queryQtype=${queryQtype}`);
    }
  }

  // NSID substitute mode answers a client's NSID request itself (RFC 5001).
  // Only wire requests can carry one: JSON mode has no EDNS OPT record.
  const nsidValue = cfg.PRIVACY_NSID_MODE === "substitute" && hasNsidRequest(bodyBytes || wireGetQueryBytes)
    ? cfg.PRIVACY_NSID_VALUE
    : null;
  const reply = (resp, nsid = nsidValue) => applyClientEdns(resp, clientDnsId, bodyBytes || wireGetQueryBytes, nsid, clientWantsDo, queryQtype, cfg);

  // Locally generated wire error for this query (never cached; no NSID),
  // fitted to the client like any reply: a query with an OPT record in its
  // additional section gets one back, FORMERR included (RFC 6891 Sections
  // 6.1.1 and 7), with its DO bit (RFC 3225 Section 3) and, when it asked,
  // padding (RFC 7830 Section 4). An OPT record that cannot be read at all
  // (cut short) gets none: there is no DO bit to copy.
  const wireError = (rcode) =>
    reply(dnsErrorResponse(buildErrorResponse(bodyBytes || wireGetQueryBytes, rcode), dohWireHeaders, profileId), null);

  // Queries the proxy does not forward are answered before the cache: they
  // never reach an upstream, so there is nothing to look up or store.
  const rejectRcode = isJsonGet ? null : queryRejection(bodyBytes || wireGetQueryBytes);
  if (rejectRcode !== null) {
    if (cfg.DEBUG) console.log(`[DoH] Query rejected locally rcode=${rejectRcode} profileId=${profileId}`);
    return wireError(rejectRcode);
  }

  // Everything the fan-out, outcome and refresh paths need about this request.
  const rq = {
    method: request.method,
    url,
    bodyBytes,
    wireGetBytes: wireGetQueryBytes,
    isJsonGet,
    clientCd,
    profileId,
    upstreamUrls: cfg.UPSTREAM_SERVERS.map(t => buildUpstreamUrl(t, profileId)),
    cfg,
  };

  // In ECS forward mode the client's own subnet goes upstream and shapes the
  // answer, so the answer is cached under that subnet (RFC 7871 Section 7.3)
  // and only served to clients that send the same one. A subnet that is not
  // forwarded (private, malformed, or another mode) leaves the key unchanged.
  const ecsSubnet = cfg.PRIVACY_ECS_MODE !== "forward" ? null
    : isJsonGet ? forwardedJsonEcsSubnet(url.searchParams.get("edns_client_subnet"))
    : forwardedEcsSubnet(bodyBytes || wireGetQueryBytes);

  const cache = caches.default;
  const cacheKey = await buildCacheKey(profileId, url, bodyBytes, wireGetQueryBytes, ecsSubnet);
  const cached = await cache.match(cacheKey);
  if (cached) {
    if (cfg.DEBUG) console.log(`[DoH] Cache HIT  profileId=${profileId}`);
    // Stale-while-revalidate: refresh in the background when remaining TTL is low.
    if (cfg.CACHE_RENEW_PERCENT > 0 && shouldRenewCache(cached, cfg)) {
      const started = startBackgroundRefresh(ctx, cacheKey.url, () => backgroundRefreshCache(cache, cacheKey, rq));
      if (cfg.DEBUG) console.log(`[DoH] Cache renew ${started ? "triggered" : "skipped (already in flight)"}  profileId=${profileId}`);
    }
    return reply(cached);
  }
  if (cfg.DEBUG) console.log(`[DoH] Cache MISS - querying ${cfg.UPSTREAM_COUNT} upstreams`);

  const outcome = await resolveUpstreams(rq);
  if (outcome) {
    if (cfg.DEBUG) {
      const r = outcome.result;
      console.log(`[DoH] ${outcome.isBlocked ? `BLOCKED (${r.signal}) by` : "OK from"} upstream[${r.index}] (${rq.upstreamUrls[r.index]})  hasDnssec=${!!r.hasDnssec}  early=${!!outcome.pending}  cacheable=${outcome.cacheable}`);
    }
    if (outcome.cacheable) ctx.waitUntil(putCache(cache, cacheKey, outcome.resp.clone(), cacheLifetime(outcome.result, outcome.isBlocked, cfg)));
    // Let the slower upstreams finish (their server cookies are still learnt).
    if (outcome.pending) ctx.waitUntil(outcome.pending);
    return reply(outcome.resp);
  }

  // No upstream answered: reply SERVFAIL, built from the original query. It
  // leaves through reply(), like every other answer, so the diagnostic headers
  // are dropped unless DEBUG is on.
  if (cfg.DEBUG) console.log(`[DoH] All ${cfg.UPSTREAM_COUNT} upstreams failed profileId=${profileId}`);

  if (isJsonGet) {
    const qname = url.searchParams.get("name") || ".";
    const errorJson = { Status: 2, TC: false, RD: true, RA: true, AD: false, CD: clientCd, Question: [{ name: qname, type: queryQtype }] };
    return reply(dnsErrorResponse(JSON.stringify(errorJson), dohJsonHeaders, profileId), null);
  }

  // Wire DoH (POST or GET): built from the original query bytes.
  return wireError(2);
}
