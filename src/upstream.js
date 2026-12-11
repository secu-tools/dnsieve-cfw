// SPDX-License-Identifier: MIT
// dnsieve-cfw - Upstream DoH query dispatch
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)

import {
  wireToJson,
  processEdnsOutgoing,
  processEdnsIncoming,
  hasDnssecData,
  hasDnssecDataJson,
  sameQuestion,
  base64urlToBytes,
  bytesToBase64url,
  forwardedJsonEcsSubnet,
  upstreamQueryHeader,
  buildJsonWireQuery,
  jsonQtype,
  synthesizeDname,
} from "./dns.js";
import { inspectWireResponse } from "./signals.js";
import { jsonQuery } from "./cache.js";
import { UPSTREAM_TIMEOUT_MS, DEBUG, PRIVACY_COOKIES_MODE } from "./config.js";

// ---------------------------------------------------------------------------
// Per-upstream cookie state (RFC 7873 reoriginate mode)
// ---------------------------------------------------------------------------
// Module-level Map: lives for the lifetime of the worker instance (resets on
// cold start). Keys are upstream URL strings; values are { client, server }.
// Exported so tests can inspect and reset it between cases.
export const COOKIE_STORE = new Map();

// Upper bound on COOKIE_STORE. Keys are resolved upstream URLs, so a template
// containing {PROFILE_ID} yields one entry per profile a client names -- and
// any client can name millions. Past the cap the oldest entry is evicted; its
// upstream then sees a fresh client cookie, exactly as after a cold start.
const COOKIE_STORE_MAX = 1024;

function getCookieBytes(upstreamUrl) {
  if (!COOKIE_STORE.has(upstreamUrl)) {
    if (COOKIE_STORE.size >= COOKIE_STORE_MAX) COOKIE_STORE.delete(COOKIE_STORE.keys().next().value);
    const client = new Uint8Array(8);
    crypto.getRandomValues(client);
    COOKIE_STORE.set(upstreamUrl, { client, server: null });
  }
  const { client, server } = COOKIE_STORE.get(upstreamUrl);
  if (server) {
    const combined = new Uint8Array(client.length + server.length);
    combined.set(client);
    combined.set(server, client.length);
    return combined;
  }
  return client;
}

function updateServerCookie(upstreamUrl, serverBytes) {
  const state = COOKIE_STORE.get(upstreamUrl);
  if (state) state.server = new Uint8Array(serverBytes);
}

const DNS_HEADER_SIZE = 12;

// Reads a response body, refusing anything larger than maxBytes.
//
// MAX_DNS_MESSAGE_SIZE guards client input; upstream bodies were unbounded, so
// a broken or hostile upstream could have the isolate buffer an arbitrarily
// large body -- and every copy made while parsing it -- against the 128 MB
// isolate limit shared with other in-flight requests. The body is streamed and
// the read abandoned as soon as it passes the cap, so a body without a
// Content-Length (chunked) is bounded too, not only one that declares its size.
async function readCapped(resp, maxBytes) {
  const declared = Number(resp.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new RangeError("upstream response too large");
  }
  const chunks = [];
  let total = 0;
  if (resp.body) {
    const reader = resp.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        reader.cancel().catch(() => {});
        throw new RangeError("upstream response too large");
      }
      chunks.push(value);
    }
  }
  if (chunks.length === 1) return chunks[0];
  const out = new Uint8Array(total);
  let w = 0;
  for (const c of chunks) { out.set(c, w); w += c.byteLength; }
  return out;
}

export { buildUpstreamUrl } from "./config.js";

/**
 * Send a single DNS query to one upstream server and return a normalised result.
 *
 * @param {number} index - Upstream index (priority order)
 * @param {string} upstreamUrl - Resolved upstream URL (profile ID already substituted)
 * @param {string} method - Client HTTP method ("GET" or "POST")
 * @param {URL} url - Parsed client request URL
 * @param {Uint8Array|null} bodyBytes - POST body (ID already zeroed) or null
 * @param {boolean} clientWantsJson - True for a JSON client: the wire reply is
 *   converted to JSON (wireToJson) after it has been checked
 * @param {object} [cfg] - Optional runtime config from getConfig(env); falls back to module defaults
 * @param {Uint8Array|null} [wireGetBytes] - Pre-decoded ?dns= payload for wire GET
 *   requests (avoids re-decoding the base64url parameter per upstream)
 * @returns {Promise<{index: number, ok: boolean, blocked?: boolean, signal?: string, nxdomain?: boolean, wire?: boolean, raw?: Uint8Array, json?: object}>}
 */
export async function queryUpstream(index, upstreamUrl, method, url, bodyBytes, clientWantsJson, cfg, wireGetBytes = null) {
  const timeout = cfg ? cfg.UPSTREAM_TIMEOUT_MS : UPSTREAM_TIMEOUT_MS;
  const debug   = cfg ? cfg.DEBUG               : DEBUG;
  const cookiesMode = cfg ? cfg.PRIVACY_COOKIES_MODE : PRIVACY_COOKIES_MODE;
  const declaredMax = Number(cfg && cfg.MAX_DNS_MESSAGE_SIZE);
  const maxMessage = Number.isFinite(declaredMax) && declaredMax > 0 ? declaredMax : 65535;
  // This upstream's block signals; null (no config) uses the default set.
  const signals = (cfg && cfg.UPSTREAM_BLOCK_SIGNALS && cfg.UPSTREAM_BLOCK_SIGNALS[index]) || null;
  if (debug) console.log(`[DoH] Upstream[${index}] -> ${upstreamUrl}  method=${method} clientWantsJson=${clientWantsJson}`);
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeout);

  try {
    // Every upstream is asked over RFC 8484 wire format, JSON clients
    // included: the JSON APIs are not standardised (Quad9 has none and answers
    // HTTP 400, so its blocks were never seen), and a wire query takes the
    // same header and EDNS privacy policy as a wire client's.
    let query;
    if (method === "POST") {
      query = bodyBytes;
    } else if (url.searchParams.has("dns")) {
      query = wireGetBytes || base64urlToBytes(url.searchParams.get("dns") || "");
    } else {
      // name, type and cd as jsonQuery reads them -- the reading the cache
      // key is built from -- never as the client spelled them, so the key and
      // the query cannot name different domains. The handler has already
      // answered HTTP 400 to a name or type with no wire form.
      const q = jsonQuery(url);
      const ecs = cfg && cfg.PRIVACY_ECS_MODE === "forward"
        ? forwardedJsonEcsSubnet(url.searchParams.get("edns_client_subnet"))
        : null;
      query = buildJsonWireQuery(q.name, jsonQtype(q.type), q.cd, ecs);
      if (!query) throw new TypeError("JSON query has no wire form");
    }
    // The header is the proxy's, not the client's (see upstreamQueryHeader).
    const header = upstreamQueryHeader(query);
    // Reoriginate mode sends the proxy's own per-upstream cookie. JSON queries
    // share the entry of the upstream URL wire queries use.
    const cookieBytes = cookiesMode === "reoriginate" ? getCookieBytes(upstreamUrl) : null;
    // Strip/rewrite the client's EDNS options per the privacy modes. A
    // failure here propagates to the catch below and fails this upstream:
    // forwarding the client's bytes unprocessed would leak exactly what the
    // privacy modes promise to remove.
    const outgoing = cfg ? processEdnsOutgoing(header, cfg, cookieBytes) : header;
    // Redirects are not followed: a 307 or 308 keeps the method and body, so
    // the query would go to the Location URL, which config.js never checked
    // (RFC 8484 Section 5: https only). A 3xx fails this upstream below.
    let resp;
    if (method === "GET" && url.searchParams.has("dns")) {
      const target = new URL(upstreamUrl);
      target.searchParams.set("dns", bytesToBase64url(outgoing));
      resp = await fetch(target.href, {
        method: "GET",
        headers: { Accept: "application/dns-message" },
        redirect: "manual",
        signal: ac.signal,
      });
    } else {
      resp = await fetch(upstreamUrl, {
        method: "POST",
        headers: { Accept: "application/dns-message", "Content-Type": "application/dns-message" },
        body: outgoing,
        redirect: "manual",
        signal: ac.signal,
      });
    }

    if (!resp.ok) {
      clearTimeout(timer);
      if (debug) console.log(`[DoH] Upstream[${index}] HTTP error ${resp.status}`);
      return { index, ok: false };
    }

    const ct = (resp.headers.get("content-type") || "").toLowerCase();
    if (debug) console.log(`[DoH] Upstream[${index}] HTTP ${resp.status}  ct="${ct}"`);

    // Only a wire reply answers a wire query; serving or caching anything else
    // would hand the client a response in a format it never asked for.
    if (!ct.includes("dns-message")) {
      clearTimeout(timer);
      if (resp.body) resp.body.cancel().catch(() => {});
      if (debug) console.log(`[DoH] Upstream[${index}] non-wire response to a wire query`);
      return { index, ok: false };
    }

    // The timeout must stay armed across the body read: headers can arrive
    // promptly and the body then stall forever, which would hang the fan-out.
    const rawFull = await readCapped(resp, maxMessage);
    clearTimeout(timer);
    // A 200 with a body too short to be a DNS message is not a usable answer;
    // without this it scores as ok and can win pickBestResult and be cached.
    if (rawFull.length < DNS_HEADER_SIZE) {
      if (debug) console.log(`[DoH] Upstream[${index}] response too short (${rawFull.length}B)`);
      return { index, ok: false };
    }
    rawFull[0] = 0; rawFull[1] = 0; // Zero DNS ID (RFC 8484 SS.4.1)
    // Strip/filter EDNS OPT from upstream response: removes server cookies, upstream
    // NSID data, and other upstream-specific options before caching or returning.
    // Runs before the failure checks so a BADCOOKIE reply still teaches the
    // server cookie to retry with (RFC 7873 Section 5.3).
    const filtered = cfg
      ? processEdnsIncoming(rawFull, cfg, (serverCookieBytes) => {
          if (cookiesMode === "reoriginate") updateServerCookie(upstreamUrl, serverCookieBytes);
        })
      : rawFull;
    const verdict = inspectWireResponse(filtered, signals);
    // A reply must answer the question that was sent (RFC 5452 Section 9.1).
    const matches = sameQuestion(query, filtered);
    if (debug) {
      const f = (filtered[2] << 8) | filtered[3];
      const nscount = (filtered[8] << 8) | filtered[9];
      console.log(`[DoH] Upstream[${index}] wire: len=${filtered.length} rcode=${f & 0xf} AA=${!!(f & 0x0400)} nscount=${nscount} blocked=${verdict.blocked} signal=${verdict.signal} servfail=${verdict.servfail} questionMatch=${matches}`);
    }
    if (!matches || verdict.servfail) return { index, ok: false };
    const { blocked, signal, nxdomain } = verdict;
    // RFC 6672: the CNAME a DNAME implies, for clients that do not know DNAME.
    const raw = synthesizeDname(filtered);

    if (clientWantsJson) {
      const json = wireToJson(raw);
      if (!json) return { index, ok: false };
      return { index, ok: true, blocked, signal, nxdomain, wire: false, json, hasDnssec: hasDnssecDataJson(json) };
    }
    return { index, ok: true, blocked, signal, nxdomain, wire: true, raw, hasDnssec: hasDnssecData(raw) };

  } catch (e) {
    clearTimeout(timer);
    if (debug) console.log(`[DoH] Upstream[${index}] exception: ${e && e.message || "timeout/network error"}`);
    return { index, ok: false };
  }
}
