// SPDX-License-Identifier: MIT
// dnsieve-cfw - Upstream query dispatch
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// An upstream is one provider and one vote in the block consensus. It may be
// reached on several servers (see config.js, UPSTREAM_SERVERS), all with the
// provider's filtering, so the first usable answer from any of them is the
// upstream's answer. Which servers are asked is the upstream's strategy (see
// config.js). Server health lives in the worker instance (UPSTREAM_HEALTH), so
// a new instance starts with every server healthy.
//
// Queries that lost a race are not cancelled: their reply only updates the
// server's health. The caller keeps them alive with ctx.waitUntil.

import {
  wireToJson,
  processEdnsOutgoing,
  processEdnsIncoming,
  replyCookieMatches,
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
  settleTtls,
} from "./dns.js";
import { inspectWireResponse } from "./signals.js";
import { jsonQuery } from "./cache.js";
import { scrubWire } from "./scrub.js";
import { concat, dotExchange } from "./dot.js";
import {
  UPSTREAM_TIMEOUT_MS,
  DEBUG,
  PRIVACY_COOKIES_MODE,
  SCRUB_RESPONSES,
  STRATEGY_ADAPTIVE,
  STRATEGY_FASTEST,
  STRATEGY_RANDOM,
  STRATEGY_ROUND_ROBIN,
  buildUpstreamUrl,
} from "./config.js";

export { buildUpstreamUrl } from "./config.js";

// ---------------------------------------------------------------------------
// Per-server cookie state (RFC 7873 reoriginate mode)
// ---------------------------------------------------------------------------
// Module-level Map: lives for the lifetime of the worker instance (resets on
// cold start). Keys are resolved server addresses (a DoH URL, or "dot " and
// host:port); values are { client, server }. Exported so tests can inspect
// and reset it between cases.
export const COOKIE_STORE = new Map();

// Upper bound on COOKIE_STORE. Keys are resolved addresses, so a template
// containing {PROFILE_ID} yields one entry per profile a client names -- and
// any client can name millions. Past the cap the oldest entry is evicted; its
// server then sees a fresh client cookie, exactly as after a cold start.
const COOKIE_STORE_MAX = 1024;

function getCookieBytes(key) {
  if (!COOKIE_STORE.has(key)) {
    if (COOKIE_STORE.size >= COOKIE_STORE_MAX) COOKIE_STORE.delete(COOKIE_STORE.keys().next().value);
    const client = new Uint8Array(8);
    crypto.getRandomValues(client);
    COOKIE_STORE.set(key, { client, server: null });
  }
  const { client, server } = COOKIE_STORE.get(key);
  if (server) {
    const combined = new Uint8Array(client.length + server.length);
    combined.set(client);
    combined.set(server, client.length);
    return combined;
  }
  return client;
}

function updateServerCookie(key, serverBytes) {
  const state = COOKIE_STORE.get(key);
  if (state) state.server = new Uint8Array(serverBytes);
}

const DNS_HEADER_SIZE = 12;

/**
 * Reads the body of a client request or an upstream response, throwing a
 * RangeError for one larger than maxBytes.
 *
 * Read whole, a body of any size would be buffered against the 128 MB isolate
 * limit shared with other in-flight requests. The body is streamed and the
 * read abandoned as soon as it passes the cap, so a body without a
 * Content-Length (chunked) is bounded too, not only one that declares its size.
 *
 * @param {Request|Response} message
 * @param {number} maxBytes
 * @returns {Promise<Uint8Array>}
 */
export async function readCapped(message, maxBytes) {
  const declared = Number(message.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new RangeError("message too large");
  }
  const chunks = [];
  let total = 0;
  if (message.body) {
    const reader = message.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        reader.cancel().catch(() => {});
        throw new RangeError("message too large");
      }
      chunks.push(value);
    }
  }
  return concat(chunks, total);
}

// The wire query the client asked, before the worker's header and EDNS policy:
// the POST body, the ?dns= payload, or one built from the JSON parameters.
function clientWireQuery(req, cfg) {
  if (req.method === "POST") return req.bodyBytes;
  if (req.url.searchParams.has("dns")) return req.wireGetBytes || base64urlToBytes(req.url.searchParams.get("dns") || "");
  // name, type and cd as jsonQuery reads them -- the reading the cache key is
  // built from -- never as the client spelled them, so the key and the query
  // cannot name different domains. The handler has already answered HTTP 400
  // to a name or type with no wire form.
  const q = jsonQuery(req.url);
  const ecs = cfg && cfg.PRIVACY_ECS_MODE === "forward"
    ? forwardedJsonEcsSubnet(req.url.searchParams.get("edns_client_subnet"))
    : null;
  const query = buildJsonWireQuery(q.name, jsonQtype(q.type), q.cd, ecs);
  if (!query) throw new TypeError("JSON query has no wire form");
  return query;
}

// Sends outgoing to a DoH server and returns the reply bytes, or null when the
// reply is not a DNS message (an HTTP error, a redirect or another content
// type).
async function dohExchange(address, outgoing, req, signal, maxMessage, log) {
  // Redirects are not followed: a 307 or 308 keeps the method and body, so the
  // query would go to the Location URL, which config.js never checked (RFC 8484
  // Section 5: https only). A 3xx fails this server.
  let resp;
  if (req.method === "GET" && req.url.searchParams.has("dns")) {
    const target = new URL(address);
    target.searchParams.set("dns", bytesToBase64url(outgoing));
    resp = await fetch(target.href, {
      method: "GET",
      headers: { Accept: "application/dns-message" },
      redirect: "manual",
      signal,
    });
  } else {
    resp = await fetch(address, {
      method: "POST",
      headers: { Accept: "application/dns-message", "Content-Type": "application/dns-message" },
      body: outgoing,
      redirect: "manual",
      signal,
    });
  }
  if (!resp.ok) {
    if (resp.body) resp.body.cancel().catch(() => {});
    log(`HTTP error ${resp.status}`);
    return null;
  }
  const ct = (resp.headers.get("content-type") || "").toLowerCase();
  // Only a wire reply answers a wire query; serving or caching anything else
  // would hand the client a response in a format it never asked for.
  if (!ct.includes("dns-message")) {
    if (resp.body) resp.body.cancel().catch(() => {});
    log(`non-wire response to a wire query (ct="${ct}")`);
    return null;
  }
  // The timeout stays armed across the body read: headers can arrive promptly
  // and the body then stall forever, which would hang the lookup.
  const body = await readCapped(resp, maxMessage);
  const age = httpAge(resp.headers);
  return age > 0 ? settleTtls(body, age) : body;
}

// The seconds an HTTP cache has held a response, from its Age header: 0
// without one or when it is not a number (RFC 9111 Section 5.1, by which the
// first of several values counts).
function httpAge(headers) {
  const first = (headers.get("age") || "").split(",")[0].trim();
  return /^[0-9]+$/.test(first) ? Math.min(Number(first), 0x7fffffff) : 0;
}

/**
 * Send a query to one server of an upstream and return a normalised result.
 *
 * @param {number} index - Upstream index (priority order)
 * @param {object} upstream - Compiled upstream (config.js), for its name and block signals
 * @param {object} server - Compiled server: { protocol, address, host, port, key }
 * @param {object} req - { method, url, bodyBytes, wireGetBytes, clientWantsJson, profileId }
 *   profileId null means the server address is already resolved
 * @param {object} [cfg] - Runtime config from getConfig(env); falls back to module defaults
 * @param {object} [opts] - { deadline: epoch ms the query must end by, track: update the server's health }
 * @returns {Promise<object>} { index, ok, replied, blocked, signal, nxdomain, wire, raw|json, hasDnssec, source, server }
 */
export async function queryServer(index, upstream, server, req, cfg, opts = {}) {
  const health = opts.track ? healthOf(server) : null;
  const started = Date.now();
  if (health) health.started(started);
  const res = await exchangeWithServer(index, upstream, server, req, cfg, opts.deadline);
  if (health) {
    const elapsed = Date.now() - started;
    if (res.replied) {
      health.answered(elapsed);
      health.rate(elapsed, res.ok);
    } else {
      health.failed(Date.now());
    }
  }
  return res;
}

// queryServer without the health bookkeeping.
async function exchangeWithServer(index, upstream, server, req, cfg, deadlineOpt) {
  const timeout = cfg ? cfg.UPSTREAM_TIMEOUT_MS : UPSTREAM_TIMEOUT_MS;
  const cookiesMode = cfg ? cfg.PRIVACY_COOKIES_MODE : PRIVACY_COOKIES_MODE;
  const scrub = cfg && cfg.SCRUB_RESPONSES !== undefined ? cfg.SCRUB_RESPONSES : SCRUB_RESPONSES;
  const declaredMax = Number(cfg && cfg.MAX_DNS_MESSAGE_SIZE);
  const maxMessage = Number.isFinite(declaredMax) && declaredMax > 0 ? declaredMax : 65535;
  // This upstream's block signals; null uses the default set.
  const signals = (upstream && upstream.signals) || null;
  const resolve = (t) => (req.profileId == null ? t : buildUpstreamUrl(t, req.profileId));
  // The address queried: a DoH URL, or a DoT host:port (port 853 added when
  // none was configured, an IPv6 address in brackets), as dnsieve shows it.
  let dotHost = server.protocol === "dot" ? resolve(server.host) : "";
  if (dotHost.includes(":")) dotHost = `[${dotHost}]`;
  const address = server.protocol === "dot" ? `${dotHost}:${server.port}` : resolve(server.address);
  const cookieKey = server.protocol === "dot" ? `dot ${address}` : address;
  // What a blocked reply names as {source} (BLOCKING_EDE_TEXT): the upstream's
  // name, else the server's address. Name an upstream whose address holds a
  // profile ID, or the ID is shown to clients when EDE text is on.
  const source = (upstream && upstream.name) || address;
  const log = (msg) => { if (debug(cfg)) console.log(`[DoH] Upstream[${index}] ${server.protocol} ${address} ${msg}`); };
  const base = { index, source, server: address };
  log(`-> method=${req.method} clientWantsJson=${req.clientWantsJson}`);

  const deadline = deadlineOpt ?? Date.now() + timeout;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), Math.max(0, deadline - Date.now()));

  try {
    // Every server is asked over wire format, JSON clients included: the JSON
    // APIs are not standardised (Quad9 has none and answers HTTP 400, so its
    // blocks were never seen), and a wire query takes the same header and
    // EDNS privacy policy as a wire client's.
    const query = clientWireQuery(req, cfg);
    // The header is the proxy's, not the client's (see upstreamQueryHeader).
    const header = upstreamQueryHeader(query);
    // Reoriginate mode sends the proxy's own per-server cookie.
    const cookieBytes = cookiesMode === "reoriginate" ? getCookieBytes(cookieKey) : null;
    // Strip/rewrite the client's EDNS options per the privacy modes. A failure
    // here fails this server: forwarding the client's bytes unprocessed would
    // leak exactly what the privacy modes promise to remove.
    const outgoing = cfg ? processEdnsOutgoing(header, cfg, cookieBytes) : header;

    let rawFull;
    if (server.protocol === "dot") {
      // DNS over TCP has no RFC 8484 rule for the ID; a random one is checked
      // against the reply, then zeroed like a DoH reply's.
      const id = new Uint8Array(2);
      crypto.getRandomValues(id);
      const sent = outgoing.slice();
      sent[0] = id[0]; sent[1] = id[1];
      rawFull = await dotExchange(dotHost, server.port, sent, ac.signal, maxMessage);
      if (rawFull.length >= 2 && (rawFull[0] !== id[0] || rawFull[1] !== id[1])) {
        log("reply ID does not match the query");
        rawFull = null;
      }
    } else {
      rawFull = await dohExchange(address, outgoing, req, ac.signal, maxMessage, log);
    }
    clearTimeout(timer);
    // A body too short to be a DNS message is not a usable answer.
    if (!rawFull || rawFull.length < DNS_HEADER_SIZE) {
      if (rawFull) log(`response too short (${rawFull.length}B)`);
      return { ...base, ok: false, replied: false };
    }
    rawFull[0] = 0; rawFull[1] = 0; // Zero DNS ID (RFC 8484 Section 4.1)
    // A reply must answer the question that was sent (RFC 5452 Section 9.1).
    if (!sameQuestion(query, rawFull)) {
      log("reply does not answer the question");
      return { ...base, ok: false, replied: false };
    }
    // One with another client cookie must be discarded (RFC 7873 Section 5.3).
    if (cookieBytes && !replyCookieMatches(rawFull, cookieBytes)) {
      log("reply cookie does not match the query");
      return { ...base, ok: false, replied: false };
    }
    settleTtls(rawFull);
    // Strip/filter EDNS OPT from the reply: removes server cookies, upstream
    // NSID data, and other upstream-specific options before caching or
    // returning. Runs before the failure checks so a BADCOOKIE reply still
    // teaches the server cookie to retry with (RFC 7873 Section 5.3).
    const filtered = cfg
      ? processEdnsIncoming(rawFull, cfg, (serverCookieBytes) => {
          if (cookiesMode === "reoriginate") updateServerCookie(cookieKey, serverCookieBytes);
        })
      : rawFull;
    const verdict = inspectWireResponse(filtered, signals);
    if (debug(cfg)) {
      const f = (filtered[2] << 8) | filtered[3];
      const nscount = (filtered[8] << 8) | filtered[9];
      log(`wire: len=${filtered.length} rcode=${f & 0xf} AA=${!!(f & 0x0400)} nscount=${nscount} blocked=${verdict.blocked} signal=${verdict.signal} servfail=${verdict.servfail}`);
    }
    if (verdict.servfail) return { ...base, ok: false, replied: true };
    const { blocked, signal, nxdomain } = verdict;
    // RFC 6672: the CNAME a DNAME implies, for clients that do not know DNAME.
    // Then the records that do not belong to the question are removed.
    const synthesized = synthesizeDname(filtered);
    const raw = scrub ? scrubWire(synthesized) : synthesized;
    raw[3] |= 0x80; // RA=1: clients get recursion from the worker (RFC 1035 Section 4.1.1)

    if (req.clientWantsJson) {
      const json = wireToJson(raw);
      if (!json) return { ...base, ok: false, replied: true };
      return { ...base, ok: true, replied: true, blocked, signal, nxdomain, wire: false, json, hasDnssec: hasDnssecDataJson(json) };
    }
    return { ...base, ok: true, replied: true, blocked, signal, nxdomain, wire: true, raw, hasDnssec: hasDnssecData(raw) };
  } catch (e) {
    log(`exception: ${(e && e.message) || "timeout/network error"}`);
    return { ...base, ok: false, replied: false };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Send a single DNS query to one DoH server (an upstream of one server whose
 * address is already resolved) and return a normalised result.
 *
 * @param {number} index - Upstream index (priority order); its block signals come from cfg.UPSTREAMS[index]
 * @param {string} upstreamUrl - Resolved upstream URL (profile ID already substituted)
 * @param {string} method - Client HTTP method ("GET" or "POST")
 * @param {URL} url - Parsed client request URL
 * @param {Uint8Array|null} bodyBytes - POST body (ID already zeroed) or null
 * @param {boolean} clientWantsJson - True for a JSON client: the wire reply is
 *   converted to JSON (wireToJson) after it has been checked
 * @param {object} [cfg] - Optional runtime config from getConfig(env)
 * @param {Uint8Array|null} [wireGetBytes] - Pre-decoded ?dns= payload for wire GET requests
 * @returns {Promise<object>} As queryServer's, but a failure is just { index, ok: false }
 */
export function queryUpstream(index, upstreamUrl, method, url, bodyBytes, clientWantsJson, cfg, wireGetBytes = null) {
  const upstream = (cfg && cfg.UPSTREAMS && cfg.UPSTREAMS[index]) || { name: "", signals: null };
  const server = { protocol: "doh", address: upstreamUrl, host: null, port: null, key: `doh ${upstreamUrl}` };
  return queryServer(index, upstream, server, { method, url, bodyBytes, wireGetBytes, clientWantsJson, profileId: null }, cfg)
    .then(r => (r.ok ? r : { index, ok: false }));
}

// ---------------------------------------------------------------------------
// Server health
// ---------------------------------------------------------------------------

// How many failures in a row mark a server down.
const FAIL_THRESHOLD = 2;
// How long a server is first skipped once down.
const MIN_COOLDOWN_MS = 5000;
// Bound on the cooldown of a server that keeps failing.
const MAX_COOLDOWN_MS = 300000;
// How long a trial query holds its server. Every query ends sooner, unless the
// runtime cancels it with its request (the client disconnected): then nothing
// reports how it went, and the server must not wait for it forever.
const TRIAL_MAX_MS = 30000;
// Used for a server with no reply yet.
const INITIAL_RTO_MS = 1000;
// Shortest wait before the next server is asked too.
const MIN_HEDGE_MS = 50;
// Bounds a score change from below.
const MIN_SCORE_STEP_MS = 50;
// When adaptive compares servers.
const COMPARE_EVERY = 40;
const COMPARE_RUN = 2;

/** A server's passive health state. */
export class ServerHealth {
  constructor() {
    this.srtt = 0;
    this.rttvar = 0;
    this.sampled = false;
    this.fails = 0;
    this.downUntil = 0;
    // How long the query testing a server whose cooldown ended holds it; 0 when
    // there is none.
    this.trialUntil = 0;
    // What adaptive orders servers by, once rated.
    this.score = 0;
    this.rated = false;
  }

  // Whether the server may be asked at now: it is healthy, or its cooldown has
  // ended and no other query is trying it. In the second case the caller holds
  // the trial and must ask the server or give the trial back with release().
  take(now) {
    if (this.fails < FAIL_THRESHOLD) return { usable: true, trial: false };
    if (now < this.trialUntil || now < this.downUntil) return { usable: false, trial: false };
    this.startTrial(now);
    return { usable: true, trial: true };
  }

  startTrial(now) { this.trialUntil = now + TRIAL_MAX_MS; }

  // Gives back a trial taken with take() and not used.
  release() { this.trialUntil = 0; }

  // A query is sent to the server at now; for a server that is down this is
  // its trial query.
  started(now) { if (this.fails >= FAIL_THRESHOLD) this.startTrial(now); }

  // A reply after rtt ms.
  answered(rtt) {
    if (!this.sampled) {
      this.srtt = rtt;
      this.rttvar = rtt / 2;
      this.sampled = true;
    } else {
      this.rttvar = (3 * this.rttvar + Math.abs(this.srtt - rtt)) / 4;
      this.srtt = (7 * this.srtt + rtt) / 8;
    }
    this.fails = 0;
    this.trialUntil = 0;
    this.downUntil = 0;
  }

  // Updates the score with a reply after rtt ms.
  rate(rtt, usable) {
    if (!this.rated) {
      this.score = rtt + (usable ? 0 : MIN_SCORE_STEP_MS);
      this.rated = true;
    } else if (!usable) {
      this.penalize();
    } else if (rtt > this.score) {
      this.score += Math.min(rtt - this.score, this.scoreStep()) / 8;
    } else {
      this.score -= (this.score - rtt) / 4;
    }
  }

  scoreStep() { return Math.max(this.score, MIN_SCORE_STEP_MS); }

  // Counts a failure against the score.
  penalize() { this.score = Math.min(this.score + this.scoreStep() / 8, MAX_COOLDOWN_MS); }

  // A query that got no reply, at now.
  failed(now) {
    if (this.rated) this.penalize();
    this.fails++;
    this.trialUntil = 0;
    if (this.fails >= FAIL_THRESHOLD) this.downUntil = now + cooldown(this.fails);
  }

  // How long to wait for the server before asking the next one.
  hedgeAfter(limit) {
    const rto = this.sampled ? this.srtt + 4 * this.rttvar : INITIAL_RTO_MS;
    return Math.max(Math.min(rto, limit), Math.min(MIN_HEDGE_MS, limit));
  }
}

// How long a server is skipped after its fails-th failure in a row.
function cooldown(fails) {
  return Math.min(MIN_COOLDOWN_MS * 2 ** Math.min(fails - FAIL_THRESHOLD, 10), MAX_COOLDOWN_MS);
}

/**
 * Health of each server, by its key (config.js). Per worker instance;
 * exported so tests can inspect and reset it.
 */
export const UPSTREAM_HEALTH = new Map();
const UPSTREAM_HEALTH_MAX = 256;

// Lookup counters of each upstream.
const UPSTREAM_COUNTERS = new WeakMap();

function healthOf(server) {
  let h = UPSTREAM_HEALTH.get(server.key);
  if (!h) {
    if (UPSTREAM_HEALTH.size >= UPSTREAM_HEALTH_MAX) UPSTREAM_HEALTH.delete(UPSTREAM_HEALTH.keys().next().value);
    h = new ServerHealth();
    UPSTREAM_HEALTH.set(server.key, h);
  }
  return h;
}

// The next lookup count of upstream (0, 1, 2, ...).
function nextCount(upstream) {
  const c = UPSTREAM_COUNTERS.get(upstream) || 0;
  UPSTREAM_COUNTERS.set(upstream, c + 1);
  return c;
}

// Orders the server adaptive asks first before the others.
function compareStanding(a, b) {
  const failingA = a.health.fails > 0, failingB = b.health.fails > 0;
  if (failingA !== failingB) return failingA ? 1 : -1;
  if (a.health.rated !== b.health.rated) return a.health.rated ? -1 : 1;
  return a.health.score - b.health.score;
}

/**
 * The servers of upstream in the order to ask them at now: the usable ones,
 * ordered by the strategy, then the rest in the listed order. ready counts
 * the usable ones; trials lists the servers whose trial query this lookup took
 * (see ServerHealth.take).
 *
 * @param {object} upstream
 * @param {number} now
 * @returns {{ order: object[], ready: number, trials: object[] }}
 */
export function orderServers(upstream, now) {
  const servers = upstream.servers;
  const n = servers.length;
  const down = new Set();
  const trials = [];
  for (const s of servers) {
    const { usable, trial } = healthOf(s).take(now);
    if (!usable) down.add(s);
    if (trial) trials.push(s);
  }
  const st = upstream.strategy;
  const start = st === STRATEGY_ROUND_ROBIN ? nextCount(upstream) % n : 0;
  const order = [];
  for (let k = 0; k < n; k++) {
    const s = servers[(start + k) % n];
    if (!down.has(s)) order.push(s);
  }
  const ready = order.length;
  if (st === STRATEGY_RANDOM) {
    for (let i = ready - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [order[i], order[j]] = [order[j], order[i]];
    }
  }
  for (const s of servers) if (down.has(s)) order.push(s);
  return { order, ready, trials };
}

/**
 * Sorts the first ready servers of order (the ones an adaptive lookup may
 * ask) best first, and returns how many of those after the first to ask along
 * with it.
 *
 * @param {object} upstream
 * @param {object[]} order - Rewritten in place
 * @param {number} ready
 * @param {object[]} trials
 * @returns {number}
 */
export function rankServers(upstream, order, ready, trials) {
  if (ready < 2) return 0;
  const usable = order.slice(0, ready);
  const rs = usable.map(s => ({ s, health: healthOf(s) }));
  rs.sort(compareStanding);

  let turn = null;
  const c = nextCount(upstream);
  if (c % COMPARE_EVERY >= COMPARE_EVERY - COMPARE_RUN) {
    const n = upstream.servers.length;
    for (let k = 0; k < n; k++) {
      const s = upstream.servers[(Math.floor(c / COMPARE_EVERY) + k) % n];
      if (s !== rs[0].s && usable.includes(s)) { turn = s; break; }
    }
  }
  const learn = (r) => !r.health.rated || r.s === turn || trials.includes(r.s);
  const out = [rs[0].s];
  for (const r of rs.slice(1)) if (learn(r)) out.push(r.s);
  const compare = out.length - 1;
  for (const r of rs.slice(1)) if (!learn(r)) out.push(r.s);
  for (let k = 0; k < ready; k++) order[k] = out[k];
  return compare;
}

/**
 * Ask every upstream on its servers, as its strategy says.
 *
 * @param {object[]} upstreams - Compiled upstreams, in priority order
 * @param {object} req - See queryServer
 * @param {object} cfg
 * @param {Promise[]} [stragglers] - Gets the queries still running when an
 *   upstream's result is known, for the caller to keep alive
 * @returns {Promise<object>[]} One result per upstream: the first usable reply,
 *   or else a failure once every query has ended
 */
export function askUpstreams(upstreams, req, cfg, stragglers = []) {
  const lookups = upstreams.map((up, i) => newLookup(i, up, req, cfg, stragglers));
  // Send in turns, one query per upstream each: a Worker request can have only
  // six connections waiting for a reply, and the rest queue, so one upstream's
  // silent servers must not take every connection.
  const most = Math.max(0, ...lookups.map(l => l.batch));
  for (let k = 0; k < most; k++) {
    for (const l of lookups) if (k < l.batch) l.send();
  }
  return lookups.map(l => l.result);
}

// Plans the lookup of upstream index. Nothing is sent yet: the caller must call
// send() batch times, once for each of the first queries. result is a promise
// of the upstream's result.
function newLookup(index, upstream, req, cfg, stragglers) {
  const { promise: result, resolve } = Promise.withResolvers();
  if (upstream.servers.length === 1) {
    return { batch: 1, send: () => resolve(queryServer(index, upstream, upstream.servers[0], req, cfg)), result };
  }

  const timeout = cfg ? cfg.UPSTREAM_TIMEOUT_MS : UPSTREAM_TIMEOUT_MS;
  const start = Date.now();
  const deadline = start + timeout;
  const { order, ready, trials } = orderServers(upstream, start);
  const fastest = upstream.strategy === STRATEGY_FASTEST;
  let batch = 1;
  let first = 0;
  if (upstream.strategy === STRATEGY_ADAPTIVE) {
    batch += rankServers(upstream, order, ready, trials);
  }
  if (fastest) {
    // Every usable server at once; with none usable, every server.
    batch = ready || order.length;
    first = batch - 1;
  }

  let launched = 0;
  let pending = 0;
  let fallback = null;
  let hedgeTimer = null;
  let done = false;

  const finish = (res) => {
    done = true;
    clearTimeout(hedgeTimer);
    // Give back the trials of the servers this lookup did not ask.
    for (const s of order.slice(launched)) if (trials.includes(s)) healthOf(s).release();
    resolve(res);
  };
  const more = () => launched < order.length && Date.now() < deadline;
  const launch = () => {
    const k = launched++;
    pending++;
    const p = queryServer(index, upstream, order[k], req, cfg, { deadline, track: true }).then(res => onFinish(k, res));
    stragglers.push(p);
  };
  const armHedge = (s) => {
    clearTimeout(hedgeTimer);
    hedgeTimer = null;
    if (launched === order.length) return;
    hedgeTimer = setTimeout(onHedge, healthOf(s).hedgeAfter(timeout / 2));
  };
  const onHedge = () => {
    hedgeTimer = null;
    if (done || !more()) return;
    if (debug(cfg)) console.log(`[DoH] Upstream[${index}] slow server; asking ${order[launched].protocol} ${order[launched].address} too`);
    launch();
    armHedge(order[launched - 1]);
  };
  const onFinish = (k, res) => {
    pending--;
    if (done) return;
    if (res.ok) return finish(res);
    if (!fallback || (!fallback.replied && res.replied)) fallback = res;
    // An extra server needs no replacement while others are asked.
    const extra = fastest || (k > 0 && k < batch);
    if (more() && (!extra || pending === 0)) {
      launch();
      armHedge(order[launched - 1]);
    } else if (pending === 0) {
      finish(fallback);
    }
  };
  const send = () => {
    launch();
    if (launched === batch) armHedge(order[first]);
  };
  return { batch, send, result };
}

function debug(cfg) {
  return cfg ? cfg.DEBUG : DEBUG;
}
