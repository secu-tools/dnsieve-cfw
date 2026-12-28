// SPDX-License-Identifier: MIT
// dnsieve-cfw - Configuration constants
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)

import { blockSignalWarnings, parseBlockSignals } from "./signals.js";
import { isForwardableEcsPrefix, parseIP, parsePrefix, unmapIP } from "./ip.js";
import { isLocalZone, localZoneSet } from "./localzone.js";

// Profile used when no /p-{hex} segment is present in the request URL
export const GENERAL_PROFILE_ID = "000000";

// How long a lookup waits for the upstreams, in milliseconds. An upstream that
// has not answered by then counts as failed. A block from any upstream ends
// the wait at once, whenever it arrives.
export const UPSTREAM_TIMEOUT_MS = 2000;

// TTL settings (see README, Cache TTLs).

// Minimum TTL of every record a client is given (blocked replies excepted):
// each record gets max(its upstream TTL, this). 0 passes upstream TTLs through.
//
// Short upstream TTLs (CDN records are routinely 5-60s) otherwise make clients
// re-query every few seconds for an answer the edge cache already holds.
// Raising them to 10 minutes cuts that traffic on metered mobile and IoT
// links, at the cost of following a genuine record change that much later.
export const MIN_CACHE_TTL_FLOOR = 600;

// Minimum negative-caching time a client is given for NXDOMAIN and NODATA
// answers: the authority SOA's TTL, and for clients without DNSSEC its MINIMUM,
// are raised to it (RFC 2308 caches a negative answer for the lesser of the
// two). 0 leaves them as the domain owner set them.
export const MIN_NEGATIVE_TTL = 600;

// Edge cache lifetime of an answer: its lowest record TTL (at most
// MAX_CACHE_LIFETIME_SECONDS), but at least this. 0 means no floor (an answer
// whose lowest TTL is 0, or that has no records, is not cached).
export const WORKER_CACHE_TTL_SECONDS = 1800;

// The longest an answer is kept in the edge cache, whatever its TTLs say:
// seven days, the cap resolvers commonly put on a record TTL (RFC 8767
// Section 4 suggests it). Not configurable.
export const MAX_CACHE_LIFETIME_SECONDS = 604800;

// Edge cache lifetime of a blocked reply. 0 means blocked replies are not
// cached.
export const WORKER_BLOCKED_CACHE_TTL_SECONDS = 86400;

// TTL of a blocked reply's records and SOA MINIMUM, as the client sees it.
export const CLIENT_BLOCKED_CACHE_TTL_SECONDS = 86400;

// ---------------------------------------------------------------------------
// Upstreams
// ---------------------------------------------------------------------------
// Each entry is one upstream: one provider, and one vote in the block
// consensus (a block from any upstream wins). Upstreams are asked in
// parallel; among clean answers the lowest index wins, a DNSSEC-signed one
// first (see README, Upstream servers).
//
// An upstream is reached on one server or on several of the same provider:
//
//   "https://dns.example/dns-query"                      a DoH URL
//   { address: "https://...", block_signals: [...] }     one server
//   { address: "dns.example:853", protocol: "dot" }      one DoT server
//   { name: "Example", strategy: "fastest",              several servers
//     block_signals: [...],
//     servers: [ { address: "https://...", protocol: "doh" },
//                { address: "dns.example:853", protocol: "dot" } ] }
//
// protocol is "doh" (the default) or "dot". A DoT address is host or
// host:port (port 853 by default). {PROFILE_ID} in an address is replaced
// with the request's profile ID. name is shown to clients in the EDE text of
// blocked replies (BLOCKING_EDE_TEXT) instead of the server's address; give
// one to an upstream whose address holds a profile ID.
//
// strategy picks which servers of an upstream are asked:
//   "fastest"     (default) every healthy server at once; the first usable
//                 answer wins
//   "adaptive"    the healthy server that has been answering fastest
//   "failover"    the first healthy server in the listed order
//   "round_robin" the healthy servers in turn
//   "random"      a healthy server picked at random
// Server health is learnt from the queries each worker instance sends, so a
// new instance starts with every server healthy (see README).
//
// To use a profile-based resolver (e.g. NextDNS), add it as the first entry:
//   { name: "NextDNS", address: "https://dns.nextdns.io/{PROFILE_ID}",
//     block_signals: ["ede:15", "ede:16", "ede:17", "null_ip"] },
//
// The default reaches each provider over DoH only, where dnsieve's default
// lists a DoH and a DoT server per provider. From a Worker DoT costs a new
// TCP and TLS connection per query (sockets cannot be kept between
// requests), while fetch() reuses connections; and a Worker cannot open TCP
// sockets to Cloudflare's own address ranges, so Cloudflare's DoT server
// (security.cloudflare-dns.com:853) would never answer. To add Quad9's DoT
// server, make Quad9 a group:
//   { name: "Quad9", strategy: "fastest",
//     block_signals: ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"],
//     servers: [ { address: "https://dns.quad9.net/dns-query", protocol: "doh" },
//                { address: "dns.quad9.net:853", protocol: "dot" } ] },
export const UPSTREAM_SERVERS = [
  {
    name: "Quad9",
    address: "https://dns.quad9.net/dns-query",
    block_signals: ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"],
  },
  {
    name: "Cloudflare Security",
    address: "https://security.cloudflare-dns.com/dns-query",
    block_signals: ["ede:15", "ede:16", "ede:17", "null_ip", "refused"],
  },
];

// Server selection strategies of an upstream with several servers.
export const STRATEGY_FASTEST = "fastest";
export const STRATEGY_ADAPTIVE = "adaptive";
export const STRATEGY_FAILOVER = "failover";
export const STRATEGY_ROUND_ROBIN = "round_robin";
export const STRATEGY_RANDOM = "random";
export const STRATEGIES = Object.freeze([STRATEGY_FASTEST, STRATEGY_ADAPTIVE, STRATEGY_FAILOVER, STRATEGY_ROUND_ROBIN, STRATEGY_RANDOM]);
// Used when an upstream sets no strategy.
export const DEFAULT_STRATEGY = STRATEGY_FASTEST;

// Most servers one upstream may list.
export const MAX_UPSTREAM_SERVERS = 16;
// Most bytes an upstream name may have; it goes into blocked replies.
const MAX_UPSTREAM_NAME_LEN = 64;
// Port of a DoT server whose address names none (RFC 7858 Section 3.1).
export const DOT_DEFAULT_PORT = 853;

export const MAX_DNS_MESSAGE_SIZE = 65535;

// Verbose console.log output visible via `wrangler tail`. Keep false in
// production: debug logs include query details.
export const DEBUG = false;

// ---------------------------------------------------------------------------
// Privacy - EDNS option handling for outgoing queries and upstream responses
// ---------------------------------------------------------------------------
// ECS (RFC 7871, EDNS option 8) handling mode:
//   "strip"      - Remove ECS from all forwarded queries (best for privacy)
//   "forward"    - Forward the client's ECS when it is a publicly routable subnet
//                  (or /0); answers are cached per subnet
//   "substitute" - Replace with PRIVACY_ECS_SUBNET (hides exact client address)
export const PRIVACY_ECS_MODE = "strip";

// Subnet sent upstream when PRIVACY_ECS_MODE = "substitute": the /24 (IPv4) or
// /56 (IPv6) of your network's public address, e.g. "1.2.3.0/24". It must be
// publicly routable: Google Public DNS answers REFUSED to a private or
// documentation-range subnet, which the default block signals count as a block.
export const PRIVACY_ECS_SUBNET = "";

// DNS Cookie (RFC 7873, EDNS option 10) handling mode:
//   "strip"       - Remove all cookies from forwarded queries and responses
//   "reoriginate" - Generate a proxy-owned per-server cookie; client cookies are
//                   never forwarded. Cookie state is per worker instance.
export const PRIVACY_COOKIES_MODE = "reoriginate";

// NSID (RFC 5001, EDNS option 3) handling mode:
//   "strip"      - Remove NSID from forwarded queries
//   "forward"    - Forward NSID requests to upstreams verbatim
//   "substitute" - Intercept NSID; return PRIVACY_NSID_VALUE as the proxy identifier
//                  (NSID request is NOT forwarded to upstreams in this mode)
export const PRIVACY_NSID_MODE = "strip";

// Identifier returned to clients when PRIVACY_NSID_MODE = "substitute"
export const PRIVACY_NSID_VALUE = "";

// EDNS(0) Padding (RFC 7830) on queries sent upstream, to 128-octet blocks
// (RFC 8467 Section 4.1). Client replies are padded when the query was.
export const PRIVACY_UPSTREAM_PADDING = true;

// ---------------------------------------------------------------------------
// Blocking - controls how blocked domain responses are generated locally
// ---------------------------------------------------------------------------
// Blocking mode (how the proxy responds to blocked domains):
//   "null"      - NOERROR with A=BLOCKING_IPV4 / AAAA=BLOCKING_IPV6 (Pi-hole
//                 NULL equivalent); other types get NODATA with a SOA
//   "nxdomain"  - NXDOMAIN (rcode=3), empty answer, synthesized SOA
//   "nodata"    - NOERROR, empty answer section, synthesized SOA
//   "refused"   - REFUSED (rcode=5)
export const BLOCKING_MODE = "null";

// The A and AAAA answers of null mode, e.g. the address of a block page.
export const BLOCKING_IPV4 = "0.0.0.0";
export const BLOCKING_IPV6 = "::";

// Extended DNS Error (RFC 8914) sent with each blocked reply to clients whose
// query had an OPT record: 15 (Blocked), 16 (Censored), 17 (Filtered), or 0
// for none.
export const BLOCKING_EDE_CODE = 0;

// The EDE extra text. {source} names the upstream that made the block: its
// name, or else the full address of the server that answered. Name an upstream
// whose address holds a profile ID, or clients are shown the ID. Empty sends the
// code without text. Has no effect with BLOCKING_EDE_CODE = 0.
export const BLOCKING_EDE_TEXT = "Blocked ({source})";

// Applies a block to every record type of the name: once a lookup of A, AAAA
// or HTTPS is blocked, the name's other types are answered as blocked from
// the edge cache, without asking the upstreams, for
// WORKER_BLOCKED_CACHE_TTL_SECONDS.
export const BLOCK_ALL_TYPES = true;

// ---------------------------------------------------------------------------
// Query handling
// ---------------------------------------------------------------------------
// ANY queries (RFC 8482):
//   "minimal"     - answer with one synthesized HINFO record; nothing is sent
//                   upstream
//   "minimal_udp" - answer so over UDP only. DoH is never UDP, so ANY queries
//                   go upstream (the same as "forward")
//   "forward"     - send ANY queries upstream like any other
export const ANY_QUERIES = "minimal";

// TTL of the synthesized HINFO record, in seconds.
export const ANY_TTL = 3600;

// Removes from upstream answers the records that do not belong to the
// question (records of another name or type, unrelated authority and
// additional records), as a resolver's scrubber does before caching.
export const SCRUB_RESPONSES = true;

// Special-use and locally served names (RFC 6303, RFC 6761, RFC 6762,
// RFC 7686, RFC 8375, RFC 9462, RFC 9665) are answered by the worker itself,
// as their RFCs ask; none of them reaches an upstream.
export const LOCAL_ZONES_ENABLED = true;

// Zones to resolve normally instead, e.g. ["home.arpa", "local"].
export const LOCAL_ZONES_EXCLUDE = [];

// ---------------------------------------------------------------------------
// Cache renewal and serve-stale
// ---------------------------------------------------------------------------
// Percentage (0-99) of the original worker-side TTL that, when remaining,
// triggers a background upstream refresh while the cached entry is still
// served to the client. 0 disables proactive refresh.
export const CACHE_RENEW_PERCENT = 10;

// Serve-stale (RFC 8767): when no upstream gives an answer, a recently
// expired cache entry is served instead of SERVFAIL.
export const SERVE_STALE = true;

// How long after it expires an entry may still be served stale, in seconds
// (the RFC 8767 maximum stale timer). Range 1-604800.
export const STALE_MAX_AGE = 86400;

// TTL of every record in a stale answer, in seconds. RFC 8767 Section 4
// requires more than 0 and recommends 30. Also the highest TTL of an answer
// that not every upstream confirmed. Range 1-3600.
export const STALE_TTL = 30;

// How long after a failed upstream lookup for a name its stale answer is
// served without asking the upstreams again, in seconds (the RFC 8767 failure
// recheck timer). Also the wait before an unsuccessful background refresh is
// repeated, and the most FAILURE_TTL grows to. Range 1-300. Kept per worker
// instance.
export const STALE_RECHECK = 30;

// How long a lookup no upstream answered is remembered, in seconds: the same
// query gets SERVFAIL (or a stale answer) without asking again (RFC 9520
// Section 3.2). It doubles with each failure in a row, up to STALE_RECHECK.
// Range 1-300. Kept per worker instance.
export const FAILURE_TTL = 2;

// The RFC 8767 client response timer, in milliseconds: when the upstreams have
// not answered this long after a query arrived and a stale answer exists, the
// client gets the stale answer while the lookup continues and its result is
// cached. 0 serves stale answers only when the upstreams fail. Left unset, it
// is turned off when it is not below UPSTREAM_TIMEOUT_MS.
export const STALE_CLIENT_TIMEOUT_MS = 1800;

// RFC 8767 Section 4 limits.
const MAX_STALE_MAX_AGE = 604800;
const MAX_STALE_TTL = 3600;
const MAX_STALE_RECHECK = 300;
const MIN_RECOMMENDED_STALE_RECHECK = 30;
// RFC 9520 Section 3.2: at least 1 second and no more than 5 minutes.
const MAX_FAILURE_TTL = 300;
// RFC 2181 Section 8: the largest TTL a record may carry.
const MAX_RECORD_TTL = 0x7fffffff;
// Most bytes of BLOCKING_EDE_TEXT, which goes into every blocked reply.
const MAX_EDE_TEXT_LEN = 128;

// ---------------------------------------------------------------------------
// Runtime config factory - merges CF Workers env bindings with the defaults above.
// ---------------------------------------------------------------------------

// Numeric env values fall back to the module default when they do not parse.
// A NaN reaching a consumer is silently destructive: NaN as UPSTREAM_TIMEOUT_MS
// aborts every fetch on the first tick (SERVFAIL for every query), and NaN as
// MAX_DNS_MESSAGE_SIZE disables both size gates, since any `x > NaN` is false.
// A blank value counts as unset: Number("") is 0, so clearing a dashboard field
// would otherwise set a 0 ms timeout -- the same SERVFAIL-for-everything case.
function num(value, fallback) {
  if (isUnset(value)) return fallback;
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

// A "true"/"false" setting (any case, surrounding spaces ignored); anything
// else, including a blank value, keeps the default.
function flag(value, fallback) {
  const v = value === undefined || value === null ? "" : String(value).trim().toLowerCase();
  return v === "true" ? true : v === "false" ? false : fallback;
}

// An env binding that is absent or blank.
function isUnset(value) {
  return value === undefined || value === null || String(value).trim() === "";
}

// Results compiled from env bindings, keyed by the raw values. getConfig runs
// on every request, and the bindings are fixed for the life of an isolate, so
// each distinct value is compiled -- and its warnings logged -- once.
function memo(cache, key, compile) {
  let out = cache.get(key);
  if (out) return out;
  out = compile();
  if (cache.size >= 8) cache.clear();
  cache.set(key, out);
  return out;
}

function rawKey(raw) {
  return typeof raw === "string" ? raw : raw == null ? "" : JSON.stringify(raw);
}

// ---------------------------------------------------------------------------
// Upstream list
// ---------------------------------------------------------------------------

const UPSTREAM_CACHE = new Map();

// The upstream URL (or DoT host) for a request: the first {PROFILE_ID} in the
// template is replaced with the request's profile ID.
export function buildUpstreamUrl(template, profileId) {
  return template.replace("{PROFILE_ID}", profileId);
}

// RFC 8484 Section 5: DoH is used with the https URI scheme only. Checked on
// the URL as buildUpstreamUrl fills it in; profile IDs are hex digits.
function isHttpsUrl(address) {
  try {
    return new URL(buildUpstreamUrl(address, GENERAL_PROFILE_ID)).protocol === "https:";
  } catch {
    return false;
  }
}

// One DNS label of a host name (RFC 1123 Section 2.1).
const HOST_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

function isHostName(host) {
  const name = host.replace(/\.$/, "");
  if (name === "" || name.length > 253) return false;
  return name.split(".").every(l => HOST_LABEL_RE.test(l));
}

/**
 * The host and port of a DoT server address: "host", "host:port", an IPv4
 * address with an optional port, or an IPv6 address in brackets with an
 * optional port ("[2001:db8::1]:853"). The port defaults to 853. A host may
 * hold {PROFILE_ID}. Returns null for anything else.
 *
 * @param {string} address
 * @returns {{ host: string, port: number }|null}
 */
export function parseDotAddress(address) {
  if (typeof address !== "string" || address === "" || address.trim() !== address) return null;
  let host;
  let port = String(DOT_DEFAULT_PORT);
  const v6 = /^\[([^\]]+)\](?::([0-9]+))?$/.exec(address);
  if (v6) {
    const ip = parseIP(v6[1]);
    if (!ip || ip.length !== 16) return null;
    host = v6[1];
    if (v6[2] !== undefined) port = v6[2];
  } else {
    const parts = address.split(":");
    if (parts.length > 2) return null; // an IPv6 address needs brackets
    host = parts[0];
    if (parts.length === 2) port = parts[1];
    if (!parseIP(host) && !isHostName(buildUpstreamUrl(host, GENERAL_PROFILE_ID))) return null;
  }
  if (!/^[0-9]{1,5}$/.test(port)) return null;
  const p = Number(port);
  if (p < 1 || p > 65535) return null;
  return { host, port: p };
}

// Identity of a server for its health, cookie and duplicate checks: the
// protocol and the address, compared case-insensitively where DNS names are
// (all of a DoT address; the scheme and host of a DoH URL, whose path may hold
// a case-sensitive account ID).
function serverKey(protocol, address) {
  if (protocol === "doh") return `doh ${address.replace(/^[^/]*\/\/[^/?#]*/, m => m.toLowerCase())}`;
  return `dot ${address.toLowerCase()}`;
}

// An upstream or server entry as an object: a bare string is its address.
// Null for anything else.
function asEntry(raw) {
  if (typeof raw === "string") return { address: raw };
  return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : null;
}

// What is wrong with a text sent to clients (an upstream name, the EDE text):
// too long, or control characters in it. "" when nothing.
function clientTextError(s, maxBytes) {
  if (new TextEncoder().encode(s).length > maxBytes) return `is longer than ${maxBytes} bytes`;
  if (/[\u0000-\u001f\u007f-\u009f]/.test(s)) return "must not contain control characters";
  return "";
}

// How upstream i is named in messages: its name, else its address, else its
// first server's address.
function upstreamLabel(i, entry) {
  const first = Array.isArray(entry.servers) && entry.servers.length
    ? asEntry(entry.servers[0])?.address
    : entry.address;
  const tag = typeof entry.name === "string" && entry.name.trim() ? entry.name.trim() : first;
  return typeof tag === "string" && tag ? `upstream[${i}] ${tag}` : `upstream[${i}]`;
}

// Checks an upstream's name: blank, too long or control characters are
// errors, since it is sent to clients.
function nameErrors(label, name) {
  if (name === undefined || name === null) return [];
  if (typeof name !== "string") return [`${label}: name must be a string`];
  const t = name.trim();
  if (t === "") return [`${label}: name is blank; remove it to use the address`];
  const msg = clientTextError(t, MAX_UPSTREAM_NAME_LEN);
  return msg ? [`${label}: name ${msg}`] : [];
}

// Compiles one server of an upstream: its protocol, address and the parts the
// transport needs. Errors are pushed to errs.
function compileServer(label, raw, errs) {
  const entry = asEntry(raw);
  if (!entry) {
    errs.push(`${label}: needs a URL string or an object with an "address"`);
    return null;
  }
  const address = entry.address;
  if (typeof address !== "string" || address === "") {
    errs.push(`${label}: needs a URL string or an object with an "address" URL`);
    return null;
  }
  const protocol = entry.protocol === undefined ? "doh" : entry.protocol;
  if (protocol === "doh") {
    if (!isHttpsUrl(address)) {
      errs.push(`${label} ${address}: must be an https URL`);
      return null;
    }
    return { protocol, address, host: null, port: null, key: serverKey(protocol, address) };
  }
  if (protocol === "dot") {
    const hp = parseDotAddress(address);
    if (!hp) {
      errs.push(`${label} ${address}: must be a DoT address, host or host:port`);
      return null;
    }
    return { protocol, address, host: hp.host, port: hp.port, key: serverKey(protocol, address) };
  }
  if (protocol === "udp") {
    errs.push(`${label} ${address}: protocol "udp" is not available in a Worker (use doh or dot)`);
    return null;
  }
  errs.push(`${label} ${address}: unsupported protocol ${JSON.stringify(protocol)} (use doh or dot)`);
  return null;
}

// Compiles an upstream list into the form the resolver uses:
//   { name, signals, strategy, servers: [{ protocol, address, host,
//     port, key }] }
// Every invalid entry is reported in errors; with any error the worker answers
// HTTP 500 rather than run with settings the operator did not ask for.
function compileUpstreams(entries) {
  const upstreams = [];
  const errors = [];
  const warnings = [];
  entries.forEach((raw, i) => {
    const entry = asEntry(raw);
    if (!entry) {
      errors.push(`upstream[${i}]: needs a URL string or an object with an "address" URL`);
      return;
    }
    const label = upstreamLabel(i, entry);
    const errs = [];
    const grouped = entry.servers !== undefined;
    let serverEntries = [];
    if (grouped) {
      if (!Array.isArray(entry.servers) || entry.servers.length === 0) {
        errs.push(`${label}: servers must be a non-empty array`);
      } else {
        if (entry.address !== undefined || entry.protocol !== undefined) {
          errs.push(`${label}: address and protocol go in each entry of servers, not on the upstream`);
        }
        if (entry.servers.length > MAX_UPSTREAM_SERVERS) {
          errs.push(`${label}: ${entry.servers.length} servers, at most ${MAX_UPSTREAM_SERVERS}`);
        }
        serverEntries = entry.servers;
      }
    } else {
      serverEntries = [entry];
    }

    const servers = [];
    const seen = new Set();
    serverEntries.forEach((s, j) => {
      const slabel = grouped ? `upstream[${i}] server[${j}]` : `upstream[${i}]`;
      const server = compileServer(slabel, s, errs);
      if (!server) return;
      if (seen.has(server.key)) warnings.push(`${slabel} ${server.address}: listed twice in this upstream`);
      seen.add(server.key);
      servers.push(server);
    });

    let strategy = DEFAULT_STRATEGY;
    if (entry.strategy !== undefined) {
      if (typeof entry.strategy !== "string" || !STRATEGIES.includes(entry.strategy)) {
        errs.push(`${label}: unsupported strategy ${JSON.stringify(entry.strategy)} (use ${STRATEGIES.join(", ")})`);
      } else {
        strategy = entry.strategy;
      }
      if (serverEntries.length < 2) warnings.push(`${label}: strategy has no effect with a single server`);
    }

    errs.push(...nameErrors(label, entry.name));

    let signals = null;
    try {
      signals = parseBlockSignals(entry.block_signals);
    } catch (e) {
      for (const line of (e.errors || [e.message])) errs.push(`${label}: ${line}`);
    }

    if (errs.length) {
      errors.push(...errs);
      return;
    }
    for (const w of blockSignalWarnings(signals)) warnings.push(`${label}: ${w}`);
    const name = typeof entry.name === "string" ? entry.name.trim() : "";
    upstreams.push({ name, signals, strategy, servers });
  });
  // With no upstream every query would fail.
  if (entries.length === 0) errors.push("no upstream servers configured; UPSTREAM_SERVERS needs at least one entry");
  if (entries.length > 3) warnings.push(`${entries.length} upstreams configured; more than 3 may slow lookups down`);
  return { upstreams, errors, warnings };
}

// The upstream entries an UPSTREAM_SERVERS binding names. Unset or blank means
// the built-in list. A value that is not a JSON array throws, rather than
// silently sending queries to resolvers the operator did not choose.
function upstreamEntries(raw) {
  if (isUnset(raw)) return UPSTREAM_SERVERS;
  // A [vars] value written as a TOML array, not a string, arrives parsed.
  if (Array.isArray(raw)) return raw;
  let parsed;
  try {
    parsed = JSON.parse(String(raw));
  } catch (e) {
    throw new Error(`UPSTREAM_SERVERS is not valid JSON: ${e.message}`);
  }
  if (!Array.isArray(parsed)) throw new Error("UPSTREAM_SERVERS must be a JSON array of upstream URLs or objects");
  return parsed;
}

function upstreams(raw) {
  return memo(UPSTREAM_CACHE, rawKey(raw), () => {
    let out;
    try {
      out = compileUpstreams(upstreamEntries(raw));
    } catch (e) {
      out = { upstreams: [], errors: [e.message], warnings: [] };
    }
    for (const w of out.warnings) console.warn(`[DoH] ${w}`);
    for (const e of out.errors) console.error(`[DoH] config error: ${e}`);
    return out;
  });
}

// ---------------------------------------------------------------------------
// Other compiled settings
// ---------------------------------------------------------------------------

const SETTINGS_CACHE = new Map();

// The bindings compileSettings reads.
const COMPILED_KEYS = [
  "BLOCKING_MODE", "BLOCKING_IPV4", "BLOCKING_IPV6", "BLOCKING_EDE_CODE", "BLOCKING_EDE_TEXT",
  "ANY_QUERIES", "ANY_TTL", "LOCAL_ZONES_EXCLUDE",
  "SERVE_STALE", "STALE_MAX_AGE", "STALE_TTL", "STALE_RECHECK", "FAILURE_TTL", "STALE_CLIENT_TIMEOUT_MS", "UPSTREAM_TIMEOUT_MS",
];

// An integer setting within [min, max]; a value that is not an integer or out
// of range is an error, and the default is used.
function intSetting(env, key, fallback, min, max, errors, hint = "") {
  const raw = env[key];
  if (isUnset(raw)) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    errors.push(`${key}=${JSON.stringify(raw)} is invalid, must be ${min} to ${max}${hint}`);
    return fallback;
  }
  return n;
}

// What is wrong with an EDE text, or "".
function edeTextError(s) {
  const msg = clientTextError(s, MAX_EDE_TEXT_LEN);
  if (msg) return msg;
  if (/[{}]/.test(s.replaceAll("{source}", ""))) return "may contain no braces except the {source} placeholder";
  return "";
}

// A JSON array of strings (or an array a TOML [vars] value arrives as).
function stringList(key, raw, errors) {
  if (isUnset(raw)) return [];
  let list = raw;
  if (!Array.isArray(raw)) {
    try {
      list = JSON.parse(String(raw));
    } catch {
      list = null;
    }
  }
  if (!Array.isArray(list) || list.some(v => typeof v !== "string")) {
    errors.push(`${key} must be a JSON array of strings`);
    return [];
  }
  return list;
}

// Validates and compiles the settings that need more than a number or a flag.
function compileSettings(env) {
  const errors = [];
  const warnings = [];

  const mode = isUnset(env.BLOCKING_MODE) ? BLOCKING_MODE : String(env.BLOCKING_MODE).trim();
  if (!["null", "nxdomain", "nodata", "refused"].includes(mode)) {
    errors.push(`BLOCKING_MODE=${JSON.stringify(env.BLOCKING_MODE)} is invalid, must be null, nxdomain, nodata or refused`);
  }
  // The address as text (for JSON replies) and bytes (for wire replies).
  const address = (key, fallback, family) => {
    const unset = { text: fallback, bytes: parseIP(fallback) };
    if (isUnset(env[key])) return unset;
    const text = String(env[key]).trim();
    const ip = parseIP(text);
    // An IPv4-mapped IPv6 address answers an AAAA query with an IPv4 one.
    if (!ip || ip.length !== family || unmapIP(ip) !== ip) {
      errors.push(`${key}=${JSON.stringify(env[key])} is not an ${family === 4 ? "IPv4" : "IPv6"} address`);
      return unset;
    }
    if (mode !== "null" && text !== fallback) warnings.push(`${key} has no effect with BLOCKING_MODE=${JSON.stringify(mode)}; it is the answer of null mode`);
    return { text, bytes: ip };
  };
  const ipv4 = address("BLOCKING_IPV4", BLOCKING_IPV4, 4);
  const ipv6 = address("BLOCKING_IPV6", BLOCKING_IPV6, 16);

  let edeCode = BLOCKING_EDE_CODE;
  if (!isUnset(env.BLOCKING_EDE_CODE)) {
    const n = Number(env.BLOCKING_EDE_CODE);
    if (![0, 15, 16, 17].includes(n)) {
      errors.push(`BLOCKING_EDE_CODE=${JSON.stringify(env.BLOCKING_EDE_CODE)} is invalid, must be 0 (none), 15 (Blocked), 16 (Censored) or 17 (Filtered)`);
    } else {
      edeCode = n;
    }
  }
  // An empty text is allowed: the code is sent without one.
  const edeText = env.BLOCKING_EDE_TEXT === undefined || env.BLOCKING_EDE_TEXT === null ? BLOCKING_EDE_TEXT : String(env.BLOCKING_EDE_TEXT);
  if (edeCode === 0) {
    if (edeText !== BLOCKING_EDE_TEXT && edeText !== "") warnings.push("BLOCKING_EDE_TEXT has no effect with BLOCKING_EDE_CODE = 0 (no EDE)");
  } else {
    const msg = edeTextError(edeText);
    if (msg) errors.push(`BLOCKING_EDE_TEXT ${msg}`);
  }

  let anyQueries = ANY_QUERIES;
  if (!isUnset(env.ANY_QUERIES)) {
    const v = String(env.ANY_QUERIES).trim();
    if (!["minimal", "minimal_udp", "forward"].includes(v)) {
      errors.push(`ANY_QUERIES=${JSON.stringify(env.ANY_QUERIES)} is invalid, must be "minimal", "minimal_udp" or "forward"`);
    } else {
      anyQueries = v;
    }
  }
  const anyTtl = intSetting(env, "ANY_TTL", ANY_TTL, 0, MAX_RECORD_TTL, errors);

  const exclude = isUnset(env.LOCAL_ZONES_EXCLUDE) ? LOCAL_ZONES_EXCLUDE : stringList("LOCAL_ZONES_EXCLUDE", env.LOCAL_ZONES_EXCLUDE, errors);
  for (const z of exclude) {
    if (!isLocalZone(z)) warnings.push(`LOCAL_ZONES_EXCLUDE: ${JSON.stringify(z)} is not a locally served zone; it has no effect`);
  }

  const timeout = num(env.UPSTREAM_TIMEOUT_MS, UPSTREAM_TIMEOUT_MS);
  const serveStale = flag(env.SERVE_STALE, SERVE_STALE);
  const staleMaxAge = intSetting(env, "STALE_MAX_AGE", STALE_MAX_AGE, 1, MAX_STALE_MAX_AGE, errors);
  const staleTtl = intSetting(env, "STALE_TTL", STALE_TTL, 1, MAX_STALE_TTL, errors, " (RFC 8767 requires more than 0)");
  const staleRecheck = intSetting(env, "STALE_RECHECK", STALE_RECHECK, 1, MAX_STALE_RECHECK, errors);
  if (!isUnset(env.STALE_RECHECK) && staleRecheck < MIN_RECOMMENDED_STALE_RECHECK) {
    warnings.push(`STALE_RECHECK=${staleRecheck} is below the ${MIN_RECOMMENDED_STALE_RECHECK} seconds RFC 8767 recommends; failing upstreams will be retried more often`);
  }
  const failureTtl = intSetting(env, "FAILURE_TTL", FAILURE_TTL, 1, MAX_FAILURE_TTL, errors, " (RFC 9520)");
  if (failureTtl > Math.max(staleRecheck, FAILURE_TTL)) {
    warnings.push(`FAILURE_TTL=${failureTtl} is above STALE_RECHECK=${staleRecheck}, which is used instead`);
  }
  let staleClientTimeout = intSetting(env, "STALE_CLIENT_TIMEOUT_MS", STALE_CLIENT_TIMEOUT_MS, 0, 0x7fffffff, errors, " (0 = off)");
  if (staleClientTimeout > 0 && staleClientTimeout >= timeout) {
    if (isUnset(env.STALE_CLIENT_TIMEOUT_MS)) {
      // The default timer would never fire before the upstreams time out.
      staleClientTimeout = 0;
    } else if (serveStale) {
      warnings.push(`STALE_CLIENT_TIMEOUT_MS=${staleClientTimeout} is not below UPSTREAM_TIMEOUT_MS=${timeout}, so it never fires before the upstreams time out`);
    }
  }

  for (const w of warnings) console.warn(`[DoH] ${w}`);
  for (const e of errors) console.error(`[DoH] config error: ${e}`);
  return {
    errors,
    mode,
    ipv4,
    ipv6,
    edeCode,
    edeText,
    anyQueries,
    anyTtl,
    exclude,
    zones: localZoneSet(exclude),
    timeout,
    serveStale,
    staleMaxAge,
    staleTtl,
    staleRecheck,
    failureTtl,
    staleClientTimeout,
  };
}

function settings(env) {
  const key = JSON.stringify(COMPILED_KEYS.map(k => rawKey(env[k])));
  return memo(SETTINGS_CACHE, key, () => compileSettings(env));
}

// Settings an older version read and this one ignores, each warned about once
// per isolate. See README, Deprecated settings.
export const DEPRECATED_SETTINGS = Object.freeze([
  { key: "CLIENT_CACHE_TTL_SECONDS", reason: "client TTLs are no longer capped" },
  { key: "MIN_WAIT_MS", reason: "a block ends the wait whenever it arrives" },
]);
const WARNED_DEPRECATED = new Set();

function warnDeprecatedSettings(env) {
  for (const { key } of DEPRECATED_SETTINGS) {
    if (env[key] === undefined || WARNED_DEPRECATED.has(key)) continue;
    WARNED_DEPRECATED.add(key);
    console.warn(`[DoH] Deprecated setting: ${key}`);
  }
}

// Substitute subnets already checked in this isolate, so each is logged once.
const CHECKED_SUBNETS = new Set();
const CHECKED_SUBNETS_MAX = 8;

// Warns about a substitute-mode subnet that will not work as intended: one that
// does not parse (no ECS option is sent), or one that is not publicly routable.
// Upstreams such as Google Public DNS answer REFUSED to the latter, which the
// default block signals count as a block, so every name would be blocked.
function checkSubstituteSubnet(mode, subnet) {
  if (mode !== "substitute" || !subnet || CHECKED_SUBNETS.has(subnet)) return;
  if (CHECKED_SUBNETS.size >= CHECKED_SUBNETS_MAX) CHECKED_SUBNETS.clear();
  CHECKED_SUBNETS.add(subnet);
  const prefix = parsePrefix(subnet);
  if (!prefix) {
    console.warn(`[DoH] PRIVACY_ECS_SUBNET=${JSON.stringify(subnet)} is not a valid CIDR prefix; no ECS option is sent`);
  } else if (!isForwardableEcsPrefix(prefix)) {
    console.warn(`[DoH] PRIVACY_ECS_SUBNET=${JSON.stringify(subnet)} is not publicly routable; some upstreams refuse it`);
  }
}

/**
 * Build a runtime configuration object from CF Workers env bindings
 * (wrangler.toml [vars] / dashboard variables; all bindings are strings).
 * Every field falls back to the module-level default when the binding is
 * absent. See README.md for the full variable reference.
 *
 * @param {object} [env={}] CF Workers env bindings
 * @returns {object} Runtime configuration
 */
export function getConfig(env = {}) {
  const up = upstreams(env.UPSTREAM_SERVERS);
  const s = settings(env);
  const ecsMode = env.PRIVACY_ECS_MODE ?? PRIVACY_ECS_MODE;
  const ecsSubnet = env.PRIVACY_ECS_SUBNET ?? PRIVACY_ECS_SUBNET;
  checkSubstituteSubnet(ecsMode, ecsSubnet);
  warnDeprecatedSettings(env);

  return {
    GENERAL_PROFILE_ID:               env.GENERAL_PROFILE_ID               ?? GENERAL_PROFILE_ID,
    UPSTREAM_TIMEOUT_MS:               s.timeout,
    MIN_CACHE_TTL_FLOOR:               num(env.MIN_CACHE_TTL_FLOOR, MIN_CACHE_TTL_FLOOR),
    MIN_NEGATIVE_TTL:                  num(env.MIN_NEGATIVE_TTL, MIN_NEGATIVE_TTL),
    WORKER_CACHE_TTL_SECONDS:          num(env.WORKER_CACHE_TTL_SECONDS, WORKER_CACHE_TTL_SECONDS),
    WORKER_BLOCKED_CACHE_TTL_SECONDS:  num(env.WORKER_BLOCKED_CACHE_TTL_SECONDS, WORKER_BLOCKED_CACHE_TTL_SECONDS),
    CLIENT_BLOCKED_CACHE_TTL_SECONDS:  num(env.CLIENT_BLOCKED_CACHE_TTL_SECONDS, CLIENT_BLOCKED_CACHE_TTL_SECONDS),
    // The compiled upstreams, in priority order (see compileUpstreams).
    UPSTREAMS:                         up.upstreams,
    UPSTREAM_COUNT:                    up.upstreams.length,
    // Invalid settings; when non-empty every request gets HTTP 500.
    CONFIG_ERRORS:                     [...up.errors, ...s.errors],
    MAX_DNS_MESSAGE_SIZE:              num(env.MAX_DNS_MESSAGE_SIZE, MAX_DNS_MESSAGE_SIZE),
    DEBUG:                             env.DEBUG === "true" || DEBUG,
    PRIVACY_ECS_MODE:                  ecsMode,
    PRIVACY_ECS_SUBNET:                ecsSubnet,
    PRIVACY_COOKIES_MODE:              env.PRIVACY_COOKIES_MODE              ?? PRIVACY_COOKIES_MODE,
    PRIVACY_NSID_MODE:                 env.PRIVACY_NSID_MODE                 ?? PRIVACY_NSID_MODE,
    PRIVACY_NSID_VALUE:                env.PRIVACY_NSID_VALUE                ?? PRIVACY_NSID_VALUE,
    PRIVACY_UPSTREAM_PADDING:          flag(env.PRIVACY_UPSTREAM_PADDING, PRIVACY_UPSTREAM_PADDING),
    BLOCKING_MODE:                     s.mode,
    BLOCKING_IPV4:                     s.ipv4.text,
    BLOCKING_IPV6:                     s.ipv6.text,
    BLOCKING_IPV4_BYTES:               s.ipv4.bytes,
    BLOCKING_IPV6_BYTES:               s.ipv6.bytes,
    BLOCKING_EDE_CODE:                 s.edeCode,
    BLOCKING_EDE_TEXT:                 s.edeText,
    BLOCK_ALL_TYPES:                   flag(env.BLOCK_ALL_TYPES, BLOCK_ALL_TYPES),
    ANY_QUERIES:                       s.anyQueries,
    ANY_TTL:                           s.anyTtl,
    SCRUB_RESPONSES:                   flag(env.SCRUB_RESPONSES, SCRUB_RESPONSES),
    LOCAL_ZONES_ENABLED:               flag(env.LOCAL_ZONES_ENABLED, LOCAL_ZONES_ENABLED),
    LOCAL_ZONES_EXCLUDE:               s.exclude,
    // The zones answered locally: the built-in ones less the excluded.
    LOCAL_ZONE_SET:                    s.zones,
    CACHE_RENEW_PERCENT:               num(env.CACHE_RENEW_PERCENT, CACHE_RENEW_PERCENT),
    SERVE_STALE:                       s.serveStale,
    STALE_MAX_AGE:                     s.staleMaxAge,
    STALE_TTL:                         s.staleTtl,
    STALE_RECHECK:                     s.staleRecheck,
    FAILURE_TTL:                       s.failureTtl,
    STALE_CLIENT_TIMEOUT_MS:           s.staleClientTimeout,
  };
}
