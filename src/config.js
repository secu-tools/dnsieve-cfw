// SPDX-License-Identifier: MIT
// dnsieve-cfw - Configuration constants
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)

import { blockSignalWarnings, parseBlockSignals } from "./signals.js";
import { isForwardableEcsPrefix, parsePrefix } from "./ip.js";

// Profile used when no /p-{hex} segment is present in the request URL
export const GENERAL_PROFILE_ID = "000000";

// Minimum milliseconds to wait before returning an early block result
export const MIN_WAIT_MS = 200;

// Per-upstream fetch timeout; timed-out upstreams are treated as failed
export const UPSTREAM_TIMEOUT_MS = 1500;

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

// Edge cache lifetime of an answer: its lowest record TTL, but at least this.
// 0 means no floor (an answer whose lowest TTL is 0, or that has no records,
// is not cached).
export const WORKER_CACHE_TTL_SECONDS = 1800;

// Edge cache lifetime of a blocked reply. 0 means blocked replies are not
// cached.
export const WORKER_BLOCKED_CACHE_TTL_SECONDS = 86400;

// TTL of a blocked reply's records and SOA MINIMUM, as the client sees it.
export const CLIENT_BLOCKED_CACHE_TTL_SECONDS = 86400;

// Upstream DoH servers in priority order (index 0 = highest priority)
// {PROFILE_ID} is substituted at request time via buildUpstreamUrl().
//
// To use a profile-based resolver (e.g. NextDNS), add it as the first entry:
//   { address: "https://dns.nextdns.io/{PROFILE_ID}",
//     block_signals: ["ede:15", "ede:16", "ede:17", "null_ip"] },
//
// An entry is either the URL alone, which uses the default block signals, or
// an object with its own (see README, Block signals).
export const UPSTREAM_SERVERS = [
  {
    address: "https://dns.quad9.net/dns-query",
    block_signals: ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"],
  },
  {
    address: "https://security.cloudflare-dns.com/dns-query",
    block_signals: ["ede:15", "ede:16", "ede:17", "null_ip", "refused"],
  },
];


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
//   "reoriginate" - Generate a proxy-owned per-upstream cookie; client cookies are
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
//   "null"      - NOERROR with A=0.0.0.0 / AAAA=:: (Pi-hole NULL equivalent)
//   "nxdomain"  - NXDOMAIN (rcode=3), empty answer, no authority
//   "nodata"    - NOERROR, empty answer section
//   "refused"   - REFUSED (rcode=5)
export const BLOCKING_MODE = "null";

// ---------------------------------------------------------------------------
// Cache renewal - stale-while-revalidate background refresh
// ---------------------------------------------------------------------------
// Percentage (0-99) of the original worker-side TTL that, when remaining,
// triggers a background upstream refresh while the cached entry is still
// served to the client. 0 disables proactive refresh.
export const CACHE_RENEW_PERCENT = 10;

// Wire-format blocked responses include an EDE (RFC 8914) option with info code
// 15 (Blocked) naming the blocking upstream, for clients whose query carried an
// OPT record (RFC 6891 Section 7: none otherwise). Not configurable.

// ---------------------------------------------------------------------------
// Runtime config factory - merges CF Workers env bindings with the defaults above.
// ---------------------------------------------------------------------------

/**
 * Build a runtime configuration object from CF Workers env bindings
 * (wrangler.toml [vars] / dashboard variables; all bindings are strings).
 * Every field falls back to the module-level default when the binding is
 * absent. See README.md for the full variable reference.
 *
 * @param {object} [env={}] CF Workers env bindings
 * @returns {object} Runtime configuration
 */
// Numeric env values fall back to the module default when they do not parse.
// A NaN reaching a consumer is silently destructive: NaN as UPSTREAM_TIMEOUT_MS
// aborts every fetch on the first tick (SERVFAIL for every query), and NaN as
// MAX_DNS_MESSAGE_SIZE disables both size gates, since any `x > NaN` is false.
// A blank value counts as unset: Number("") is 0, so clearing a dashboard field
// would otherwise set a 0 ms timeout -- the same SERVFAIL-for-everything case.
function num(value, fallback) {
  if (value === undefined || value === null || String(value).trim() === "") return fallback;
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

// A "true"/"false" setting (any case, surrounding spaces ignored); anything
// else, including a blank value, keeps the default.
function flag(value, fallback) {
  const v = value === undefined || value === null ? "" : String(value).trim().toLowerCase();
  return v === "true" ? true : v === "false" ? false : fallback;
}

// Compiled upstream lists, keyed by the raw UPSTREAM_SERVERS binding ("" for
// the built-in list). getConfig runs on every request, and the binding is fixed
// for the life of an isolate, so each distinct value is compiled -- and its
// warnings logged -- once.
const UPSTREAM_CACHE = new Map();
const UPSTREAM_CACHE_MAX = 8;

// The upstream URL for a request: the first {PROFILE_ID} in the template is
// replaced with the request's profile ID.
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

// Splits an upstream list into its URLs and their compiled block signals.
// Every invalid entry is reported in errors; with any error the worker answers
// HTTP 500 rather than run with signals the operator did not ask for.
function compileUpstreams(entries) {
  const urls = [];
  const signals = [];
  const errors = [];
  entries.forEach((raw, i) => {
    const entry = typeof raw === "string" ? { address: raw } : raw || {};
    const address = entry.address;
    if (typeof address !== "string" || address === "") {
      errors.push(`upstream[${i}]: needs a URL string or an object with an "address" URL`);
      return;
    }
    if (!isHttpsUrl(address)) {
      errors.push(`upstream[${i}] ${address}: must be an https URL`);
      return;
    }
    let set = null;
    try {
      set = parseBlockSignals(entry.block_signals);
    } catch (e) {
      for (const line of (e.errors || [e.message])) errors.push(`upstream[${i}] ${address}: ${line}`);
      return;
    }
    for (const w of blockSignalWarnings(set)) console.warn(`[DoH] upstream[${i}] ${address}: ${w}`);
    urls.push(address);
    signals.push(set);
  });
  // With no upstream every query would fail.
  if (entries.length === 0) errors.push("no upstream servers configured; UPSTREAM_SERVERS needs at least one entry");
  for (const e of errors) console.error(`[DoH] config error: ${e}`);
  return { urls, signals, errors };
}

// The upstream entries an UPSTREAM_SERVERS binding names. Unset or blank means
// the built-in list. A value that is not a JSON array throws, rather than
// silently sending queries to resolvers the operator did not choose.
function upstreamEntries(raw) {
  if (raw === undefined || raw === null || (typeof raw === "string" && raw.trim() === "")) return UPSTREAM_SERVERS;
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
  const key = typeof raw === "string" ? raw : raw == null ? "" : JSON.stringify(raw);
  let out = UPSTREAM_CACHE.get(key);
  if (out) return out;
  try {
    out = compileUpstreams(upstreamEntries(raw));
  } catch (e) {
    console.error(`[DoH] config error: ${e.message}`);
    out = { urls: [], signals: [], errors: [e.message] };
  }
  if (UPSTREAM_CACHE.size >= UPSTREAM_CACHE_MAX) UPSTREAM_CACHE.clear();
  UPSTREAM_CACHE.set(key, out);
  return out;
}

// Settings an older version read and this one ignores, each warned about once
// per isolate.
const DEPRECATED_SETTINGS = ["CLIENT_CACHE_TTL_SECONDS"];
const WARNED_DEPRECATED = new Set();

function warnDeprecatedSettings(env) {
  for (const name of DEPRECATED_SETTINGS) {
    if (env[name] === undefined || WARNED_DEPRECATED.has(name)) continue;
    WARNED_DEPRECATED.add(name);
    console.warn(`[DoH] Deprecated setting: ${name}`);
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

export function getConfig(env = {}) {
  const up = upstreams(env.UPSTREAM_SERVERS);
  const ecsMode = env.PRIVACY_ECS_MODE ?? PRIVACY_ECS_MODE;
  const ecsSubnet = env.PRIVACY_ECS_SUBNET ?? PRIVACY_ECS_SUBNET;
  checkSubstituteSubnet(ecsMode, ecsSubnet);
  warnDeprecatedSettings(env);
  const servers = up.urls;

  return {
    GENERAL_PROFILE_ID:               env.GENERAL_PROFILE_ID               ?? GENERAL_PROFILE_ID,
    MIN_WAIT_MS:                       num(env.MIN_WAIT_MS, MIN_WAIT_MS),
    UPSTREAM_TIMEOUT_MS:               num(env.UPSTREAM_TIMEOUT_MS, UPSTREAM_TIMEOUT_MS),
    MIN_CACHE_TTL_FLOOR:               num(env.MIN_CACHE_TTL_FLOOR, MIN_CACHE_TTL_FLOOR),
    MIN_NEGATIVE_TTL:                  num(env.MIN_NEGATIVE_TTL, MIN_NEGATIVE_TTL),
    WORKER_CACHE_TTL_SECONDS:          num(env.WORKER_CACHE_TTL_SECONDS, WORKER_CACHE_TTL_SECONDS),
    WORKER_BLOCKED_CACHE_TTL_SECONDS:  num(env.WORKER_BLOCKED_CACHE_TTL_SECONDS, WORKER_BLOCKED_CACHE_TTL_SECONDS),
    CLIENT_BLOCKED_CACHE_TTL_SECONDS:  num(env.CLIENT_BLOCKED_CACHE_TTL_SECONDS, CLIENT_BLOCKED_CACHE_TTL_SECONDS),
    UPSTREAM_SERVERS:                  servers,
    UPSTREAM_COUNT:                    servers.length,
    // UPSTREAM_BLOCK_SIGNALS[i] is the compiled block-signal set of
    // UPSTREAM_SERVERS[i] (see signals.js).
    UPSTREAM_BLOCK_SIGNALS:            up.signals,
    // Invalid upstream entries; when non-empty every request gets HTTP 500.
    CONFIG_ERRORS:                     up.errors,
    MAX_DNS_MESSAGE_SIZE:              num(env.MAX_DNS_MESSAGE_SIZE, MAX_DNS_MESSAGE_SIZE),
    DEBUG:                             env.DEBUG === "true" || DEBUG,
    PRIVACY_ECS_MODE:                  ecsMode,
    PRIVACY_ECS_SUBNET:                ecsSubnet,
    PRIVACY_COOKIES_MODE:              env.PRIVACY_COOKIES_MODE              ?? PRIVACY_COOKIES_MODE,
    PRIVACY_NSID_MODE:                 env.PRIVACY_NSID_MODE                 ?? PRIVACY_NSID_MODE,
    PRIVACY_NSID_VALUE:                env.PRIVACY_NSID_VALUE                ?? PRIVACY_NSID_VALUE,
    PRIVACY_UPSTREAM_PADDING:          flag(env.PRIVACY_UPSTREAM_PADDING, PRIVACY_UPSTREAM_PADDING),
    BLOCKING_MODE:                     env.BLOCKING_MODE                     ?? BLOCKING_MODE,
    CACHE_RENEW_PERCENT:               num(env.CACHE_RENEW_PERCENT, CACHE_RENEW_PERCENT),
  };
}
