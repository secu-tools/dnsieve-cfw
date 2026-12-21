// SPDX-License-Identifier: MIT
// dnsieve-cfw - Locally served zones and minimal ANY answers
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Queries for special-use and locally served names are answered here,
// without asking any upstream, as the RFCs that reserve them direct caching
// DNS servers to:
//
//   - RFC 6303 (and the IANA Locally-Served DNS Zones registry, which adds
//     RFC 7793, RFC 8375, RFC 9462 and RFC 9665): reverse zones of private,
//     loopback, link-local and documentation addresses, home.arpa,
//     service.arpa and resolver.arpa are served as empty zones;
//   - RFC 6761: localhost answers with the loopback address, invalid and
//     test with NXDOMAIN (example names are resolved normally);
//   - RFC 6762: local (mDNS) answers with NXDOMAIN;
//   - RFC 7686: onion answers with NXDOMAIN.
//
// Names the RFCs say caching servers should not treat as special (alt,
// RFC 9476; ipv4only.arpa and its reverse names, RFC 8880; example names,
// RFC 6761) are not here, and are resolved normally.
//
// Every zone can be excluded (LOCAL_ZONES_EXCLUDE): RFC 6303 Section 3
// requires a way to disable the behaviour per zone, RFC 6761 Section 6.2 asks
// for one for test, and RFC 8375 Section 4 for home.arpa.
//
// ANY queries (RFC 8482) can be answered here too, with one synthesized HINFO
// record (minimalAnyAnswer).

import { asciiLower, clampTtl, encodeName, questionInfo } from "./dns.js";

// How a zone answers.
const EMPTY = "empty";       // RFC 6303: NXDOMAIN below the apex; SOA, NS or NODATA at the apex
const NODATA = "nodata";     // resolver.arpa (RFC 9462 Section 6.4): NODATA for every name
const NXDOMAIN = "nxdomain"; // invalid, test (RFC 6761), local (RFC 6762), onion (RFC 7686)
const LOOPBACK = "loopback"; // localhost (RFC 6761 Section 6.3)

/**
 * TTL of every record in a local answer, and the negative caching time of its
 * SOA: RFC 6303 Section 3's example values (a three hour negative cache TTL).
 */
export const LOCAL_TTL = 10800;

// Top-level labels of the built-in zones. A name under none of them, which is
// nearly every query, is not looked up at all.
const TLDS = new Set(["arpa", "localhost", "invalid", "test", "local", "onion"]);

// Every built-in zone: name (lower case, no trailing dot) -> kind.
const ZONES = buildZones();

function buildZones() {
  const m = new Map();
  // IANA IPv4 Locally-Served DNS Zone registry.
  m.set("10.in-addr.arpa", EMPTY);
  for (let i = 16; i <= 31; i++) m.set(`${i}.172.in-addr.arpa`, EMPTY);
  m.set("168.192.in-addr.arpa", EMPTY);
  for (const z of [
    "0.in-addr.arpa",               // "this" network
    "127.in-addr.arpa",             // loopback
    "254.169.in-addr.arpa",         // link local
    "2.0.192.in-addr.arpa",         // TEST-NET-1
    "100.51.198.in-addr.arpa",      // TEST-NET-2
    "113.0.203.in-addr.arpa",       // TEST-NET-3
    "255.255.255.255.in-addr.arpa", // broadcast
  ]) m.set(z, EMPTY);
  for (let i = 64; i <= 127; i++) m.set(`${i}.100.in-addr.arpa`, EMPTY); // 100.64.0.0/10, RFC 7793

  // IANA IPv6 Locally-Served DNS Zone registry.
  const zeros = "0.".repeat(31);
  m.set(`0.${zeros}ip6.arpa`, EMPTY); // ::
  m.set(`1.${zeros}ip6.arpa`, EMPTY); // ::1
  m.set("d.f.ip6.arpa", EMPTY);       // fd00::/8, unique local
  for (const z of ["8", "9", "a", "b"]) m.set(`${z}.e.f.ip6.arpa`, EMPTY); // fe80::/10, link local
  m.set("8.b.d.0.1.0.0.2.ip6.arpa", EMPTY); // 2001:db8::/32

  // IANA Transport-Independent Locally-Served DNS Zone registry.
  m.set("home.arpa", EMPTY);     // RFC 8375
  m.set("resolver.arpa", NODATA); // RFC 9462
  m.set("service.arpa", EMPTY);  // RFC 9665

  // Special-use domain names.
  m.set("localhost", LOOPBACK); // RFC 6761
  m.set("invalid", NXDOMAIN);   // RFC 6761
  m.set("test", NXDOMAIN);      // RFC 6761
  m.set("local", NXDOMAIN);     // RFC 6762
  m.set("onion", NXDOMAIN);     // RFC 7686
  return m;
}

// A zone name as configured: lower case (ASCII only, as DNS folds case), no
// trailing dot, surrounding spaces trimmed.
function canonicalZone(name) {
  return asciiLower(String(name).trim()).replace(/\.$/, "");
}

/**
 * Whether name (in any case, with or without the trailing dot) is a built-in
 * zone.
 *
 * @param {string} name
 * @returns {boolean}
 */
export function isLocalZone(name) {
  return ZONES.has(canonicalZone(name));
}

/** Every built-in zone name, sorted. */
export function localZoneNames() {
  return [...ZONES.keys()].sort();
}

/**
 * The zones answered locally: every built-in zone but the excluded ones.
 * config.js builds it once per exclude list (cfg.LOCAL_ZONE_SET).
 *
 * @param {string[]} exclude
 * @returns {Map<string, string>}
 */
export function localZoneSet(exclude = []) {
  const skip = new Set(exclude.map(canonicalZone));
  return new Map([...ZONES].filter(([name]) => !skip.has(name)));
}

// The zone of set that name (key form, lower case) falls in, the closest
// enclosing one, or null.
function matchZone(set, name) {
  if (name === ".") return null;
  if (!TLDS.has(name.slice(name.lastIndexOf(".") + 1))) return null;
  for (let n = name; ;) {
    if (set.has(n)) return n;
    const dot = n.indexOf(".");
    if (dot < 0) return null;
    n = n.slice(dot + 1);
  }
}

/**
 * The locally served zone a query's name falls in, or null.
 *
 * @param {Uint8Array} query
 * @param {Map<string, string>} set - From localZoneSet
 * @returns {string|null}
 */
export function localZoneOf(query, set) {
  const q = questionInfo(query);
  return q ? matchZone(set, q.name) : null;
}

const enc = new TextEncoder();

function u16(v) { return [(v >> 8) & 0xff, v & 0xff]; }
function u32(v) { return [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]; }

// A record owned by the question name (a pointer to offset 12).
function questionRR(type, ttl, rdata) {
  return [0xc0, 0x0c, ...u16(type), ...u16(1), ...u32(ttl), ...u16(rdata.length), ...rdata];
}

// A record owned by zone, uncompressed.
function zoneRR(zone, type, rdata) {
  return [...encodeName(zone), ...u16(type), ...u16(1), ...u32(LOCAL_TTL), ...u16(rdata.length), ...rdata];
}

// The SOA of a locally served zone, with RFC 6303 Section 3's values: MNAME
// the zone name, RNAME nobody.invalid., serial 1, and the example timers,
// whose MINIMUM gives a three hour negative cache TTL.
function soaRR(zone) {
  const rdata = [...encodeName(zone), ...encodeName("nobody.invalid"), ...u32(1), ...u32(3600), ...u32(1200), ...u32(604800), ...u32(LOCAL_TTL)];
  return zoneRR(zone, 6, rdata);
}

// A reply to query (header and question copied, ID kept) with the given
// flags, rcode and sections. QR=1, RA=1, opcode, RD and CD mirrored; AD=0.
function reply(query, end, { aa, rcode, answer = [], authority = [] }) {
  const header = [
    query[0], query[1],
    0x80 | (aa ? 0x04 : 0) | (query[2] & 0x79),
    0x80 | (query[3] & 0x10) | (rcode & 0x0f),
    0, 1,
    ...u16(answer.length), ...u16(authority.length), 0, 0,
  ];
  return new Uint8Array([...header, ...query.subarray(12, end), ...answer.flat(), ...authority.flat()]);
}

/**
 * The local answer to query, or null when it is to be resolved normally: its
 * name is in no zone of set, its class is not IN, it has not exactly one plain
 * question, or it asks for the DS record at the apex of an empty zone, which
 * lives in the parent zone and must be answered from there (RFC 8375 Section
 * 4, RFC 9665 Section 8.4).
 *
 * The answer is authoritative (AA=1, RFC 6303 Section 3), offers recursion
 * (RA=1) and is never marked authenticated (AD=0): it is local data, not
 * validated DNSSEC data. Negative answers carry the zone's SOA in the
 * authority section, so clients cache them for LOCAL_TTL seconds (RFC 2308).
 * The question keeps the client's spelling (RFC 4343); records at the query
 * name point to it. No OPT record is added: the caller fits the reply to the
 * client.
 *
 * @param {Uint8Array} query - Client query (ID already zeroed)
 * @param {Map<string, string>} set - From localZoneSet
 * @returns {Uint8Array|null}
 */
export function localAnswer(query, set) {
  const q = questionInfo(query);
  if (!q || q.qclass !== 1) return null;
  const zone = matchZone(set, q.name);
  if (!zone) return null;
  const kind = set.get(zone);
  const apex = q.name === zone;
  if (apex && q.qtype === 43 && (kind === EMPTY || kind === NODATA)) return null;

  const negative = (rcode) => reply(query, q.end, { aa: true, rcode, authority: [soaRR(zone)] });
  if (kind === NXDOMAIN) return negative(3);
  if (kind === LOOPBACK) {
    const v4 = questionRR(1, LOCAL_TTL, [127, 0, 0, 1]);
    const v6 = questionRR(28, LOCAL_TTL, [...new Array(15).fill(0), 1]);
    // RFC 8482 allows any subset for ANY; both addresses are given.
    if (q.qtype === 1) return reply(query, q.end, { aa: true, rcode: 0, answer: [v4] });
    if (q.qtype === 28) return reply(query, q.end, { aa: true, rcode: 0, answer: [v6] });
    if (q.qtype === 255) return reply(query, q.end, { aa: true, rcode: 0, answer: [v4, v6] });
  }
  if (kind === EMPTY && !apex) return negative(3);
  // The apex of an empty, nodata or loopback zone, any name in a nodata zone,
  // or a localhost name asked for a type other than an address.
  if (apex) {
    // RFC 8482 lets ANY be answered with one RRset.
    if (q.qtype === 6 || q.qtype === 255) return reply(query, q.end, { aa: true, rcode: 0, answer: [soaRR(zone)] });
    if (q.qtype === 2) return reply(query, q.end, { aa: true, rcode: 0, answer: [zoneRR(zone, 2, encodeName(zone))] });
  }
  return negative(0);
}

// CPU field of the synthesized HINFO record (RFC 8482 Section 4.2); its OS
// field is empty, to keep the reply small.
const RFC8482_CPU = "RFC8482";

/**
 * The RFC 8482 answer to an ANY query of class IN: one synthesized HINFO
 * record at the query name (Section 4.2) with the given TTL. Null for any
 * other query. ANY queries are rarely used for real lookups, but their large
 * answers make them a favourite of amplification attacks.
 *
 * @param {Uint8Array} query - Client query (ID already zeroed)
 * @param {number} ttl
 * @returns {Uint8Array|null}
 */
export function minimalAnyAnswer(query, ttl) {
  const q = questionInfo(query);
  if (!q || q.qtype !== 255 || q.qclass !== 1) return null;
  const cpu = enc.encode(RFC8482_CPU);
  const hinfo = questionRR(13, clampTtl(ttl), [cpu.length, ...cpu, 0]);
  return reply(query, q.end, { aa: false, rcode: 0, answer: [hinfo] });
}
