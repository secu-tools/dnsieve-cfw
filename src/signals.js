// SPDX-License-Identifier: MIT
// dnsieve-cfw - Per-upstream block signals and upstream reply inspection
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Each upstream has a list of block signals; a reply that matches any one of
// them is a block.
// Every entry is one signal: a single condition, or several joined with "+"
// that must all match.

import { asciiLower, parseOpt, readDnsName, skipName, toASCII } from "./dns.js";
import { formatIP, formatPrefix, parseIP, parsePrefix, prefixContains, unmapIP } from "./ip.js";

export const SIGNAL_DEFAULT = "default";
export const SIGNAL_NONE = "none";

const SIGNAL_NULL_IP = "null_ip";            // A 0.0.0.0 or AAAA :: in the answer
const SIGNAL_NXDOMAIN = "nxdomain";          // any NXDOMAIN
const SIGNAL_NXDOMAIN_NO_SOA = "nxdomain_no_soa"; // NXDOMAIN, empty authority (Quad9)
const SIGNAL_NODATA = "nodata";              // NOERROR, empty answer
const SIGNAL_REFUSED = "refused";
const SIGNAL_SERVFAIL = "servfail";
const PREFIX_IP = "ip:";       // ip:<addr|cidr>, an A or AAAA answer inside it
const PREFIX_RCODE = "rcode:"; // rcode:<name|number>
const PREFIX_EDE = "ede:";     // ede:<info code>, an Extended DNS Error (RFC 8914)
const PREFIX_CNAME = "cname:"; // cname:<domain>, a CNAME to it or a subdomain
const SIGNAL_JOIN = "+";

/**
 * The signals an upstream uses when its block_signals list is absent or
 * empty, or names "default".
 */
export const DEFAULT_BLOCK_SIGNAL_NAMES = Object.freeze([
  "ede:15", // Blocked
  "ede:16", // Censored
  "ede:17", // Filtered
  SIGNAL_NULL_IP,
  SIGNAL_NXDOMAIN_NO_SOA,
  SIGNAL_REFUSED,
]);

// Rcode names, as the Go DNS library spells them (RFC 6895 registry).
const RCODE_NAMES = new Map([
  [0, "NOERROR"], [1, "FORMERR"], [2, "SERVFAIL"], [3, "NXDOMAIN"],
  [4, "NOTIMPL"], [5, "REFUSED"], [6, "YXDOMAIN"], [7, "YXRRSET"],
  [8, "NXRRSET"], [9, "NOTAUTH"], [10, "NOTZONE"], [11, "DSOTYPENI"],
  [16, "BADVERS"], [17, "BADKEY"], [18, "BADTIME"], [19, "BADMODE"],
  [20, "BADNAME"], [21, "BADALG"], [22, "BADTRUNC"], [23, "BADCOOKIE"],
]);
const RCODE_BY_NAME = new Map([...RCODE_NAMES].map(([code, name]) => [name, code]));

// The largest rcode an EDNS(0) reply can carry: 4 header bits plus 8
// extended bits (RFC 6891 Section 6.1.3).
const MAX_RCODE = (1 << 12) - 1;

const DIGITS_RE = /^[0-9]+$/;
const LABEL_RE = /^[a-z0-9_-]{1,63}$/;

// The rcode a reply must have for condition c to match, or null.
function impliedRcode(c) {
  switch (c.kind) {
    case "rcode": return c.rcode;
    case "nxdomain_no_soa": return 3;
    case "nodata": return 0;
    default: return null;
  }
}

function parseIPCondition(v) {
  v = v.trim();
  if (v === "") throw new Error("ip: needs an address or CIDR prefix");
  const prefix = parsePrefix(v, true);
  if (!prefix) {
    throw new Error(v.includes("/") ? `invalid ip prefix ${JSON.stringify(v)}` : `invalid ip address ${JSON.stringify(v)}`);
  }
  const full = prefix.bits === prefix.addr.length * 8;
  return { kind: "ip", prefix, text: PREFIX_IP + (full ? formatIP(prefix.addr) : formatPrefix(prefix)) };
}

function parseRcodeCondition(v) {
  v = v.trim();
  if (v === "") throw new Error("rcode: needs a name or number");
  let rcode;
  if (DIGITS_RE.test(v)) {
    rcode = Number(v);
    if (rcode > MAX_RCODE) throw new Error(`rcode ${v} out of range 0-${MAX_RCODE}`);
  } else {
    let name = v.toUpperCase();
    if (name === "NOTIMP") name = "NOTIMPL"; // RFC 1035 spelling
    rcode = RCODE_BY_NAME.get(name);
    if (rcode === undefined) throw new Error(`unknown rcode ${JSON.stringify(v)}`);
  }
  const name = RCODE_NAMES.get(rcode);
  return { kind: "rcode", rcode, text: PREFIX_RCODE + (name ? name.toLowerCase() : String(rcode)) };
}

function parseEdeCondition(v) {
  v = v.trim();
  if (!DIGITS_RE.test(v) || Number(v) > 0xffff) {
    throw new Error(`ede: needs an info code 0-65535, got ${JSON.stringify(v)}`);
  }
  const ede = Number(v);
  return { kind: "ede", ede, text: PREFIX_EDE + ede };
}

// The lookup form of a cname: domain, or null when it is not a usable DNS
// name: an empty label, a label over 63 octets or a name over 253 (RFC 1035
// Section 2.3.4), or one that changes under a second IDNA conversion.
function cnameDomain(v) {
  const ascii = toASCII(v);
  if (ascii.length > 253 || !ascii.split(".").every(l => LABEL_RE.test(l))) return null;
  return toASCII(ascii) === ascii ? ascii : null;
}

function parseCnameCondition(v) {
  v = trimRoot(v.trim());
  if (v === "") throw new Error("cname: needs a domain name");
  const name = cnameDomain(v);
  if (!name) throw new Error(`invalid cname domain ${JSON.stringify(v)}`);
  return { kind: "cname", name, text: PREFIX_CNAME + name };
}

// One condition, already lower-cased and trimmed.
function parseCondition(part) {
  switch (part) {
    case "":
      throw new Error(`empty condition (check for a stray "${SIGNAL_JOIN}")`);
    case SIGNAL_DEFAULT:
    case SIGNAL_NONE:
      throw new Error(`"${part}" cannot be joined with "${SIGNAL_JOIN}"; list it as its own entry`);
    case SIGNAL_NULL_IP:
      return { kind: "null_ip", text: part };
    case SIGNAL_NXDOMAIN:
      return { kind: "rcode", rcode: 3, text: part };
    case SIGNAL_NXDOMAIN_NO_SOA:
      return { kind: "nxdomain_no_soa", text: part };
    case SIGNAL_NODATA:
      return { kind: "nodata", text: part };
    case SIGNAL_REFUSED:
      return { kind: "rcode", rcode: 5, text: part };
    case SIGNAL_SERVFAIL:
      return { kind: "rcode", rcode: 2, text: part };
  }
  if (part.startsWith(PREFIX_IP)) return parseIPCondition(part.slice(PREFIX_IP.length));
  if (part.startsWith(PREFIX_RCODE)) return parseRcodeCondition(part.slice(PREFIX_RCODE.length));
  if (part.startsWith(PREFIX_EDE)) return parseEdeCondition(part.slice(PREFIX_EDE.length));
  if (part.startsWith(PREFIX_CNAME)) return parseCnameCondition(part.slice(PREFIX_CNAME.length));
  throw new Error(`unknown signal ${JSON.stringify(part)} (want ${SIGNAL_NULL_IP}, ${SIGNAL_NXDOMAIN}, ` +
    `${SIGNAL_NXDOMAIN_NO_SOA}, ${SIGNAL_NODATA}, ${SIGNAL_REFUSED}, ${SIGNAL_SERVFAIL}, ` +
    `${PREFIX_IP}<addr or prefix>, ${PREFIX_RCODE}<name or number>, ${PREFIX_EDE}<code>, ` +
    `${PREFIX_CNAME}<domain>, ${SIGNAL_DEFAULT} or ${SIGNAL_NONE})`);
}

// One entry: conditions joined with "+". A signal whose conditions require
// two different rcodes can never match and is rejected.
function parseSignal(entry) {
  if (entry === "") throw new Error("empty signal");
  const conds = entry.split(SIGNAL_JOIN).map(p => parseCondition(p.trim()));
  let first = null;
  for (const c of conds) {
    const rc = impliedRcode(c);
    if (rc === null) continue;
    if (first === null) { first = c; continue; }
    if (impliedRcode(first) !== rc) {
      throw new Error(`"${first.text}" and "${c.text}" require different rcodes, so the signal can never match`);
    }
  }
  return { text: conds.map(c => c.text).join(SIGNAL_JOIN), conds };
}

const DEFAULT_SET = Object.freeze({ signals: DEFAULT_BLOCK_SIGNAL_NAMES.map(parseSignal) });

/** The default signal set (DEFAULT_BLOCK_SIGNAL_NAMES). */
export function defaultBlockSignals() {
  return DEFAULT_SET;
}

/** A set that never reports a block. */
export function noBlockSignals() {
  return { signals: [] };
}

/**
 * Compile one upstream's block_signals list. An absent or empty list gives
 * the default set. Entries are case-insensitive and surrounding spaces are
 * ignored; a repeated signal is kept once.
 *
 * @param {Array<string>|undefined|null} entries
 * @returns {{ signals: Array }}
 * @throws {Error} naming every invalid entry, one per line
 */
export function parseBlockSignals(entries) {
  if (entries === undefined || entries === null) return DEFAULT_SET;
  if (!Array.isArray(entries)) throw new Error("block_signals must be an array of strings");
  if (entries.length === 0) return DEFAULT_SET;

  const out = { signals: [] };
  const seen = new Set();
  const errors = [];
  let sawNone = false;
  const add = (sig) => {
    if (!seen.has(sig.text)) { seen.add(sig.text); out.signals.push(sig); }
  };

  entries.forEach((raw, i) => {
    if (typeof raw !== "string") {
      errors.push(`block_signals[${i}] ${JSON.stringify(raw)}: must be a string`);
      return;
    }
    const entry = raw.trim().toLowerCase();
    if (entry === SIGNAL_NONE) { sawNone = true; return; }
    if (entry === SIGNAL_DEFAULT) { DEFAULT_SET.signals.forEach(add); return; }
    try {
      add(parseSignal(entry));
    } catch (e) {
      errors.push(`block_signals[${i}] ${JSON.stringify(raw)}: ${e.message}`);
    }
  });

  if (sawNone && entries.length > 1) errors.push(`block_signals: "${SIGNAL_NONE}" must be the only entry`);
  if (errors.length) {
    const err = new Error(errors.join("\n"));
    err.errors = errors;
    throw err;
  }
  return out;
}

/**
 * Canonical spelling of each signal in the set, in order, or ["none"] for a
 * set that never blocks.
 *
 * @param {{ signals: Array }|null} set - null means the default set
 * @returns {string[]}
 */
export function signalNames(set) {
  const list = (set || DEFAULT_SET).signals;
  return list.length ? list.map(s => s.text) : [SIGNAL_NONE];
}

// Why a single-condition signal is likely to block names the upstream did not
// mean to block, or "". A signal with more conditions is narrowed by them.
function signalWarning(sig) {
  if (sig.conds.length !== 1) return "";
  const c = sig.conds[0];
  switch (c.kind) {
    case "nodata":
      return "matches every empty answer, such as AAAA for an IPv4-only name, so names that merely lack a record type are blocked";
    case "ip":
      return c.prefix.bits === 0 ? "matches every address of its family, so every A or AAAA answer is blocked" : "";
    case "rcode":
      if (c.rcode === 0) return "matches every successful answer, so every name is blocked";
      if (c.rcode === 3) return "matches every NXDOMAIN, including names that do not exist";
      if (c.rcode === 2) return "matches every SERVFAIL, so an upstream failure blocks the name";
      return "";
    default:
      return "";
  }
}

/**
 * Signals in the set that are likely to block names the upstream did not mean
 * to block. Not errors: the operator may know the upstream answers that way
 * only for blocks.
 *
 * @param {{ signals: Array }|null} set
 * @returns {string[]}
 */
export function blockSignalWarnings(set) {
  const out = [];
  for (const sig of (set || DEFAULT_SET).signals) {
    const w = signalWarning(sig);
    if (w) out.push(`block signal "${sig.text}" ${w}`);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Matching. Signals are tested against a "view" of the wire reply:
//   { rcode, ancount, nscount, addrs: Uint8Array[], cnames: string[], edes: number[] }
// addrs holds the A and AAAA answer addresses, cnames the CNAME answer targets
// (lower-case ASCII, no trailing dot) and edes the EDE info codes.
// ---------------------------------------------------------------------------

function isNullIP(a) {
  return a.every(b => b === 0);
}

function conditionMatches(c, v) {
  switch (c.kind) {
    case "rcode": return v.rcode === c.rcode;
    case "nxdomain_no_soa": return v.rcode === 3 && v.nscount === 0;
    case "nodata": return v.rcode === 0 && v.ancount === 0;
    case "null_ip": return v.addrs.some(isNullIP);
    case "ip": return v.addrs.some(a => {
      const u = unmapIP(a);
      return prefixContains(c.prefix, a) || (u !== a && prefixContains(c.prefix, u));
    });
    case "ede": return v.edes.includes(c.ede);
    case "cname": return v.cnames.some(t => t === c.name || t.endsWith("." + c.name));
    default: return false;
  }
}

// The first signal of the set the view matches, or "".
function matchSignal(set, view) {
  for (const sig of (set || DEFAULT_SET).signals) {
    if (sig.conds.every(c => conditionMatches(c, view))) return sig.text;
  }
  return "";
}

const SERVFAIL = Object.freeze({ blocked: false, servfail: true, signal: "", nxdomain: false });

// Classifies a reply view (see inspectWireResponse for the order).
function classify(view, signals) {
  const signal = matchSignal(signals, view);
  if (!signal && view.rcode !== 0 && view.rcode !== 3) return SERVFAIL;
  return { blocked: signal !== "", servfail: false, signal, nxdomain: view.rcode === 3 };
}

function trimRoot(name) {
  return name.endsWith(".") ? name.slice(0, -1) : name;
}

// View of a wire reply, or null when its records run past the end of the
// message: such a reply cannot be read, so it is a failure, not an answer.
function wireView(buf) {
  const qdcount = (buf[4] << 8) | buf[5];
  const ancount = (buf[6] << 8) | buf[7];
  const nscount = (buf[8] << 8) | buf[9];
  const arcount = (buf[10] << 8) | buf[11];
  let off = 12;
  for (let q = 0; q < qdcount; q++) {
    off = skipName(buf, off) + 4;
    if (off > buf.length) return null;
  }
  const addrs = [];
  const cnames = [];
  for (let i = 0; i < ancount + nscount + arcount; i++) {
    off = skipName(buf, off);
    if (off + 10 > buf.length) return null;
    const type = (buf[off] << 8) | buf[off + 1];
    const rdlength = (buf[off + 8] << 8) | buf[off + 9];
    const rdata = off + 10;
    off = rdata + rdlength;
    if (off > buf.length) return null;
    if (i >= ancount) continue;
    if ((type === 1 && rdlength === 4) || (type === 28 && rdlength === 16)) {
      addrs.push(buf.subarray(rdata, off));
    } else if (type === 5) {
      try {
        cnames.push(trimRoot(asciiLower(readDnsName(buf, rdata).name)));
      } catch {
        return null;
      }
    }
  }
  const opt = parseOpt(buf);
  const edes = [];
  if (opt) {
    for (const o of opt.options) {
      if (o.code === 15 && o.data.length >= 2) edes.push((o.data[0] << 8) | o.data[1]);
    }
  }
  // The full rcode: 4 header bits plus the OPT's 8 extended bits (RFC 6891
  // Section 6.1.3; BADVERS and BADCOOKIE live there).
  const rcode = ((opt ? opt.extRcode : 0) << 4) | (buf[3] & 0x0f);
  return { rcode, ancount, nscount, addrs, cnames, edes };
}

/**
 * Classify a wire upstream reply as a block, an answer or a failure, using
 * the block signals of the upstream it came from. Checked in this order:
 *   1. Failure, whatever signals are configured: shorter than a header, not
 *      QR=1 / opcode QUERY / TC=0, or records that run past the end.
 *   2. Block: the first configured signal that matches, whatever the rcode.
 *   3. Answer: NOERROR or NXDOMAIN that matched no signal.
 *   4. Failure: every other rcode that matched no signal -- SERVFAIL, REFUSED,
 *      FORMERR, NOTIMP and the extended rcodes (BADVERS, BADCOOKIE, ...).
 *      None says anything about the name, so it is never served or cached.
 *
 * @param {Uint8Array} buf
 * @param {{ signals: Array }|null} [signals] - null uses the default set
 * @returns {{ blocked: boolean, servfail: boolean, signal: string, nxdomain: boolean }}
 */
export function inspectWireResponse(buf, signals = null) {
  if (!buf || buf.length < 12) return SERVFAIL;
  // QR=1, opcode 0 and TC=0 (mask covers QR, OPCODE and TC).
  if ((((buf[2] << 8) | buf[3]) & 0xfa00) !== 0x8000) return SERVFAIL;
  const view = wireView(buf);
  return view ? classify(view, signals) : SERVFAIL;
}
