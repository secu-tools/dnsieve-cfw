// SPDX-License-Identifier: MIT
// dnsieve-cfw - DNS wire format parsing and JSON conversion
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Implements:
//   - RFC 1035  (DNS wire format, label encoding, compression)
//   - RFC 3596  (AAAA records), RFC 5952 (their text form)
//   - RFC 3597  (unknown types: TYPEnnn and the \# form)
//   - RFC 4343  (escapes in names)
//   - RFC 2782  (SRV records)
//   - RFC 4034  (DS, RRSIG, NSEC, DNSKEY; DNSSEC DO bit handling)
//   - RFC 4035  (DNSSEC protocol: outgoing DO=1 forcing, non-DO response stripping)
//   - RFC 5155  (NSEC3)
//   - RFC 5001  (NSID EDNS option)
//   - RFC 6891  (EDNS0 OPT record)
//   - RFC 7871  (ECS EDNS option)
//   - RFC 7873  (DNS Cookies EDNS option)
//   - RFC 8659  (CAA records)
//   - RFC 6672  (DNAME records)
//   - RFC 8914  (EDE EDNS option, pass-through and generation)
//   - RFC 9460  (SVCB / HTTPS records)

import { formatIP, formatPrefix, isForwardableEcsPrefix, makePrefix, parsePrefix, unmapIP } from "./ip.js";

// Pre-computed hex lookup table - avoids per-byte toString calls in hot paths
export const HEX_TABLE = new Array(256);
for (let i = 0; i < 256; i++) HEX_TABLE[i] = i.toString(16).padStart(2, "0");

const TEXT_ENCODER = new TextEncoder();

// Record type mnemonics (IANA "Resource Record (RR) TYPEs").
export const DNS_TYPE_TO_NUMBER = {
  A: 1, NS: 2, MD: 3, MF: 4, CNAME: 5, SOA: 6, MB: 7, MG: 8, MR: 9, NULL: 10,
  PTR: 12, HINFO: 13, MINFO: 14, MX: 15, TXT: 16, RP: 17, AFSDB: 18, X25: 19,
  ISDN: 20, RT: 21, "NSAP-PTR": 23, SIG: 24, KEY: 25, PX: 26, GPOS: 27,
  AAAA: 28, LOC: 29, NXT: 30, EID: 31, NIMLOC: 32, SRV: 33, NAPTR: 35, KX: 36,
  CERT: 37, DNAME: 39, OPT: 41, DS: 43, SSHFP: 44, RRSIG: 46, NSEC: 47,
  DNSKEY: 48, DHCID: 49, NSEC3: 50, NSEC3PARAM: 51, TLSA: 52, SMIMEA: 53,
  HIP: 55, NINFO: 56, RKEY: 57, TALINK: 58, CDS: 59, CDNSKEY: 60,
  OPENPGPKEY: 61, CSYNC: 62, ZONEMD: 63, SVCB: 64, HTTPS: 65, DSYNC: 66,
  SPF: 99, UINFO: 100, UID: 101, GID: 102, NID: 104, L32: 105, L64: 106,
  LP: 107, EUI48: 108, EUI64: 109, NXNAME: 128, TKEY: 249, TSIG: 250,
  IXFR: 251, AXFR: 252, ANY: 255, URI: 256, CAA: 257, AVC: 258, RESINFO: 261,
  WALLET: 262, CLA: 263, IPN: 264, TA: 32768, DLV: 32769, DELEG: 65432,
  DELEGPARAM: 65433,
};

export const DNS_NUMBER_TO_TYPE = Object.fromEntries(
  Object.entries(DNS_TYPE_TO_NUMBER).map(([k, v]) => [v, k])
);

// A type given as a number or in the form "TYPEnnn" (RFC 3597 Section 5).
const TYPE_NUMBER_RE = /^(?:TYPE)?([0-9]+)$/;

// Returns the canonical upper-case DNS type string for a mnemonic, a number or
// the "TYPEnnn" form (RFC 3597 Section 5): the mnemonic when there is one, else
// the number. Anything else is returned in upper case.
export function normalizeType(type) {
  if (!type) return "A";
  const upper = type.toUpperCase();
  if (DNS_TYPE_TO_NUMBER[upper] !== undefined) return upper;
  const m = TYPE_NUMBER_RE.exec(upper);
  if (!m) return upper;
  const num = Number(m[1]);
  return DNS_NUMBER_TO_TYPE[num] || String(num);
}

// Fast ASCII test - avoids URL constructor for pure-ASCII domains (common case)
export const ASCII_RE = /^[\x00-\x7F]*$/;

// Converts a domain name to ACE / Punycode in lower case.
// Implements WHATWG URL Standard SS.3.3 IDN toASCII processing.
export function toASCII(name) {
  if (ASCII_RE.test(name)) return name.toLowerCase();
  try {
    return new URL(`https://${name}`).hostname;
  } catch {
    return name.toLowerCase();
  }
}

export function stripBase64Padding(b64) {
  let end = b64.length;
  while (end > 0 && b64.charCodeAt(end - 1) === 61) end--;
  return end === b64.length ? b64 : b64.substring(0, end);
}

// ---------------------------------------------------------------------------
// Base32 Extended Hex (RFC 4648 Section 7) - used for NSEC3 hash display
// ---------------------------------------------------------------------------

const BASE32HEX = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

function encodeBase32Hex(bytes) {
  if (!bytes.length) return "";
  let result = "";
  let bits = 0, accum = 0;
  for (let i = 0; i < bytes.length; i++) {
    accum = (accum << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) { bits -= 5; result += BASE32HEX[(accum >>> bits) & 0x1f]; }
  }
  if (bits > 0) result += BASE32HEX[(accum << (5 - bits)) & 0x1f];
  return result;
}

// Standard base64 of a byte range. The char-by-char loop is deliberate: it is
// several times faster than String.fromCharCode(...bytes) and does not risk a
// call-stack overflow on large records.
function bytesToBase64(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return btoa(out);
}

// Unpadded base64url (RFC 4648 Section 5) of a byte range; the inverse of
// base64urlToBytes.
export function bytesToBase64url(bytes) {
  return stripBase64Padding(bytesToBase64(bytes)).replace(/\+/g, "-").replace(/\//g, "_");
}

// Lower-case hex of a byte range.
export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += HEX_TABLE[bytes[i]];
  return out;
}

// The base64url alphabet (RFC 4648 Section 5), optionally followed by padding.
const BASE64URL = /^[A-Za-z0-9_-]*(={1,2})?$/;

/**
 * Decode a base64url string into bytes (RFC 4648 Section 5), as used by the
 * ?dns= parameter of RFC 8484 GET requests.
 *
 * Throws RangeError when the decoded length would exceed maxBytes (checked
 * before allocating) and TypeError for anything that is not base64url, so
 * callers can answer 413 vs 400. Unpadded per RFC 8484 Section 6; complete
 * "="/"==" padding is tolerated. "+", "/", whitespace and partial or excess
 * padding are rejected (atob would accept them).
 *
 * @param {string} b64
 * @param {number} [maxBytes=Infinity]
 * @returns {Uint8Array}
 */
export function base64urlToBytes(b64, maxBytes = Infinity) {
  const m = BASE64URL.exec(b64);
  if (!m || (m[1] && b64.length % 4 !== 0)) throw new TypeError("not base64url");
  const body = m[1] ? b64.slice(0, -m[1].length) : b64;
  // One character left over carries 6 bits, less than a byte: never valid.
  if (body.length % 4 === 1) throw new TypeError("not base64url");
  const clean = body.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(clean + "=".repeat((4 - clean.length % 4) % 4));
  if (bin.length > maxBytes) throw new RangeError("base64url payload too large");
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Read a query's opcode, RD and CD header flags.
 * Returns null when the buffer is too short to contain them.
 *
 * @param {Uint8Array} buf
 * @returns {{opcode: number, rd: boolean, cd: boolean}|null}
 */
export function extractHeaderFlags(buf) {
  if (!buf || buf.length < 4) return null;
  return {
    opcode: (buf[2] >> 3) & 0x0f,
    rd: !!(buf[2] & 0x01),
    cd: !!(buf[3] & 0x10),
  };
}

// Advances past a DNS name at offset off and returns the new offset.
export function skipName(buf, off) {
  while (off < buf.length) {
    const len = buf[off];
    if (len === 0) return off + 1;
    if ((len & 0xc0) === 0xc0) return off + 2;
    off += 1 + len;
  }
  return off;
}

/**
 * Extract the qname and qtype from the first question section of a DNS wire
 * message. Returns null if the buffer is too short or malformed.
 *
 * Used to build DO-independent cache keys from wire-format requests.
 *
 * @param {Uint8Array} buf
 * @returns {{ name: string, qtype: number }|null}
 */
export function extractQueryNameType(buf) {
  if (!buf || buf.length < 12) return null;
  try {
    const qdcount = (buf[4] << 8) | buf[5];
    if (qdcount === 0) return null;
    const { name, offset } = readDnsName(buf, 12);
    if (offset + 2 > buf.length) return null;
    const qtype = (buf[offset] << 8) | buf[offset + 1];
    return { name, qtype };
  } catch { return null; }
}

/**
 * Lower-cases ASCII letters only. String.prototype.toLowerCase is
 * Unicode-aware and maps U+212A KELVIN SIGN to ASCII "k", which would let a
 * crafted name pass for another; DNS folds ASCII case and nothing else
 * (RFC 4343 Section 3).
 *
 * @param {string} s
 * @returns {string}
 */
export function asciiLower(s) {
  return s.replace(/[A-Z]+/g, m => m.toLowerCase());
}

// ASCII-only case folding, the only folding DNS performs (RFC 4343 Section 3):
// A-Z become a-z and every other octet is unchanged.
function foldAscii(b) {
  return b >= 0x41 && b <= 0x5a ? b | 0x20 : b;
}

// Text of one label (RFC 4343 Section 2.1): printable ASCII is kept, "." and "\"
// are escaped, and every other octet is written as \DDD. Two labels share a form
// only when their octets are the same.
function labelText(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0x2e || b === 0x5c) s += "\\" + String.fromCharCode(b);
    else if (b > 0x20 && b < 0x7f) s += String.fromCharCode(b);
    else s += "\\" + String(b).padStart(3, "0");
  }
  return s;
}

// Canonical text of one label for a cache key: ASCII letters are lower-cased,
// the only case folding DNS performs (RFC 4343 Section 3). Two labels share a
// form only when a resolver treats them as the same label.
export function keyLabel(bytes) {
  return asciiLower(labelText(bytes));
}

/**
 * The labels of a name in text form, with the escapes "\X" and "\DDD" read (RFC
 * 1035 Section 5.1). Other characters stand for their UTF-8 octets. A trailing
 * dot is optional.
 *
 * Null when the name has no valid wire form: a bad escape, an empty label, a
 * label over 63 octets or a name over 255 octets (RFC 1035 Section 2.3.4).
 *
 * @param {string} name - "." for the root
 * @returns {Uint8Array[]|null}
 */
function textLabels(name) {
  if (name === ".") return [];
  const text = TEXT_ENCODER.encode(name);
  const digit = (i) => text[i] >= 0x30 && text[i] <= 0x39;
  const labels = [];
  let label = [];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === 0x2e) {
      labels.push(label);
      label = [];
    } else if (text[i] !== 0x5c) {
      label.push(text[i]);
    } else if (digit(i + 1)) {
      if (!digit(i + 2) || !digit(i + 3)) return null;
      const octet = (text[i + 1] - 0x30) * 100 + (text[i + 2] - 0x30) * 10 + text[i + 3] - 0x30;
      if (octet > 255) return null;
      label.push(octet);
      i += 3;
    } else {
      if (!(text[++i] < 0x80)) return null; // nothing, or not ASCII
      label.push(text[i]);
    }
  }
  if (label.length || !labels.length) labels.push(label);
  let length = 1; // root label
  for (const l of labels) {
    if (l.length === 0 || l.length > 63) return null;
    length += 1 + l.length;
  }
  return length > 255 ? null : labels.map(l => Uint8Array.from(l));
}

/**
 * A name in text form as replies write it: escapes in one form (labelText),
 * ASCII case kept, a trailing dot. Null when it has no valid wire form.
 *
 * @param {string} name
 * @returns {string|null}
 */
export function presentName(name) {
  const labels = textLabels(name);
  return labels && labels.map(labelText).join(".") + ".";
}

/**
 * Identity of a wire query for the shared cache key: the canonical question
 * name (no trailing dot) and qtype.
 *
 * Returns null unless the query is a plain one that name and type fully
 * describe: QDCOUNT=1, class IN, no compression in the name, no answer or
 * authority records, nothing in the additional section but OPT (which
 * processEdnsOutgoing replaces), and no header bits set beyond opcode, RD, CD
 * and AD (opcode and CD partition the key; RD is always 1 upstream, see
 * upstreamQueryHeader, and AD is moot as upstreams are always asked with
 * DO=1, RFC 6840 Section 5.8). Any other shape sends the
 * upstream something the key does not capture, so the caller must key it on
 * its exact bytes instead.
 *
 * The name keeps the raw label octets (see keyLabel): resolvers compare labels
 * octet by octet with ASCII-only case folding, so any wider folding -- Unicode
 * case mapping, IDNA, lossy UTF-8 decoding -- lets one name's answer be cached
 * under another's key.
 *
 * @param {Uint8Array} buf
 * @returns {{ name: string, qtype: number }|null}
 */
export function wireQueryKey(buf) {
  if (!buf || buf.length < 12) return null;
  // QR, AA, TC, Z and RCODE must be clear in a query.
  if ((buf[2] & 0x86) || (buf[3] & 0x4f)) return null;
  if (((buf[4] << 8) | buf[5]) !== 1 || buf[6] || buf[7] || buf[8] || buf[9]) return null;

  const q = questionInfo(buf);
  if (!q || q.qclass !== 1) return null; // QCLASS IN

  let off = q.end;
  const arcount = (buf[10] << 8) | buf[11];
  for (let i = 0; i < arcount; i++) {
    off = skipName(buf, off);
    if (off + 10 > buf.length || ((buf[off] << 8) | buf[off + 1]) !== 41) return null;
    off += 10 + ((buf[off + 8] << 8) | buf[off + 9]);
    if (off > buf.length) return null;
  }
  return { name: q.name, qtype: q.qtype };
}

/**
 * The single question of a query: its name in cache-key form (see keyLabel;
 * lower case, no trailing dot, "." for the root), QTYPE, QCLASS and the offset
 * just past it. Null unless there is exactly one question and it is plain
 * (questionEnd).
 *
 * @param {Uint8Array} buf
 * @returns {{ name: string, qtype: number, qclass: number, end: number }|null}
 */
export function questionInfo(buf) {
  if (!buf || buf.length < 12 || ((buf[4] << 8) | buf[5]) !== 1) return null;
  const end = questionEnd(buf);
  if (end < 0) return null;
  const labels = [];
  for (let p = 12; buf[p] !== 0; p += 1 + buf[p]) {
    labels.push(keyLabel(buf.subarray(p + 1, p + 1 + buf[p])));
  }
  return {
    name: labels.length ? labels.join(".") : ".",
    qtype: (buf[end - 4] << 8) | buf[end - 3],
    qclass: (buf[end - 2] << 8) | buf[end - 1],
    end,
  };
}

// End offset of the question at offset 12 when it lies wholly inside buf and
// its name is uncompressed, or -1 otherwise. A pointer or reserved label type
// in the first name can only be bogus. The one walker for "a plain question":
// the cache key (wireQueryKey), the local request checks (queryRejection) and
// the reply check (sameQuestion) must all agree on it.
function questionEnd(buf) {
  let off = 12;
  for (;;) {
    if (off >= buf.length) return -1;
    const len = buf[off];
    if (len === 0) break;
    if (len > 63) return -1; // compression pointer or reserved label type
    off += 1 + len;
  }
  off += 5; // root label + QTYPE + QCLASS
  return off <= buf.length ? off : -1;
}

/**
 * True when resp answers the question query asked: both carry exactly one
 * question, with the same name (ASCII case-insensitive, RFC 4343), QTYPE and
 * QCLASS. An upstream reply that fails this would otherwise be cached under
 * the query's key and served to everyone who asks the original question.
 *
 * @param {Uint8Array} query
 * @param {Uint8Array} resp
 * @returns {boolean}
 */
export function sameQuestion(query, resp) {
  if (!query || !resp || query.length < 12 || resp.length < 12) return false;
  if (((query[4] << 8) | query[5]) !== 1 || ((resp[4] << 8) | resp[5]) !== 1) return false;
  const end = questionEnd(query);
  if (end < 0 || questionEnd(resp) !== end) return false;
  // Equal end offsets alone do not align the labels, so the length octets are
  // compared too; folding leaves them (and every non-letter) unchanged.
  for (let i = 12; i < end; i++) {
    if (foldAscii(query[i]) !== foldAscii(resp[i])) return false;
  }
  return true;
}

/** The most records a query may carry after its question (queryScreen). */
export const MAX_QUERY_RECORDS = 8;

/**
 * The rcode to refuse a query with before anything else reads it, or null:
 * one whose header claims more than MAX_QUERY_RECORDS records in the answer,
 * authority and additional sections together. A real query carries at most
 * an OPT record (and an UPDATE a few records); one claiming more only makes
 * the worker read a long message. NOTIMP for an opcode other than QUERY
 * (RFC 8906 Section 3.1.4), else FORMERR. The reply carries no OPT record.
 *
 * @param {Uint8Array} buf - Client query (at least a 12-byte header)
 * @returns {number|null}
 */
export function queryScreen(buf) {
  const count = ((buf[6] << 8) | buf[7]) + ((buf[8] << 8) | buf[9]) + ((buf[10] << 8) | buf[11]);
  if (count <= MAX_QUERY_RECORDS) return null;
  return extractHeaderFlags(buf).opcode !== 0 ? 4 : 1;
}

/**
 * The rcode to answer a wire query with locally, without asking an upstream,
 * or null for a query that is forwarded. Checked in this order:
 *   - NOTIMP (4) for an opcode other than QUERY (RFC 8906 S3.1.4).
 *   - FORMERR (1) unless there is exactly one well-formed question (RFC 9619).
 *   - FORMERR (1) when the records after the question cannot be read
 *     (recordsReadable).
 *   - FORMERR (1) for more than one OPT record (RFC 6891 S6.1.1) or one not
 *     owned by the root (S6.1.2).
 *   - BADVERS (16) for an EDNS version above 0 (RFC 6891 S6.1.3); its options
 *     are not judged.
 *   - FORMERR (1) for a malformed ECS option (ecsOptionPrefix), in every
 *     PRIVACY_ECS_MODE.
 * The reply carries an OPT record when the query has one (restampReply).
 *
 * @param {Uint8Array} buf - Client query (at least a 12-byte header)
 * @returns {number|null}
 */
export function queryRejection(buf) {
  if (extractHeaderFlags(buf).opcode !== 0) return 4;
  if (((buf[4] << 8) | buf[5]) !== 1) return 1;
  const end = questionEnd(buf);
  if (end < 0 || !recordsReadable(buf, end)) return 1;
  if (optRecordCount(buf) > 1) return 1;
  const opt = parseOpt(buf);
  if (!opt) return null;
  if (!isRootName(buf, opt.rrStart)) return 1;
  if (opt.version !== 0) return 16;
  if (opt.options.some(o => o.code === 8 && !ecsOptionPrefix(o.data))) return 1;
  return null;
}

// End offset of the (possibly compressed) name at off, or -1 when it cannot be
// read: a label or pointer past the end, a reserved label type (0x40, 0x80;
// RFC 6891 Section 5 retired 0x40), a pointer that does not lead back to an
// earlier offset (RFC 1035 Section 4.1.4 points at a prior occurrence), or a
// name longer than 255 octets (RFC 1035 Section 3.1), which also ends a
// pointer loop.
function nameEnd(buf, off) {
  let end = -1;
  let length = 1; // the root label
  for (;;) {
    if (off >= buf.length) return -1;
    const len = buf[off];
    if (len === 0) return end < 0 ? off + 1 : end;
    if ((len & 0xc0) === 0xc0) {
      if (off + 1 >= buf.length) return -1;
      const target = ((len & 0x3f) << 8) | buf[off + 1];
      if (target >= off) return -1;
      if (end < 0) end = off + 2;
      off = target;
      continue;
    }
    if (len > 63) return -1;
    length += 1 + len;
    if (length > 255) return -1;
    off += 1 + len;
  }
}

// Whether the name at off, read by nameEnd before, is the root: a 0 octet,
// or pointers ending at one. nameEnd has already checked that every pointer
// leads back to an earlier offset, so the walk ends.
function isRootName(buf, off) {
  while ((buf[off] & 0xc0) === 0xc0) off = ((buf[off] & 0x3f) << 8) | buf[off + 1];
  return buf[off] === 0;
}

// RDLENGTHs other than 0 (an empty RDATA, as in UPDATE) that a type with a
// fixed-size RDATA cannot have.
const FIXED_RDLENGTH = new Map([[1, 4], [28, 16]]); // A, AAAA

/**
 * Whether every record a query declares after its question can be read, and
 * nothing follows the last one. RFC 1035 Section 4.1.1 answers a query that
 * cannot be interpreted with FORMERR. Checked: each owner name (nameEnd), the
 * 10-octet record header and RDATA lying inside the message, an A or AAAA
 * RDATA of the address's size, and each EDNS option framed inside its OPT
 * record (RFC 6891 Section 6.1.2). The RDATA of other types is not inspected.
 *
 * @param {Uint8Array} buf - Client query
 * @param {number} off - Offset just past the question
 * @returns {boolean}
 */
export function recordsReadable(buf, off) {
  const count = ((buf[6] << 8) | buf[7]) + ((buf[8] << 8) | buf[9]) + ((buf[10] << 8) | buf[11]);
  for (let i = 0; i < count; i++) {
    off = nameEnd(buf, off);
    if (off < 0 || off + 10 > buf.length) return false;
    const type = (buf[off] << 8) | buf[off + 1];
    const rdlength = (buf[off + 8] << 8) | buf[off + 9];
    const end = off + 10 + rdlength;
    if (end > buf.length) return false;
    const fixed = FIXED_RDLENGTH.get(type);
    if (fixed !== undefined && rdlength !== 0 && rdlength !== fixed) return false;
    if (type === 41) {
      let o = off + 10;
      while (o < end) {
        if (o + 4 > end) return false;
        o += 4 + ((buf[o + 2] << 8) | buf[o + 3]);
      }
      if (o !== end) return false;
    }
    off = end;
  }
  return off === buf.length;
}

// The number of OPT records (TYPE 41) in any section of a wire message,
// counted until a record cannot be walked; the question and section checks
// deal with a message that is cut short.
function optRecordCount(buf) {
  const total = ((buf[6] << 8) | buf[7]) + ((buf[8] << 8) | buf[9]) + ((buf[10] << 8) | buf[11]);
  if (total === 0) return 0;
  let count = 0;
  try {
    let off = 12;
    for (let q = 0; q < ((buf[4] << 8) | buf[5]); q++) off = skipName(buf, off) + 4;
    for (let i = 0; i < total; i++) {
      off = skipName(buf, off);
      if (off + 10 > buf.length) break;
      if (((buf[off] << 8) | buf[off + 1]) === 41) count++;
      off += 10 + ((buf[off + 8] << 8) | buf[off + 9]);
    }
  } catch { /* count what was walked */ }
  return count;
}

// ---------------------------------------------------------------------------
// EDNS OPT record processing (RFC 6891 / RFC 7871 / RFC 7873 / RFC 5001)
// ---------------------------------------------------------------------------

/**
 * Parse the first OPT record (type 41) from the additional section of a DNS
 * wire message. Returns null if no OPT record is present or parsing fails.
 *
 * Returned object fields:
 *   rrStart  {number}  byte offset of the start of the OPT RR (root name label)
 *   rrEnd    {number}  byte offset immediately after the OPT RR
 *   off      {number}  byte offset of the TYPE field within the OPT RR
 *   doBit    {boolean} whether the DNSSEC OK bit is set
 *   extRcode {number}  upper 8 bits of the extended RCODE (RFC 6891 S6.1.3)
 *   version  {number}  EDNS version
 *   options  {Array}   parsed EDNS options: [{code: number, data: Uint8Array}]
 */
export function parseOpt(buf) {
  if (buf.length < 12) return null;
  const qdcount = (buf[4] << 8) | buf[5];
  const ancount = (buf[6] << 8) | buf[7];
  const nscount = (buf[8] << 8) | buf[9];
  const arcount = (buf[10] << 8) | buf[11];
  if (arcount === 0) return null;
  try {
    let off = 12;
    for (let q = 0; q < qdcount; q++) { off = skipName(buf, off); off += 4; }
    // Answer and Authority are skipped identically; OPT is only ever in Additional.
    for (let i = 0; i < ancount + nscount; i++) {
      off = skipName(buf, off);
      if (off + 10 > buf.length) return null;
      off += 10 + ((buf[off + 8] << 8) | buf[off + 9]);
    }
    for (let ar = 0; ar < arcount; ar++) {
      const rrStart = off;
      off = skipName(buf, off);
      if (off + 10 > buf.length) return null;
      const rrtype   = (buf[off] << 8) | buf[off + 1];
      const rdlength = (buf[off + 8] << 8) | buf[off + 9];
      const rrEnd    = off + 10 + rdlength;
      // A declared RDLENGTH past the end of the buffer makes rrStart/rrEnd
      // unusable: replaceOpt/removeOpt size their output from that span and
      // would under-allocate, throwing and failing the whole query.
      if (rrEnd > buf.length) return null;
      if (rrtype === 41) {
        // off+6 = high byte of Z field; bit 7 = DO bit
        const doBit = !!(buf[off + 6] & 0x80);
        const options = [];
        let optOff = off + 10;
        while (optOff + 4 <= rrEnd) {
          const code = (buf[optOff] << 8) | buf[optOff + 1];
          const len  = (buf[optOff + 2] << 8) | buf[optOff + 3];
          // An option LENGTH must stay inside the OPT record. Slicing to the
          // buffer end instead would pull in whole following records and copy
          // them back out inside the option's data. The walk stops there
          // rather than discarding the whole OPT: callers rebuild the record
          // from these options, and a null here would make processEdnsIncoming
          // pass the upstream's cookie, NSID and ECS through untouched.
          if (optOff + 4 + len > rrEnd) break;
          // A view, not a copy: every consumer either reads only the code or
          // copies the data into a new record.
          options.push({ code, data: buf.subarray(optOff + 4, optOff + 4 + len) });
          optOff += 4 + len;
        }
        // off+4 = extended RCODE, off+5 = EDNS VERSION (the OPT TTL field)
        return { rrStart, rrEnd, off, doBit, extRcode: buf[off + 4], version: buf[off + 5], options };
      }
      off = rrEnd;
    }
  } catch {}
  return null;
}

/** Build flat RDATA bytes from an array of {code, data} options. */
function buildOptRdata(options) {
  let size = 0;
  for (const o of options) size += 4 + o.data.length;
  const out = new Uint8Array(size);
  let w = 0;
  for (const o of options) {
    out[w++] = (o.code >> 8) & 0xff;
    out[w++] =  o.code       & 0xff;
    out[w++] = (o.data.length >> 8) & 0xff;
    out[w++] =  o.data.length       & 0xff;
    out.set(o.data, w);
    w += o.data.length;
  }
  return out;
}

/**
 * Build a complete OPT RR (root label + fixed header + RDATA). extRcode is the
 * upper 8 bits of a 12-bit RCODE, e.g. 1 for BADVERS (16).
 */
function buildOptRecord(doBit, options, extRcode = 0) {
  const rdata = buildOptRdata(options);
  const rec = new Uint8Array(11 + rdata.length);
  let w = 0;
  rec[w++] = 0x00;              // root name
  rec[w++] = 0x00; rec[w++] = 0x29; // TYPE = OPT (41)
  rec[w++] = 0x10; rec[w++] = 0x00; // CLASS = 4096 (UDP payload hint)
  rec[w++] = extRcode & 0xff;   // extended RCODE (upper 8 bits)
  rec[w++] = 0x00;              // EDNS VERSION = 0
  rec[w++] = doBit ? 0x80 : 0x00; rec[w++] = 0x00; // Z field (DO bit)
  rec[w++] = (rdata.length >> 8) & 0xff;
  rec[w++] =  rdata.length       & 0xff;
  rec.set(rdata, w);
  return rec;
}

/** Replace the OPT RR in buf with newOptRecord (same arcount). */
function replaceOpt(buf, opt, newOptRecord) {
  const out = new Uint8Array(buf.length - (opt.rrEnd - opt.rrStart) + newOptRecord.length);
  out.set(buf.subarray(0, opt.rrStart));
  out.set(newOptRecord, opt.rrStart);
  out.set(buf.subarray(opt.rrEnd), opt.rrStart + newOptRecord.length);
  // arcount unchanged: one OPT removed, one OPT added
  return out;
}

/** Remove the OPT RR from buf and decrement ARCOUNT. */
function removeOpt(buf, opt) {
  const out = new Uint8Array(buf.length - (opt.rrEnd - opt.rrStart));
  out.set(buf.subarray(0, opt.rrStart));
  out.set(buf.subarray(opt.rrEnd), opt.rrStart);
  const newAr = ((buf[10] << 8) | buf[11]) - 1;
  out[10] = (newAr >> 8) & 0xff;
  out[11] = newAr & 0xff;
  return out;
}

// Rebuilds a query containing only the records its header actually counts, with
// every OPT record removed and ARCOUNT corrected.
//
// The privacy modes rebuild a single OPT, but a client controls its own header
// counts, and two shapes slipped past that:
//   - ARCOUNT=0 with an OPT present. The parser skips it, so appending a
//     sanitised OPT sets ARCOUNT=1 and the upstream reads the CLIENT's OPT as
//     the only one.
//   - Several OPTs. Only the first was rewritten; the rest were forwarded
//     verbatim (RFC 6891 Section 6.1.1 permits at most one).
// Either way the client's ECS, cookie or NSID survives a mode that promises to
// remove it. Rebuilding from the counted records drops both, and anything
// trailing the last counted record with it. An OPT is dropped from whichever
// section holds it, and each section's count is rewritten to match.
//
// Falls back to header+question when the records cannot be walked: a message we
// cannot parse is one we cannot sanitise, so nothing after the question is
// forwarded. By the same rule, a question that cannot be walked leaves only the
// header, with every count zeroed. The caller guarantees a 12-byte header.
function stripAllOpts(buf) {
  const qdcount = (buf[4] << 8) | buf[5];
  const ancount = (buf[6] << 8) | buf[7];
  const nscount = (buf[8] << 8) | buf[9];
  const arcount = (buf[10] << 8) | buf[11];

  let off = 12;
  for (let q = 0; q < qdcount; q++) {
    off = skipName(buf, off);
    off += 4;
    if (off > buf.length) {
      const header = buf.slice(0, 12);
      header.fill(0, 4);
      return header;
    }
  }
  const questionEnd = off;

  const kept = [];
  const counts = [0, 0, 0]; // records kept in Answer, Authority, Additional
  for (let i = 0; i < ancount + nscount + arcount; i++) {
    const start = off;
    off = skipName(buf, off);
    const end = off + 10 > buf.length ? -1 : off + 10 + ((buf[off + 8] << 8) | buf[off + 9]);
    if (end < 0 || end > buf.length) { kept.length = 0; counts.fill(0); break; }
    if (((buf[off] << 8) | buf[off + 1]) !== 41) {
      kept.push({ start, end });
      counts[i < ancount ? 0 : i < ancount + nscount ? 1 : 2]++;
    }
    off = end;
  }

  let len = questionEnd;
  for (const k of kept) len += k.end - k.start;
  const out = new Uint8Array(len);
  out.set(buf.subarray(0, questionEnd));
  let w = questionEnd;
  for (const k of kept) { out.set(buf.subarray(k.start, k.end), w); w += k.end - k.start; }

  for (let s = 0; s < 3; s++) {
    out[6 + s * 2] = (counts[s] >> 8) & 0xff;
    out[7 + s * 2] = counts[s] & 0xff;
  }
  return out;
}

/** Append a new OPT RR to buf and increment ARCOUNT. */
function appendOpt(buf, newOptRecord) {
  const out = new Uint8Array(buf.length + newOptRecord.length);
  out.set(buf);
  out.set(newOptRecord, buf.length);
  const newAr = ((buf[10] << 8) | buf[11]) + 1;
  out[10] = (newAr >> 8) & 0xff;
  out[11] = newAr & 0xff;
  return out;
}

// The last subnet buildEcsOption parsed, and its option bytes.
let lastEcsSubnet;
let lastEcsData = null;

/**
 * Build ECS (EDNS Client Subnet, RFC 7871) option RDATA bytes for a CIDR
 * string such as "203.0.113.0/24" (IPv4) or "2001:db8::/32" (IPv6).
 * Returns null if the string cannot be parsed.
 *
 * @param {string} subnetStr
 * @returns {Uint8Array|null}
 */
export function buildEcsOption(subnetStr) {
  // The substitute subnet is fixed per isolate: parse it once, not per upstream
  // query.
  if (subnetStr !== lastEcsSubnet) {
    const prefix = parsePrefix(subnetStr);
    lastEcsSubnet = subnetStr;
    lastEcsData = prefix && ecsOptionData(prefix);
  }
  return lastEcsData;
}

// ECS RDATA for a prefix: FAMILY(2) + SOURCE-PREFIX-LEN(1) +
// SCOPE-PREFIX-LEN(1) + ADDRESS. Only the bytes the prefix covers are sent,
// with the bits past it zeroed: RFC 7871 Section 6 requires that, and
// resolvers answer FORMERR to an address such as 203.0.113.77/20 that leaves
// host bits set (parsePrefix and makePrefix clear them).
function ecsOptionData(prefix) {
  const addr = prefix.addr.subarray(0, Math.ceil(prefix.bits / 8));
  const rdata = new Uint8Array(4 + addr.length);
  rdata[1] = prefix.addr.length === 4 ? 1 : 2; // FAMILY
  rdata[2] = prefix.bits;                      // SOURCE-PREFIX-LEN; SCOPE = 0
  rdata.set(addr, 4);
  return rdata;
}

// The source prefix of an ECS option in a query (RDATA bytes), or null when
// the option is malformed. RFC 7871 Section 6 defines FAMILY 1 and 2 only
// (IANA lists 0 as reserved), sets SCOPE PREFIX-LENGTH to 0 in queries, and
// asks for FORMERR on too few or too many ADDRESS octets or on bits set past
// SOURCE PREFIX-LENGTH; a SOURCE past the family's width is out of range (RFC
// 6891 Section 7).
function ecsOptionPrefix(data) {
  if (data.length < 4) return null;
  const family = (data[0] << 8) | data[1];
  if (family !== 1 && family !== 2) return null;
  if (data[3] !== 0) return null;
  const bits = data[2];
  const addr = new Uint8Array(family === 1 ? 4 : 16);
  if (data.length - 4 !== Math.ceil(bits / 8) || data.length - 4 > addr.length) return null;
  if (bits % 8 && (data[data.length - 1] & (0xff >> (bits % 8)))) return null;
  addr.set(data.subarray(4));
  return makePrefix(addr, bits);
}

// The client subnet forward mode passes upstream, as a prefix with host bits
// cleared, or null: the client sent no ECS option, or one that is malformed or
// not forwardable (see isForwardableEcsPrefix).
function forwardedEcsPrefix(opt) {
  const ecs = opt && opt.options.find(o => o.code === 8);
  const prefix = ecs && ecsOptionPrefix(ecs.data);
  return prefix && isForwardableEcsPrefix(prefix) ? prefix : null;
}

/**
 * The subnet ECS forward mode sends upstream for a wire query, as
 * "address/length", or null when none is (no ECS option, or one that is
 * malformed or not publicly routable). Answers from ECS-aware upstreams are
 * tailored to that subnet, so RFC 7871 Section 7.3 caches them per subnet.
 *
 * @param {Uint8Array} buf - Client wire query
 * @returns {string|null}
 */
export function forwardedEcsSubnet(buf) {
  const prefix = forwardedEcsPrefix(parseOpt(buf));
  return prefix && formatPrefix(prefix);
}

/**
 * The edns_client_subnet value ECS forward mode sends upstream for a JSON
 * query, as "address/length" with host bits cleared, or null when none is.
 * A bare address counts as a single-address prefix.
 *
 * @param {string|null} value - The client's edns_client_subnet parameter
 * @returns {string|null}
 */
export function forwardedJsonEcsSubnet(value) {
  const prefix = value === null ? null : parsePrefix(value.trim(), true);
  return prefix && isForwardableEcsPrefix(prefix) ? formatPrefix(prefix) : null;
}

// ---------------------------------------------------------------------------
// EDNS(0) Padding (RFC 7830 / RFC 8467)
// ---------------------------------------------------------------------------

// Block sizes RFC 8467 Section 4.1 recommends: 128 octets for queries, 468
// for responses.
export const QUERY_PADDING_BLOCK = 128;
export const RESPONSE_PADDING_BLOCK = 468;
const PADDING_OPTION = 12;
const MAX_MESSAGE = 65535;

// A random 0..max-1, from the platform's CSPRNG.
function randomBelow(max) {
  const b = new Uint16Array(1);
  crypto.getRandomValues(b);
  return b[0] % max;
}

/**
 * Adds an EDNS(0) Padding option (RFC 7830) to the message's OPT record so
 * its size becomes a multiple of block. A random 0..block-1
 * octets are added before rounding up, so the same message does not always
 * land on the same size (RFC 8467 Section 3). Any Padding option already
 * there is replaced. Padding octets are zero (RFC 7830 Section 3). The
 * message is returned without padding if it has no OPT record or padding
 * would take it past 65535 octets.
 *
 * @param {Uint8Array} buf - Wire message
 * @param {number} block - QUERY_PADDING_BLOCK or RESPONSE_PADDING_BLOCK
 * @returns {Uint8Array}
 */
export function padMessage(buf, block) {
  const opt = parseOpt(buf);
  if (!opt) return buf;
  const options = opt.options.filter(o => o.code !== PADDING_OPTION);
  const bare = buildOptRecord(opt.doBit, options, opt.extRcode);
  // Message size with the OPT record but no Padding option, plus the
  // option's own 4-octet header.
  const size = buf.length - (opt.rrEnd - opt.rrStart) + bare.length + 4;
  const jitter = randomBelow(block);
  let pad = jitter + (block - ((size + jitter) % block)) % block;
  if (size + pad > MAX_MESSAGE) pad = (block - (size % block)) % block;
  if (size + pad > MAX_MESSAGE) return replaceOpt(buf, opt, bare);
  options.push({ code: PADDING_OPTION, data: new Uint8Array(pad) });
  return replaceOpt(buf, opt, buildOptRecord(opt.doBit, options, opt.extRcode));
}

/**
 * Whether a wire query carries an EDNS(0) Padding option. A responder MUST
 * then pad its response (RFC 7830 Section 3).
 *
 * @param {Uint8Array|null} query
 * @returns {boolean}
 */
export function queryHasPadding(query) {
  const opt = query && query.length >= 12 ? parseOpt(query) : null;
  return !!opt && opt.options.some(o => o.code === PADDING_OPTION);
}

/**
 * Process the EDNS OPT record in an outgoing DNS wire query before forwarding
 * it to an upstream resolver.
 *
 * Behaviour per option:
 *   DO bit is ALWAYS forced to 1 (RFC 4035 Section 3.2.1) so the cache is
 *   always populated with DNSSEC-signed records; handler.js strips DNSSEC RRs
 *   from responses to non-DO clients.
 *   ECS  (code 8)  cfg.PRIVACY_ECS_MODE:  "strip" removes it; "forward" passes it
 *                  through if present, well formed and publicly routable (or
 *                  /0); "substitute" injects a fixed subnet.
 *   Cookie (code 10) cfg.PRIVACY_COOKIES_MODE: "strip" removes it; "reoriginate"
 *                  replaces it with the proxy's own per-upstream cookie (cookieBytes).
 *   NSID (code 3)  cfg.PRIVACY_NSID_MODE: "strip" removes it; "forward" passes it
 *                  through; "substitute" removes it (proxy handles NSID at response time).
 *   Padding (code 12) The client's is dropped. With cfg.PRIVACY_UPSTREAM_PADDING
 *                  the query gets the worker's own, to a multiple of 128 octets
 *                  (RFC 8467 Section 4.1), so its size says little about the name.
 *   All other options are stripped (privacy-by-default for unknown options).
 *
 * @param {Uint8Array} buf - Outgoing DNS wire query
 * @param {object} cfg - Runtime config object from getConfig()
 * @param {Uint8Array|null} cookieBytes - Pre-computed cookie bytes for reoriginate mode
 * @returns {Uint8Array}
 */
export function processEdnsOutgoing(buf, cfg, cookieBytes) {
  if (buf.length < 12) return buf;
  // Only the forward modes read the client's options.
  const forwarding  = cfg.PRIVACY_ECS_MODE === "forward" || cfg.PRIVACY_NSID_MODE === "forward";
  const opt         = forwarding ? parseOpt(buf) : null;
  const addCookie   = cfg.PRIVACY_COOKIES_MODE === "reoriginate" && cookieBytes != null;
  const addSubstEcs = cfg.PRIVACY_ECS_MODE     === "substitute"  && !!cfg.PRIVACY_ECS_SUBNET;

  const newOptions = [];

  // ECS
  if (cfg.PRIVACY_ECS_MODE === "forward") {
    // Rebuilt from the parsed prefix rather than copied: the client's bytes
    // may carry host bits past the prefix length or a non-zero SCOPE, which
    // RFC 7871 Section 6 forbids in a query and resolvers answer FORMERR. It
    // is also exactly the subnet the cache key names (forwardedEcsSubnet).
    const prefix = forwardedEcsPrefix(opt);
    if (prefix) newOptions.push({ code: 8, data: ecsOptionData(prefix) });
  } else if (addSubstEcs) {
    const ecsData = buildEcsOption(cfg.PRIVACY_ECS_SUBNET);
    if (ecsData) newOptions.push({ code: 8, data: ecsData });
  }

  // Cookie
  if (addCookie) {
    newOptions.push({ code: 10, data: cookieBytes });
  }

  // NSID
  if (cfg.PRIVACY_NSID_MODE === "forward" && opt) {
    const nsidOpt = opt.options.find(o => o.code === 3);
    if (nsidOpt) newOptions.push(nsidOpt);
  }
  // An OPT record with DO=1 is always emitted in outgoing queries. Every OPT the
  // client sent is removed first, so nothing it attached can reach the upstream
  // regardless of what its header counts claimed.
  const out = appendOpt(stripAllOpts(buf), buildOptRecord(true, newOptions));
  return cfg.PRIVACY_UPSTREAM_PADDING ? padMessage(out, QUERY_PADDING_BLOCK) : out;
}

/**
 * A copy of a client's wire query with the header the worker sends upstream:
 * ID 0 (RFC 8484 Section 4.1), opcode QUERY, RD=1, and of the client's flags
 * only CD and AD. The answer is cached and shared, so no other client header
 * bit may change it. The client's RD bit is restored in its reply
 * (restampReply).
 *
 * @param {Uint8Array} buf - Client wire query (at least a 12-byte header)
 * @returns {Uint8Array}
 */
export function upstreamQueryHeader(buf) {
  const out = buf.slice();
  out[0] = 0; out[1] = 0;
  out[2] = 0x01;          // QR=0, OPCODE=QUERY, AA=0, TC=0, RD=1
  out[3] = buf[3] & 0x30; // AD and CD; RA, Z and RCODE clear
  return out;
}

/**
 * The QTYPE a JSON ?type= value names, as normalizeType returns it: a known
 * mnemonic, a decimal number, or the RFC 3597 Section 5 form "TYPEnnn". Returns
 * null for anything else, and for type 0, which is reserved (RFC 6895 Section
 * 3.1).
 *
 * @param {string} type
 * @returns {number|null}
 */
export function jsonQtype(type) {
  const known = DNS_TYPE_TO_NUMBER[type];
  if (known !== undefined) return known;
  const m = TYPE_NUMBER_RE.exec(type);
  const n = m ? Number(m[1]) : 0;
  return n >= 1 && n <= 65535 ? n : null;
}

/**
 * The wire query sent upstream for a JSON request, from the values jsonQuery
 * read: the canonical name, its QTYPE and the CD flag, with header and EDNS
 * left to upstreamQueryHeader and processEdnsOutgoing exactly as for a wire
 * client. In ECS forward mode the subnet that is forwarded (and keys the
 * cache) rides in an ECS option, where processEdnsOutgoing reads a wire
 * client's.
 *
 * The name is the cache key's, so the key and the query cannot name different
 * domains. Returns null when it has no valid wire form (textLabels).
 *
 * @param {string|null} name - Canonical name ("." for the root)
 * @param {number} qtype
 * @param {boolean} cd
 * @param {string|null} [ecsSubnet] - Forwarded subnet ("address/length")
 * @returns {Uint8Array|null}
 */
export function buildJsonWireQuery(name, qtype, cd, ecsSubnet = null) {
  const labels = name === null ? null : textLabels(name);
  if (!labels) return null;

  const buf = Uint8Array.of(
    0, 0, 0x01, cd ? 0x10 : 0, 0, 1, 0, 0, 0, 0, 0, 0, // RD=1, CD, QDCOUNT=1
    ...wireLabels(labels), (qtype >> 8) & 0xff, qtype & 0xff, 0, 1); // QCLASS IN

  const prefix = ecsSubnet ? parsePrefix(ecsSubnet) : null;
  return prefix ? appendOpt(buf, buildOptRecord(false, [{ code: 8, data: ecsOptionData(prefix) }])) : buf;
}

/**
 * Fits a wire reply -- fresh, cached or blocked, possibly built from another
 * client's query -- to the client's own query:
 *   - RD and CD are copied from the query (RFC 1035 S4.1.1, RFC 4035 S3.1.6).
 *   - AD is kept only when the query set DO or AD (RFC 6840 Section 5.8).
 *   - The question is the client's own bytes (DNS 0x20 case kept).
 *   - With EDNS, an OPT record with the client's DO bit, and ECS and NSID only
 *     if the query had them (RFC 7871 Section 7.2, RFC 5001 Section 2.2).
 *   - Without EDNS, no OPT record, and so no EDE (RFC 6891 Section 7).
 * The ID is restored by the caller.
 *
 * @param {Uint8Array} buf - Wire reply; header and question are rewritten in place
 * @param {Uint8Array|null} query - The client's wire query
 * @returns {Uint8Array}
 */
export function restampReply(buf, query) {
  if (!query || query.length < 12 || !buf || buf.length < 12) return buf;
  const queryOpt = parseOpt(query);
  buf[2] = (buf[2] & 0xfe) | (query[2] & 0x01);
  buf[3] = (buf[3] & 0xef) | (query[3] & 0x10);
  if (!(query[3] & 0x20) && !(queryOpt && queryOpt.doBit)) buf[3] &= 0xdf;
  if (sameQuestion(query, buf)) buf.set(query.subarray(12, questionEnd(query)), 12);

  const opt = parseOpt(buf);
  if (!queryOpt) return opt ? removeOpt(buf, opt) : buf;
  if (!opt) return appendOpt(buf, buildOptRecord(queryOpt.doBit, []));
  const asked = (code) => queryOpt.options.some(o => o.code === code);
  const options = opt.options.filter(o => (o.code !== 8 && o.code !== 3) || asked(o.code));
  if (opt.doBit === queryOpt.doBit && options.length === opt.options.length) return buf;
  return replaceOpt(buf, opt, buildOptRecord(queryOpt.doBit, options, opt.extRcode));
}

/**
 * Adds the CNAME a DNAME answer implies when the reply lacks it (RFC 6672
 * Section 3.4, a resolver answering an old client). The first DNAME in the
 * Answer whose owner is a proper ancestor of the query name yields
 * <qname> CNAME <qname minus the owner, plus the DNAME target>, with the
 * DNAME's TTL (RFC 6672 Section 5.3.1), placed right after the DNAME. Nothing
 * is added when the Answer already has a CNAME for the query name, or when the
 * synthesized name would exceed 255 octets (RFC 6672 Section 2.2: YXDOMAIN,
 * the upstream's to say).
 *
 * Names are compared octet by octet with ASCII case folded (RFC 4343). The
 * CNAME's owner is a pointer to the question name.
 *
 * @param {Uint8Array} buf - Wire reply
 * @returns {Uint8Array} buf, or a new buffer with the CNAME added
 */
export function synthesizeDname(buf) {
  if (!buf || buf.length < 12) return buf;
  try {
    const ancount = (buf[6] << 8) | buf[7];
    if (ancount === 0 || ((buf[4] << 8) | buf[5]) !== 1) return buf;
    const qEnd = questionEnd(buf);
    if (qEnd < 0) return buf;
    const qname = nameLabels(buf, 12).labels;

    let off = qEnd;
    let dname = null;
    for (let i = 0; i < ancount; i++) {
      const owner = nameLabels(buf, off);
      off = owner.offset;
      if (off + 10 > buf.length) return buf;
      const type = (buf[off] << 8) | buf[off + 1];
      const end = off + 10 + ((buf[off + 8] << 8) | buf[off + 9]);
      if (end > buf.length) return buf;
      if (type === 5 && labelsEqual(owner.labels, qname)) return buf; // CNAME already there
      if (type === 39 && !dname && owner.labels.length < qname.length &&
          labelsEqual(owner.labels, qname.slice(qname.length - owner.labels.length))) {
        dname = { end, ttl: buf.subarray(off + 4, off + 8), target: nameLabels(buf, off + 10).labels, prefix: qname.length - owner.labels.length };
      }
      off = end;
    }
    if (!dname) return buf;

    const rdata = wireLabels([...qname.slice(0, dname.prefix), ...dname.target]);
    if (rdata.length > 255) return buf;

    const rr = new Uint8Array(12 + rdata.length);
    rr.set([0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01]); // owner: the question name; CNAME, IN
    rr.set(dname.ttl, 6);
    rr[10] = (rdata.length >> 8) & 0xff; rr[11] = rdata.length & 0xff;
    rr.set(rdata, 12);

    const out = new Uint8Array(buf.length + rr.length);
    out.set(buf.subarray(0, dname.end));
    out.set(rr, dname.end);
    out.set(buf.subarray(dname.end), dname.end + rr.length);
    out[6] = ((ancount + 1) >> 8) & 0xff; out[7] = (ancount + 1) & 0xff;
    return out;
  } catch { return buf; }
}

// The labels of the (possibly compressed) name at off, as raw octets, and the
// offset just past it. Throws on a pointer loop or a name running off the end.
export function nameLabels(buf, off) {
  const labels = [];
  let next = -1;
  for (let hops = 0; ; hops++) {
    if (hops > 128 || off >= buf.length) throw new RangeError("bad DNS name");
    const len = buf[off];
    if (len === 0) break;
    if ((len & 0xc0) === 0xc0) {
      if (off + 1 >= buf.length) throw new RangeError("bad DNS name");
      if (next < 0) next = off + 2;
      off = ((len & 0x3f) << 8) | buf[off + 1];
      continue;
    }
    if (len > 63 || off + 1 + len > buf.length) throw new RangeError("bad DNS name");
    labels.push(buf.subarray(off + 1, off + 1 + len));
    off += 1 + len;
  }
  return { labels, offset: next < 0 ? off + 1 : next };
}

// Uncompressed wire form of a name given as raw labels (see nameLabels).
export function wireLabels(labels) {
  const out = [];
  for (const l of labels) out.push(l.length, ...l);
  out.push(0);
  return out;
}

// True when two label lists name the same domain (ASCII case folded).
function labelsEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i].length !== b[i].length) return false;
    for (let j = 0; j < a[i].length; j++) {
      if (foldAscii(a[i][j]) !== foldAscii(b[i][j])) return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// DNSSEC response filtering (RFC 4035 Section 3.1.4.1)
// ---------------------------------------------------------------------------

// DNSSEC authentication record types that MUST NOT be included in responses
// to queries that did not set the DO bit (RFC 4035 SS.3.1.4.1).
// Exception: a type IS included if it is the explicitly queried type.
const DNSSEC_AUTH_TYPES = new Set([46, 47, 48, 50]); // RRSIG, NSEC, DNSKEY, NSEC3

/**
 * Strip DNSSEC authentication records from a DNS wire response when the
 * client did not set the DO (DNSSEC OK) bit (RFC 4035 Section 3.1.4.1,
 * RFC 3225 Section 3).
 *
 * RRSIG/NSEC/NSEC3/DNSKEY records are removed from the Answer section unless
 * their type equals queryQtype (explicit request exception); in the Authority
 * and Additional sections they are always removed. The OPT record is not one
 * of them and stays. ANCOUNT/NSCOUNT/ARCOUNT are updated accordingly.
 * Returns the original buffer if no records need to be removed.
 *
 * @param {Uint8Array} buf - DNS wire response
 * @param {number} queryQtype - Numeric query type from the original DNS question
 * @returns {Uint8Array}
 */
export function stripDnssecFromWire(buf, queryQtype) {
  if (buf.length < 12) return buf;
  try {
    const qdcount = (buf[4] << 8) | buf[5];
    const counts = [(buf[6] << 8) | buf[7], (buf[8] << 8) | buf[9], (buf[10] << 8) | buf[11]];

    let off = 12;
    for (let q = 0; q < qdcount; q++) { off = skipName(buf, off); off += 4; }
    const qSectionEnd = off;

    // A record we cannot fully parse makes every following offset meaningless:
    // continuing would splice bytes out of the middle of a record and emit a
    // message whose section counts disagree with its contents. So the Answer
    // and Authority run must parse cleanly or the input is returned untouched.
    // An Additional section that does not parse is kept as it is, unfiltered,
    // so a damaged tail never stops the Answer and Authority being stripped.
    const parts = [];
    const kept = [0, 0, 0];
    const readSection = (sec) => {
      const sectionParts = [];
      let o = off;
      for (let i = 0; i < counts[sec]; i++) {
        const start = o;
        o = skipName(buf, o);
        if (o + 10 > buf.length) return false;
        const rrtype = (buf[o] << 8) | buf[o + 1];
        const end = o + 10 + ((buf[o + 8] << 8) | buf[o + 9]);
        if (end > buf.length) return false; // rdlength runs past the buffer
        // Answer keeps the type actually asked for (RFC 4035 S3.1.4.1);
        // Authority and Additional strip unconditionally.
        const keep = !DNSSEC_AUTH_TYPES.has(rrtype) || (sec === 0 && rrtype === queryQtype);
        sectionParts.push({ start, end, keep, sec });
        o = end;
      }
      for (const p of sectionParts) { parts.push(p); if (p.keep) kept[p.sec]++; }
      off = o;
      return true;
    };
    if (!readSection(0) || !readSection(1)) return buf;
    if (!readSection(2)) kept[2] = counts[2];

    if (kept[0] === counts[0] && kept[1] === counts[1] && kept[2] === counts[2]) return buf; // nothing to strip

    // Bytes after the last parsed record: an unparsed Additional section, or
    // trailing bytes, carried over as they are.
    const tailStart = off;
    let newLen = qSectionEnd;
    for (const p of parts) if (p.keep) newLen += p.end - p.start;
    newLen += buf.length - tailStart;

    const out = new Uint8Array(newLen);
    out.set(buf.subarray(0, qSectionEnd));
    let w = qSectionEnd;
    for (const p of parts) {
      if (p.keep) { out.set(buf.subarray(p.start, p.end), w); w += p.end - p.start; }
    }
    out.set(buf.subarray(tailStart), w);
    out[6] = (kept[0] >> 8) & 0xff; out[7] = kept[0] & 0xff;
    out[8] = (kept[1] >> 8) & 0xff; out[9] = kept[1] & 0xff;
    out[10] = (kept[2] >> 8) & 0xff; out[11] = kept[2] & 0xff;
    return out;
  } catch { return buf; }
}

/**
 * Strip DNSSEC authentication records from a JSON DoH response when the
 * client did not set the DO bit. Same rules as stripDnssecFromWire.
 * Returns the original object unchanged if no records need to be removed.
 *
 * @param {object} json - Parsed JSON DoH response object
 * @param {number} queryQtype - Numeric query type from the original DNS question
 * @returns {object}
 */
export function stripDnssecFromJson(json, queryQtype) {
  const hasStrippable = (arr, forAuth) =>
    Array.isArray(arr) && arr.some(rr =>
      DNSSEC_AUTH_TYPES.has(rr.type) && (forAuth || rr.type !== queryQtype)
    );
  if (!hasStrippable(json.Answer, false) && !hasStrippable(json.Authority, true) &&
      !hasStrippable(json.Additional, true)) return json;
  const result = { ...json };
  if (Array.isArray(result.Answer)) {
    result.Answer = result.Answer.filter(rr =>
      !DNSSEC_AUTH_TYPES.has(rr.type) || rr.type === queryQtype
    );
  }
  // wireToJson emits no Additional array, but a JSON entry cached before
  // upstreams were asked over wire may carry one.
  for (const section of ["Authority", "Additional"]) {
    if (Array.isArray(result[section])) {
      result[section] = result[section].filter(rr => !DNSSEC_AUTH_TYPES.has(rr.type));
    }
  }
  return result;
}

/**
 * True unless an upstream reply carries a client cookie other than the one the
 * query sent (RFC 7873 Section 5.3). A reply without a COOKIE option matches.
 *
 * @param {Uint8Array} buf - Upstream DNS wire response
 * @param {Uint8Array} sent - The query's COOKIE option data
 * @returns {boolean}
 */
export function replyCookieMatches(buf, sent) {
  const opt = parseOpt(buf);
  const cookie = opt && opt.options.find(o => o.code === 10);
  return !cookie || sent.subarray(0, 8).every((b, i) => cookie.data[i] === b);
}

/**
 * Process the EDNS OPT record in an upstream wire response before caching or
 * returning it to the client.
 *
 * Behaviour per option:
 *   ECS    (code 8)  Strip unless cfg.PRIVACY_ECS_MODE === "forward".
 *   Cookie (code 10) Always stripped from response (proxy manages cookie state).
 *                    If cfg.PRIVACY_COOKIES_MODE === "reoriginate" and the response
 *                    carries a server cookie, onServerCookie is called with those bytes.
 *   NSID   (code 3)  Strip unless cfg.PRIVACY_NSID_MODE === "forward".
 *                    In "substitute" mode the NSID is stripped here; the proxy
 *                    injects its own identifier at response time (see injectNsidToResponse).
 *   EDE    (code 15) Always passed through (RFC 8914 diagnostic info for clients).
 *   All other options are stripped.
 *
 *   OPT is removed entirely when no options remain, the DO bit is unset and
 *   there is no extended rcode to carry. Rewrites keep the extended rcode.
 *
 * @param {Uint8Array} buf - Upstream DNS wire response
 * @param {object} cfg - Runtime config object from getConfig()
 * @param {function|null} onServerCookie - Called with server cookie Uint8Array when found
 * @returns {Uint8Array}
 */
export function processEdnsIncoming(buf, cfg, onServerCookie) {
  if (buf.length < 12) return buf;
  const opt = parseOpt(buf);
  if (!opt) return buf;

  const newOptions = [];
  for (const o of opt.options) {
    switch (o.code) {
      case 8: // ECS
        if (cfg.PRIVACY_ECS_MODE === "forward") newOptions.push(o);
        break;
      case 10: // Cookie
        // Server cookie (RFC 7873 SS.4): client cookie is always 8 bytes; server
        // cookie is 8-32 bytes. Only store the server cookie when the combined
        // option data is in the valid range [16, 40] bytes.
        if (onServerCookie && o.data.length >= 16 && o.data.length <= 40) {
          onServerCookie(o.data.subarray(8));
        }
        // Always strip cookies from client-facing response
        break;
      case 3: // NSID
        if (cfg.PRIVACY_NSID_MODE === "forward") newOptions.push(o);
        // "strip" or "substitute": remove (substitute injects own value later)
        break;
      case 15: // EDE (RFC 8914) - always pass through
        newOptions.push(o);
        break;
      default:
        // Strip unknown options
        break;
    }
  }

  const keepOpt = newOptions.length > 0 || opt.doBit || opt.extRcode !== 0;
  if (!keepOpt) return removeOpt(buf, opt);
  return replaceOpt(buf, opt, buildOptRecord(opt.doBit, newOptions, opt.extRcode));
}

/**
 * Returns true if the DNS wire message has the DNSSEC OK (DO) bit set in its
 * EDNS OPT record (RFC 6891 Section 6.1.4). Returns false if there is no OPT
 * record or the DO bit is not set.
 *
 * @param {Uint8Array|null} buf
 * @returns {boolean}
 */
export function hasDoBit(buf) {
  if (!buf || buf.length < 12) return false;
  const opt = parseOpt(buf);
  return !!opt && opt.doBit;
}

/**
 * Returns true if the DNS wire query contains an NSID request option (code 3).
 * Returns false for null/short buffers or when no NSID option is found.
 *
 * @param {Uint8Array|null} buf
 * @returns {boolean}
 */
export function hasNsidRequest(buf) {
  if (!buf || buf.length < 12) return false;
  const opt = parseOpt(buf);
  return !!opt && opt.options.some(o => o.code === 3);
}

/**
 * Inject an NSID response option (code 3) into a DNS wire response buffer.
 * The NSID value is encoded as raw ASCII bytes of the identifier string.
 * If an OPT record already exists, the NSID is added to it (any existing
 * NSID option is replaced). If no OPT exists, a new minimal OPT is appended.
 * Returns the original buffer unchanged if nsidValue is empty/null.
 *
 * @param {Uint8Array} buf - DNS wire response
 * @param {string} nsidValue - The human-readable NSID string (e.g. "dnsieve-cfw-01")
 * @returns {Uint8Array}
 */
export function injectNsidToResponse(buf, nsidValue) {
  if (!nsidValue || buf.length < 12) return buf;
  // UTF-8, like the EDE text: masking char codes to a byte would garble any
  // non-ASCII character in the configured value.
  const nsidOption = { code: 3, data: TEXT_ENCODER.encode(nsidValue) };

  const opt = parseOpt(buf);
  if (opt) {
    const filteredOpts = opt.options.filter(o => o.code !== 3);
    filteredOpts.push(nsidOption);
    return replaceOpt(buf, opt, buildOptRecord(opt.doBit, filteredOpts, opt.extRcode));
  }
  return appendOpt(buf, buildOptRecord(false, [nsidOption]));
}

// Reads a DNS name (including pointer compression) starting at off.
// Returns { name, offset, complete }: offset is after the name, and complete is
// false when the name runs past the end of buf.
export function readDnsName(buf, off) {
  const labels = [];
  let jumped = false;
  let returnOffset = off;
  let hops = 0;
  let complete = false;

  while (off < buf.length) {
    // Guard against malformed packets with circular compression pointers (RFC 1035 SS.4.1.4)
    if (++hops > 128) throw new RangeError("DNS name compression pointer loop detected");
    const len = buf[off];
    if (len === 0) {
      if (!jumped) returnOffset = off + 1;
      complete = true;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (!jumped) returnOffset = off + 2;
      off = ((len & 0x3f) << 8) | buf[off + 1];
      jumped = true;
      continue;
    }
    off += 1;
    // A label may hold a dot. Unescaped, the one label "example.com" would read
    // as the two labels "example" and "com", a different name.
    labels.push(labelText(buf.subarray(off, off + len)));
    off += len;
    if (!jumped) returnOffset = off;
  }

  return { name: labels.join(".") + ".", offset: returnOffset, complete };
}

// ---------------------------------------------------------------------------
// RDATA text
// ---------------------------------------------------------------------------

// A type in text: its mnemonic, else "TYPEnnn" (RFC 3597 Section 5).
function typeText(rrtype) {
  return DNS_NUMBER_TO_TYPE[rrtype] || `TYPE${rrtype}`;
}

// Octets as a quoted character-string (RFC 1035 Section 5.1).
function quoted(bytes) {
  let s = '"';
  for (const b of bytes) {
    if (b === 0x22 || b === 0x5c) s += "\\" + String.fromCharCode(b);
    else if (b >= 0x20 && b < 0x7f) s += String.fromCharCode(b);
    else s += "\\" + String(b).padStart(3, "0");
  }
  return s + '"';
}

// An address in text (RFC 5952; Section 5 for an IPv4-mapped one).
function addressText(addr) {
  const v4 = unmapIP(addr);
  return v4.length === addr.length ? formatIP(addr) : `::ffff:${formatIP(v4)}`;
}

// The type mnemonics in a type bit map (RFC 4034 Section 4.1.2).
function typeBitmap(map) {
  const types = [];
  for (let p = 0; p < map.length;) {
    const [window, length] = [map[p], map[p + 1]];
    p += 2;
    if (!(length >= 1 && length <= 32) || p + length > map.length) throw new RangeError("bad type bit map");
    for (let i = 0; i < length * 8; i++) {
      if (map[p + (i >> 3)] & (0x80 >> (i & 7))) types.push(typeText(window * 256 + i));
    }
    p += length;
  }
  return types.join(" ");
}

// SvcParamKey names (RFC 9460 Section 14.3.2, RFC 9461, RFC 9540).
const SVC_PARAM_KEYS = ["mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath", "ohttp"];
const svcKeyText = (key) => SVC_PARAM_KEYS[key] || `key${key}`;

// The list of size-octet items a value holds, which must not be empty.
function items(value, size) {
  if (value.length === 0 || value.length % size) throw new RangeError("bad list length");
  return Array.from({ length: value.length / size }, (_, i) => value.subarray(i * size, (i + 1) * size));
}

// An alpn value: a comma-separated list, in which "," and "\" are escaped once
// for the list and again for the character-string (RFC 9460 Appendix A.1).
function alpnText(value) {
  const ids = [];
  for (let p = 0; p < value.length || !ids.length; p += 1 + value[p]) {
    const id = value.subarray(p + 1, p + 1 + value[p]);
    if (id.length === 0 || id.length !== value[p]) throw new RangeError("bad alpn-id");
    ids.push(quoted(id).slice(1, -1).replace(/\\\\|,/g, c => c === "," ? "\\\\\\044" : "\\\\\\092"));
  }
  return `"${ids.join(",")}"`;
}

// The value of one SvcParam (RFC 9460 Section 7).
function svcValueText(key, value) {
  switch (key) {
    case 0: return `"${items(value, 2).map(k => svcKeyText((k[0] << 8) | k[1])).join(",")}"`;
    case 1: return alpnText(value);
    case 3:
      if (value.length !== 2) throw new RangeError("bad port");
      return `"${(value[0] << 8) | value[1]}"`;
    case 4: return `"${items(value, 4).map(addressText).join(",")}"`;
    case 5: return `"${bytesToBase64(value)}"`;
    case 6: return `"${items(value, 16).map(addressText).join(",")}"`;
    case 2: case 8:
      if (value.length) throw new RangeError("value not empty");
      return '""';
    default: return quoted(value);
  }
}

// SvcParams, whose keys must be in ascending order (RFC 9460 Section 2.2).
function svcParamsText(params) {
  const out = [];
  let last = -1;
  for (let p = 0; p < params.length;) {
    const key = (params[p] << 8) | params[p + 1];
    const end = p + 4 + ((params[p + 2] << 8) | params[p + 3]);
    if (!(end <= params.length) || key <= last) throw new RangeError("bad SvcParams");
    out.push(`${svcKeyText(key)}=${svcValueText(key, params.subarray(p + 4, end))}`);
    last = key;
    p = end;
  }
  return out.join(" ");
}

// A DNSSEC time as YYYYMMDDHHmmSS in UTC (RFC 4034 Section 3.2).
function timeText(seconds) {
  return new Date(seconds * 1000).toISOString().replace(/\.\d+Z$|[-:T]/g, "");
}

// LOC RDATA (RFC 1876 Sections 2 and 3). Only version 0 has a text form.
function locText(rdata) {
  if (rdata.length !== 16 || rdata[0] !== 0) throw new RangeError("not LOC version 0");
  const angle = (off, positive, negative) => {
    const v = readU32(rdata, off) - 0x80000000;
    const ms = Math.abs(v);
    const two = (n) => String(Math.floor(n)).padStart(2, "0");
    return `${two(ms / 3600000)} ${two(ms / 60000 % 60)} ${(ms % 60000 / 1000).toFixed(3)} ${v > 0 ? positive : negative}`;
  };
  const altitude = readU32(rdata, 12);
  const metres = altitude / 100 - 100000;
  // Centimetres as mantissa and power of ten, one per nibble.
  const size = (b) => {
    const [mantissa, power] = [b >> 4, b & 15];
    return power < 2 ? `0.${String(mantissa * (power ? 10 : 1)).padStart(2, "0")}m` : `${mantissa}${"0".repeat(power - 2)}m`;
  };
  return [angle(4, "N", "S"), angle(8, "E", "W"), `${metres.toFixed(altitude % 100 ? 2 : 0)}m`,
    size(rdata[1]), size(rdata[2]), size(rdata[3])].join(" ");
}

// CERT certificate types (RFC 4398 Section 2.1).
const CERT_TYPES = {
  1: "PKIX", 2: "SPKI", 3: "PGP", 4: "IPKIX", 5: "ISPKI", 6: "IPGP", 7: "ACPKIX", 8: "IACPKIX", 253: "URI", 254: "OID",
};

// The fields of each type's RDATA, in order, one letter each:
//   1 2 4  unsigned integer of that many octets
//   8      the same, 64 bits
//   n      domain name
//   T      record type
//   c      CERT type
//   d      DSYNC scheme (RFC 9859 Section 2.2)
//   D      DNSSEC time
//   s      character-string
//   S      character-string that may be left out
//   g      CAA tag (RFC 8659 Section 4.1)
//   x      hex with a length octet, "-" when empty (RFC 5155 Section 3.3)
//   y      base32hex with a length octet
//   i I    four groups of four hex digits, lower or upper case (RFC 6742)
// and, up to the end of the RDATA:
//   a      address
//   e      EUI address (RFC 7043)
//   k      HIP (RFC 8005 Section 6)
//   t      character-strings
//   q      one string with no length octet
//   h H    hex, lower or upper case
//   b      base64
//   m      type bit map
//   p      SvcParams
//   l      LOC
const RDATA_FIELDS = {
  1: "a", 2: "n", 3: "n", 4: "n", 5: "n", 6: "nn44444", 7: "n", 8: "n", 9: "n",
  12: "n", 13: "ss", 14: "nn", 15: "2n", 16: "t", 17: "nn", 18: "2n", 19: "s",
  20: "sS", 21: "2n", 23: "n", 24: "T114DD2nb", 25: "211b", 26: "2nn", 27: "sss",
  28: "a", 29: "l", 31: "H", 32: "h", 33: "222n", 35: "22sssn", 36: "2n",
  37: "c21b", 39: "n", 43: "211H", 44: "11H", 46: "T114DD2nb", 47: "nm", 48: "211b", 49: "b",
  50: "112xym", 51: "112x", 52: "111h", 53: "111h", 55: "k", 56: "t",
  57: "211b", 58: "nn", 59: "211H", 60: "211b", 61: "b", 62: "42m", 63: "411h",
  64: "2np", 65: "2np", 66: "Td2n", 99: "t", 100: "s", 101: "4", 102: "4",
  104: "2i", 105: "2a", 106: "2I", 107: "2n", 108: "e", 109: "e", 256: "22q",
  257: "1gq", 258: "t", 261: "t", 262: "t", 263: "t", 264: "8", 32768: "211H",
  32769: "211H",
};

/**
 * RDATA in the text form its RFC defines. A type with no entry in RDATA_FIELDS
 * and RDATA that does not fit its type are written in the generic form,
 * "\# length hex" (RFC 3597 Section 5).
 *
 * @param {Uint8Array} buf
 * @param {number} off
 * @param {number} rrtype
 * @param {number} rdlength
 * @returns {string}
 */
export function parseRdata(buf, off, rrtype, rdlength) {
  const end = off + rdlength;
  const rdata = buf.subarray(off, end);
  try {
    if (RDATA_FIELDS[rrtype] && end <= buf.length) return rdataText(buf, off, end, rrtype);
  } catch {}
  return `\\# ${rdata.length} ${bytesToHex(rdata)}`.trimEnd();
}

function rdataText(buf, off, end, rrtype) {
  let p = off;
  const take = (n) => {
    if (p + n > end) throw new RangeError("RDATA too short");
    p += n;
    return buf.subarray(p - n, p);
  };
  const uint = (n) => take(n).reduce((v, b) => v * 256 + b, 0);
  const takeName = () => {
    const { name, offset, complete } = readDnsName(buf, p);
    if (!complete) throw new RangeError("name cut short");
    take(offset - p);
    return name;
  };
  const out = [];
  for (const field of RDATA_FIELDS[rrtype]) {
    switch (field) {
      case "1": case "2": case "4": out.push(uint(Number(field))); break;
      case "8": out.push(String(BigInt(`0x${bytesToHex(take(8))}`))); break;
      case "n": out.push(takeName()); break;
      case "T": out.push(typeText(uint(2))); break;
      case "c": {
        const type = uint(2);
        out.push(CERT_TYPES[type] || type);
        break;
      }
      case "d": {
        const scheme = uint(1);
        out.push(scheme === 1 ? "NOTIFY" : scheme);
        break;
      }
      case "D": out.push(timeText(uint(4))); break;
      case "S": if (p === end) break; // falls through
      case "s": out.push(quoted(take(uint(1)))); break;
      case "g": {
        const tag = String.fromCharCode(...take(uint(1)));
        if (!/^[0-9A-Za-z]+$/.test(tag)) throw new RangeError("bad CAA tag");
        out.push(tag);
        break;
      }
      case "x": out.push(bytesToHex(take(uint(1))).toUpperCase() || "-"); break;
      case "y": out.push(encodeBase32Hex(take(uint(1)))); break;
      case "i": out.push(bytesToHex(take(8)).match(/.{4}/g).join(":")); break;
      case "I": out.push(bytesToHex(take(8)).toUpperCase().match(/.{4}/g).join(":")); break;
      case "e":
        if (end - p !== (rrtype === 108 ? 6 : 8)) throw new RangeError("bad address length");
        out.push(bytesToHex(take(end - p)).match(/../g).join("-"));
        break;
      case "k": {
        const [hitLength, algorithm, keyLength] = [uint(1), uint(1), uint(2)];
        if (!hitLength || !keyLength) throw new RangeError("empty HIP field");
        out.push(algorithm, bytesToHex(take(hitLength)), bytesToBase64(take(keyLength)));
        while (p < end) out.push(takeName());
        break;
      }
      case "a":
        if (end - p !== (rrtype === 28 ? 16 : 4)) throw new RangeError("bad address length");
        out.push(addressText(take(end - p)));
        break;
      case "t":
        do out.push(quoted(take(uint(1)))); while (p < end);
        break;
      case "q": out.push(quoted(take(end - p))); break;
      case "h": out.push(bytesToHex(take(end - p))); break;
      case "H": out.push(bytesToHex(take(end - p)).toUpperCase()); break;
      case "b": out.push(bytesToBase64(take(end - p))); break;
      case "m": out.push(typeBitmap(take(end - p))); break;
      case "p": out.push(svcParamsText(take(end - p))); break;
      case "l": out.push(locText(take(end - p))); break;
    }
  }
  if (p !== end) throw new RangeError("RDATA too long");
  return out.filter(text => text !== "").join(" ");
}

/**
 * Spell the queried name in a JSON reply as this client did, in the question
 * and as the owner of any record: the reply may have been built for another
 * client's spelling. Names are compared without ASCII case (RFC 4343).
 *
 * @param {object} json - Changed in place
 * @param {string} shown - The name as the client spells it, with a trailing dot
 */
export function respellJsonName(json, shown) {
  const key = asciiLower(shown);
  for (const section of ["Question", "Answer", "Authority", "Additional"]) {
    if (!Array.isArray(json?.[section])) continue;
    for (const r of json[section]) {
      if (typeof r?.name === "string" && asciiLower(r.name) === key) r.name = shown;
    }
  }
}

/**
 * Convert a DNS wire-format response into a Google/Cloudflare JSON DoH object.
 * Returns null if the buffer is too short or malformed.
 *
 * @param {Uint8Array} buf
 * @returns {object|null}
 */
export function wireToJson(buf) {
  try {
    if (buf.length < 12) return null;
    const flags = (buf[2] << 8) | buf[3];
    const rcode = flags & 0x0f;
    const tc = !!(flags & 0x0200);
    const rd = !!(flags & 0x0100);
    const ra = !!(flags & 0x0080);
    const ad = !!(flags & 0x0020);
    const cd = !!(flags & 0x0010);
    const qdcount = (buf[4] << 8) | buf[5];
    const ancount = (buf[6] << 8) | buf[7];
    const nscount = (buf[8] << 8) | buf[9];

    let off = 12;
    const questions = [];
    for (let q = 0; q < qdcount && off < buf.length; q++) {
      const { name, offset } = readDnsName(buf, off);
      off = offset;
      const qtype = (buf[off] << 8) | buf[off + 1];
      off += 4;
      questions.push({ name, type: qtype });
    }

    function parseRRs(count) {
      const rrs = [];
      for (let i = 0; i < count; i++) {
        const { name, offset } = readDnsName(buf, off);
        off = offset;
        if (off + 10 > buf.length) break;
        const rrtype   = (buf[off] << 8) | buf[off + 1];
        const ttl      = readU32(buf, off + 4);
        const rdlength = (buf[off + 8] << 8) | buf[off + 9];
        off += 10;
        const data = parseRdata(buf, off, rrtype, rdlength);
        rrs.push({ name, type: rrtype, TTL: ttl, data });
        off += rdlength;
      }
      return rrs;
    }

    const answers     = parseRRs(ancount);
    const authorities = parseRRs(nscount);

    const result = { Status: rcode, TC: tc, RD: rd, RA: ra, AD: ad, CD: cd };
    if (questions.length)   result.Question  = questions;
    if (answers.length)     result.Answer    = answers;
    if (authorities.length) result.Authority = authorities;
    return result;
  } catch {
    return null;
  }
}

// Returns the minimum TTL value across all Answer and Authority records in a JSON response.
export function extractMinTtl(json) {
  let min = Infinity;
  const a = json.Answer;
  if (Array.isArray(a)) for (let i = 0; i < a.length; i++) { const t = a[i].TTL; if (typeof t === "number" && t < min) min = t; }
  const u = json.Authority;
  if (Array.isArray(u)) for (let i = 0; i < u.length; i++) { const t = u[i].TTL; if (typeof t === "number" && t < min) min = t; }
  return min === Infinity ? null : min;
}

// Coerce a TTL into the 0..2^31-1 range DNS allows (RFC 2181 Section 8).
// Config values arrive as bare Number(env.X), so non-integers are possible.
export function clampTtl(ttl) {
  return Math.max(0, Math.min(0x7fffffff, Math.floor(ttl)));
}

// Reads or writes the 32-bit big-endian value at off.
function readU32(buf, off) {
  return ((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) >>> 0;
}
function writeU32(buf, off, v) {
  buf[off] = (v >>> 24) & 0xff; buf[off + 1] = (v >>> 16) & 0xff;
  buf[off + 2] = (v >>> 8) & 0xff; buf[off + 3] = v & 0xff;
}

/**
 * Turn the record TTLs of an upstream reply into the time each record may
 * still be cached:
 *
 *   - an SOA in the authority section, which is there for a negative answer, is
 *     lowered to its MINIMUM (RFC 2308 Section 5);
 *   - age, the seconds an HTTP cache has held the reply, is taken off every
 *     record, down to 0 (RFC 8484 Section 5.1).
 *
 * OPT is skipped: RFC 6891 Section 6.1.3 reuses its TTL field.
 *
 * @param {Uint8Array} buf - DNS wire response, changed in place; one that
 *   cannot be parsed keeps the TTLs from there on
 * @param {number} [age]
 * @returns {Uint8Array} buf
 */
export function settleTtls(buf, age = 0) {
  if (buf.length < 12) return buf;
  const count = (off) => (buf[off] << 8) | buf[off + 1];
  const authority = count(6);
  const additional = authority + count(8);
  const total = additional + count(10);
  let off = 12;
  for (let q = count(4); q > 0; q--) off = skipName(buf, off) + 4;
  for (let r = 0; r < total; r++) {
    off = skipName(buf, off);
    if (off + 10 > buf.length) break;
    const rrtype = count(off);
    const end = off + 10 + count(off + 8);
    if (end > buf.length) break;
    if (rrtype !== 41) {
      const old = readU32(buf, off + 4);
      let ttl = old;
      // MINIMUM is the last four octets of the SOA RDATA (see shapeTtlsWire).
      if (rrtype === 6 && r >= authority && r < additional && end - (off + 10) >= 22) ttl = Math.min(ttl, readU32(buf, end - 4));
      ttl = Math.max(0, ttl - age);
      if (ttl !== old) writeU32(buf, off + 4, ttl);
    }
    off = end;
  }
  return buf;
}

/**
 * Apply the client TTL policy to a DNS wire response.
 *
 *   cap        Seconds the cached entry has left, at least 1, or null for a
 *              fresh answer. A higher TTL is lowered to it; a lower one,
 *              0 included, is kept.
 *   floor      Minimum TTL of every record (MIN_CACHE_TTL_FLOOR), applied
 *              after cap, so it may exceed it. 0 passes the upstream TTLs
 *              through.
 *   negMin     Minimum negative-caching time (MIN_NEGATIVE_TTL). An SOA in the
 *              authority section has its TTL raised to it: RFC 2308 caches a
 *              negative answer for the lesser of that TTL and MINIMUM.
 *   negMinimum Also raise that SOA's MINIMUM field to negMin. MINIMUM is
 *              covered by the SOA's RRSIG, so callers set this only for
 *              clients that did not ask for DNSSEC records.
 *
 * Blocked replies use { cap, floor: 0, negMin: 0 }: they carry the blocked TTL
 * they were built with. An SOA in the answer section is data the client asked
 * for and only gets the floor. The OPT pseudo-record (type 41) is skipped: RFC
 * 6891 Section 6.1.3 reuses its TTL field for the extended rcode and flags.
 *
 * @param {Uint8Array} buf - DNS wire response
 * @param {{ cap: number|null, floor: number, negMin: number, negMinimum: boolean }} policy
 * @returns {{ buf: Uint8Array, minTtl: number|null, soaMinimum: number|null }}
 *   The shaped message (the input itself when nothing changed; the input is
 *   never written to); the lowest TTL of the answer and authority sections
 *   after shaping; and, when the answer section is empty, the lowest MINIMUM
 *   of the authority SOAs after shaping (RFC 8484 Section 5.1). Each is null
 *   when there is none or the message cannot be parsed.
 */
export function shapeTtlsWire(buf, policy) {
  const unparsed = { buf, minTtl: null, soaMinimum: null };
  if (!buf || buf.length < 12) return unparsed;
  const cap = policy.cap == null ? null : Math.max(1, clampTtl(policy.cap));
  const floor = clampTtl(policy.floor || 0);
  const negMin = clampTtl(policy.negMin || 0);
  try {
    const qdcount = (buf[4] << 8) | buf[5];
    const ancount = (buf[6] << 8) | buf[7];
    const nscount = (buf[8] << 8) | buf[9];
    const arcount = (buf[10] << 8) | buf[11];
    let off = 12;
    for (let q = 0; q < qdcount; q++) off = skipName(buf, off) + 4;

    let out = buf;
    const write = (at, v) => {
      if (readU32(out, at) === v) return;
      if (out === buf) out = new Uint8Array(buf);
      writeU32(out, at, v);
    };
    let minTtl = Infinity;
    let soaMinimum = Infinity;
    for (let r = 0; r < ancount + nscount + arcount; r++) {
      off = skipName(buf, off);
      if (off + 10 > buf.length) return unparsed;
      const rrtype = (buf[off] << 8) | buf[off + 1];
      const end = off + 10 + ((buf[off + 8] << 8) | buf[off + 9]);
      if (end > buf.length) return unparsed;
      if (rrtype !== 41) {
        let ttl = readU32(buf, off + 4);
        if (cap !== null && ttl > cap) ttl = cap;
        if (ttl < floor) ttl = floor;
        const negativeSoa = rrtype === 6 && r >= ancount && r < ancount + nscount;
        if (negativeSoa && ttl < negMin) ttl = negMin;
        write(off + 4, ttl);
        // MINIMUM is the last four octets of the SOA RDATA (RFC 1035 3.3.13);
        // the fixed fields alone take 20 octets after the two names.
        if (negativeSoa && end - (off + 10) >= 22) {
          if (policy.negMinimum && readU32(buf, end - 4) < negMin) write(end - 4, negMin);
          if (ancount === 0) soaMinimum = Math.min(soaMinimum, readU32(out, end - 4));
        }
        if (r < ancount + nscount && ttl < minTtl) minTtl = ttl;
      }
      off = end;
    }
    return {
      buf: out,
      minTtl: minTtl === Infinity ? null : minTtl,
      soaMinimum: soaMinimum === Infinity ? null : soaMinimum,
    };
  } catch {
    return unparsed;
  }
}

const DIGITS_ONLY_RE = /^[0-9]+$/;

// The MINIMUM field (the last one) of an SOA data string, or null when it is
// not a number.
function jsonSoaMinimum(data) {
  if (typeof data !== "string") return null;
  const t = data.trimEnd();
  const cut = t.lastIndexOf(" ") + 1;
  const last = t.slice(cut);
  return cut > 0 && DIGITS_ONLY_RE.test(last) ? Number(last) : null;
}

// The SOA data string with its MINIMUM field replaced by value. Only called
// once jsonSoaMinimum has read that field.
function withJsonSoaMinimum(data, value) {
  const t = data.trimEnd();
  return t.slice(0, t.lastIndexOf(" ") + 1) + value;
}

/**
 * JSON DoH counterpart of shapeTtlsWire. An SOA's MINIMUM is the last field of
 * its data string.
 *
 * @param {object} json - Parsed JSON DoH response
 * @param {{ cap: number|null, floor: number, negMin: number, negMinimum: boolean }} policy
 * @returns {{ json: object, minTtl: number|null, soaMinimum: number|null }} A
 *   new object (the input is not mutated), the lowest Answer or Authority TTL
 *   after shaping and, when there are no answers, the lowest MINIMUM of the
 *   Authority SOAs after shaping.
 */
export function shapeTtlsJson(json, policy) {
  if (!json || typeof json !== "object") return { json, minTtl: null, soaMinimum: null };
  const cap = policy.cap == null ? null : Math.max(1, clampTtl(policy.cap));
  const floor = clampTtl(policy.floor || 0);
  const negMin = clampTtl(policy.negMin || 0);
  const out = { ...json };
  const noAnswers = !Array.isArray(json.Answer) || json.Answer.length === 0;
  let minTtl = Infinity;
  let soaMinimum = Infinity;
  for (const section of ["Answer", "Authority", "Additional"]) {
    const rrs = out[section];
    if (!Array.isArray(rrs)) continue;
    out[section] = rrs.map(rr => {
      if (!rr || typeof rr !== "object" || typeof rr.TTL !== "number") return rr;
      let ttl = clampTtl(rr.TTL);
      if (cap !== null && ttl > cap) ttl = cap;
      if (ttl < floor) ttl = floor;
      const shaped = { ...rr };
      if (section === "Authority" && rr.type === 6) {
        if (ttl < negMin) ttl = negMin;
        let min = jsonSoaMinimum(rr.data);
        if (min !== null && policy.negMinimum && min < negMin) {
          shaped.data = withJsonSoaMinimum(rr.data, negMin);
          min = negMin;
        }
        if (noAnswers && min !== null && min < soaMinimum) soaMinimum = min;
      }
      shaped.TTL = ttl;
      if (section !== "Additional" && ttl < minTtl) minTtl = ttl;
      return shaped;
    });
  }
  return {
    json: out,
    minTtl: minTtl === Infinity ? null : minTtl,
    soaMinimum: soaMinimum === Infinity ? null : soaMinimum,
  };
}

// Returns the minimum TTL from a DNS wire response by scanning Answer + Authority RRs.
export function extractMinTtlWire(buf) {
  if (buf.length < 12) return null;
  try {
    const qdcount = (buf[4] << 8) | buf[5];
    const ancount = (buf[6] << 8) | buf[7];
    const nscount = (buf[8] << 8) | buf[9];
    let off = 12;
    for (let q = 0; q < qdcount; q++) { off = skipName(buf, off); off += 4; }
    let min = Infinity;
    const total = ancount + nscount;
    for (let r = 0; r < total; r++) {
      off = skipName(buf, off);
      if (off + 10 > buf.length) break;
      const ttl = readU32(buf, off + 4);
      const rdlength = (buf[off + 8] << 8) | buf[off + 9];
      if (ttl < min) min = ttl;
      off += 10 + rdlength;
    }
    return min === Infinity ? null : min;
  } catch { return null; }
}

/**
 * Build a minimal DNS wire-format query for a given name and type.
 * Used in tests to construct synthetic request bodies.
 *
 * @param {string} name - Domain name (e.g. "example.com")
 * @param {number} qtype - DNS type number (e.g. 1 for A)
 * @param {number} [id=0] - DNS transaction ID
 * @returns {Uint8Array}
 */
export function buildDnsQuery(name, qtype, id = 0) {
  const labels = name.replace(/\.$/, "").split(".");
  let nameBytes = 0;
  for (const l of labels) nameBytes += 1 + l.length;
  nameBytes += 1; // root label

  const buf = new Uint8Array(12 + nameBytes + 4);
  buf[0] = (id >> 8) & 0xff;
  buf[1] = id & 0xff;
  buf[2] = 0x01; // QR=0, Opcode=0, RD=1
  buf[3] = 0x00;
  buf[4] = 0x00; buf[5] = 0x01; // QDCOUNT=1
  buf[6] = 0x00; buf[7] = 0x00;
  buf[8] = 0x00; buf[9] = 0x00;
  buf[10] = 0x00; buf[11] = 0x00;

  let off = 12;
  for (const label of labels) {
    buf[off++] = label.length;
    for (let i = 0; i < label.length; i++) buf[off++] = label.charCodeAt(i);
  }
  buf[off++] = 0; // root
  buf[off++] = (qtype >> 8) & 0xff;
  buf[off++] = qtype & 0xff;
  buf[off++] = 0x00; // QCLASS IN high
  buf[off++] = 0x01; // QCLASS IN low
  return buf;
}

/**
 * Build a minimal DNS wire-format A-record response.
 *
 * @param {string} name - Query name
 * @param {string} ip - IPv4 address string (e.g. "1.2.3.4") or "0.0.0.0" for block
 * @param {number} [ttl=300] - TTL
 * @param {number} [rcode=0] - Response code
 * @param {number} [nscount=0] - Authority record count (for NXDOMAIN disambiguation)
 * @returns {Uint8Array}
 */
export function buildDnsResponse(name, ip, ttl = 300, rcode = 0, nscount = 0) {
  const labels = name.replace(/\.$/, "").split(".");
  let nameBytes = 0;
  for (const l of labels) nameBytes += 1 + l.length;
  nameBytes += 1;

  const isNxdomain = rcode === 3;
  const ancount = isNxdomain ? 0 : 1;
  const rdlength = 4;

  // Header(12) + Question(nameBytes + 4) + pointer(2) + type/class/ttl/rdlen(10) + rdata(4)
  // + one SOA per nscount in the authority section
  const totalSize = 12 + nameBytes + 4 + (isNxdomain ? 0 : (2 + 10 + rdlength)) + nscount * blockedSoaRR(0).length;
  const buf = new Uint8Array(totalSize);

  // Header
  buf[0] = 0; buf[1] = 0; // ID = 0
  buf[2] = 0x81; // QR=1, RD=1
  buf[3] = 0x80 | (rcode & 0x0f); // RA=1, rcode
  buf[4] = 0x00; buf[5] = 0x01; // QDCOUNT=1
  buf[6] = (ancount >> 8) & 0xff; buf[7] = ancount & 0xff;
  buf[8] = 0x00; buf[9] = nscount & 0xff; // NSCOUNT
  buf[10] = 0x00; buf[11] = 0x00;

  let off = 12;
  for (const label of labels) {
    buf[off++] = label.length;
    for (let i = 0; i < label.length; i++) buf[off++] = label.charCodeAt(i);
  }
  buf[off++] = 0;
  buf[off++] = 0x00; buf[off++] = 0x01; // QTYPE A
  buf[off++] = 0x00; buf[off++] = 0x01; // QCLASS IN

  if (!isNxdomain) {
    // Pointer to question name
    buf[off++] = 0xc0; buf[off++] = 0x0c;
    // TYPE A
    buf[off++] = 0x00; buf[off++] = 0x01;
    // CLASS IN
    buf[off++] = 0x00; buf[off++] = 0x01;
    // TTL
    buf[off++] = (ttl >> 24) & 0xff;
    buf[off++] = (ttl >> 16) & 0xff;
    buf[off++] = (ttl >> 8)  & 0xff;
    buf[off++] = ttl & 0xff;
    // RDLENGTH
    buf[off++] = 0x00; buf[off++] = 0x04;
    // RDATA
    const parts = ip.split(".");
    buf[off++] = parseInt(parts[0], 10);
    buf[off++] = parseInt(parts[1], 10);
    buf[off++] = parseInt(parts[2], 10);
    buf[off++] = parseInt(parts[3], 10);
  }

  // Authority: nscount copies of a zone SOA owned by the question name.
  for (let i = 0; i < nscount; i++) {
    const soa = blockedSoaRR(ttl, 86400);
    buf.set(soa, off);
    off += soa.length;
  }

  return buf;
}

/**
 * Build a locally generated error response carrying `rcode` for a query, e.g.
 * SERVFAIL (2) when all upstreams fail (RFC 8484 S4.2.1: returned with HTTP
 * 200, never a bare 502). The question section from queryBytes is mirrored
 * into the response; if queryBytes is absent or malformed a header-only
 * response is returned. An
 * rcode above 15 (BADVERS) is split per RFC 6891 Section 6.1.3: the low four
 * bits go in the header and the rest in an appended version-0 OPT record.
 *
 * @param {Uint8Array|null} queryBytes - Original query wire bytes (ID already zeroed)
 * @param {number} rcode
 * @returns {Uint8Array}
 */
export function buildErrorResponse(queryBytes, rcode) {
  const out = buildHeaderAndQuestion(queryBytes, rcode & 0x0f);
  return rcode > 15 ? appendOpt(out, buildOptRecord(false, [], rcode >> 4)) : out;
}

function buildHeaderAndQuestion(queryBytes, rcode) {
  const makeHeader = () => {
    const buf = new Uint8Array(12);
    buf[2] = 0x81; // QR=1, RD=1
    buf[3] = 0x80 | rcode; // RA=1, rcode
    return buf;
  };

  if (!queryBytes || queryBytes.length < 12) return makeHeader();

  try {
    const qdcount = (queryBytes[4] << 8) | queryBytes[5];
    let off = 12;
    if (qdcount === 1) {
      // The single question must be a plain one: a compression pointer in the
      // first name can only point at itself, and mirroring it would hand the
      // client a name that loops (the FORMERR reply queryRejection asks for).
      off = questionEnd(queryBytes);
    } else {
      for (let q = 0; q < qdcount; q++) {
        off = skipName(queryBytes, off);
        off += 4; // QTYPE + QCLASS
      }
    }
    // A question that runs past the query is dropped, as in buildBlockedResponse:
    // copying it short would leave QDCOUNT claiming bytes the message lacks.
    const truncated = off < 0 || off > queryBytes.length;
    const questionLen = truncated ? 0 : off - 12;
    const buf = new Uint8Array(12 + questionLen);
    buf[0] = queryBytes[0]; buf[1] = queryBytes[1]; // ID (0 per RFC 8484; restored by applyClientEdns)
    // RFC 1035 S4.1.1: OPCODE and RD bits MUST be copied from the request into the response.
    // RFC 4035 S3.1.6: CD bit MUST be copied from the request into the response.
    buf[2] = 0x80 | (queryBytes[2] & 0x79); // QR=1, OPCODE+RD mirrored from query
    buf[3] = 0x80 | (queryBytes[3] & 0x10) | rcode; // RA=1, CD mirrored, rcode
    if (!truncated) { buf[4] = queryBytes[4]; buf[5] = queryBytes[5]; } // QDCOUNT
    buf.set(queryBytes.subarray(12, 12 + questionLen), 12);
    return buf;
  } catch {
    return makeHeader();
  }
}

/**
 * Build a minimal DNS wire-format query that includes an EDNS OPT record with
 * the DO (DNSSEC OK) bit set to the supplied value.
 *
 * Convenience wrapper used in tests to verify DO-bit handling without having
 * to manually craft OPT records.
 *
 * @param {string} name - Domain name (e.g. "example.com")
 * @param {number} qtype - DNS type number (e.g. 1 for A)
 * @param {number} [id=0] - DNS transaction ID
 * @param {boolean} [doBit=true] - Value of the DO bit in the OPT record
 * @returns {Uint8Array}
 */
export function buildDnsQueryWithDo(name, qtype, id = 0, doBit = true) {
  return appendOpt(buildDnsQuery(name, qtype, id), buildOptRecord(doBit, []));
}

// ---------------------------------------------------------------------------
// DNSSEC data detection (for upstream preference)
// ---------------------------------------------------------------------------

/**
 * Check whether a DNS wire response contains DNSSEC data: the AD (Authenticated
 * Data) flag set in the header, OR any RRSIG (type 46) records in the Answer
 * or Authority sections.
 *
 * Used to prefer DNSSEC-signed upstream responses over unsigned ones.
 *
 * @param {Uint8Array} buf - DNS wire response
 * @returns {boolean}
 */
export function hasDnssecData(buf) {
  if (!buf || buf.length < 12) return false;
  // Check AD bit (bit 5 of byte 3)
  if (buf[3] & 0x20) return true;
  try {
    const qdcount = (buf[4] << 8) | buf[5];
    const ancount = (buf[6] << 8) | buf[7];
    const nscount = (buf[8] << 8) | buf[9];
    let off = 12;
    for (let q = 0; q < qdcount; q++) { off = skipName(buf, off); off += 4; }
    const total = ancount + nscount;
    for (let r = 0; r < total; r++) {
      off = skipName(buf, off);
      if (off + 10 > buf.length) break;
      const rrtype = (buf[off] << 8) | buf[off + 1];
      if (rrtype === 46) return true; // RRSIG
      const rdlength = (buf[off + 8] << 8) | buf[off + 9];
      off += 10 + rdlength;
    }
  } catch {}
  return false;
}

/**
 * Check whether a JSON DoH response contains DNSSEC data: the AD flag set,
 * OR any RRSIG (type 46) records in the Answer or Authority arrays.
 *
 * @param {object} json - Parsed JSON DoH response
 * @returns {boolean}
 */
export function hasDnssecDataJson(json) {
  if (!json) return false;
  if (json.AD) return true;
  const hasRrsig = (arr) =>
    Array.isArray(arr) && arr.some(rr => rr.type === 46);
  return hasRrsig(json.Answer) || hasRrsig(json.Authority);
}

// ---------------------------------------------------------------------------
// EDE (Extended DNS Errors, RFC 8914) option building
// ---------------------------------------------------------------------------

/**
 * Build an EDE EDNS option (code 15) with the given info-code and optional
 * extra text. Returns an option object suitable for use with buildOptRecord.
 *
 * RFC 8914 Section 2:
 *   INFO-CODE (2 bytes) + EXTRA-TEXT (variable, UTF-8)
 *
 * @param {number} infoCode - EDE info code (e.g. 15 = Blocked)
 * @param {string} [extraText=""] - Human-readable extra text
 * @returns {{ code: number, data: Uint8Array }}
 */
export function buildEdeOption(infoCode, extraText = "") {
  const textBytes = TEXT_ENCODER.encode(extraText);
  const data = new Uint8Array(2 + textBytes.length);
  data[0] = (infoCode >> 8) & 0xff;
  data[1] = infoCode & 0xff;
  data.set(textBytes, 2);
  return { code: 15, data };
}

/**
 * Inject an EDE option into a DNS wire response. Adds to existing OPT record
 * or appends a new one. Does not duplicate if an EDE option already exists.
 *
 * @param {Uint8Array} buf - DNS wire response
 * @param {number} infoCode - EDE info code
 * @param {string} [extraText=""] - Extra text for the EDE option
 * @returns {Uint8Array}
 */
export function injectEdeToResponse(buf, infoCode, extraText = "") {
  if (!buf || buf.length < 12) return buf;
  const edeOpt = buildEdeOption(infoCode, extraText);
  const opt = parseOpt(buf);
  if (opt) {
    // Added alongside any EDE already there: RFC 8914 Section 3 allows
    // several, and dnsieve appends too.
    const newOpts = [...opt.options, edeOpt];
    return replaceOpt(buf, opt, buildOptRecord(opt.doBit, newOpts, opt.extRcode));
  }
  return appendOpt(buf, buildOptRecord(false, [edeOpt]));
}

// ---------------------------------------------------------------------------
// Blocked response builders
// ---------------------------------------------------------------------------

// Synthesized SOA for NXDOMAIN and NODATA blocked responses. The proxy does
// not know the real zone, and the .invalid names (RFC 6761) cannot resolve. Its TTL and MINIMUM are both the
// blocked TTL, so a client caches the negative answer for exactly that long
// (RFC 2308 Section 5: the lesser of the two).
const BLOCKED_SOA_MNAME = "ns.dnsieve.invalid.";
const BLOCKED_SOA_RNAME = "hostmaster.dnsieve.invalid.";
const BLOCKED_SOA_TIMERS = [1, 3600, 600, 86400]; // serial refresh retry expire

/** Default TTL of a blocked reply (CLIENT_BLOCKED_CACHE_TTL_SECONDS). */
export const DEFAULT_BLOCKED_TTL = 86400;

/**
 * RDATA of the synthesized SOA in JSON DoH text form.
 *
 * @param {number} minimum - The MINIMUM field (the blocked TTL)
 * @returns {string}
 */
export function blockedSoaData(minimum) {
  return `${BLOCKED_SOA_MNAME} ${BLOCKED_SOA_RNAME} ${BLOCKED_SOA_TIMERS.join(" ")} ${clampTtl(minimum)}`;
}

// Uncompressed wire form of a name given as dotted ASCII labels.
export function encodeName(name) {
  const bytes = [];
  for (const label of name.split(".")) {
    if (!label) continue;
    const encoded = TEXT_ENCODER.encode(label);
    bytes.push(encoded.length, ...encoded);
  }
  bytes.push(0);
  return bytes;
}

const BLOCKED_SOA_NAMES = [...encodeName(BLOCKED_SOA_MNAME), ...encodeName(BLOCKED_SOA_RNAME)];

// The synthesized SOA record, owned by the question name, with the given TTL
// and MINIMUM.
function blockedSoaRR(ttl, minimum = ttl) {
  const rdata = [...BLOCKED_SOA_NAMES];
  for (const v of [...BLOCKED_SOA_TIMERS, clampTtl(minimum)]) {
    rdata.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
  }
  const rr = new Uint8Array(12 + rdata.length);
  rr.set([0xc0, 0x0c, 0x00, 0x06, 0x00, 0x01]); // owner: pointer to the question; SOA, IN
  writeU32(rr, 6, clampTtl(ttl));
  rr[10] = (rdata.length >> 8) & 0xff; rr[11] = rdata.length & 0xff;
  rr.set(rdata, 12);
  return rr;
}

/**
 * Build a DNS wire response for a blocked domain.
 *
 * Modes:
 *   "null"      - NOERROR with A=ipv4 / AAAA=ipv6 (Pi-hole NULL mode); any
 *                 other type gets NODATA with the synthesized SOA, which a
 *                 negative answer needs to be cached (RFC 2308 Section 5)
 *   "nxdomain"  - NXDOMAIN (rcode=3), empty answer, synthesized SOA authority
 *   "nodata"    - NOERROR, empty answer, synthesized SOA authority
 *   "refused"   - REFUSED (rcode=5)
 *
 * @param {Uint8Array} queryBuf - Original DNS wire query (for ID and question copy)
 * @param {string} mode - Blocking mode
 * @param {object} [opts] - Optional: { ttl, ipv4, ipv6, edeCode, edeText }.
 *   ttl is the TTL of the synthesized records and the SOA MINIMUM (default
 *   DEFAULT_BLOCKED_TTL). ipv4 and ipv6 are null mode's answers (4 and 16
 *   bytes; default 0.0.0.0 and ::). edeCode is the EDE info code to add (0 for
 *   none); without it an edeText adds code 15 (Blocked).
 * @returns {Uint8Array}
 */
export function buildBlockedResponse(queryBuf, mode, opts = {}) {
  if (!queryBuf || queryBuf.length < 12) return queryBuf;
  const ttl = clampTtl(opts.ttl ?? DEFAULT_BLOCKED_TTL);

  const queryInfo = extractQueryNameType(queryBuf);
  const qtype = queryInfo ? queryInfo.qtype : 1;

  // Extract question section from query for inclusion in response
  let qdcount = (queryBuf[4] << 8) | queryBuf[5];
  let qEnd = 12;
  for (let q = 0; q < qdcount; q++) { qEnd = skipName(queryBuf, qEnd); qEnd += 4; }
  // subarray clamps silently, so a truncated question would be emitted with
  // QDCOUNT still claiming a full one -- and the answer's 0xc00c owner-name
  // pointer would then run off the end of the question into the answer itself.
  if (qEnd > queryBuf.length) { qdcount = 0; qEnd = 12; }
  const questionSection = queryBuf.subarray(12, qEnd);

  let rcode = 0;
  let answerSection = new Uint8Array(0);
  let ancount = 0;

  let authoritySection = new Uint8Array(0);
  let nscount = 0;

  switch (mode) {
    case "nxdomain":
    case "nodata":
      rcode = mode === "nxdomain" ? 3 : 0;
      // RFC 2308 Section 5: a negative answer carries the zone SOA so that
      // downstream caches know how long to keep it. Owned by the question
      // name, so there must be a question to point at.
      if (qdcount > 0) {
        authoritySection = blockedSoaRR(ttl);
        nscount = 1;
      }
      break;
    case "refused":
      rcode = 5;
      break;
    case "null":
    default: {
      rcode = 0;
      // The synthesised answer names itself with a 0xc00c pointer to the
      // question, so without a question there is nothing valid to point at.
      if (qdcount === 0) break;
      // A=ipv4 or AAAA=ipv6 depending on query type
      const addr = qtype === 28 ? (opts.ipv6 && opts.ipv6.length === 16 ? opts.ipv6 : new Uint8Array(16))
        : qtype === 1 ? (opts.ipv4 && opts.ipv4.length === 4 ? opts.ipv4 : new Uint8Array(4))
        : null;
      if (addr) {
        answerSection = new Uint8Array(2 + 10 + addr.length);
        answerSection.set([0xc0, 0x0c, 0x00, qtype, 0x00, 0x01]); // pointer to the question; TYPE; CLASS IN
        writeU32(answerSection, 6, ttl);
        answerSection[11] = addr.length; // RDLENGTH
        answerSection.set(addr, 12);
        ancount = 1;
      } else {
        // NODATA for every other type, with the SOA nodata mode sends.
        authoritySection = blockedSoaRR(ttl);
        nscount = 1;
      }
      break;
    }
  }

  // Build the response
  const headerSize = 12;
  const buf = new Uint8Array(headerSize + questionSection.length + answerSection.length + authoritySection.length);
  // Header
  buf[0] = queryBuf[0]; buf[1] = queryBuf[1]; // copy DNS ID
  // RFC 1035 S4.1.1: OPCODE and RD bits MUST be copied from the request into the response.
  // RFC 4035 S3.1.6: CD bit MUST be copied from the request into the response.
  buf[2] = 0x80 | (queryBuf[2] & 0x79); // QR=1, OPCODE+RD mirrored from query
  buf[3] = 0x80 | (queryBuf[3] & 0x10) | (rcode & 0x0f); // RA=1, CD mirrored, rcode
  buf[4] = (qdcount >> 8) & 0xff; buf[5] = qdcount & 0xff;
  buf[6] = (ancount >> 8) & 0xff; buf[7] = ancount & 0xff;
  buf[8] = 0x00; buf[9] = nscount;
  buf[10] = 0x00; buf[11] = 0x00; // ARCOUNT=0

  buf.set(questionSection, headerSize);
  buf.set(answerSection, headerSize + questionSection.length);
  buf.set(authoritySection, headerSize + questionSection.length + answerSection.length);

  // Inject EDE if requested
  const edeCode = opts.edeCode ?? (opts.edeText ? 15 : 0); // 15 = Blocked
  if (edeCode) return injectEdeToResponse(buf, edeCode, opts.edeText || "");
  return buf;
}
