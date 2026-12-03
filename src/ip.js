// SPDX-License-Identifier: MIT
// dnsieve-cfw - IP address and prefix helpers
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Addresses are Uint8Arrays of 4 (IPv4) or 16 (IPv6) bytes. Parsing is strict:
// a value that is not exactly an address (or address/length) is rejected
// rather than read up to the first character that does not fit.

// A decimal number 0-999 with no leading zero: an IPv4 octet or a prefix
// length, range-checked by the caller.
const DECIMAL_RE = /^(0|[1-9][0-9]{0,2})$/;

function parseIPv4(s) {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    if (!DECIMAL_RE.test(parts[i])) return null;
    const v = Number(parts[i]);
    if (v > 255) return null;
    out[i] = v;
  }
  return out;
}

function parseIPv6(s) {
  // A zone (fe80::1%eth0) names a local interface; it is never part of an
  // address a DNS answer or an ECS option can carry.
  if (s.includes("%") || s.includes("[") || s.includes("]")) return null;
  let normalized;
  try {
    // The URL parser implements the full IPv6 text grammar, including an
    // embedded dotted quad, and serialises the result in RFC 5952 form.
    normalized = new URL(`https://[${s}]`).hostname.slice(1, -1);
  } catch {
    return null;
  }
  let groups;
  if (normalized.includes("::")) {
    const [l, r] = normalized.split("::");
    const lg = l ? l.split(":") : [];
    const rg = r ? r.split(":") : [];
    groups = [...lg, ...new Array(8 - lg.length - rg.length).fill("0"), ...rg];
  } else {
    groups = normalized.split(":");
  }
  if (groups.length !== 8) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const v = parseInt(groups[i], 16);
    out[i * 2] = (v >> 8) & 0xff;
    out[i * 2 + 1] = v & 0xff;
  }
  return out;
}

/**
 * Parse an IPv4 or IPv6 address.
 *
 * @param {string} s
 * @returns {Uint8Array|null} 4 or 16 bytes, or null when s is not an address
 */
export function parseIP(s) {
  if (typeof s !== "string" || s === "") return null;
  return s.includes(":") ? parseIPv6(s) : parseIPv4(s);
}

// Mask of the bits of byte i that a prefix of length `bits` covers.
function byteMask(i, bits) {
  const keep = Math.max(0, Math.min(8, bits - i * 8));
  return (0xff << (8 - keep)) & 0xff;
}

// Copy of addr with every bit past the first `bits` cleared.
function maskAddr(addr, bits) {
  const out = new Uint8Array(addr);
  for (let i = 0; i < out.length; i++) out[i] &= byteMask(i, bits);
  return out;
}

/**
 * Parse "address/length", or a bare address as a single-address prefix when
 * allowBare is set. Host bits past the length are cleared.
 *
 * @param {string} s
 * @param {boolean} [allowBare=false]
 * @returns {{ addr: Uint8Array, bits: number }|null}
 */
export function parsePrefix(s, allowBare = false) {
  if (typeof s !== "string") return null;
  const slash = s.indexOf("/");
  if (slash === -1) {
    if (!allowBare) return null;
    const addr = parseIP(s);
    return addr && { addr, bits: addr.length * 8 };
  }
  const addr = parseIP(s.substring(0, slash));
  const lenStr = s.substring(slash + 1);
  if (!addr || !DECIMAL_RE.test(lenStr)) return null;
  const bits = Number(lenStr);
  if (bits > addr.length * 8) return null;
  return { addr: maskAddr(addr, bits), bits };
}

/**
 * Build a prefix from an address and length, clearing host bits.
 *
 * @param {Uint8Array} addr - 4 or 16 bytes
 * @param {number} bits
 * @returns {{ addr: Uint8Array, bits: number }|null} null when bits is out of range
 */
export function makePrefix(addr, bits) {
  if (!(addr.length === 4 || addr.length === 16) || !Number.isInteger(bits) || bits < 0 || bits > addr.length * 8) return null;
  return { addr: maskAddr(addr, bits), bits };
}

/**
 * The IPv4 address an IPv4-mapped IPv6 address (::ffff:a.b.c.d) stands for,
 * or addr itself.
 *
 * @param {Uint8Array} addr
 * @returns {Uint8Array}
 */
export function unmapIP(addr) {
  return isMappedIPv4(addr) ? addr.slice(12) : addr;
}

// True for an IPv4-mapped IPv6 address (::ffff:0:0/96).
function isMappedIPv4(addr) {
  if (addr.length !== 16) return false;
  for (let i = 0; i < 10; i++) if (addr[i] !== 0) return false;
  return addr[10] === 0xff && addr[11] === 0xff;
}

/**
 * True when addr lies inside prefix. Families must match: an IPv4 address is
 * never inside an IPv6 prefix, nor the reverse.
 *
 * @param {{ addr: Uint8Array, bits: number }} prefix
 * @param {Uint8Array} addr
 * @returns {boolean}
 */
export function prefixContains(prefix, addr) {
  if (addr.length !== prefix.addr.length) return false;
  // prefix.addr has its host bits cleared (parsePrefix, makePrefix).
  for (let i = 0; i < addr.length && i * 8 < prefix.bits; i++) {
    if ((addr[i] & byteMask(i, prefix.bits)) !== prefix.addr[i]) return false;
  }
  return true;
}

/**
 * Text form of an address: dotted quad, or RFC 5952 for IPv6.
 *
 * @param {Uint8Array} addr
 * @returns {string}
 */
export function formatIP(addr) {
  if (addr.length === 4) return addr.join(".");
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(((addr[i] << 8) | addr[i + 1]).toString(16));
  return new URL(`https://[${groups.join(":")}]`).hostname.slice(1, -1);
}

/**
 * "address/length" text of a prefix.
 *
 * @param {{ addr: Uint8Array, bits: number }} prefix
 * @returns {string}
 */
export function formatPrefix(prefix) {
  return `${formatIP(prefix.addr)}/${prefix.bits}`;
}

// Ranges that are not publicly routable unicast: private, loopback,
// link-local, multicast, CGNAT, documentation, benchmarking and reserved
// (RFC 6890 and successors).
const NON_PUBLIC = [
  "0.0.0.0/8",          // "this network"
  "10.0.0.0/8",         // private
  "100.64.0.0/10",      // shared address space (CGNAT)
  "127.0.0.0/8",        // loopback
  "169.254.0.0/16",     // link-local
  "172.16.0.0/12",      // private
  "192.0.0.0/24",       // IETF protocol assignments
  "192.0.2.0/24",       // documentation (TEST-NET-1)
  "192.168.0.0/16",     // private
  "198.18.0.0/15",      // benchmarking
  "198.51.100.0/24",    // documentation (TEST-NET-2)
  "203.0.113.0/24",     // documentation (TEST-NET-3)
  "224.0.0.0/4",        // multicast
  "240.0.0.0/4",        // reserved, including broadcast
  "::/128",             // unspecified
  "::1/128",            // loopback
  "100::/64",           // discard-only
  "2001:2::/48",        // benchmarking
  "2001:db8::/32",      // documentation
  "fc00::/7",           // unique local (private)
  "fe80::/10",          // link-local
  "fec0::/10",          // deprecated site-local
  "ff00::/8",           // multicast
].map(p => parsePrefix(p));

/**
 * True when addr is a publicly routable unicast address. An IPv4-mapped IPv6
 * address is judged as the IPv4 address it carries.
 *
 * @param {Uint8Array} addr
 * @returns {boolean}
 */
export function isPublicUnicast(addr) {
  const a = unmapIP(addr);
  return !NON_PUBLIC.some(p => prefixContains(p, a));
}

/**
 * True when an EDNS Client Subnet prefix may be sent to an upstream: /0 (the
 * client asking for no subnet to be used, RFC 7871 Section 7.1.2, which
 * reveals nothing) or a publicly routable prefix. A private, loopback or
 * otherwise non-public subnet tells an upstream only how the client's network
 * is laid out, and Google Public DNS answers such a query REFUSED, which the
 * default block signals count as a block. An IPv4-mapped IPv6 prefix is not
 * sent: as an IPv4 prefix its length would be out of range.
 *
 * @param {{ addr: Uint8Array, bits: number }} prefix
 * @returns {boolean}
 */
export function isForwardableEcsPrefix(prefix) {
  if (prefix.bits === 0) return true;
  if (prefix.bits >= 96 && isMappedIPv4(prefix.addr)) return false;
  return isPublicUnicast(prefix.addr);
}
