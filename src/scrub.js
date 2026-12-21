// SPDX-License-Identifier: MIT
// dnsieve-cfw - Response scrubbing
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Removes from an upstream answer the records it should not contain, as a
// resolver's scrubber does before caching (Unbound and BIND do the same). A
// record is kept when it answers the question:
//
//   - Answer section: records at the query name and along its CNAME and
//     DNAME chain (RFC 1034 Section 3.6.2, RFC 6672), of the query type (any
//     type for an ANY query), and the CNAME and DNAME records forming the
//     chain.
//   - Authority section: SOA, NS and DS records of a zone at or above a name
//     on the chain, and NSEC and NSEC3 records within such a zone (the zone
//     of a kept SOA or NS record, or the signer of a kept signature): the
//     negative-answer and DNSSEC proofs of RFC 2308, RFC 4035 and RFC 5155.
//   - Additional section: A and AAAA records of a name a kept NS, MX, SRV,
//     SVCB or HTTPS record points to.
//
// In every section an RRSIG is kept with the RRset it covers, so a validating
// client can still validate what is left. The OPT record is untouched.

import { keyLabel, nameLabels, questionInfo } from "./dns.js";

// The most names of a CNAME/DNAME chain followed. Resolvers give up far sooner
// (most after 8 to 16 links), so a longer chain only comes from a broken or
// hostile upstream; the bound also keeps the work on a crafted answer small.
const MAX_CHAIN = 64;

const T_NS = 2, T_CNAME = 5, T_SOA = 6, T_MX = 15, T_AAAA = 28, T_SRV = 33, T_DNAME = 39;
const T_OPT = 41, T_DS = 43, T_RRSIG = 46, T_NSEC = 47, T_NSEC3 = 50, T_SVCB = 64, T_HTTPS = 65, T_ANY = 255;

// Reads the (possibly compressed) name at off: its raw labels and the offset
// just past it. Throws on a name that runs off the end, loops or is longer
// than 255 octets (RFC 1035 Section 3.1); the names a rebuilt message writes
// out in full must fit.
function readName(buf, off) {
  const { labels, offset } = nameLabels(buf, off);
  let length = 1;
  for (const label of labels) length += 1 + label.length;
  if (length > 255) throw new RangeError("bad name");
  return { labels, end: offset };
}

// The key form of a name (see keyLabel): lower case, "." for the root.
function nameKey(labels) {
  return labels.length ? labels.map(keyLabel).join(".") : ".";
}

// The key form of the name at off.
function nameKeyAt(buf, off) {
  return nameKey(readName(buf, off).labels);
}

// The name and each of its ancestors up to the root, for a name in key form.
// An escaped dot ("\.") inside a label does not end it.
function ancestors(name) {
  const out = [];
  if (name === ".") return ["."];
  let start = 0;
  for (let i = 0; i < name.length; i++) {
    if (name[i] === "\\") { i++; continue; }
    if (name[i] === ".") {
      out.push(name.slice(start));
      start = i + 1;
    }
  }
  out.push(name.slice(start), ".");
  return out;
}

// The parsed records of a message: section (0 answer, 1 authority, 2
// additional), owner name, type and the byte ranges. Null when a record cannot
// be read.
function parseRecords(buf, questionEnd) {
  const counts = [(buf[6] << 8) | buf[7], (buf[8] << 8) | buf[9], (buf[10] << 8) | buf[11]];
  const records = [];
  let off = questionEnd;
  for (let sec = 0; sec < 3; sec++) {
    for (let i = 0; i < counts[sec]; i++) {
      const start = off;
      const owner = readName(buf, off);
      off = owner.end;
      if (off + 10 > buf.length) return null;
      const type = (buf[off] << 8) | buf[off + 1];
      const rdOff = off + 10;
      const rdLen = (buf[off + 8] << 8) | buf[off + 9];
      const end = rdOff + rdLen;
      if (end > buf.length) return null;
      records.push({ sec, start, labels: owner.labels, owner: nameKey(owner.labels), type, typeOff: off, rdOff, rdLen, end });
      off = end;
    }
  }
  return off === buf.length ? records : null;
}

// The type an RRSIG covers (its first RDATA field).
function covered(buf, rr) {
  return rr.rdLen >= 2 ? (buf[rr.rdOff] << 8) | buf[rr.rdOff + 1] : -1;
}

// The RRset type a record belongs to: an RRSIG belongs with what it covers.
function setType(buf, rr) {
  return rr.type === T_RRSIG ? covered(buf, rr) : rr.type;
}

// Whether the message is one scrubbing keeps whole in the common shapes,
// checked without building any sets: answer records at the query name of the
// query type (any type for ANY) and signatures of them, no additional records
// but OPT, and in the authority section at most SOA records of a zone above
// the name (a negative answer, RFC 2308).
function isClean(buf, records, qname, qtype) {
  const zones = ancestors(qname);
  let data = false;
  let sigs = false;
  for (const rr of records) {
    if (rr.sec === 2) {
      if (rr.type !== T_OPT) return false;
      continue;
    }
    if (rr.sec === 1) {
      if (rr.type !== T_SOA || !zones.includes(rr.owner)) return false;
      continue;
    }
    if (rr.owner !== qname) return false;
    let t = rr.type;
    // A signature is kept only with what it signs, except in the answer to
    // an ANY or RRSIG query.
    if (t === T_RRSIG && qtype !== T_RRSIG) {
      t = covered(buf, rr);
      sigs = true;
    } else {
      data = true;
    }
    if (t !== qtype && qtype !== T_ANY) return false;
  }
  return !(sigs && !data && qtype !== T_ANY);
}

// The CNAME/DNAME chain of the question in the answer section: the names on
// it (the query name and each CNAME target followed from it) and the owners
// of the DNAME records it passes through. The CNAME of a CNAME query is the
// answer, not a link, so it is not followed.
function chainOf(buf, answer, qname, qtype) {
  const names = new Set([qname]);
  const dnameOwners = new Set();
  const cnames = new Map();
  const dnames = new Set();
  for (const rr of answer) {
    if (rr.type === T_CNAME) {
      const target = nameKeyAt(buf, rr.rdOff);
      if (!cnames.has(rr.owner)) cnames.set(rr.owner, []);
      cnames.get(rr.owner).push(target);
    } else if (rr.type === T_DNAME) {
      dnames.add(rr.owner);
    }
  }
  const queue = [qname];
  while (queue.length) {
    const name = queue.shift();
    for (const a of ancestors(name)) {
      if (a !== name && dnames.has(a)) dnameOwners.add(a);
    }
    if (qtype === T_CNAME) continue;
    for (const target of cnames.get(name) || []) {
      if (!names.has(target) && names.size < MAX_CHAIN) {
        names.add(target);
        queue.push(target);
      }
    }
  }
  return { names, dnameOwners };
}

// The records of rrs that keep accepts, plus each RRSIG covering a kept RRset
// (same owner and the covered type). An RRSIG keep accepts itself (the answer
// to an RRSIG query) is kept too.
function keepWithSigs(buf, rrs, keep) {
  const kept = new Set();
  for (const rr of rrs) {
    if (rr.type !== T_RRSIG && keep(rr)) kept.add(`${rr.type} ${rr.owner}`);
  }
  return rrs.filter(rr => kept.has(`${setType(buf, rr)} ${rr.owner}`) || (rr.type === T_RRSIG && keep(rr)));
}

// The name whose addresses rr invites in the additional section (RFC 1035
// Sections 3.3.9 and 3.3.11, RFC 2782, RFC 9460 Section 4.1), or null.
function additionalTarget(buf, rr) {
  switch (rr.type) {
    case T_NS: return nameKeyAt(buf, rr.rdOff);
    case T_MX: return rr.rdLen > 2 ? nameKeyAt(buf, rr.rdOff + 2) : null;
    case T_SRV: return rr.rdLen > 6 ? nameKeyAt(buf, rr.rdOff + 6) : null;
    case T_SVCB:
    case T_HTTPS: {
      if (rr.rdLen <= 2) return null;
      const target = nameKeyAt(buf, rr.rdOff + 2);
      // RFC 9460 Section 2.5: "." means the record's own owner.
      return target === "." ? rr.owner : target;
    }
    default: return null;
  }
}

// The signer name of an RRSIG (RFC 4034 Section 3.1), or null.
function signerOf(buf, rr) {
  return rr.rdLen > 18 ? nameKeyAt(buf, rr.rdOff + 18) : null;
}

/**
 * Scrub an upstream wire answer (see the top of this file). Returns the input
 * when nothing is removed, when it has not exactly one plain question, or when
 * a record cannot be read; otherwise a new message with the kept records, in
 * their order, every name written out in full (a removed record may have held
 * a name a kept one pointed to).
 *
 * @param {Uint8Array} buf - Upstream reply
 * @returns {Uint8Array}
 */
export function scrubWire(buf) {
  try {
    const q = questionInfo(buf);
    if (!q) return buf;
    const qname = q.name;
    const qtype = q.qtype;
    const records = parseRecords(buf, q.end);
    if (!records || isClean(buf, records, qname, qtype)) return buf;

    const answer = records.filter(rr => rr.sec === 0);
    const authority = records.filter(rr => rr.sec === 1);
    const additional = records.filter(rr => rr.sec === 2 && rr.type !== T_OPT);

    const chain = chainOf(buf, answer, qname, qtype);
    const keptAnswer = keepWithSigs(buf, answer, rr => {
      if (rr.type === T_CNAME) return chain.names.has(rr.owner);
      if (rr.type === T_DNAME && chain.dnameOwners.has(rr.owner)) return true;
      return chain.names.has(rr.owner) && (qtype === T_ANY || rr.type === qtype);
    });

    // Zones a name on the chain may belong to, and those of them the
    // authority section may prove things in: the ones owning an SOA or NS
    // record, or having signed a record, in the kept answer or the authority.
    const above = new Set();
    for (const name of chain.names) for (const a of ancestors(name)) above.add(a);
    const zones = new Set();
    for (const rr of [...keptAnswer, ...authority]) {
      const zone = rr.type === T_SOA || rr.type === T_NS ? rr.owner : rr.type === T_RRSIG ? signerOf(buf, rr) : null;
      if (zone !== null && above.has(zone)) zones.add(zone);
    }
    const keptAuthority = keepWithSigs(buf, authority, rr => {
      if (rr.type === T_SOA || rr.type === T_NS || rr.type === T_DS) return above.has(rr.owner);
      if (rr.type === T_NSEC || rr.type === T_NSEC3) return ancestors(rr.owner).some(a => zones.has(a));
      return false;
    });

    const targets = new Set();
    for (const rr of [...keptAnswer, ...keptAuthority]) {
      const t = additionalTarget(buf, rr);
      if (t !== null) targets.add(t);
    }
    const keptAdditional = keepWithSigs(buf, additional, rr => (rr.type === 1 || rr.type === T_AAAA) && targets.has(rr.owner));

    const keep = new Set([...keptAnswer, ...keptAuthority, ...keptAdditional]);
    if (keep.size === answer.length + authority.length + additional.length) return buf;
    return rebuild(buf, q.end, records.filter(rr => keep.has(rr) || rr.type === T_OPT && rr.sec === 2));
  } catch {
    return buf;
  }
}

// RDATA layouts of the types whose RDATA may hold compressed names (RFC 3597
// Section 4): the fields before each name ("n"), as fixed byte counts.
const NAME_LAYOUTS = new Map([
  [2, ["n"]], [3, ["n"]], [4, ["n"]], [5, ["n"]], [7, ["n"]], [8, ["n"]], [9, ["n"]], [12, ["n"]], [39, ["n"]],
  [6, ["n", "n", 20]],     // SOA
  [14, ["n", "n"]],        // MINFO
  [17, ["n", "n"]],        // RP
  [15, [2, "n"]],          // MX
  [18, [2, "n"]],          // AFSDB
  [21, [2, "n"]],          // RT
  [26, [2, "n", "n"]],     // PX
  [33, [6, "n"]],          // SRV
]);

function wireLabels(labels) {
  const out = [];
  for (const l of labels) out.push(l.length, ...l);
  out.push(0);
  return out;
}

// The RDATA of rr with every name written out in full.
function expandRdata(buf, rr) {
  const raw = buf.subarray(rr.rdOff, rr.end);
  const layout = NAME_LAYOUTS.get(rr.type);
  if (!layout) return [...raw];
  const out = [];
  let off = rr.rdOff;
  for (const field of layout) {
    if (field === "n") {
      const n = readName(buf, off);
      if (n.end > rr.end) throw new RangeError("bad rdata");
      out.push(...wireLabels(n.labels));
      off = n.end;
    } else {
      if (off + field > rr.end) throw new RangeError("bad rdata");
      out.push(...buf.subarray(off, off + field));
      off += field;
    }
  }
  if (off !== rr.end) throw new RangeError("bad rdata");
  return out;
}

// A new message: buf's header and question, then the given records, each name
// written out in full. Throws when the result would not fit a DNS message.
function rebuild(buf, questionEnd, records) {
  const counts = [0, 0, 0];
  const parts = [];
  let size = questionEnd;
  for (const rr of records) {
    const rdata = expandRdata(buf, rr);
    const bytes = [...wireLabels(rr.labels), ...buf.subarray(rr.typeOff, rr.typeOff + 8), (rdata.length >> 8) & 0xff, rdata.length & 0xff, ...rdata];
    counts[rr.sec]++;
    parts.push(bytes);
    size += bytes.length;
  }
  if (size > 65535) throw new RangeError("too large");
  const out = new Uint8Array(size);
  out.set(buf.subarray(0, questionEnd));
  let w = questionEnd;
  for (const p of parts) { out.set(p, w); w += p.length; }
  for (let s = 0; s < 3; s++) { out[6 + s * 2] = (counts[s] >> 8) & 0xff; out[7 + s * 2] = counts[s] & 0xff; }
  return out;
}
