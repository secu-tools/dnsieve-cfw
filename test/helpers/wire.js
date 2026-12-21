// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Wire-format upstream replies for tests.
//
// The worker asks every upstream over RFC 8484 wire format, JSON clients
// included, and checks that a reply answers the question it sent. Tests
// describe upstream answers in the readable JSON DoH shape ({ Status,
// Answer, Authority, ... }); wireReply encodes one as the wire reply an
// upstream would send to the actual query, echoing its question.

import { parseIP, formatIP } from "../../src/ip.js";
import { parseOpt, extractQueryNameType } from "../../src/dns.js";

const enc = new TextEncoder();

function u16(v) { return [(v >> 8) & 0xff, v & 0xff]; }
function u32(v) { return [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]; }

// Uncompressed wire form of a dotted name.
export function wireName(name) {
  const out = [];
  for (const label of String(name).replace(/\.$/, "").split(".")) {
    if (!label) continue;
    const b = enc.encode(label);
    out.push(b.length, ...b);
  }
  out.push(0);
  return out;
}

// RDATA for a record given in JSON DoH form. Types the tests only check by
// type (the DNSSEC ones) get a small well-formed placeholder.
function rdata(type, data) {
  if (data instanceof Uint8Array) return [...data];
  const text = String(data ?? "");
  switch (type) {
    case 1:
    case 28: {
      const a = parseIP(text);
      if (!a) throw new Error(`bad address ${text}`);
      return [...a];
    }
    case 2: case 5: case 12: case 39:
      return wireName(text);
    case 6: {
      // Missing fields (a test giving only the MNAME) default to zero.
      const [mname = ".", rname = ".", ...nums] = text.split(/\s+/);
      while (nums.length < 5) nums.push("0");
      return [...wireName(mname), ...wireName(rname), ...nums.slice(0, 5).flatMap(n => u32(Number(n)))];
    }
    case 15: {
      const [pref, host] = text.split(/\s+/);
      return [...u16(Number(pref)), ...wireName(host)];
    }
    case 16: {
      const b = enc.encode(text.replace(/^"|"$/g, ""));
      return [b.length, ...b];
    }
    case 43: return [...u16(1234), 8, 2, 0xde, 0xad, 0xbe, 0xef];
    case 46: return [...u16(1), 8, 2, ...u32(300), ...u32(1610000000), ...u32(1600000000), ...u16(1234), 0, 0xde, 0xad, 0xbe, 0xef];
    case 47: return [0];
    case 48: return [...u16(257), 3, 8, 0xde, 0xad, 0xbe, 0xef];
    case 50: return [1, 0, ...u16(0), 0, 1, 0xab];
    default: return [...enc.encode(text)];
  }
}

function rr(r) {
  const d = rdata(r.type, r.data);
  return [...wireName(r.name), ...u16(r.type), ...u16(1), ...u32(r.TTL ?? 300), ...u16(d.length), ...d];
}

// End offset of the first question of a wire query.
function questionEnd(q) {
  let off = 12;
  while (q[off] !== 0) off += 1 + q[off];
  return off + 5;
}

/**
 * The wire reply to `query` (the bytes the worker sent upstream) that the
 * JSON DoH object `json` describes. The question is the query's; RD, CD and
 * an OPT record with DO=1 mirror the query, as a real upstream does.
 * json.extended_dns_errors become EDE options; json.Additional records go
 * before the OPT record. json.Question is ignored.
 *
 * @param {object} json
 * @param {Uint8Array} query
 * @returns {Uint8Array}
 */
export function wireReply(json, query) {
  const q = query instanceof Uint8Array ? query : new Uint8Array(query);
  const qEnd = questionEnd(q);
  const answer = (json.Answer || []).map(rr);
  const authority = (json.Authority || []).map(rr);
  // json.Additional records come first; the OPT record, when the query had
  // one, is last.
  const additional = (json.Additional || []).map(rr);
  const hasOpt = ((q[10] << 8) | q[11]) > 0;
  if (hasOpt) {
    const options = [];
    for (const e of json.extended_dns_errors || []) {
      const t = enc.encode(e.extra_text || "");
      options.push(...u16(15), ...u16(2 + t.length), ...u16(e.info_code), ...t);
    }
    additional.push([0, ...u16(41), ...u16(1232), 0, 0, 0x80, 0, ...u16(options.length), ...options]);
  }
  const status = json.Status ?? 0;
  const header = [
    0, 0,
    0x80 | (q[2] & 0x01) | (json.TC ? 0x02 : 0),
    (json.RA === false ? 0 : 0x80) | (json.AD ? 0x20 : 0) | (q[3] & 0x10) | (status & 0x0f),
    0, 1,
    ...u16(answer.length), ...u16(authority.length), ...u16(additional.length),
  ];
  return new Uint8Array([...header, ...q.subarray(12, qEnd), ...answer.flat(), ...authority.flat(), ...additional.flat()]);
}

/**
 * Wraps a mocked upstream reply given in JSON DoH form (an object body, JSON
 * content type) as the wire reply to the query the fetch carried; any other
 * reply is returned as is. For fetch mocks written against JSON upstreams.
 *
 * @param {Response} resp
 * @param {string|Request} url
 * @param {object} [init]
 * @returns {Promise<Response>}
 */
export async function asWireUpstream(resp, url, init) {
  const ct = resp.headers.get("content-type") || "";
  if (resp.status !== 200 || !ct.includes("dns-json")) return resp;
  const json = await resp.clone().json().catch(() => null);
  if (!json || typeof json !== "object") return resp;
  return wireReplyResponse(json, sentQuery(url, init));
}

/**
 * A Response carrying wireReply(json, query).
 *
 * @param {object} json
 * @param {Uint8Array} query
 * @param {number} [status=200]
 * @returns {Response}
 */
export function wireReplyResponse(json, query, status = 200) {
  return new Response(wireReply(json, query), { status, headers: { "Content-Type": "application/dns-message" } });
}

/**
 * The wire query a fetch to an upstream carried: the POST body, or the ?dns=
 * parameter of a GET.
 *
 * @param {string|Request} url
 * @param {object} [init]
 * @returns {Uint8Array}
 */
export function sentQuery(url, init) {
  if (init && init.body) return init.body instanceof Uint8Array ? init.body : new Uint8Array(init.body);
  const u = new URL(typeof url === "string" ? url : url.url);
  const b64 = u.searchParams.get("dns").replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}

/**
 * What a wire query asks: its name (no trailing dot), QTYPE, CD bit and the
 * ECS subnet it carries ("address/length", or null without one).
 *
 * @param {Uint8Array} query
 * @returns {{ name: string, qtype: number, cd: boolean, rd: boolean, ecs: string|null }}
 */
export function describeQuery(query) {
  const q = extractQueryNameType(query);
  const opt = parseOpt(query);
  const o = opt && opt.options.find(x => x.code === 8);
  let ecs = null;
  if (o) {
    const addr = new Uint8Array(((o.data[0] << 8) | o.data[1]) === 1 ? 4 : 16);
    addr.set(o.data.subarray(4));
    ecs = `${formatIP(addr)}/${o.data[2]}`;
  }
  return { name: q.name.replace(/\.$/, "") || ".", qtype: q.qtype, cd: !!(query[3] & 0x10), rd: !!(query[2] & 0x01), ecs };
}

// The Extended DNS Error options (RFC 8914) of a reply: code and text each.
export function edeOptions(buf) {
  return (parseOpt(buf)?.options || []).filter(o => o.code === 15).map(o => ({
    code: (o.data[0] << 8) | o.data[1],
    text: new TextDecoder().decode(o.data.subarray(2)),
  }));
}

// ANCOUNT, NSCOUNT and ARCOUNT of a message.
export function sectionCounts(b) {
  return [(b[6] << 8) | b[7], (b[8] << 8) | b[9], (b[10] << 8) | b[11]];
}
