// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// RFC 7830 / RFC 8467 - EDNS(0) Padding, and RFC 6891 Section 6.1.1 - a
// query with more than one OPT record.
//
//   - A padded query MUST get a padded response (RFC 7830 Section 3); the
//     worker pads to a multiple of 468 octets (RFC 8467 Section 4.1).
//   - Queries sent upstream are padded to a multiple of 128 octets
//     (RFC 8467 Section 4.1) unless PRIVACY_UPSTREAM_PADDING is "false".
//   - More than one OPT record in a query MUST be answered FORMERR.

import { describe, it, expect, vi, afterEach } from "vitest";
import {
  buildDnsQuery,
  buildDnsQueryWithDo,
  parseOpt,
  padMessage,
  queryHasPadding,
  queryRejection,
  processEdnsOutgoing,
  QUERY_PADDING_BLOCK,
  RESPONSE_PADDING_BLOCK,
} from "../../src/dns.js";
import { getConfig } from "../../src/config.js";
import { makeFakeCache, dispatch } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery } from "../helpers/wire.js";

afterEach(() => vi.restoreAllMocks());

const ONE = JSON.stringify(["https://u1.example.com/dns-query"]);

// OPT record bytes with the given options.
function optRecord(options, doBit = false) {
  const rdata = options.flatMap(o => [o.code >> 8, o.code & 0xff, o.data.length >> 8, o.data.length & 0xff, ...o.data]);
  return [0, 0, 41, 0x10, 0, 0, 0, doBit ? 0x80 : 0, 0, rdata.length >> 8, rdata.length & 0xff, ...rdata];
}

// A wire query for name with one OPT record per entry of opts.
function queryWithOpts(name, qtype, ...opts) {
  const q = buildDnsQuery(name, qtype);
  const out = new Uint8Array([...q, ...opts.flat()]);
  out[11] = opts.length;
  return out;
}

const padding = (n) => ({ code: 12, data: new Array(n).fill(0) });
const paddedQuery = (name, qtype = 1) => queryWithOpts(name, qtype, optRecord([padding(20)]));

const post = (body) => new Request("https://w.example.com/dns-query", {
  method: "POST", headers: { "Content-Type": "application/dns-message" }, body,
});
const bytes = async (response) => new Uint8Array(await response.arrayBuffer());
const paddingOf = (buf) => parseOpt(buf)?.options.find(o => o.code === 12);

const answer = (name) => ({ Status: 0, Answer: [{ name: `${name}.`, type: 1, TTL: 300, data: "192.0.2.1" }] });

describe("padMessage", () => {
  it("pads to a multiple of the block, with zero octets, whatever the starting size", () => {
    for (const block of [QUERY_PADDING_BLOCK, RESPONSE_PADDING_BLOCK]) {
      for (const name of ["a.example", "a-much-longer-name.with.several.labels.example.com"]) {
        for (let i = 0; i < 20; i++) {
          const out = padMessage(buildDnsQueryWithDo(name, 1, 0, true), block);
          expect(out.length % block).toBe(0);
          const pad = paddingOf(out);
          expect(pad).toBeDefined();
          expect(pad.data.every(b => b === 0)).toBe(true);
          expect(out.length).toBeLessThan(buildDnsQueryWithDo(name, 1, 0, true).length + 2 * block + 4);
        }
      }
    }
  });

  it("varies the padded size (RFC 8467 Section 3) and keeps the other options", () => {
    const q = queryWithOpts("a.example", 1, optRecord([{ code: 10, data: [1, 2, 3, 4, 5, 6, 7, 8] }], true));
    const sizes = new Set();
    for (let i = 0; i < 200; i++) {
      const out = padMessage(q, QUERY_PADDING_BLOCK);
      sizes.add(out.length);
      const opt = parseOpt(out);
      expect(opt.doBit).toBe(true);
      expect(opt.options.map(o => o.code)).toEqual([10, 12]);
    }
    expect(sizes.size).toBeGreaterThan(1);
  });

  it("replaces a Padding option already there", () => {
    const q = queryWithOpts("a.example", 1, optRecord([padding(300)]));
    const out = padMessage(q, QUERY_PADDING_BLOCK);
    expect(parseOpt(out).options.filter(o => o.code === 12).length).toBe(1);
    expect(out.length % QUERY_PADDING_BLOCK).toBe(0);
  });

  it("leaves a message without an OPT record alone", () => {
    const q = buildDnsQuery("a.example", 1);
    expect(padMessage(q, QUERY_PADDING_BLOCK)).toBe(q);
  });

  it("never takes a message past 65535 octets", () => {
    const big = queryWithOpts("a.example", 1, optRecord([{ code: 65001, data: new Array(65400).fill(1) }]));
    const out = padMessage(big, RESPONSE_PADDING_BLOCK);
    expect(out.length).toBeLessThanOrEqual(65535);
  });
});

describe("queryHasPadding", () => {
  it("is true only for a query whose OPT record carries option 12", () => {
    expect(queryHasPadding(paddedQuery("a.example"))).toBe(true);
    expect(queryHasPadding(buildDnsQueryWithDo("a.example", 1, 0, true))).toBe(false);
    expect(queryHasPadding(buildDnsQuery("a.example", 1))).toBe(false);
    expect(queryHasPadding(null)).toBe(false);
  });
});

describe("RFC 7830 Section 3 - a padded query gets a padded response", () => {
  it("fresh and cached answers are padded to 468-octet blocks; an unpadded query's are not", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse(answer("pad.example.com"), sentQuery(u, i)));
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };
    for (const q of [paddedQuery("pad.example.com"), paddedQuery("pad.example.com")]) {
      const out = await bytes((await dispatch(post(q), { cache, env })).response);
      expect(out.length % RESPONSE_PADDING_BLOCK).toBe(0);
      expect(paddingOf(out).data.every(b => b === 0)).toBe(true);
      expect((out[6] << 8) | out[7]).toBe(1); // the answer is still there
    }
    const plain = await bytes((await dispatch(post(buildDnsQueryWithDo("pad.example.com", 1, 0, true)), { cache, env })).response);
    expect(paddingOf(plain)).toBeUndefined();
    // Padding is not part of the cache key: one upstream fetch served all three.
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
  });

  it("blocked and locally generated error replies are padded too", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 3 }, sentQuery(u, i))); // NXDOMAIN, no SOA: a block
    const blocked = await bytes((await dispatch(post(paddedQuery("blocked.example.com")), { cache: makeFakeCache(), env: { UPSTREAM_SERVERS: ONE } })).response);
    expect(blocked.length % RESPONSE_PADDING_BLOCK).toBe(0);

    const notify = paddedQuery("a.example.com");
    notify[2] = (notify[2] & 0x87) | (4 << 3); // opcode NOTIFY -> NOTIMP
    const notimp = await bytes((await dispatch(post(notify), { cache: makeFakeCache() })).response);
    expect(notimp[3] & 0x0f).toBe(4);
    expect(notimp.length % RESPONSE_PADDING_BLOCK).toBe(0);
  });

  it("the client's padding is never sent upstream; the worker's own is", async () => {
    let sent = null;
    globalThis.fetch = vi.fn(async (u, i) => { sent = sentQuery(u, i); return wireReplyResponse(answer("own.example.com"), sent); });
    const q = queryWithOpts("own.example.com", 1, optRecord([padding(77)]));
    await dispatch(post(q), { cache: makeFakeCache(), env: { UPSTREAM_SERVERS: ONE } });
    const pads = parseOpt(sent).options.filter(o => o.code === 12);
    expect(pads.length).toBe(1);
    expect(sent.length % QUERY_PADDING_BLOCK).toBe(0);
  });
});

describe("RFC 8467 Section 4.1 - upstream queries are padded to 128-octet blocks", () => {
  it("by default, for wire and JSON clients, GET and POST", async () => {
    const sent = [];
    globalThis.fetch = vi.fn(async (u, i) => { const q = sentQuery(u, i); sent.push(q); return wireReplyResponse(answer("up.example.com"), q); });
    const env = { UPSTREAM_SERVERS: ONE };
    await dispatch(post(buildDnsQuery("up.example.com", 1)), { cache: makeFakeCache(), env });
    await dispatch(new Request("https://w.example.com/dns-query?name=up.example.com&type=A",
      { headers: { Accept: "application/dns-json" } }), { cache: makeFakeCache(), env });
    const get = buildDnsQuery("up.example.com", 1);
    const b64 = btoa(String.fromCharCode(...get)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    await dispatch(new Request(`https://w.example.com/dns-query?dns=${b64}`,
      { headers: { Accept: "application/dns-message" } }), { cache: makeFakeCache(), env });
    expect(sent.length).toBe(3);
    for (const q of sent) {
      expect(q.length % QUERY_PADDING_BLOCK).toBe(0);
      expect(parseOpt(q).doBit).toBe(true);
      expect(parseOpt(q).options.at(-1).code).toBe(12);
    }
  });

  it("not when PRIVACY_UPSTREAM_PADDING is false", () => {
    const cfg = getConfig({ PRIVACY_UPSTREAM_PADDING: "false" });
    const out = processEdnsOutgoing(buildDnsQuery("a.example", 1), cfg, null);
    expect(paddingOf(out)).toBeUndefined();
    expect(parseOpt(out).doBit).toBe(true);
  });

  it("reads the setting as true/false and keeps the default for anything else", () => {
    expect(getConfig({}).PRIVACY_UPSTREAM_PADDING).toBe(true);
    expect(getConfig({ PRIVACY_UPSTREAM_PADDING: "false" }).PRIVACY_UPSTREAM_PADDING).toBe(false);
    expect(getConfig({ PRIVACY_UPSTREAM_PADDING: " FALSE " }).PRIVACY_UPSTREAM_PADDING).toBe(false);
    expect(getConfig({ PRIVACY_UPSTREAM_PADDING: "true" }).PRIVACY_UPSTREAM_PADDING).toBe(true);
    expect(getConfig({ PRIVACY_UPSTREAM_PADDING: "" }).PRIVACY_UPSTREAM_PADDING).toBe(true);
    expect(getConfig({ PRIVACY_UPSTREAM_PADDING: "no" }).PRIVACY_UPSTREAM_PADDING).toBe(true);
  });
});

describe("RFC 6891 Section 6.1.1 - more than one OPT record is FORMERR", () => {
  it("queryRejection answers FORMERR for two OPT records, and nothing for one", () => {
    expect(queryRejection(queryWithOpts("a.example", 1, optRecord([]), optRecord([])))).toBe(1);
    expect(queryRejection(queryWithOpts("a.example", 1, optRecord([], true)))).toBeNull();
    expect(queryRejection(buildDnsQuery("a.example", 1))).toBeNull();
  });

  it("counts an OPT record placed outside the Additional section", () => {
    const q = buildDnsQuery("a.example", 1);
    const opt = optRecord([]);
    const out = new Uint8Array([...q, ...opt, ...opt]);
    out[7] = 1;  // ANCOUNT: one OPT in Answer
    out[11] = 1; // ARCOUNT: one in Additional
    expect(queryRejection(out)).toBe(1);
  });

  it("is answered locally: FORMERR, the client's question, no upstream fetch", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse(answer("a.example.com"), sentQuery(u, i)));
    const q = queryWithOpts("a.example.com", 1, optRecord([], true), optRecord([], true));
    const { response } = await dispatch(post(q), { cache: makeFakeCache() });
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const out = await bytes(response);
    expect(out[3] & 0x0f).toBe(1);
    expect((out[4] << 8) | out[5]).toBe(1);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });
});
