// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// The worker asks upstreams on its own terms and answers each client on the
// client's terms:
//   - The upstream query header is built by the proxy (opcode QUERY, RD=1, only
//     CD and AD from the client), so no client header bit decides what is
//     cached for everyone.
//   - JSON clients are asked upstream over wire format, under the same header
//     and EDNS privacy policy as wire clients.
//   - Every wire reply, fresh, cached or blocked, carries the client's own RD
//     and CD bits, question spelling (DNS 0x20), DO bit (RFC 3225), an OPT
//     record exactly when the query had one (RFC 6891 Section 7), and ECS only
//     when the query had one (RFC 7871).
//   - A DNAME answer without its CNAME gets the CNAME (RFC 6672).

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import {
  upstreamQueryHeader,
  buildJsonWireQuery,
  jsonQtype,
  restampReply,
  synthesizeDname,
  buildDnsQuery,
  buildDnsQueryWithDo,
  buildDnsResponse,
  parseOpt,
  wireToJson,
  extractQueryNameType,
} from "../../src/dns.js";
import { INFLIGHT_REFRESH } from "../../src/handler.js";
import { makeFakeCache, dispatch } from "../helpers/worker.js";
import { wireReply, wireReplyResponse, sentQuery, describeQuery } from "../helpers/wire.js";

const ONE = JSON.stringify(["https://u1.example.com/dns-query"]);
const TWO = JSON.stringify(["https://u1.example.com/dns-query", "https://u2.example.com/dns-query"]);

const post = (query) => new Request("https://w.example.com/dns-query", {
  method: "POST", headers: { "Content-Type": "application/dns-message" }, body: query,
});
const jsonGet = (qs) => new Request(`https://w.example.com/dns-query?${qs}`,
  { headers: { Accept: "application/dns-json" } });
const bytes = async (response) => new Uint8Array(await response.arrayBuffer());

// Wire query for name with an OPT record holding the given options.
function queryWithOptions(name, qtype, doBit, options) {
  const q = buildDnsQuery(name, qtype);
  const rdata = options.flatMap(o => [o.code >> 8, o.code & 0xff, o.data.length >> 8, o.data.length & 0xff, ...o.data]);
  const opt = [0, 0, 41, 0x10, 0, 0, 0, doBit ? 0x80 : 0, 0, rdata.length >> 8, rdata.length & 0xff, ...rdata];
  const out = new Uint8Array([...q, ...opt]);
  out[11] = 1;
  return out;
}
const ecsOption = (a, b, c, bits) => ({ code: 8, data: [0, 1, bits, 0, a, b, c] });

// The question name exactly as written in a wire message.
const rawQname = (buf) => {
  let s = "";
  for (let off = 12; buf[off] !== 0; off += 1 + buf[off]) {
    if (s) s += ".";
    s += String.fromCharCode(...buf.subarray(off + 1, off + 1 + buf[off]));
  }
  return s;
};

let originalFetch;
beforeEach(() => { originalFetch = globalThis.fetch; INFLIGHT_REFRESH.clear(); });
afterEach(() => { globalThis.fetch = originalFetch; vi.restoreAllMocks(); INFLIGHT_REFRESH.clear(); });

// ---------------------------------------------------------------------------
// #1 Proxy-built upstream header
// ---------------------------------------------------------------------------

describe("upstreamQueryHeader", () => {
  it("sets opcode QUERY and RD=1 and clears every bit but CD and AD", () => {
    const q = buildDnsQuery("example.com", 1, 0xabcd);
    q[2] = 0xff; // QR, opcode 15, AA, TC, RD
    q[3] = 0xff; // RA, Z, AD, CD, rcode 15
    const out = upstreamQueryHeader(q);
    expect([out[0], out[1]]).toEqual([0, 0]);
    expect(out[2]).toBe(0x01);
    expect(out[3]).toBe(0x30);
    expect(out.subarray(4)).toEqual(q.subarray(4));
  });

  it("turns an RD=0 query into RD=1 and keeps CD=0 / AD=0", () => {
    const q = buildDnsQuery("example.com", 1);
    q[2] &= ~0x01;
    const out = upstreamQueryHeader(q);
    expect(out[2] & 0x01).toBe(1);
    expect(out[3]).toBe(0);
  });

  it("does not modify the client's bytes", () => {
    const q = buildDnsQuery("example.com", 1, 0x1234);
    q[2] &= ~0x01;
    const before = q.slice();
    upstreamQueryHeader(q);
    expect(q).toEqual(before);
  });
});

describe("RD=0 cannot get a name cached as blocked", () => {
  // Quad9 answers a non-recursive query REFUSED, a default block signal.
  const quad9Like = () => vi.fn(async (u, i) => {
    const query = sentQuery(u, i);
    if (!(query[2] & 0x01)) return wireReplyResponse({ Status: 5 }, query);
    return wireReplyResponse({ Status: 0, Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "1.2.3.4" }] }, query);
  });

  it("asks the upstream with RD=1 and answers RD=0 to the RD=0 client", async () => {
    globalThis.fetch = quad9Like();
    const q = buildDnsQuery("example.com", 1, 0x0102);
    q[2] &= ~0x01;
    const { response } = await dispatch(post(q), { env: { UPSTREAM_SERVERS: ONE } });

    expect(describeQuery(sentQuery(...globalThis.fetch.mock.calls[0])).rd).toBe(true);
    expect(response.headers.get("X-Blocked")).toBe("false");
    const buf = await bytes(response);
    expect(buf[3] & 0x0f).toBe(0);
    expect(buf[2] & 0x01).toBe(0); // RFC 1035 4.1.1: RD copied from the query
    expect((buf[0] << 8) | buf[1]).toBe(0x0102);
  });

  it("an RD=0 query and an RD=1 query share one cache entry", async () => {
    globalThis.fetch = quad9Like();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };
    const noRd = buildDnsQuery("example.com", 1);
    noRd[2] &= ~0x01;
    await dispatch(post(noRd), { cache, env });
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env });

    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect(cache.store.size).toBe(1);
    const buf = await bytes(response);
    expect(buf[2] & 0x01).toBe(1);
    expect(response.headers.get("X-Blocked")).toBe("false");
  });

  it("a client's AD bit is passed on; RA, Z and AA are not", async () => {
    globalThis.fetch = quad9Like();
    const q = buildDnsQuery("example.com", 1);
    q[3] |= 0x80 | 0x40 | 0x20; // RA, Z, AD
    q[2] |= 0x04; // AA
    await dispatch(post(q), { env: { UPSTREAM_SERVERS: ONE } });
    // A query with AA or Z set is keyed on its exact bytes but still forwarded
    // with the proxy's header.
    const sent = sentQuery(...globalThis.fetch.mock.calls[0]);
    expect(sent[2]).toBe(0x01);
    expect(sent[3]).toBe(0x20);
  });
});

// ---------------------------------------------------------------------------
// #2 JSON clients asked upstream over wire
// ---------------------------------------------------------------------------

describe("jsonQtype", () => {
  it.each([
    ["A", 1], ["AAAA", 28], ["HTTPS", 65], ["65", 65], ["TYPE65", 65], ["65535", 65535],
  ])("%s is QTYPE %i", (t, n) => expect(jsonQtype(t)).toBe(n));

  it.each(["FOO", "65536", "TYPE65536", "-1", "1.5", "TYPE", "A A", "123456", "0", "TYPE0", "1ABC"])("%s has no QTYPE", (t) => {
    expect(jsonQtype(t)).toBeNull();
  });
});

describe("buildJsonWireQuery", () => {
  it("encodes name, type and CD as a one-question query with RD=1", () => {
    const q = buildJsonWireQuery("www.example.com", 28, true);
    expect(extractQueryNameType(q)).toEqual({ name: "www.example.com.", qtype: 28 });
    expect(q[2]).toBe(0x01);
    expect(q[3]).toBe(0x10);
    expect((q[4] << 8) | q[5]).toBe(1);
    expect((q[10] << 8) | q[11]).toBe(0);
    expect([q[q.length - 2], q[q.length - 1]]).toEqual([0, 1]); // QCLASS IN
  });

  it("encodes the root", () => {
    const q = buildJsonWireQuery(".", 2, false);
    expect(q.length).toBe(12 + 1 + 4);
    expect(q[12]).toBe(0);
  });

  it("carries a forwarded subnet in an ECS option", () => {
    const q = buildJsonWireQuery("example.com", 1, false, "1.2.3.0/24");
    expect(describeQuery(q).ecs).toBe("1.2.3.0/24");
  });

  it("encodes a non-ASCII label as its UTF-8 octets, as the key names it", () => {
    const q = buildJsonWireQuery("exam\u00ADple.com", 1, false);
    expect(Array.from(q.subarray(12, 22))).toEqual([9, 0x65, 0x78, 0x61, 0x6d, 0xc2, 0xad, 0x70, 0x6c, 0x65]);
  });

  it.each([
    ["an empty label", "a..example"],
    ["a 64-octet label", `${"a".repeat(64)}.example`],
    ["a name over 255 octets", Array(5).fill("a".repeat(63)).join(".")],
  ])("rejects %s", (_l, name) => {
    expect(buildJsonWireQuery(name, 1, false)).toBeNull();
  });

  it("accepts a 63-octet label and a 255-octet name", () => {
    const name = [..."abc"].map(c => c.repeat(63)).join(".") + "." + "d".repeat(61);
    expect(buildJsonWireQuery(name, 1, false)).not.toBeNull();
  });
});

describe("JSON clients over wire upstreams", () => {
  it("POSTs a wire query and answers in JSON", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({
      Status: 0, Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "1.2.3.4" }],
    }, sentQuery(u, i)));
    const { response } = await dispatch(jsonGet("name=example.com&type=A"), { env: { UPSTREAM_SERVERS: ONE } });

    const [url, init] = globalThis.fetch.mock.calls[0];
    expect(url).toBe("https://u1.example.com/dns-query");
    expect(init.method).toBe("POST");
    expect(init.headers["Content-Type"]).toBe("application/dns-message");
    expect(response.headers.get("content-type")).toContain("application/dns-json");
    const body = await response.json();
    expect(body.Answer[0]).toMatchObject({ name: "example.com.", type: 1, data: "1.2.3.4" });
  });

  it("sees a Quad9-style block (NXDOMAIN without SOA) that a JSON API never showed", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 3 }, sentQuery(u, i)));
    const { response } = await dispatch(jsonGet("name=ads.example&type=A"), {
      env: { UPSTREAM_SERVERS: ONE, BLOCKING_MODE: "null" },
    });
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect((await response.json()).Answer[0].data).toBe("0.0.0.0");
  });

  it("asks with DO=1 and strips DNSSEC records for a client without ?do", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({
      Status: 0,
      Answer: [
        { name: "example.com.", type: 1, TTL: 300, data: "1.2.3.4" },
        { name: "example.com.", type: 46, TTL: 300 },
      ],
    }, sentQuery(u, i)));
    const env = { UPSTREAM_SERVERS: ONE };
    const plain = await (await dispatch(jsonGet("name=example.com&type=A"), { env })).response.json();
    const withDo = await (await dispatch(jsonGet("name=example.com&type=A&do=1"), { env })).response.json();

    expect(parseOpt(sentQuery(...globalThis.fetch.mock.calls[0])).doBit).toBe(true);
    expect(plain.Answer.map(a => a.type)).toEqual([1]);
    expect(withDo.Answer.map(a => a.type)).toEqual([1, 46]);
  });

  it.each([
    ["ECS strip mode", { PRIVACY_ECS_MODE: "strip" }, null],
    ["ECS forward mode", { PRIVACY_ECS_MODE: "forward" }, "1.2.3.0/24"],
    ["ECS substitute mode", { PRIVACY_ECS_MODE: "substitute", PRIVACY_ECS_SUBNET: "8.8.8.0/24" }, "8.8.8.0/24"],
  ])("%s decides the ECS option of a JSON client's upstream query", async (_l, env, ecs) => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 0 }, sentQuery(u, i)));
    await dispatch(jsonGet("name=example.com&type=A&edns_client_subnet=1.2.3.77/24"),
      { env: { UPSTREAM_SERVERS: ONE, ...env } });
    expect(describeQuery(sentQuery(...globalThis.fetch.mock.calls[0])).ecs).toBe(ecs);
  });

  it("sends the proxy's cookie with a JSON client's query in reoriginate mode", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 0 }, sentQuery(u, i)));
    await dispatch(jsonGet("name=example.com&type=A"), { env: { UPSTREAM_SERVERS: ONE, PRIVACY_COOKIES_MODE: "reoriginate" } });
    const opt = parseOpt(sentQuery(...globalThis.fetch.mock.calls[0]));
    expect(opt.options.find(o => o.code === 10).data.length).toBe(8);
  });

  it.each([
    ["an unknown type", "name=example.com&type=FOO"],
    ["a type past 65535", "name=example.com&type=70000"],
    ["an empty label", "name=a..example.com&type=A"],
    ["a label over 63 octets", `name=${"a".repeat(64)}.com&type=A`],
  ])("answers HTTP 400 to %s without asking an upstream", async (_l, qs) => {
    globalThis.fetch = vi.fn();
    const { response, cache } = await dispatch(jsonGet(qs), { env: { UPSTREAM_SERVERS: ONE } });
    expect(response.status).toBe(400);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(cache.store.size).toBe(0);
  });

  it("accepts the RFC 3597 TYPEnnn form and a numeric type", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 0 }, sentQuery(u, i)));
    for (const t of ["TYPE65", "65"]) {
      const { response } = await dispatch(jsonGet(`name=example.com&type=${t}`), { env: { UPSTREAM_SERVERS: ONE } });
      expect(response.status).toBe(200);
    }
    for (const call of globalThis.fetch.mock.calls) expect(describeQuery(sentQuery(...call)).qtype).toBe(65);
  });
});

// ---------------------------------------------------------------------------
// #3 / #4 / #7 Replies fitted to the client's own query
// ---------------------------------------------------------------------------

describe("restampReply", () => {
  it("copies RD and CD from the query and leaves the other header bits", () => {
    const q = buildDnsQuery("example.com", 1);
    q[2] &= ~0x01; q[3] |= 0x30; // CD, and AD so the reply's AD is kept
    const r = buildDnsResponse("example.com", "1.2.3.4");
    r[3] |= 0x20; // AD
    const out = restampReply(r, q);
    expect(out[2] & 0x01).toBe(0);
    expect(out[3] & 0x10).toBe(0x10);
    expect(out[2] & 0x80).toBe(0x80);
    expect(out[3] & 0xa0).toBe(0xa0);
  });

  it("keeps AD only for a query that set DO or AD (RFC 6840 Section 5.8)", () => {
    const validated = () => { const r = buildDnsResponse("example.com", "1.2.3.4"); r[3] |= 0x20; return r; };
    const plain = buildDnsQuery("example.com", 1);
    const adQuery = buildDnsQuery("example.com", 1); adQuery[3] |= 0x20;
    const doQuery = buildDnsQueryWithDo("example.com", 1, 0, true);
    const ednsNoDo = buildDnsQueryWithDo("example.com", 1, 0, false);
    expect(restampReply(validated(), plain)[3] & 0x20).toBe(0);
    expect(restampReply(validated(), ednsNoDo)[3] & 0x20).toBe(0);
    expect(restampReply(validated(), adQuery)[3] & 0x20).toBe(0x20);
    expect(restampReply(validated(), doQuery)[3] & 0x20).toBe(0x20);
    // Never set where the upstream did not.
    expect(restampReply(buildDnsResponse("example.com", "1.2.3.4"), doQuery)[3] & 0x20).toBe(0);
  });

  it("clearing AD leaves RA, rcode and the rest of the header alone", () => {
    const r = buildDnsResponse("example.com", "1.2.3.4");
    r[3] |= 0x20; r[3] = (r[3] & 0xf0) | 3; // AD, NXDOMAIN
    const before = Array.from(r);
    const out = restampReply(r.slice(), buildDnsQuery("example.com", 1));
    expect(out[3]).toBe(before[3] & 0xdf);
    expect(out[2]).toBe(before[2]);
  });

  it("writes the client's own spelling of the question name", () => {
    const q = buildDnsQuery("ExAmPlE.CoM", 1);
    const out = restampReply(buildDnsResponse("example.com", "1.2.3.4"), q);
    expect(rawQname(out)).toBe("ExAmPlE.CoM");
  });

  it("leaves the question alone when it is not the same question", () => {
    const q = buildDnsQuery("other.com", 1);
    const out = restampReply(buildDnsResponse("example.com", "1.2.3.4"), q);
    expect(rawQname(out)).toBe("example.com");
  });

  it("removes the OPT record for a query without one", () => {
    const q = buildDnsQuery("example.com", 1);
    const r = wireReply({ Status: 0 }, buildDnsQueryWithDo("example.com", 1, 0, true));
    expect(parseOpt(restampReply(r, q))).toBeNull();
  });

  it("adds an OPT record for an EDNS query whose reply has none (RFC 6891 Section 7)", () => {
    const q = buildDnsQueryWithDo("example.com", 1, 0, true);
    const opt = parseOpt(restampReply(buildDnsResponse("example.com", "1.2.3.4"), q));
    expect(opt).not.toBeNull();
    expect(opt.doBit).toBe(true);
    expect(opt.options).toEqual([]);
  });

  it.each([true, false])("mirrors the query's DO bit (%s) (RFC 3225)", (doBit) => {
    const reply = wireReply({ Status: 0 }, buildDnsQueryWithDo("example.com", 1, 0, !doBit));
    const out = restampReply(reply, buildDnsQueryWithDo("example.com", 1, 0, doBit));
    expect(parseOpt(out).doBit).toBe(doBit);
  });

  it("removes ECS for a query without it and keeps it for one with it (RFC 7871)", () => {
    const withEcs = queryWithOptions("example.com", 1, false, [ecsOption(1, 2, 3, 24)]);
    const reply = restampReply(wireReply({ Status: 0 }, withEcs), withEcs);
    const withEcsReply = new Uint8Array([...reply]);
    // An upstream ECS option in the reply.
    const r = appendEcs(withEcsReply);
    expect(parseOpt(restampReply(r.slice(), withEcs)).options.some(o => o.code === 8)).toBe(true);
    const plain = buildDnsQueryWithDo("example.com", 1, 0, false);
    expect(parseOpt(restampReply(r.slice(), plain)).options.some(o => o.code === 8)).toBe(false);
  });

  it("removes NSID for a query without it and keeps it for one with it (RFC 5001 Section 2.2)", () => {
    const asked = queryWithOptions("example.com", 1, false, [{ code: 3, data: [] }]);
    const r = appendOption(wireReply({ Status: 0 }, asked), NSID);
    const nsid = (buf) => parseOpt(buf).options.filter(o => o.code === 3).map(o => [...o.data]);
    expect(nsid(restampReply(r.slice(), asked))).toContainEqual([0x6e, 0x31]);
    expect(nsid(restampReply(r.slice(), buildDnsQueryWithDo("example.com", 1, 0, false)))).toEqual([]);
  });

  it("keeps the other options, such as EDE, when it rewrites the OPT record", () => {
    const withDo = buildDnsQueryWithDo("example.com", 1, 0, true);
    const r = appendOption(wireReply({ Status: 0 }, withDo), [0, 15, 0, 2, 0, 15]);
    const opt = parseOpt(restampReply(r, buildDnsQueryWithDo("example.com", 1, 0, false)));
    expect(opt.doBit).toBe(false);
    expect(opt.options.map(o => [o.code, ...o.data])).toEqual([[15, 0, 15]]);
  });

  it("removes only the OPT record", () => {
    const plain = buildDnsResponse("example.com", "1.2.3.4");
    const r = new Uint8Array([...plain, 0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
    r[11] += 1;
    const q = buildDnsQuery("example.com", 1);
    expect(restampReply(r, q)).toEqual(restampReply(plain.slice(), q));
  });

  it("keeps the extended rcode when it rewrites the OPT record", () => {
    const q = buildDnsQueryWithDo("example.com", 1, 0, false);
    const r = wireReply({ Status: 0 }, buildDnsQueryWithDo("example.com", 1, 0, true));
    r[r.length - 6] = 1; // OPT TTL byte 0: extended rcode
    expect(parseOpt(restampReply(r, q)).extRcode).toBe(1);
  });

  it("returns short or missing input unchanged", () => {
    const r = buildDnsResponse("example.com", "1.2.3.4");
    expect(restampReply(r, null)).toBe(r);
    expect(restampReply(new Uint8Array(4), buildDnsQuery("a.com", 1))).toEqual(new Uint8Array(4));
  });
});

// Adds an ECS option (1.2.3.0/24, scope 24) to the OPT record at the end of a
// reply whose only additional record is that OPT.
function appendEcs(reply) {
  return appendOption(reply, [0, 8, 0, 7, 0, 1, 24, 24, 1, 2, 3]);
}

// An NSID option holding "n1".
const NSID = [0, 3, 0, 2, 0x6e, 0x31];

// Adds one option, given in wire form, to such a reply.
function appendOption(reply, option) {
  const out = new Uint8Array([...reply, ...option]);
  const rdlenOff = reply.length - 2;
  const rdlen = ((reply[rdlenOff] << 8) | reply[rdlenOff + 1]) + option.length;
  out[rdlenOff] = rdlen >> 8; out[rdlenOff + 1] = rdlen & 0xff;
  return out;
}

describe("cached and blocked replies fitted to each client", () => {
  const answer = () => vi.fn(async (u, i) => wireReplyResponse({
    Status: 0, Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "1.2.3.4" }],
  }, sentQuery(u, i)));

  it("a cache hit carries the upstream's NSID only to a client that asked for it", async () => {
    globalThis.fetch = vi.fn(async (u, i) => {
      const reply = wireReply({
        Status: 0, Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "1.2.3.4" }],
      }, buildDnsQueryWithDo("example.com", 1, 0, true));
      return new Response(appendOption(reply, NSID), { headers: { "Content-Type": "application/dns-message" } });
    });
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, PRIVACY_NSID_MODE: "forward" };
    const ask = async (q) => parseOpt(await bytes((await dispatch(post(q), { cache, env })).response)).options.map(o => o.code);
    const asking = () => queryWithOptions("example.com", 1, false, [{ code: 3, data: [] }]);
    expect(await ask(asking())).toContain(3);
    const calls = globalThis.fetch.mock.calls.length;
    expect(await ask(buildDnsQueryWithDo("example.com", 1, 0, false))).not.toContain(3);
    expect(globalThis.fetch.mock.calls.length).toBe(calls); // served from cache
  });

  it("sets RA=1 whatever the upstream says, fresh and from the cache", async () => {
    globalThis.fetch = vi.fn(async (u, i) => {
      const reply = wireReply({
        Status: 0, Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "1.2.3.4" }],
      }, sentQuery(u, i));
      reply[3] &= 0x7f;
      return new Response(reply, { headers: { "Content-Type": "application/dns-message" } });
    });
    const env = { UPSTREAM_SERVERS: ONE };
    const cache = makeFakeCache();
    for (let i = 0; i < 2; i++) {
      const buf = await bytes((await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env })).response);
      expect(buf[3] & 0x80).toBe(0x80);
    }
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    const { response } = await dispatch(jsonGet("name=example.com&type=A"), { env });
    expect((await response.json()).RA).toBe(true);
  });

  it("answers NSID itself in substitute mode on every reply, errors included", async () => {
    const env = { UPSTREAM_SERVERS: ONE, PRIVACY_NSID_MODE: "substitute", PRIVACY_NSID_VALUE: "w1" };
    const nsid = async (query) => {
      const buf = await bytes((await dispatch(post(query), { env })).response);
      return parseOpt(buf).options.filter(o => o.code === 3).map(o => String.fromCharCode(...o.data));
    };
    const asking = (name = "example.com") => queryWithOptions(name, 1, false, [{ code: 3, data: [] }]);

    globalThis.fetch = answer();
    expect(await nsid(asking())).toEqual(["w1"]);
    expect(await nsid(asking("localhost"))).toEqual(["w1"]);
    const notimp = asking(); notimp[2] |= 0x10; // opcode 2
    expect(await nsid(notimp)).toEqual(["w1"]);
    const badvers = asking(); badvers[badvers.length - 4 - 5] = 1; // EDNS version 1
    expect(await nsid(badvers)).toEqual(["w1"]);
    globalThis.fetch = vi.fn(async () => new Response("down", { status: 503 }));
    expect(await nsid(asking())).toEqual(["w1"]);
    expect(await nsid(buildDnsQueryWithDo("example.com", 1, 0, false))).toEqual([]);
  });

  it("a cache hit echoes the second client's case (DNS 0x20), not the first's", async () => {
    globalThis.fetch = answer();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };
    const first = await dispatch(post(buildDnsQuery("ExAmple.com", 1)), { cache, env });
    const second = await dispatch(post(buildDnsQuery("eXAMPLE.cOm", 1)), { cache, env });

    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect(rawQname(await bytes(first.response))).toBe("ExAmple.com");
    expect(rawQname(await bytes(second.response))).toBe("eXAMPLE.cOm");
  });

  it("a cached block built from a DO=0 query answers a DO=1 client with DO=1 (RFC 3225)", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({
      Status: 0, Answer: [{ name: "ads.example.com.", type: 1, TTL: 300, data: "0.0.0.0" }],
    }, sentQuery(u, i)));
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, BLOCKING_MODE: "nxdomain" };
    const first = await dispatch(post(buildDnsQueryWithDo("ads.example.com", 1, 0, false)), { cache, env });
    const second = await dispatch(post(buildDnsQueryWithDo("ADS.example.com", 1, 0, true)), { cache, env });
    const third = await dispatch(post(buildDnsQuery("ads.example.com", 1)), { cache, env });

    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    const b1 = await bytes(first.response);
    const b2 = await bytes(second.response);
    const b3 = await bytes(third.response);
    expect(parseOpt(b1).doBit).toBe(false);
    expect(parseOpt(b2).doBit).toBe(true);
    expect(rawQname(b2)).toBe("ADS.example.com");
    expect(b2[3] & 0x0f).toBe(3);
    expect(parseOpt(b3)).toBeNull(); // no OPT (and no EDE) without EDNS
  });

  it("a fresh block echoes the DO=1 client's DO bit", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 5 }, sentQuery(u, i)));
    const { response } = await dispatch(post(buildDnsQueryWithDo("ads.example.com", 1, 0, true)),
      { env: { UPSTREAM_SERVERS: ONE, BLOCKING_MODE: "refused", BLOCKING_EDE_CODE: "15" } });
    const opt = parseOpt(await bytes(response));
    expect(opt.doBit).toBe(true);
    expect(opt.options.some(o => o.code === 15)).toBe(true); // EDE kept
  });

  it("ECS forward mode: an upstream's ECS reaches only a client that sent ECS", async () => {
    // An upstream that puts ECS in every reply, solicited or not.
    globalThis.fetch = vi.fn(async (u, i) => {
      const reply = wireReply({ Status: 0, Answer: [{ name: "cdn.example.com.", type: 1, TTL: 300, data: "1.2.3.4" }] }, sentQuery(u, i));
      return new Response(appendEcs(reply), { headers: { "Content-Type": "application/dns-message" } });
    });
    const env = { UPSTREAM_SERVERS: ONE, PRIVACY_ECS_MODE: "forward" };
    const cache = makeFakeCache();
    const withEcs = await dispatch(post(queryWithOptions("cdn.example.com", 1, false, [ecsOption(1, 2, 3, 24)])), { cache, env });
    const without = await dispatch(post(buildDnsQueryWithDo("cdn.example.com", 1, 0, false)), { cache, env });

    expect(parseOpt(await bytes(withEcs.response)).options.some(o => o.code === 8)).toBe(true);
    expect(parseOpt(await bytes(without.response)).options.some(o => o.code === 8)).toBe(false);
  });

  it("a JSON client's answer does not leak into the wire client's question spelling", async () => {
    globalThis.fetch = answer();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: TWO };
    await dispatch(jsonGet("name=EXAMPLE.com&type=A"), { cache, env });
    const { response } = await dispatch(post(buildDnsQuery("Example.COM", 1)), { cache, env });
    expect(rawQname(await bytes(response))).toBe("Example.COM");
  });
});

// ---------------------------------------------------------------------------
// #8 DNAME synthesis (RFC 6672)
// ---------------------------------------------------------------------------

describe("AD bit per client (RFC 6840 Section 5.8)", () => {
  afterEach(() => vi.restoreAllMocks());

  it("one cached validated answer: AD only to wire clients that set DO or AD; JSON keeps its AD field", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse(
      { Status: 0, AD: true, Answer: [{ name: "ad.example.com.", type: 1, TTL: 300, data: "192.0.2.1" }] },
      sentQuery(u, i)));
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };
    const adQuery = buildDnsQuery("ad.example.com", 1); adQuery[3] |= 0x20;
    const cases = [
      [buildDnsQuery("ad.example.com", 1), 0],
      [buildDnsQueryWithDo("ad.example.com", 1, 0, false), 0],
      [buildDnsQueryWithDo("ad.example.com", 1, 0, true), 0x20],
      [adQuery, 0x20],
      [buildDnsQuery("ad.example.com", 1), 0],
    ];
    for (const [q, want] of cases) {
      const { response } = await dispatch(post(q), { cache, env });
      expect((await bytes(response))[3] & 0x20).toBe(want);
    }
    const { response } = await dispatch(jsonGet("name=ad.example.com&type=A"), { cache, env });
    expect((await response.json()).AD).toBe(true);
    expect(globalThis.fetch).toHaveBeenCalledTimes(2); // one wire entry, one JSON entry
  });
});

describe("synthesizeDname", () => {
  const q = buildDnsQuery("www.Example.com", 1);

  it("adds the CNAME after the DNAME, owned by the question, with the DNAME's TTL", () => {
    const reply = wireReply({
      Status: 0,
      Answer: [
        { name: "example.com.", type: 39, TTL: 1234, data: "example.net." },
        { name: "www.example.net.", type: 1, TTL: 300, data: "1.2.3.4" },
      ],
    }, q);
    const out = synthesizeDname(reply);
    expect((out[6] << 8) | out[7]).toBe(3);
    const json = wireToJson(out);
    expect(json.Answer.map(a => a.type)).toEqual([39, 5, 1]);
    expect(json.Answer[1]).toMatchObject({ name: "www.Example.com.", type: 5, TTL: 1234, data: "www.example.net." });
  });

  it("reads a compressed DNAME target", () => {
    // Owner example.com (pointer into the question), target "net" + pointer to "example".
    const base = wireReply({ Status: 0 }, q);
    const dname = [0xc0, 16, 0, 39, 0, 1, 0, 0, 0, 60, 0, 6, 3, 0x6e, 0x65, 0x74, 0xc0, 16];
    const reply = new Uint8Array([...base.subarray(0, 12 + 21), ...dname]);
    reply[7] = 1;
    const json = wireToJson(synthesizeDname(reply));
    expect(json.Answer[1]).toMatchObject({ type: 5, TTL: 60, data: "www.net.Example.com." });
  });

  it("adds nothing when the answer already has the CNAME", () => {
    const reply = wireReply({
      Status: 0,
      Answer: [
        { name: "example.com.", type: 39, TTL: 300, data: "example.net." },
        { name: "WWW.example.com.", type: 5, TTL: 300, data: "www.example.net." },
      ],
    }, q);
    expect(synthesizeDname(reply)).toBe(reply);
  });

  it("adds nothing for a DNAME owned by the query name itself", () => {
    const reply = wireReply({ Status: 0, Answer: [{ name: "www.example.com.", type: 39, TTL: 300, data: "example.net." }] }, q);
    expect(synthesizeDname(reply)).toBe(reply);
  });

  it("adds nothing for a DNAME that is not an ancestor of the query name", () => {
    const reply = wireReply({ Status: 0, Answer: [{ name: "other.com.", type: 39, TTL: 300, data: "example.net." }] }, q);
    expect(synthesizeDname(reply)).toBe(reply);
  });

  it("adds nothing when the synthesized name would pass 255 octets (YXDOMAIN is the upstream's)", () => {
    // www (4 octets) + four 62-octet labels (252) + root: 257 octets.
    const long = Array(4).fill("a".repeat(62)).join(".") + ".";
    const reply = wireReply({ Status: 0, Answer: [{ name: "example.com.", type: 39, TTL: 300, data: long }] }, q);
    expect(synthesizeDname(reply)).toBe(reply);
  });

  it("returns a malformed reply unchanged", () => {
    const reply = wireReply({ Status: 0, Answer: [{ name: "example.com.", type: 39, TTL: 300, data: "example.net." }] }, q);
    const cut = reply.subarray(0, reply.length - 3);
    expect(synthesizeDname(cut)).toBe(cut);
  });

  it("wire and JSON clients both get the CNAME end to end", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({
      Status: 0, Answer: [{ name: "example.com.", type: 39, TTL: 900, data: "example.net." }],
    }, sentQuery(u, i)));
    const env = { UPSTREAM_SERVERS: ONE };
    const wire = wireToJson(await bytes((await dispatch(post(buildDnsQuery("www.example.com", 1)), { env })).response));
    const json = await (await dispatch(jsonGet("name=www.example.com&type=A"), { env })).response.json();
    for (const body of [wire, json]) {
      expect(body.Answer.map(a => a.type)).toEqual([39, 5]);
      expect(body.Answer[1].data).toBe("www.example.net.");
    }
  });
});
