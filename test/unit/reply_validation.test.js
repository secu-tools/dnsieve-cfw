// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Which upstream replies count as answers, and which client queries are
// answered locally without reaching an upstream:
//   - only complete NOERROR / NXDOMAIN replies to a standard query are used;
//     FORMERR, NOTIMP, TC=1, extended rcodes and non-object JSON are failures
//     that must not win over another upstream's good answer
//   - a wire reply must answer the question that was asked (RFC 5452 S9.1)
//   - non-QUERY opcodes (NOTIMP), EDNS version > 0 (BADVERS) and queries
//     without exactly one well-formed question (FORMERR) never fan out

import { describe, it, expect, vi, afterEach } from "vitest";
import { makeFakeCache, dispatch } from "../helpers/worker.js";
import { toBase64url } from "../helpers/base64url.js";
import {
  buildDnsQuery,
  buildDnsQueryWithDo,
  buildDnsResponse,
  buildErrorResponse,
  queryRejection,
  sameQuestion,
} from "../../src/dns.js";
import { inspectWireResponse } from "../../src/signals.js";
import { queryUpstream, COOKIE_STORE } from "../../src/upstream.js";
import { getConfig } from "../../src/config.js";
import { wireReplyResponse, sentQuery } from "../helpers/wire.js";
import { wireReply } from "../helpers/wire.js";

// The JSON reply verdicts, under the default block signals.
// Classifies the wire reply that a JSON-form answer describes (see
// test/helpers/wire.js); upstream replies are always wire format.
const inspectAnswer = (json, signals = null) =>
  inspectWireResponse(wireReply(json, buildDnsQueryWithDo("example.com", 1, 0, true)), signals);
const jsonServfail = (json) => inspectAnswer(json).servfail;

const TWO_UPSTREAMS = JSON.stringify([
  "https://u1.example.com/dns-query",
  "https://u2.example.com/dns-query",
]);

const wirePost = (body) => new Request("https://w.example.com/dns-query", {
  method: "POST",
  headers: { "Content-Type": "application/dns-message" },
  body,
});

const wireResp = (body) => new Response(body, {
  status: 200, headers: { "Content-Type": "application/dns-message" },
});

// Version-0 OPT record with the given extended-rcode and version octets.
function optRecord(extRcode = 0, version = 0) {
  return new Uint8Array([0, 0x00, 0x29, 0x10, 0x00, extRcode, version, 0, 0, 0, 0]);
}

function withOpt(buf, opt) {
  const out = new Uint8Array(buf.length + opt.length);
  out.set(buf);
  out.set(opt, buf.length);
  out[11] += 1; // ARCOUNT
  return out;
}

const rcodeOf = (buf) => buf[3] & 0x0f;

afterEach(() => vi.restoreAllMocks());

// ---------------------------------------------------------------------------
// inspectWireResponse / isServerFailure
// ---------------------------------------------------------------------------

describe("inspectWireResponse rejects replies that are not answers", () => {
  const ok = () => buildDnsResponse("example.com", "1.2.3.4", 300);

  it("accepts a NOERROR reply", () => {
    expect(inspectWireResponse(ok())).toMatchObject({ blocked: false, servfail: false });
  });

  it.each([
    ["FORMERR", 1], ["NOTIMP", 4], ["YXDOMAIN", 6], ["NOTAUTH", 9], ["unassigned", 15],
  ])("treats %s as a failure", (_label, rcode) => {
    const buf = ok();
    buf[3] = (buf[3] & 0xf0) | rcode;
    expect(inspectWireResponse(buf).servfail).toBe(true);
  });

  it("treats a reply with QR=0 as a failure", () => {
    const buf = ok();
    buf[2] &= 0x7f;
    expect(inspectWireResponse(buf).servfail).toBe(true);
  });

  it("treats a non-QUERY opcode as a failure", () => {
    const buf = ok();
    buf[2] |= 0x20; // opcode 4 (NOTIFY)
    expect(inspectWireResponse(buf).servfail).toBe(true);
  });

  it("treats a truncated (TC=1) reply as a failure", () => {
    const buf = ok();
    buf[2] |= 0x02;
    expect(inspectWireResponse(buf).servfail).toBe(true);
  });

  it("treats an extended rcode in the OPT record as a failure (BADVERS)", () => {
    // BADVERS = 16: header rcode 0, OPT extended rcode 1. Read from the header
    // alone it looks like NOERROR.
    const buf = withOpt(ok(), optRecord(1));
    expect(inspectWireResponse(buf).servfail).toBe(true);
  });

  it("accepts an OPT record with no extended rcode", () => {
    expect(inspectWireResponse(withOpt(ok(), optRecord(0))).servfail).toBe(false);
  });
});

describe("isServerFailure (rcodes and TC)", () => {
  it.each([1, 2, 4, 9])("treats rcode %i as a failure", (status) => {
    expect(jsonServfail({ Status: status })).toBe(true);
  });

  it("counts REFUSED as a block under the default signals", () => {
    expect(inspectAnswer({ Status: 5 })).toMatchObject({ blocked: true, servfail: false, signal: "refused" });
  });

  it("treats a truncated (TC=1) answer as a failure", () => {
    expect(jsonServfail({ Status: 0, TC: true })).toBe(true);
  });

  it("accepts NOERROR and NXDOMAIN", () => {
    expect(jsonServfail({ Status: 0, TC: false })).toBe(false);
    expect(jsonServfail({ Status: 3 })).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// sameQuestion
// ---------------------------------------------------------------------------

describe("sameQuestion", () => {
  const q = buildDnsQuery("www.example.com", 1);

  it("matches the reply to the same question", () => {
    expect(sameQuestion(q, buildDnsResponse("www.example.com", "1.2.3.4"))).toBe(true);
  });

  it("matches across ASCII case differences (RFC 4343)", () => {
    expect(sameQuestion(q, buildDnsResponse("WWW.Example.COM", "1.2.3.4"))).toBe(true);
  });

  it("rejects a different name of the same length", () => {
    expect(sameQuestion(q, buildDnsResponse("www.examplf.com", "1.2.3.4"))).toBe(false);
  });

  it("rejects a different label split of the same length", () => {
    // "ab.c" and "a.bc" encode to the same total length; the length octets differ.
    expect(sameQuestion(buildDnsQuery("ab.c", 1), buildDnsResponse("a.bc", "1.2.3.4"))).toBe(false);
  });

  it("does not fold non-letters that differ only in bit 0x20", () => {
    // "@" (0x40) and "`" (0x60) are not letters, so they are distinct octets.
    expect(sameQuestion(buildDnsQuery("a@", 1), buildDnsResponse("a`", "1.2.3.4"))).toBe(false);
  });

  it("rejects a different QTYPE", () => {
    expect(sameQuestion(buildDnsQuery("www.example.com", 28), buildDnsResponse("www.example.com", "1.2.3.4"))).toBe(false);
  });

  it("rejects a different QCLASS", () => {
    const resp = buildDnsResponse("www.example.com", "1.2.3.4");
    resp[q.length - 1] = 3; // QCLASS CH
    expect(sameQuestion(q, resp)).toBe(false);
  });

  it("rejects a reply without exactly one question", () => {
    const none = buildDnsResponse("www.example.com", "1.2.3.4");
    none[5] = 0;
    expect(sameQuestion(q, none)).toBe(false);
    const two = buildDnsResponse("www.example.com", "1.2.3.4");
    two[5] = 2;
    expect(sameQuestion(q, two)).toBe(false);
  });

  it("rejects a reply whose question name is a compression pointer", () => {
    const resp = buildDnsResponse("www.example.com", "1.2.3.4");
    resp[12] = 0xc0; resp[13] = 0x0c;
    expect(sameQuestion(q, resp)).toBe(false);
  });

  it("rejects short or missing buffers", () => {
    expect(sameQuestion(q, new Uint8Array(12))).toBe(false);
    expect(sameQuestion(null, q)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// queryRejection / buildErrorResponse
// ---------------------------------------------------------------------------

describe("queryRejection", () => {
  it("forwards a standard query", () => {
    expect(queryRejection(buildDnsQuery("example.com", 1))).toBeNull();
    expect(queryRejection(buildDnsQueryWithDo("example.com", 1))).toBeNull();
  });

  it("answers a non-QUERY opcode with NOTIMP", () => {
    const q = buildDnsQuery("example.com", 1);
    q[2] |= 0x28; // opcode 5 (UPDATE)
    expect(queryRejection(q)).toBe(4);
  });

  it("answers an EDNS version above 0 with BADVERS", () => {
    expect(queryRejection(withOpt(buildDnsQuery("example.com", 1), optRecord(0, 1)))).toBe(16);
  });

  it("answers a query without exactly one question with FORMERR", () => {
    const none = buildDnsQuery("example.com", 1);
    none[5] = 0;
    expect(queryRejection(none)).toBe(1);
    const two = buildDnsQuery("example.com", 1);
    two[5] = 2;
    expect(queryRejection(two)).toBe(1);
  });

  it("answers a truncated or compressed question with FORMERR", () => {
    const q = buildDnsQuery("example.com", 1);
    expect(queryRejection(q.subarray(0, q.length - 2))).toBe(1);
    const ptr = buildDnsQuery("example.com", 1);
    ptr[12] = 0xc0; ptr[13] = 0x0c;
    expect(queryRejection(ptr)).toBe(1);
  });
});

describe("buildErrorResponse", () => {
  it("puts a 4-bit rcode in the header and adds no OPT", () => {
    const r = buildErrorResponse(buildDnsQuery("example.com", 1), 4);
    expect(rcodeOf(r)).toBe(4);
    expect(r[2] & 0x80).toBe(0x80); // QR=1
    expect(r[11]).toBe(0); // ARCOUNT
  });

  it("splits BADVERS between the header and a version-0 OPT record", () => {
    const q = buildDnsQuery("example.com", 1);
    const r = buildErrorResponse(q, 16);
    expect(rcodeOf(r)).toBe(0);
    expect(r[11]).toBe(1); // ARCOUNT
    const opt = r.subarray(q.length);
    expect(opt[2]).toBe(41);  // TYPE OPT
    expect(opt[5]).toBe(1);   // extended RCODE: 16 >> 4
    expect(opt[6]).toBe(0);   // EDNS version 0
    expect(inspectWireResponse(r).servfail).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// queryUpstream
// ---------------------------------------------------------------------------

// An OPT record holding one COOKIE option.
const cookieOpt = (cookie, extRcode = 0) => new Uint8Array([0, 0x00, 0x29, 0x10, 0x00, extRcode, 0, 0, 0, 0, 4 + cookie.length,
  0x00, 0x0a, 0x00, cookie.length, ...cookie]);

describe("queryUpstream validates replies", () => {
  const url = "https://u.example.com/dns-query";
  const cfg = getConfig({});

  afterEach(() => COOKIE_STORE.clear());

  it("rejects a wire reply to a different question", async () => {
    globalThis.fetch = vi.fn(async () => wireResp(buildDnsResponse("other.example.com", "1.2.3.4")));
    const r = await queryUpstream(0, url, "POST", new URL("https://w.example.com/dns-query"),
      buildDnsQuery("asked.example.com", 1), false, cfg);
    expect(r).toEqual({ index: 0, ok: false });
  });

  it("rejects a JSON body sent in reply to a wire query", async () => {
    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify({ Status: 0, Answer: [] }), {
      headers: { "Content-Type": "application/dns-json" },
    }));
    const q = buildDnsQuery("example.com", 1);
    const r = await queryUpstream(0, url, "GET",
      new URL(`https://w.example.com/dns-query?dns=${toBase64url(q)}`), null, false, cfg, q);
    expect(r).toEqual({ index: 0, ok: false });
  });

  it("JSON queries share the upstream's cookie entry with wire queries", async () => {
    // A JSON client is asked upstream over wire, with the proxy's cookie for
    // that upstream URL: one entry, not one per request format.
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 0 }, sentQuery(u, i)));
    await queryUpstream(0, url, "GET",
      new URL("https://w.example.com/dns-query?name=example.com"), null, true, cfg);
    await queryUpstream(0, url, "POST", new URL("https://w.example.com/dns-query"),
      buildDnsQuery("example.com", 1), false, cfg);
    expect([...COOKIE_STORE.keys()]).toEqual([url]);
  });

  it("rejects a JSON reply to a JSON client's query (upstreams are asked over wire)", async () => {
    globalThis.fetch = vi.fn(async () => new Response('"hello"', {
      headers: { "Content-Type": "application/dns-json" },
    }));
    const r = await queryUpstream(0, url, "GET",
      new URL("https://w.example.com/dns-query?name=example.com"), null, true, cfg);
    expect(r).toEqual({ index: 0, ok: false });
  });

  it("still learns the server cookie from a failed (BADCOOKIE) reply", async () => {
    // BADCOOKIE = 23: header rcode 7, OPT extended rcode 1. RFC 7873 S5.3: the
    // reply carries the server cookie to retry with.
    const resp = buildDnsResponse("example.com", "1.2.3.4");
    resp[3] = (resp[3] & 0xf0) | 7;
    const server = [9, 10, 11, 12, 13, 14, 15, 16];
    globalThis.fetch = vi.fn(async () => wireResp(withOpt(resp, cookieOpt([...COOKIE_STORE.get(url).client, ...server], 1))));

    const r = await queryUpstream(0, url, "POST", new URL("https://w.example.com/dns-query"),
      buildDnsQuery("example.com", 1), false, cfg);

    expect(r.ok).toBe(false);
    expect(Array.from(COOKIE_STORE.get(url).server)).toEqual(server);

    // The retry carries the proxy's client cookie followed by the learned
    // server cookie (RFC 7873 Section 5.3).
    globalThis.fetch = vi.fn(async () => wireResp(buildDnsResponse("example.com", "1.2.3.4")));
    await queryUpstream(0, url, "POST", new URL("https://w.example.com/dns-query"),
      buildDnsQuery("example.com", 1), false, cfg);
    const sent = globalThis.fetch.mock.calls[0][1].body;
    const optData = sent.subarray(buildDnsQuery("example.com", 1).length + 11);
    expect(optData[1]).toBe(10); // option code COOKIE
    expect(optData[3]).toBe(16); // 8-byte client + 8-byte server cookie
    expect(Array.from(optData.subarray(4, 12))).toEqual(Array.from(COOKIE_STORE.get(url).client));
    expect(Array.from(optData.subarray(12, 20))).toEqual(server);
    expect(optData[21]).toBe(12); // then the upstream Padding option (RFC 8467)
  });

  // RFC 7873 Section 5.3: a reply with another client cookie must be
  // discarded, and its server cookie not stored.
  const other = [1, 2, 3, 4, 5, 6, 7, 8];
  it.each([
    ["another client cookie", () => other],
    ["another client cookie and a server cookie", () => [...other, ...other]],
    ["a short cookie", (sent) => sent.slice(0, 4)],
    ["an empty cookie", () => []],
  ])("discards a reply with %s", async (_l, cookie) => {
    globalThis.fetch = vi.fn(async () => wireResp(withOpt(
      buildDnsResponse("example.com", "1.2.3.4"), cookieOpt(cookie([...COOKIE_STORE.get(url).client])))));
    const r = await queryUpstream(0, url, "POST", new URL("https://w.example.com/dns-query"),
      buildDnsQuery("example.com", 1), false, cfg);
    expect(r).toEqual({ index: 0, ok: false });
    expect(COOKIE_STORE.get(url).server).toBeNull();
  });

  it.each([
    ["the client cookie alone", () => [...COOKIE_STORE.get(url).client]],
    ["the client cookie and a server cookie", () => [...COOKIE_STORE.get(url).client, ...other]],
    ["no cookie", () => null],
  ])("accepts a reply with %s", async (_l, cookie) => {
    globalThis.fetch = vi.fn(async () => {
      const resp = buildDnsResponse("example.com", "1.2.3.4");
      const c = cookie();
      return wireResp(c ? withOpt(resp, cookieOpt(c)) : resp);
    });
    const r = await queryUpstream(0, url, "POST", new URL("https://w.example.com/dns-query"),
      buildDnsQuery("example.com", 1), false, cfg);
    expect(r.ok).toBe(true);
  });

  it("does not check cookies in strip mode, which sends none", async () => {
    globalThis.fetch = vi.fn(async () => wireResp(withOpt(buildDnsResponse("example.com", "1.2.3.4"), cookieOpt(other))));
    const r = await queryUpstream(0, url, "POST", new URL("https://w.example.com/dns-query"),
      buildDnsQuery("example.com", 1), false, getConfig({ PRIVACY_COOKIES_MODE: "strip" }));
    expect(r.ok).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// handleRequest
// ---------------------------------------------------------------------------

describe("an upstream error rcode does not beat another upstream's answer", () => {
  it.each([["FORMERR", 1], ["NOTIMP", 4]])("%s from upstream 0 loses to upstream 1", async (_l, rcode) => {
    globalThis.fetch = vi.fn(async (u) => {
      const resp = buildDnsResponse("example.com", "1.2.3.4", 300);
      if (String(u).includes("u1.")) resp[3] = (resp[3] & 0xf0) | rcode;
      return wireResp(resp);
    });
    const cache = makeFakeCache();
    const { response } = await dispatch(wirePost(buildDnsQuery("example.com", 1)), {
      cache, env: { UPSTREAM_SERVERS: TWO_UPSTREAMS },
    });
    const body = new Uint8Array(await response.arrayBuffer());
    expect(rcodeOf(body)).toBe(0);
    expect(response.headers.get("X-Upstream-Index")).toBe("1");
    // Upstream 0 gave no answer, so the fan-out is incomplete and not cached.
    expect(cache.store.size).toBe(0);
  });

  it("answers SERVFAIL even when every upstream gives the same error rcode", async () => {
    // No upstream answered, so the proxy's own reply is SERVFAIL whatever
    // the upstreams said.
    globalThis.fetch = vi.fn(async () => {
      const resp = buildDnsResponse("example.com", "1.2.3.4", 300);
      resp[3] = (resp[3] & 0xf0) | 4;
      return wireResp(resp);
    });
    const cache = makeFakeCache();
    const { response } = await dispatch(wirePost(buildDnsQuery("example.com", 1)), {
      cache, env: { UPSTREAM_SERVERS: TWO_UPSTREAMS },
    });
    expect(rcodeOf(new Uint8Array(await response.arrayBuffer()))).toBe(2);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(cache.store.size).toBe(0);
  });

  it("returns SERVFAIL when the upstreams disagree on the error", async () => {
    globalThis.fetch = vi.fn(async (u) => {
      const resp = buildDnsResponse("example.com", "1.2.3.4", 300);
      resp[3] = (resp[3] & 0xf0) | (String(u).includes("u1.") ? 1 : 4);
      return wireResp(resp);
    });
    const { response } = await dispatch(wirePost(buildDnsQuery("example.com", 1)), {
      env: { UPSTREAM_SERVERS: TWO_UPSTREAMS },
    });
    expect(rcodeOf(new Uint8Array(await response.arrayBuffer()))).toBe(2);
  });

  it("returns SERVFAIL when one upstream fails outright and the other errors", async () => {
    globalThis.fetch = vi.fn(async (u) => {
      if (String(u).includes("u1.")) return new Response("down", { status: 503 });
      const resp = buildDnsResponse("example.com", "1.2.3.4", 300);
      resp[3] = (resp[3] & 0xf0) | 4;
      return wireResp(resp);
    });
    const { response } = await dispatch(wirePost(buildDnsQuery("example.com", 1)), {
      env: { UPSTREAM_SERVERS: TWO_UPSTREAMS },
    });
    expect(rcodeOf(new Uint8Array(await response.arrayBuffer()))).toBe(2);
  });

  it("answers JSON clients Status 2 even when every upstream gives the same error", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 4 }, sentQuery(u, i)));
    const { response } = await dispatch(
      new Request("https://w.example.com/dns-query?name=example.com&type=ANY"),
      { env: { UPSTREAM_SERVERS: TWO_UPSTREAMS, ANY_QUERIES: "forward" } });
    expect((await response.json()).Status).toBe(2);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
  });
});

describe("queries the proxy answers locally", () => {
  async function send(query) {
    globalThis.fetch = vi.fn(async () => wireResp(buildDnsResponse("example.com", "1.2.3.4")));
    const cache = makeFakeCache();
    const { response } = await dispatch(wirePost(query), { cache });
    const body = new Uint8Array(await response.arrayBuffer());
    return { response, body, cache };
  }

  it("answers a non-QUERY opcode with NOTIMP without contacting an upstream", async () => {
    const q = buildDnsQuery("example.com", 1, 0x1234);
    q[2] |= 0x20; // opcode 4 (NOTIFY)
    const { response, body, cache } = await send(q);
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(rcodeOf(body)).toBe(4);
    expect((body[2] >> 3) & 0x0f).toBe(4); // opcode mirrored
    expect((body[0] << 8) | body[1]).toBe(0x1234); // client ID restored
    expect(cache.store.size).toBe(0);
  });

  it("answers an EDNS version above 0 with BADVERS", async () => {
    const { body } = await send(withOpt(buildDnsQuery("example.com", 1), optRecord(0, 1)));
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(rcodeOf(body)).toBe(0);
    expect(body[11]).toBe(1);
    expect(body[body.length - 11 + 5]).toBe(1); // OPT extended RCODE
  });

  it("answers a compressed question with FORMERR and does not echo the pointer", async () => {
    const q = buildDnsQuery("example.com", 1);
    q[12] = 0xc0; q[13] = 0x0c;
    const { body } = await send(q);
    expect(rcodeOf(body)).toBe(1);
    expect(body[5]).toBe(0); // QDCOUNT: the self-referencing name is dropped
    expect(body.length).toBe(12);
  });

  it("answers a query with no question with FORMERR", async () => {
    const q = buildDnsQuery("example.com", 1).subarray(0, 12).slice();
    q[5] = 0;
    const { body } = await send(q);
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(rcodeOf(body)).toBe(1);
  });

  it("applies the same checks to wire GET", async () => {
    const q = buildDnsQuery("example.com", 1);
    q[2] |= 0x20;
    globalThis.fetch = vi.fn();
    const { response } = await dispatch(new Request(`https://w.example.com/dns-query?dns=${toBase64url(q)}`));
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(rcodeOf(new Uint8Array(await response.arrayBuffer()))).toBe(4);
  });
});
