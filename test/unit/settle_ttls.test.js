// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/settle_ttls.test.js
// settleTtls: the SOA of a negative answer is cached for at most its MINIMUM
// (RFC 2308 Section 5), and the Age of an HTTP response comes off every TTL
// (RFC 8484 Section 5.1). dnsieve checks the same values.

import { describe, it, expect, vi, afterEach } from "vitest";
import { buildDnsQuery, buildDnsQueryWithDo, settleTtls, wireToJson } from "../../src/dns.js";
import { dispatch, wirePost, bodyBytes } from "../helpers/worker.js";
import { wireReply, wireReplyResponse, sentQuery } from "../helpers/wire.js";

const soa = (TTL, minimum) => ({ name: "example.", type: 6, TTL, data: `ns.example. h.example. 1 2 3 4 ${minimum}` });
const a = (TTL, name = "example.") => ({ name, type: 1, TTL, data: "192.0.2.1" });

describe("settleTtls", () => {
  it.each([
    ["nothing to do", 300, 60, 60, 0, 300, 60],
    ["SOA above MINIMUM", 300, 7200, 60, 0, 300, 60],
    ["SOA below MINIMUM", 300, 60, 7200, 0, 300, 60],
    ["age", 300, 600, 600, 240, 60, 360],
    ["age above the TTL", 300, 600, 600, 500, 0, 100],
    ["MINIMUM before age", 300, 7200, 60, 100, 200, 0],
  ])("%s", (_, answer, ttl, minimum, age, wantAnswer, wantSoa) => {
    const query = buildDnsQueryWithDo("example", 1, 0, true);
    const wire = wireReply({ Answer: [a(answer), soa(ttl, minimum)], Authority: [soa(ttl, minimum)], Additional: [a(answer, "ns.example.")] }, query);
    const opt = [...wire.slice(-11)];
    const got = wireToJson(settleTtls(wire, age));
    // An SOA that was asked for is an answer like any other.
    expect(got.Answer).toEqual([a(wantAnswer), soa(Math.max(0, ttl - age), minimum)]);
    expect(got.Authority).toEqual([soa(wantSoa, minimum)]);
    // The additional address record: its TTL, length and address precede OPT.
    expect(new DataView(wire.buffer).getUint32(wire.length - 11 - 10)).toBe(wantAnswer);
    // The OPT record keeps its flags, which are where a TTL would be.
    expect([...wire.slice(-11)]).toEqual(opt);
  });

  it("leaves a message it cannot read as it is", () => {
    const wire = wireReply({ Authority: [soa(7200, 60)] }, buildDnsQuery("example", 1));
    for (let n = 0; n < wire.length; n++) {
      expect([...settleTtls(wire.slice(0, n), 10)]).toEqual([...wire.slice(0, n)]);
    }
  });
});

describe("the Age header of an upstream", () => {
  const originalFetch = globalThis.fetch;
  afterEach(() => { globalThis.fetch = originalFetch; });

  it.each([
    [null, 300], ["0", 300], ["240", 60], [" 240 ", 60], ["240, 10", 60], ["300", 0], ["500", 0],
    ["99999999999999999999", 0], ["-5", 300], ["+5", 300], ["1.5", 300], ["soon", 300], [", 240", 300],
  ])("%j leaves %i of 300 seconds", async (age, want) => {
    globalThis.fetch = vi.fn(async (u, i) => {
      const r = wireReplyResponse({ Answer: [a(300)] }, sentQuery(u, i));
      const headers = new Headers(r.headers);
      if (age !== null) headers.set("Age", age);
      return new Response(r.body, { headers });
    });
    const env = { UPSTREAM_SERVERS: '["https://u.example/dns-query"]', MIN_CACHE_TTL_FLOOR: "0" };
    const { response } = await dispatch(wirePost(buildDnsQuery("example", 1)), { env });
    expect(wireToJson(await bodyBytes(response)).Answer[0].TTL).toBe(want);
  });
});
