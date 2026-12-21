// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/localzone.test.js
// Locally served zones (RFC 6761, 6303, 8375, 7686, 6762, 9462, 9665) and
// minimal ANY answers (RFC 8482): the zone list, each kind of answer, the
// exclude list, and the handler answering them without an upstream.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { isLocalZone, localZoneNames, localZoneSet, localAnswer, localZoneOf, minimalAnyAnswer, LOCAL_TTL } from "../../src/localzone.js";
import { buildDnsQuery, buildDnsQueryWithDo, parseOpt, wireToJson } from "../../src/dns.js";
import { dispatch, makeFakeCache } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery, sectionCounts } from "../helpers/wire.js";

const ALL = localZoneSet([]);
const flags = (b) => ({ aa: !!(b[2] & 0x04), rd: !!(b[2] & 0x01), ra: !!(b[3] & 0x80), ad: !!(b[3] & 0x20), rcode: b[3] & 0x0f });
const counts = sectionCounts;
const json = (b) => wireToJson(b);

describe("the zone list", () => {
  it("has the special-use names", () => {
    for (const z of ["localhost", "invalid", "test", "local", "onion", "home.arpa", "resolver.arpa", "service.arpa"]) {
      expect(isLocalZone(z), z).toBe(true);
    }
  });

  it("has the IANA locally-served reverse zones", () => {
    for (const z of [
      "10.in-addr.arpa", "16.172.in-addr.arpa", "31.172.in-addr.arpa", "168.192.in-addr.arpa",
      "0.in-addr.arpa", "127.in-addr.arpa", "254.169.in-addr.arpa", "2.0.192.in-addr.arpa",
      "100.51.198.in-addr.arpa", "113.0.203.in-addr.arpa", "255.255.255.255.in-addr.arpa",
      "64.100.in-addr.arpa", "127.100.in-addr.arpa",
      "d.f.ip6.arpa", "8.e.f.ip6.arpa", "b.e.f.ip6.arpa", "8.b.d.0.1.0.0.2.ip6.arpa",
      `1.${"0.".repeat(31)}ip6.arpa`, `0.${"0.".repeat(31)}ip6.arpa`,
    ]) expect(isLocalZone(z), z).toBe(true);
  });

  it("leaves out public space and the names RFC 6761 lets resolvers forward", () => {
    for (const z of ["example", "example.com", "arpa", "in-addr.arpa", "15.172.in-addr.arpa", "32.172.in-addr.arpa",
      "63.100.in-addr.arpa", "128.100.in-addr.arpa", "c.f.ip6.arpa", "c.e.f.ip6.arpa", "lan", "home", "internal"]) {
      expect(isLocalZone(z), z).toBe(false);
    }
  });

  it("matches names in any case, with or without the trailing dot", () => {
    expect(isLocalZone("Home.ARPA.")).toBe(true);
    expect(isLocalZone(" localhost ")).toBe(true);
  });

  it("lists every zone sorted, without duplicates", () => {
    const names = localZoneNames();
    expect(names).toEqual([...new Set(names)].sort());
    // IPv4: 10, 172.16-31, 192.168, 7 others, 100.64-127; IPv6: ::, ::1, fd, fe8-feb, 2001:db8; 3 .arpa; 5 special-use.
    expect(names.length).toBe(1 + 16 + 1 + 7 + 64 + 2 + 1 + 4 + 1 + 3 + 5);
  });
});

describe("localAnswer", () => {
  it("answers localhost A and AAAA with loopback addresses", () => {
    const a = localAnswer(buildDnsQuery("localhost", 1), ALL);
    expect(json(a).Answer).toEqual([{ name: "localhost.", type: 1, TTL: LOCAL_TTL, data: "127.0.0.1" }]);
    const aaaa = localAnswer(buildDnsQuery("www.localhost", 28), ALL);
    expect(json(aaaa).Answer).toEqual([{ name: "www.localhost.", type: 28, TTL: LOCAL_TTL, data: "0:0:0:0:0:0:0:1" }]);
  });

  it("answers ANY at localhost with both addresses", () => {
    expect(json(localAnswer(buildDnsQuery("localhost", 255), ALL)).Answer.map(r => r.type)).toEqual([1, 28]);
  });

  it("answers localhost MX with NODATA and the zone SOA", () => {
    const r = localAnswer(buildDnsQuery("localhost", 15), ALL);
    expect(flags(r).rcode).toBe(0);
    expect(counts(r)).toEqual([0, 1, 0]);
    expect(json(r).Authority[0]).toMatchObject({ name: "localhost.", type: 6, TTL: LOCAL_TTL });
  });

  it.each(["invalid", "foo.invalid", "a.b.test", "printer.local", "x.onion"])("answers %s with NXDOMAIN", (name) => {
    const r = localAnswer(buildDnsQuery(name, 1), ALL);
    expect(flags(r).rcode).toBe(3);
    expect(counts(r)).toEqual([0, 1, 0]);
  });

  it("answers inside an empty zone with NXDOMAIN and at its apex with NODATA", () => {
    expect(flags(localAnswer(buildDnsQuery("1.0.168.192.in-addr.arpa", 12), ALL)).rcode).toBe(3);
    const apex = localAnswer(buildDnsQuery("home.arpa", 1), ALL);
    expect(flags(apex).rcode).toBe(0);
    expect(counts(apex)).toEqual([0, 1, 0]);
  });

  it("answers the apex SOA, NS and ANY of an empty zone", () => {
    expect(json(localAnswer(buildDnsQuery("home.arpa", 6), ALL)).Answer[0].type).toBe(6);
    expect(json(localAnswer(buildDnsQuery("home.arpa", 255), ALL)).Answer[0].type).toBe(6);
    expect(json(localAnswer(buildDnsQuery("home.arpa", 2), ALL)).Answer[0]).toMatchObject({ type: 2, data: "home.arpa." });
  });

  it("answers every name in resolver.arpa with NODATA", () => {
    const r = localAnswer(buildDnsQuery("_dns.resolver.arpa", 64), ALL);
    expect(flags(r).rcode).toBe(0);
    expect(counts(r)).toEqual([0, 1, 0]);
  });

  it("forwards the DS record at the apex of an empty zone (it lives in the parent)", () => {
    expect(localAnswer(buildDnsQuery("home.arpa", 43), ALL)).toBeNull();
    expect(localAnswer(buildDnsQuery("service.arpa", 43), ALL)).toBeNull();
    expect(localAnswer(buildDnsQuery("x.home.arpa", 43), ALL)).not.toBeNull();
  });

  it("uses RFC 6303's SOA: MNAME the zone, RNAME nobody.invalid, MINIMUM 10800", () => {
    const soa = json(localAnswer(buildDnsQuery("x.10.in-addr.arpa", 12), ALL)).Authority[0];
    expect(soa.name).toBe("10.in-addr.arpa.");
    expect(soa.data).toBe("10.in-addr.arpa. nobody.invalid. 1 3600 1200 604800 10800");
  });

  it("is authoritative, offers recursion and is never authenticated", () => {
    const q = buildDnsQuery("localhost", 1);
    q[3] |= 0x20; // AD asked
    expect(flags(localAnswer(q, ALL))).toMatchObject({ aa: true, ra: true, ad: false, rd: true });
  });

  it("keeps the client's spelling of the question (RFC 4343)", () => {
    const r = localAnswer(buildDnsQuery("LocalHost", 1), ALL);
    expect(json(r).Question[0].name).toBe("LocalHost.");
  });

  it("matches the closest enclosing zone", () => {
    expect(localZoneOf(buildDnsQuery("a.b.16.172.in-addr.arpa", 12), ALL)).toBe("16.172.in-addr.arpa");
    expect(localZoneOf(buildDnsQuery("a.15.172.in-addr.arpa", 12), ALL)).toBeNull();
  });

  it("forwards names outside every zone", () => {
    for (const name of ["example.com", "arpa", "8.8.8.8.in-addr.arpa", "localhost.example.com", "test.example"]) {
      expect(localAnswer(buildDnsQuery(name, 1), ALL), name).toBeNull();
    }
  });

  it("forwards a class other than IN", () => {
    const q = buildDnsQuery("localhost", 1);
    q[q.length - 1] = 3; // CH
    expect(localAnswer(q, ALL)).toBeNull();
  });

  it("adds no OPT record (the handler fits the reply to the client)", () => {
    expect(parseOpt(localAnswer(buildDnsQueryWithDo("localhost", 1), ALL))).toBeNull();
  });

  it("forwards excluded zones", () => {
    const set = localZoneSet(["home.arpa", "10.IN-ADDR.ARPA."]);
    expect(localAnswer(buildDnsQuery("nas.home.arpa", 1), set)).toBeNull();
    expect(localAnswer(buildDnsQuery("1.10.in-addr.arpa", 12), set)).toBeNull();
    expect(localAnswer(buildDnsQuery("localhost", 1), set)).not.toBeNull();
  });
});

describe("minimalAnyAnswer (RFC 8482)", () => {
  it("answers with one HINFO record, CPU RFC8482 and an empty OS", () => {
    const r = minimalAnyAnswer(buildDnsQuery("example.com", 255), 3600);
    expect(counts(r)).toEqual([1, 0, 0]);
    const rr = json(r).Answer[0];
    expect(rr).toMatchObject({ name: "example.com.", type: 13, TTL: 3600 });
    // HINFO RDATA: <7>RFC8482<0>
    expect([...r.slice(-9)]).toEqual([7, 82, 70, 67, 56, 52, 56, 50, 0]);
  });

  it("is not authoritative", () => {
    expect(flags(minimalAnyAnswer(buildDnsQuery("example.com", 255), 60)).aa).toBe(false);
  });

  it("uses the given TTL", () => {
    expect(json(minimalAnyAnswer(buildDnsQuery("example.com", 255), 42)).Answer[0].TTL).toBe(42);
  });

  it("returns null for other types and classes", () => {
    expect(minimalAnyAnswer(buildDnsQuery("example.com", 1), 60)).toBeNull();
    const ch = buildDnsQuery("example.com", 255);
    ch[ch.length - 1] = 3;
    expect(minimalAnyAnswer(ch, 60)).toBeNull();
  });
});

describe("the handler", () => {
  let originalFetch;
  beforeEach(() => {
    originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 0, Answer: [{ name: "x.", type: 1, TTL: 300, data: "192.0.2.9" }] }, sentQuery(u, i)));
  });
  afterEach(() => { globalThis.fetch = originalFetch; vi.restoreAllMocks(); });

  const post = (q) => new Request("https://w.example/dns-query", { method: "POST", headers: { "Content-Type": "application/dns-message" }, body: q });

  it("answers a local zone without asking an upstream or caching", async () => {
    const cache = makeFakeCache();
    const { response } = await dispatch(post(buildDnsQuery("localhost", 1, 0x7777)), { cache });
    const b = new Uint8Array(await response.arrayBuffer());
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(cache.store.size).toBe(0);
    expect((b[0] << 8) | b[1]).toBe(0x7777);
    expect([...b.slice(-4)]).toEqual([127, 0, 0, 1]);
    expect(response.headers.get("X-Local")).toBe("true");
    expect(response.headers.get("Cache-Control")).toBe(`public, max-age=${LOCAL_TTL}`);
  });

  it("keeps the local TTLs: no cache floor applies", async () => {
    const { response } = await dispatch(post(buildDnsQuery("localhost", 1)), { env: { MIN_CACHE_TTL_FLOOR: "999999" } });
    expect(json(new Uint8Array(await response.arrayBuffer())).Answer[0].TTL).toBe(LOCAL_TTL);
  });

  it("adds an OPT record for an EDNS client", async () => {
    const { response } = await dispatch(post(buildDnsQueryWithDo("x.invalid", 1, 0, true)));
    const b = new Uint8Array(await response.arrayBuffer());
    expect(flags(b).rcode).toBe(3);
    expect(parseOpt(b).doBit).toBe(true);
  });

  it("answers JSON clients", async () => {
    const { response } = await dispatch(new Request("https://w.example/dns-query?name=printer.local&type=A&cd=1"));
    const j = await response.json();
    expect(j.Status).toBe(3);
    expect(j.CD).toBe(true);
    expect(j.Authority[0].type).toBe(6);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("forwards local zones when LOCAL_ZONES_ENABLED is false", async () => {
    await dispatch(post(buildDnsQuery("localhost", 1)), { env: { LOCAL_ZONES_ENABLED: "false" } });
    expect(globalThis.fetch).toHaveBeenCalled();
  });

  it("forwards excluded zones", async () => {
    await dispatch(post(buildDnsQuery("nas.home.arpa", 1)), { env: { LOCAL_ZONES_EXCLUDE: '["home.arpa"]' } });
    expect(globalThis.fetch).toHaveBeenCalled();
  });

  it("answers ANY with HINFO without asking an upstream", async () => {
    const { response } = await dispatch(post(buildDnsQuery("example.com", 255)), { env: { ANY_TTL: "120" } });
    const j = json(new Uint8Array(await response.arrayBuffer()));
    expect(j.Answer).toEqual([{ name: "example.com.", type: 13, TTL: 120, data: expect.any(String) }]);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("answers a JSON ANY query with HINFO", async () => {
    const { response } = await dispatch(new Request("https://w.example/dns-query?name=example.com&type=ANY"));
    expect((await response.json()).Answer[0].type).toBe(13);
  });

  it("forwards ANY with ANY_QUERIES forward or minimal_udp (DoH is never UDP)", async () => {
    for (const mode of ["forward", "minimal_udp"]) {
      globalThis.fetch.mockClear();
      await dispatch(post(buildDnsQuery("example.com", 255)), { env: { ANY_QUERIES: mode } });
      expect(globalThis.fetch, mode).toHaveBeenCalled();
    }
  });

  it("answers ANY at localhost from the local zone, not with HINFO", async () => {
    const { response } = await dispatch(post(buildDnsQuery("localhost", 255)));
    expect(json(new Uint8Array(await response.arrayBuffer())).Answer.map(r => r.type)).toEqual([1, 28]);
  });
});
