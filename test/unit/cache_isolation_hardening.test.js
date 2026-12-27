// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// The edge cache is shared by every client on a profile, so any input that
// changes what an upstream answers must either appear in the cache key or keep
// the answer out of the shared cache. Two ways that failed:
//
//   - UTS-46 mapping is many-to-one. It deletes ignorable code points and maps
//     compatibility forms onto ".", so distinct spellings folded onto one key
//     while the upstream was queried with the unmapped bytes.
//   - In ECS forward mode the client's subnet changes the answer but never
//     reached the key.

import { describe, it, expect, vi, afterEach } from "vitest";
import { buildCacheKey } from "../../src/cache.js";
import { makeFakeCache, dispatch } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery, describeQuery } from "../helpers/wire.js";

const ONE = JSON.stringify(["https://u1.example.com/dns-query"]);
const jsonGet = (qs) => new Request(`https://w.example.com/dns-query?${qs}`,
  { headers: { Accept: "application/dns-json" } });
const keyFor = (name) => buildCacheKey("000000",
  new URL(`https://w.example.com/dns-query?name=${encodeURIComponent(name)}&type=A`), null).url;

afterEach(() => vi.restoreAllMocks());

describe("a Unicode JSON name is looked up in its ASCII form (RFC 5891)", () => {
  // Answers each name with its own address, and records the names asked.
  const upstream = (asked) => vi.fn(async (u, init) => {
    const query = sentQuery(u, init);
    const n = describeQuery(query).name;
    asked.push(n);
    return wireReplyResponse({
      Status: 0,
      Answer: [{ name: `${n}.`, type: 1, TTL: 300, data: n === "example.com" ? "1.1.1.1" : "6.6.6.6" }],
    }, query);
  });
  const env = { UPSTREAM_SERVERS: ONE };
  const ask = (name, cache) => dispatch(jsonGet(`name=${encodeURIComponent(name)}&type=A`), { cache, env });

  it.each([
    ["an IDN", "m\u00fcnchen.de", "xn--mnchen-3ya.de"],
    ["capitals and a trailing dot", "M\u00dcNCHEN.DE.", "xn--mnchen-3ya.de"],
    ["a combining diaeresis", "mu\u0308nchen.de", "xn--mnchen-3ya.de"],
    ["sharp s, kept by IDNA 2008", "fa\u00df.de", "xn--fa-hia.de"],
    ["an underscore label", "_dmarc.m\u00fcnchen.de", "_dmarc.xn--mnchen-3ya.de"],
    ["a slash in another label (RFC 2317)", "a/b.m\u00fcnchen.de", "a/b.xn--mnchen-3ya.de"],
    ["a hyphen at either end, which only registration forbids", "-\u00fc.\u00fc-.example", "xn----eha.xn----dha.example"],
    ["ASCII labels beside an IDN, as typed", "-a.r3---sn.m\u00fcnchen.de", "-a.r3---sn.xn--mnchen-3ya.de"],
    ["an ASCII label beside a right-to-left one", "_dmarc.\u05d0\u05d1.example", "_dmarc.xn--4dbc.example"],
    ["a newer Arabic letter", "\u0870.example", "xn--cxb.example"],
    ["a Hebrew label ending in geresh", "\u05d0\u05f3.example", "xn--4db4e.example"],
    ["a right-to-left label ending in a digit", "\u05d0-1.example", "xn---1-uld.example"],
    ["a Greek mark that maps to a letter", "\u0345c.example", "xn--c-fmb.example"],
    ["a joiner after a virama (RFC 5892 Appendix A)", "\u0915\u094d\u200d\u0937.example", "xn--11b2ezcw70k.example"],
    ["a middle dot, allowed on lookup", "l\u00b7l.example", "xn--ll-0ea.example"],
    ["a label of 63 octets", `${"\u4f8b".repeat(57)}.example`, `xn--fsq${"a".repeat(56)}.example`],
    ["ignorable characters beyond 63 octets", `m\u00fc${"\u00ad".repeat(200)}nchen.de`, "xn--mnchen-3ya.de"],
    ["several Unicode labels", "\u4f8b\u3048.\u30c6\u30b9\u30c8", "xn--r8jz45g.xn--zckzah"],
    ["ideographic full stop U+3002", "m\u00fcnchen\u3002de", "xn--mnchen-3ya.de"],
    ["ideographic full stop at the end", "example.com\u3002", "example.com"],
    ["fullwidth full stop U+FF0E", "example\uff0ecom", "example.com"],
    ["halfwidth full stop U+FF61", "example\uff61com", "example.com"],
    ["fullwidth letter", "\uff45xample.com", "example.com"],
    ["fullwidth digits", "\uff11\uff12", "12"],
    ["soft hyphen U+00AD", "exam\u00adple.com", "example.com"],
    ["zero-width space U+200B", "exam\u200bple.com", "example.com"],
    ["BOM U+FEFF", "exam\ufeffple.com", "example.com"],
    ["word joiner U+2060", "exam\u2060ple.com", "example.com"],
    ["Kelvin sign U+212A", "faceboo\u212a.com", "facebook.com"],
  ])("%s", async (_label, name, want) => {
    const asked = [];
    globalThis.fetch = upstream(asked);
    const cache = makeFakeCache();
    const { response } = await ask(name, cache);
    const body = await response.json();
    expect(asked).toEqual([want]);
    expect(body.Question[0].name).toBe(`${want}.`);
    expect(body.Answer[0].name).toBe(`${want}.`);
    // The ASCII form shares its entry, and its answer.
    const second = await (await ask(want, cache)).response.json();
    expect(asked).toEqual([want]);
    expect(second.Answer[0].data).toBe(want === "example.com" ? "1.1.1.1" : "6.6.6.6");
    expect(keyFor(name)).toBe(keyFor(want));
  });

  it.each([
    ["a disallowed character", "a\ufffd.example"],
    ["a symbol", "i\u2764.example"],
    ["an emoji", "\u{1f4a9}.example"],
    ["Arabic tatweel (RFC 5892 Section 2.6)", "\u0628\u0640\u0628.example"],
    ["conjoining Hangul Jamo (RFC 5892 Section 2.9)", "\u1100.example"],
    ["a mark for symbols (RFC 5892 Section 2.4)", "a\u20d0.example"],
    ["\"--\" in the third and fourth positions", "ab--\u00fc.example"],
    ["\"--\" there once mapped", "a\u00adb--\u00fc.example"],
    ["a combining mark first", "\u0301a.example"],
    ["a joiner out of context", "a\u200db.example"],
    ["a label of mixed direction (RFC 5893)", "a\u05d0.example"],
    ["the same with a newer Arabic letter", "a\u0870b.example"],
    ["a newer Arabic letter after a digit", "1\u0870.example"],
    ["a newer Arabic letter before a Latin one", "\u0870a.example"],
    ["European and Arabic digits in one label", "\u05d01\u0661.example"],
    ["a label of Arabic digits only", "\u0661.example"],
    ["a newer combining mark first", "\u0897.example"],
    ["an underscore beside a Unicode character", "a_\u00fc.example"],
    ["a malformed A-label", "xn--zz\u00fc.example"],
    ["a label over 63 octets", `${"\u00fc".repeat(64)}.example`],
    ["a right-to-left label far over 63 octets", `\u05d0${"\u2469".repeat(900)}.example`],
    ["a label that maps to nothing", "\u00ad.example"],
    ["a space beside a Unicode character", "a \u00fc.example"],
    ["a tab beside a Unicode character", "a\t\u00fc.example"],
    ["a slash beside a Unicode character", "a/\u00fc.example"],
    ["an at sign beside a Unicode character", "a@\u00fc.example"],
    ["too many labels", "\u00fc.".repeat(600) + "example"],
  ])("HTTP 400 for %s, which IDNA 2008 rejects", async (_label, name) => {
    const asked = [];
    globalThis.fetch = upstream(asked);
    const { response } = await ask(name, makeFakeCache());
    expect(response.status).toBe(400);
    expect(asked).toEqual([]);
  });

  it("HTTP 400 for a name that is not UTF-8", async () => {
    globalThis.fetch = upstream([]);
    const { response } = await dispatch(jsonGet("name=%FF.example&type=A"), { env });
    expect(response.status).toBe(400);
  });

  it("leaves plain ASCII names alone", () => {
    expect(keyFor("example.com")).toContain("example.com");
    expect(keyFor("EXAMPLE.COM")).toBe(keyFor("example.com"));
  });
});

describe("the upstream is asked exactly what the JSON key records", () => {
  // JSON clients are asked upstream over wire format (buildJsonWireQuery).
  const jsonUpstream = (body) => vi.fn(async (u, init) => wireReplyResponse(body, sentQuery(u, init)));
  const asked = (call = 0) => describeQuery(sentQuery(...globalThis.fetch.mock.calls[call]));

  it("forwards the canonical name, type and cd rather than the client's spelling", async () => {
    globalThis.fetch = jsonUpstream({ Status: 0, Answer: [] });
    // "M" + U+00DC + "nchen.DE." with a lower-case type and a spelled-out cd.
    await dispatch(jsonGet("name=M%C3%9Cnchen.DE.&type=aaaa&cd=true"), { env: { UPSTREAM_SERVERS: ONE } });

    const q = asked();
    expect([q.name, q.qtype, q.cd]).toEqual(["xn--mnchen-3ya.de", 28, true]);
  });

  it("?cd=true is mirrored into a synthesised response like ?cd=1", async () => {
    globalThis.fetch = jsonUpstream({
      Status: 0, Question: [{ name: "ads.example.", type: 1 }],
      Answer: [{ name: "ads.example.", type: 1, TTL: 60, data: "0.0.0.0" }],
    });
    const { response } = await dispatch(jsonGet("name=ads.example&type=A&cd=true"),
      { env: { UPSTREAM_SERVERS: ONE } });

    expect(response.headers.get("X-Blocked")).toBe("true");
    expect((await response.json()).CD).toBe(true);
  });
});

describe("forwarded ECS answers are cached per subnet", () => {
  const ecsUpstream = () => vi.fn(async (u, init) => {
    const query = sentQuery(u, init);
    return wireReplyResponse({
      Status: 0,
      Answer: [{ name: "cdn.example.com.", type: 1, TTL: 300, data: describeQuery(query).ecs ? "203.0.113.9" : "9.9.9.9" }],
    }, query);
  });
  const sentEcs = () => describeQuery(sentQuery(...globalThis.fetch.mock.calls[0])).ecs;

  it("caches an answer under the client's subnet and serves it to that subnet only", async () => {
    globalThis.fetch = ecsUpstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, PRIVACY_ECS_MODE: "forward" };

    await dispatch(jsonGet("name=cdn.example.com&type=A&edns_client_subnet=1.2.3.0/24"), { cache, env });
    expect(cache.store.size).toBe(1);
    // Host bits are cleared before forwarding and keying.
    expect(sentEcs()).toBe("1.2.3.0/24");

    // Same /24, different host bits: a cache hit.
    const same = await dispatch(jsonGet("name=cdn.example.com&type=A&edns_client_subnet=1.2.3.77/24"), { cache, env });
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect((await same.response.json()).Answer[0].data).toBe("203.0.113.9");

    // Another subnet goes upstream again.
    await dispatch(jsonGet("name=cdn.example.com&type=A&edns_client_subnet=5.6.7.0/24"), { cache, env });
    expect(globalThis.fetch).toHaveBeenCalledTimes(2);
  });

  it("a later client without ECS is not served the first client's subnet answer", async () => {
    globalThis.fetch = ecsUpstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, PRIVACY_ECS_MODE: "forward" };

    await dispatch(jsonGet("name=cdn.example.com&type=A&edns_client_subnet=1.2.3.0/24"),
      { cache, env });
    const { response } = await dispatch(jsonGet("name=cdn.example.com&type=A"), { cache, env });

    expect((await response.json()).Answer[0].data).toBe("9.9.9.9");
  });

  it.each(["192.168.1.0/24", "10.0.0.0/8", "203.0.113.0/24", "fd00::/48", "not-a-subnet"])(
    "does not forward the non-public subnet %s, and shares the plain answer", async (subnet) => {
      globalThis.fetch = ecsUpstream();
      const cache = makeFakeCache();
      const env = { UPSTREAM_SERVERS: ONE, PRIVACY_ECS_MODE: "forward" };

      const { response } = await dispatch(
        jsonGet(`name=cdn.example.com&type=A&edns_client_subnet=${encodeURIComponent(subnet)}`), { cache, env });
      expect(sentEcs()).toBe(null);
      expect((await response.json()).Answer[0].data).toBe("9.9.9.9");

      // Keyed like a query without ECS: the next plain query is a hit.
      await dispatch(jsonGet("name=cdn.example.com&type=A"), { cache, env });
      expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    });

  it("forwards a /0, which asks for no subnet to be used (RFC 7871 Section 7.1.2)", async () => {
    globalThis.fetch = ecsUpstream();
    await dispatch(jsonGet("name=cdn.example.com&type=A&edns_client_subnet=0.0.0.0/0"),
      { env: { UPSTREAM_SERVERS: ONE, PRIVACY_ECS_MODE: "forward" } });
    expect(sentEcs()).toBe("0.0.0.0/0");
  });

  it("strip mode (the default) still caches normally", async () => {
    globalThis.fetch = ecsUpstream();
    const cache = makeFakeCache();

    await dispatch(jsonGet("name=cdn.example.com&type=A"), {
      cache, env: { UPSTREAM_SERVERS: ONE },
    });

    expect(cache.store.size).toBe(1);
  });
});
