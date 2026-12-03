// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// The edge cache is shared by every client on a profile, so any input that
// changes what an upstream answers must either appear in the cache key or keep
// the answer out of the shared cache. Two ways that failed:
//
//   - UTS-46 mapping is many-to-one. It deletes ignorable code points and maps
//     compatibility forms onto ".", so distinct DNS names folded onto one key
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

describe("lossy Unicode folding cannot collapse distinct names onto one key", () => {
  it.each([
    ["soft hyphen U+00AD", "exam\u00ADple.com"],
    ["zero-width space U+200B", "exam\u200Bple.com"],
    ["BOM U+FEFF", "exam\uFEFFple.com"],
    ["word joiner U+2060", "exam\u2060ple.com"],
    ["ideographic full stop U+3002", "example\u3002com"],
    ["fullwidth full stop U+FF0E", "example\uFF0Ecom"],
  ])("%s does not share example.com's key", (_label, mutated) => {
    expect(keyFor(mutated)).not.toBe(keyFor("example.com"));
  });

  it("still folds a genuine IDN to punycode", () => {
    // This is what the normalisation exists for and must keep working. It is
    // safe because the upstream is sent the same punycode name (see below).
    expect(keyFor("m\u00FCnchen.de")).toContain("xn--");
    expect(keyFor("m\u00FCnchen.de")).toBe(keyFor("xn--mnchen-3ya.de"));
  });

  it("leaves plain ASCII names alone", () => {
    expect(keyFor("example.com")).toContain("example.com");
    expect(keyFor("EXAMPLE.COM")).toBe(keyFor("example.com"));
  });

  it("U+212A KELVIN SIGN does not share the key of the ASCII letter k", () => {
    // String.toLowerCase maps U+212A to "k"; DNS folds ASCII case only.
    expect(keyFor("faceboo\u212A.com")).not.toBe(keyFor("facebook.com"));
  });

  it("a mutated name does not answer for the real one end to end", async () => {
    const asked = [];
    globalThis.fetch = vi.fn(async (u, init) => {
      const query = sentQuery(u, init);
      const n = describeQuery(query).name;
      asked.push(n);
      return wireReplyResponse({
        Status: 0,
        Answer: [{ name: `${n}.`, type: 1, TTL: 300, data: n.includes("\u00AD") ? "6.6.6.6" : "1.1.1.1" }],
      }, query);
    });
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };

    await dispatch(jsonGet("name=exam%C2%ADple.com&type=A"), { cache, env });
    const { response } = await dispatch(jsonGet("name=example.com&type=A"), { cache, env });

    const body = await response.json();
    expect(body.Answer[0].data).toBe("1.1.1.1");
    expect(asked).toContain("example.com");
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
