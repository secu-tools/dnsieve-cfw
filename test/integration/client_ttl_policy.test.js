// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/integration/client_ttl_policy.test.js
// The TTLs a client is given, through the real request path:
//   MIN_CACHE_TTL_FLOOR              record floor
//   MIN_NEGATIVE_TTL                 negative SOA floor
//   STALE_TTL                        cap of an answer some upstream did not confirm
//   CLIENT_BLOCKED_CACHE_TTL_SECONDS blocked reply TTL
//   WORKER_CACHE_TTL_SECONDS         edge lifetime floor
//   WORKER_BLOCKED_CACHE_TTL_SECONDS edge lifetime of a block
// Cache-Control max-age is the lowest answer or authority TTL the client got;
// for a reply with no answers, never above its SOA MINIMUM.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { INFLIGHT_REFRESH } from "../../src/handler.js";
import { makeFakeCache, dispatch } from "../helpers/worker.js";
import { buildDnsQuery, buildDnsQueryWithDo, buildDnsResponse, skipName } from "../../src/dns.js";
import { wireReplyResponse, sentQuery } from "../helpers/wire.js";

const ONE = JSON.stringify(["https://u1.example.com/dns-query"]);
const TWO = JSON.stringify(["https://u1.example.com/dns-query", "https://u2.example.com/dns-query"]);

const post = (name, qtype = 1, query = buildDnsQuery(name, qtype)) =>
  new Request("https://w.example.com/dns-query", {
    method: "POST", headers: { "Content-Type": "application/dns-message" }, body: query,
  });
const jsonGet = (name, type = "A") =>
  new Request(`https://w.example.com/dns-query?name=${name}&type=${type}`, { headers: { Accept: "application/dns-json" } });

const wireUpstream = (reply) => vi.fn(async () => new Response(reply, { headers: { "Content-Type": "application/dns-message" } }));
const jsonUpstream = (body) => vi.fn(async (u, i) => wireReplyResponse(body, sentQuery(u, i)));

// Record TTLs of a wire message, by section, plus each SOA's MINIMUM.
function records(buf) {
  const an = (buf[6] << 8) | buf[7];
  const ns = (buf[8] << 8) | buf[9];
  const ar = (buf[10] << 8) | buf[11];
  let off = skipName(buf, 12) + 4;
  const u32 = (o) => ((buf[o] << 24) | (buf[o + 1] << 16) | (buf[o + 2] << 8) | buf[o + 3]) >>> 0;
  const out = [];
  for (let r = 0; r < an + ns + ar; r++) {
    off = skipName(buf, off);
    const type = (buf[off] << 8) | buf[off + 1];
    const end = off + 10 + ((buf[off + 8] << 8) | buf[off + 9]);
    if (type !== 41) {
      const rec = { section: r < an ? "an" : r < an + ns ? "ns" : "ar", type, ttl: u32(off + 4) };
      if (type === 6) rec.minimum = u32(end - 4);
      out.push(rec);
    }
    off = end;
  }
  return out;
}

const body = async (resp) => new Uint8Array(await resp.arrayBuffer());

// Back-dates every cached entry and stops the clock, so a second boundary
// passing before the next request cannot shift the TTLs a test expects.
async function ageEntry(cache, seconds) {
  const now = Date.now();
  vi.spyOn(Date, "now").mockReturnValue(now);
  for (const [key, stored] of cache.store) {
    const headers = new Headers(stored.headers);
    headers.set("x-cache-inserted-at", String(Math.floor(now / 1000) - seconds));
    cache.store.set(key, new Response(await stored.clone().arrayBuffer(), { status: stored.status, headers }));
  }
}

const storedLifetime = (cache) => Number([...cache.store.values()][0].headers.get("x-worker-cache-ttl"));

let originalFetch;
beforeEach(() => { originalFetch = globalThis.fetch; INFLIGHT_REFRESH.clear(); });
afterEach(() => { globalThis.fetch = originalFetch; vi.restoreAllMocks(); INFLIGHT_REFRESH.clear(); });

describe("fresh answers", () => {
  it("passes a long upstream TTL through: no 1800s cap", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("long.example.com", "1.2.3.4", 86400));
    const { response } = await dispatch(post("long.example.com"), { env: { UPSTREAM_SERVERS: ONE } });
    expect(records(await body(response))).toEqual([{ section: "an", type: 1, ttl: 86400 }]);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=86400");
  });

  it("raises a short TTL to MIN_CACHE_TTL_FLOOR (default 600)", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("cdn.example.com", "1.2.3.4", 20));
    const { response } = await dispatch(post("cdn.example.com"), { env: { UPSTREAM_SERVERS: ONE } });
    expect(records(await body(response))[0].ttl).toBe(600);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=600");
  });

  it("passes the upstream TTL through with MIN_CACHE_TTL_FLOOR=0", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("cdn.example.com", "1.2.3.4", 20));
    const { response } = await dispatch(post("cdn.example.com"), { env: { UPSTREAM_SERVERS: ONE, MIN_CACHE_TTL_FLOOR: "0" } });
    expect(records(await body(response))[0].ttl).toBe(20);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=20");
  });

  it("floors each JSON record on its own and sets max-age from the lowest", async () => {
    globalThis.fetch = jsonUpstream({
      Status: 0, TC: false, RD: true, RA: true, AD: false, CD: false,
      Question: [{ name: "multi.example.com.", type: 1 }],
      Answer: [
        { name: "multi.example.com.", type: 5, TTL: 7200, data: "edge.example.net." },
        { name: "edge.example.net.", type: 1, TTL: 30, data: "1.2.3.4" },
      ],
    });
    const { response } = await dispatch(jsonGet("multi.example.com"), { env: { UPSTREAM_SERVERS: ONE } });
    const json = await response.json();
    expect(json.Answer.map(a => a.TTL)).toEqual([7200, 600]);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=600");
  });

  it("caches the upstream TTLs, not the shaped ones", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("cdn.example.com", "1.2.3.4", 20));
    const cache = makeFakeCache();
    await dispatch(post("cdn.example.com"), { cache, env: { UPSTREAM_SERVERS: ONE } });
    const stored = await body([...cache.store.values()][0].clone());
    expect(records(stored)[0].ttl).toBe(20);
  });
});

describe("edge cache lifetime", () => {
  it.each([
    [60, {}, 1800],
    [86400, {}, 86400],
    [60, { WORKER_CACHE_TTL_SECONDS: "300" }, 300],
    [60, { WORKER_CACHE_TTL_SECONDS: "0" }, 60],
  ])("keeps a %is answer for max(TTL, floor) with %o", async (ttl, env, lifetime) => {
    globalThis.fetch = wireUpstream(buildDnsResponse("life.example.com", "1.2.3.4", ttl));
    const cache = makeFakeCache();
    await dispatch(post("life.example.com"), { cache, env: { UPSTREAM_SERVERS: ONE, ...env } });
    expect(storedLifetime(cache)).toBe(lifetime);
  });

  it("does not cache a 0-TTL answer with WORKER_CACHE_TTL_SECONDS=0 ", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("zero.example.com", "1.2.3.4", 0));
    const cache = makeFakeCache();
    await dispatch(post("zero.example.com"), { cache, env: { UPSTREAM_SERVERS: ONE, WORKER_CACHE_TTL_SECONDS: "0" } });
    expect(cache.store.size).toBe(0);
  });

  it("does not cache a block with WORKER_BLOCKED_CACHE_TTL_SECONDS=0, but the client keeps its TTL", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("ads.example.com", "0.0.0.0", 60));
    const cache = makeFakeCache();
    const { response } = await dispatch(post("ads.example.com"), { cache, env: { UPSTREAM_SERVERS: ONE, WORKER_BLOCKED_CACHE_TTL_SECONDS: "0" } });
    expect(cache.store.size).toBe(0);
    expect(records(await body(response))[0].ttl).toBe(86400);
  });

  it("keeps a block for WORKER_BLOCKED_CACHE_TTL_SECONDS", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("ads.example.com", "0.0.0.0", 60));
    const cache = makeFakeCache();
    await dispatch(post("ads.example.com"), { cache, env: { UPSTREAM_SERVERS: ONE, WORKER_BLOCKED_CACHE_TTL_SECONDS: "7200" } });
    expect(storedLifetime(cache)).toBe(7200);
  });
});

describe("cache hits", () => {
  it("caps each record at the time the entry has left", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("long.example.com", "1.2.3.4", 86400));
    const cache = makeFakeCache();
    // Renewal off: the aged entry is inside the renewal window.
    const env = { UPSTREAM_SERVERS: ONE, CACHE_RENEW_PERCENT: "0" };
    await dispatch(post("long.example.com"), { cache, env });
    await ageEntry(cache, 86400 - 4000);
    const { response } = await dispatch(post("long.example.com"), { cache, env });
    expect(records(await body(response))[0].ttl).toBe(4000);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=4000");
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
  });

  it("never serves less than the floor from an expiring entry", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("short.example.com", "1.2.3.4", 60));
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };
    await dispatch(post("short.example.com"), { cache, env });
    await ageEntry(cache, 1799);
    const { response } = await dispatch(post("short.example.com"), { cache, env });
    expect(records(await body(response))[0].ttl).toBe(600);
  });

  it("serves 1 from an entry in its last second, with no floor", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("short.example.com", "1.2.3.4", 1800));
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, MIN_CACHE_TTL_FLOOR: "0" };
    await dispatch(post("short.example.com"), { cache, env });
    await ageEntry(cache, 1799);
    const { response } = await dispatch(post("short.example.com"), { cache, env });
    expect(records(await body(response))[0].ttl).toBe(1);
  });

  // The edge cache can hand out an entry a moment past its max-age (it counts
  // its own clock); the worker then asks the upstreams again rather than
  // serve it as fresh.
  it("does not serve an entry past its worker TTL as fresh", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("short.example.com", "1.2.3.4", 1800));
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, MIN_CACHE_TTL_FLOOR: "0", SERVE_STALE: "false" };
    await dispatch(post("short.example.com"), { cache, env });
    await ageEntry(cache, 5000);
    const { response } = await dispatch(post("short.example.com"), { cache, env });
    expect(globalThis.fetch).toHaveBeenCalledTimes(2);
    expect(records(await body(response))[0].ttl).toBe(1800);
  });
});

describe("blocked replies", () => {
  const blockedEnv = (extra = {}) => ({ UPSTREAM_SERVERS: TWO, ...extra });

  it("carry the 86400s default in records and Cache-Control", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("ads.example.com", "0.0.0.0", 60));
    const { response } = await dispatch(post("ads.example.com"), { env: blockedEnv() });
    expect(records(await body(response))).toEqual([{ section: "an", type: 1, ttl: 86400 }]);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=86400");
  });

  it("follow CLIENT_BLOCKED_CACHE_TTL_SECONDS, even below the record floor", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("ads.example.com", "0.0.0.0", 60));
    const env = blockedEnv({ CLIENT_BLOCKED_CACHE_TTL_SECONDS: "10", MIN_CACHE_TTL_FLOOR: "600", MIN_NEGATIVE_TTL: "600" });
    const { response } = await dispatch(post("ads.example.com"), { env });
    expect(records(await body(response))[0].ttl).toBe(10);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=10");
  });

  it.each(["nxdomain", "nodata"])("put the blocked TTL in the %s SOA's TTL and MINIMUM", async (mode) => {
    globalThis.fetch = wireUpstream(buildDnsResponse("ads.example.com", "0.0.0.0", 60));
    const env = blockedEnv({ BLOCKING_MODE: mode, CLIENT_BLOCKED_CACHE_TTL_SECONDS: "3600" });
    const { response } = await dispatch(post("ads.example.com"), { env });
    expect(records(await body(response))).toEqual([{ section: "ns", type: 6, ttl: 3600, minimum: 3600 }]);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=3600");
  });

  it("give a refused reply the blocked TTL as max-age", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("ads.example.com", "0.0.0.0", 60));
    const env = blockedEnv({ BLOCKING_MODE: "refused", CLIENT_BLOCKED_CACHE_TTL_SECONDS: "3600" });
    const { response } = await dispatch(post("ads.example.com"), { env });
    expect(records(await body(response))).toEqual([]);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=3600");
  });

  it("are capped at the time the cached block has left", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("ads.example.com", "0.0.0.0", 60));
    const cache = makeFakeCache();
    const env = blockedEnv();
    await dispatch(post("ads.example.com"), { cache, env });
    await ageEntry(cache, 86400 - 500);
    const { response } = await dispatch(post("ads.example.com"), { cache, env });
    expect(records(await body(response))[0].ttl).toBe(500);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=500");
  });

  it("cap a cached refused reply's max-age the same way", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("ads.example.com", "0.0.0.0", 60));
    const cache = makeFakeCache();
    const env = blockedEnv({ BLOCKING_MODE: "refused" });
    await dispatch(post("ads.example.com"), { cache, env });
    await ageEntry(cache, 86400 - 500);
    const { response } = await dispatch(post("ads.example.com"), { cache, env });
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=500");
  });

  it("serve a block cached by an earlier version (record TTLs of 0) with the blocked TTL", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("ads.example.com", "0.0.0.0", 60));
    const cache = makeFakeCache();
    const env = blockedEnv({ CLIENT_BLOCKED_CACHE_TTL_SECONDS: "3600" });
    await dispatch(post("ads.example.com"), { cache, env });
    // Rewrite the stored body as the earlier version stored it: TTL 0.
    for (const [key, stored] of cache.store) {
      const buf = await body(stored.clone());
      // The A record follows the question: owner name, TYPE(2), CLASS(2), TTL.
      const at = skipName(buf, skipName(buf, 12) + 4) + 4;
      buf.fill(0, at, at + 4);
      cache.store.set(key, new Response(buf, { status: stored.status, headers: stored.headers }));
    }
    expect(records(await body([...cache.store.values()][0].clone()))[0].ttl).toBe(0);

    const { response } = await dispatch(post("ads.example.com"), { cache, env });
    expect(records(await body(response))[0].ttl).toBe(3600);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=3600");
  });

  it("carry the blocked TTL in JSON records and SOA data", async () => {
    globalThis.fetch = jsonUpstream({
      Status: 0, Question: [{ name: "ads.example.com.", type: 1 }],
      Answer: [{ name: "ads.example.com.", type: 1, TTL: 60, data: "0.0.0.0" }],
    });
    const nullResp = (await dispatch(jsonGet("ads.example.com"), { env: blockedEnv({ CLIENT_BLOCKED_CACHE_TTL_SECONDS: "900" }) })).response;
    expect((await nullResp.json()).Answer[0].TTL).toBe(900);
    expect(nullResp.headers.get("Cache-Control")).toBe("public, max-age=900");

    const nx = await (await dispatch(jsonGet("ads.example.com"), {
      env: blockedEnv({ BLOCKING_MODE: "nxdomain", CLIENT_BLOCKED_CACHE_TTL_SECONDS: "900" }),
    })).response.json();
    expect(nx.Authority[0].TTL).toBe(900);
    expect(nx.Authority[0].data.split(" ").at(-1)).toBe("900");
  });
});

describe("Cache-Control on other replies", () => {
  it("is no-store when every upstream fails (SERVFAIL)", async () => {
    globalThis.fetch = vi.fn(async () => new Response("", { status: 502 }));
    const { response } = await dispatch(post("down.example.com"), { env: { UPSTREAM_SERVERS: ONE } });
    expect(response.headers.get("Cache-Control")).toBe("no-store");
  });

  it("is no-store for a locally rejected query", async () => {
    const query = buildDnsQuery("x.example.com", 1);
    query[2] |= 0x78; // opcode 15
    const { response } = await dispatch(post("x.example.com", 1, query), { env: { UPSTREAM_SERVERS: ONE } });
    expect(response.headers.get("Cache-Control")).toBe("no-store");
  });

  it("uses the record floor for an empty NOERROR reply", async () => {
    const reply = buildDnsResponse("empty.example.com", "1.2.3.4", 300);
    reply[7] = 0; // ANCOUNT=0; the trailing A record is ignored past the counts
    globalThis.fetch = wireUpstream(reply);
    const { response } = await dispatch(post("empty.example.com"), { env: { UPSTREAM_SERVERS: ONE, MIN_CACHE_TTL_FLOOR: "450" } });
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=450");
  });

  it("is the same for a DNSSEC client", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("long.example.com", "1.2.3.4", 86400));
    const { response } = await dispatch(post("long.example.com", 1, buildDnsQueryWithDo("long.example.com", 1, 0, true)), {
      env: { UPSTREAM_SERVERS: ONE },
    });
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=86400");
  });

  it("is set without DEBUG, where diagnostic headers are dropped", async () => {
    globalThis.fetch = wireUpstream(buildDnsResponse("cdn.example.com", "1.2.3.4", 20));
    const { response } = await dispatch(post("cdn.example.com"), { env: { UPSTREAM_SERVERS: ONE, DEBUG: "false" } });
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=600");
    expect(response.headers.get("X-Client-Cache-TTL")).toBe(null);
  });
});

describe("answers that not every upstream confirmed", () => {
  const wire = reply => new Response(reply, { headers: { "Content-Type": "application/dns-message" } });
  // u1 and u2 each reply with the bytes given, or fail when given null.
  const upstreams = (u1, u2) => vi.fn(async (url) => {
    const reply = String(url.url ?? url).includes("//u1.") ? u1 : u2;
    if (!reply) throw new Error("down");
    return wire(reply);
  });
  const env = (more = {}) => ({ UPSTREAM_SERVERS: TWO, ...more });
  const name = "some.example.com";
  const answer = (ttl) => buildDnsResponse(name, "1.2.3.4", ttl);
  const nxdomain = (ttl) => buildDnsResponse(name, "", ttl, 3, 1);

  it("get at most STALE_TTL when an upstream failed, and are not cached", async () => {
    globalThis.fetch = upstreams(answer(86400), null);
    const cache = makeFakeCache();
    const { response } = await dispatch(post(name), { cache, env: env() });
    expect(records(await body(response))).toEqual([{ section: "an", type: 1, ttl: 30 }]);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=30");
    expect(cache.store.size).toBe(0);
  });

  it("keep a lower upstream TTL, 0 included", async () => {
    for (const ttl of [5, 0]) {
      globalThis.fetch = upstreams(null, answer(ttl));
      const { response } = await dispatch(post(name), { env: env() });
      expect(records(await body(response))[0].ttl).toBe(ttl);
      expect(response.headers.get("Cache-Control")).toBe(`public, max-age=${ttl}`);
    }
  });

  it("follow the STALE_TTL setting, also with SERVE_STALE off", async () => {
    globalThis.fetch = upstreams(answer(86400), null);
    const { response } = await dispatch(post(name), { env: env({ STALE_TTL: "7", SERVE_STALE: "false" }) });
    expect(records(await body(response))[0].ttl).toBe(7);
  });

  it("are not raised to MIN_NEGATIVE_TTL", async () => {
    globalThis.fetch = upstreams(nxdomain(300), null);
    const { response } = await dispatch(post(name), { env: env() });
    const [soa] = records(await body(response));
    expect(soa).toMatchObject({ section: "ns", type: 6, ttl: 30 });
    expect(soa.minimum).toBe(records(nxdomain(300))[0].minimum);
  });

  it("are the same when the upstreams disagree on whether the name exists", async () => {
    for (const [a, b] of [[nxdomain(300), answer(300)], [answer(300), nxdomain(300)]]) {
      globalThis.fetch = upstreams(a, b);
      const cache = makeFakeCache();
      const { response } = await dispatch(post(name), { cache, env: env() });
      expect(records(await body(response))[0].ttl).toBe(30);
      expect(cache.store.size).toBe(0);
    }
  });

  it("are the same for a JSON client", async () => {
    globalThis.fetch = vi.fn(async (u, i) => {
      if (String(u.url ?? u).includes("//u2.")) throw new Error("down");
      return wireReplyResponse({ Answer: [{ name: `${name}.`, type: 1, TTL: 3600, data: "1.2.3.4" }] }, sentQuery(u, i));
    });
    const { response } = await dispatch(jsonGet(name), { env: env() });
    expect((await response.json()).Answer.map(r => r.TTL)).toEqual([30]);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=30");
  });

  it("do not carry the internal mark unless DEBUG is on", async () => {
    globalThis.fetch = upstreams(answer(300), null);
    expect((await dispatch(post(name), { env: env({ DEBUG: "false" }) })).response.headers.get("X-Cacheable")).toBe(null);
    expect((await dispatch(post(name), { env: env({ DEBUG: "true" }) })).response.headers.get("X-Cacheable")).toBe("false");
  });

  it("leave a block, and an answer every upstream gave, as they were", async () => {
    globalThis.fetch = upstreams(buildDnsResponse(name, "0.0.0.0", 300), null);
    const blocked = await dispatch(post(name), { env: env() });
    expect(blocked.response.headers.get("Cache-Control")).toBe("public, max-age=86400");
    globalThis.fetch = upstreams(answer(20), answer(20));
    const complete = await dispatch(post(name), { env: env() });
    expect(complete.response.headers.get("Cache-Control")).toBe("public, max-age=600");
  });
});
