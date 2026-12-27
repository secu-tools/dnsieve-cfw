// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/integration/cache_state.test.js
// What a cache entry, a failed lookup (RFC 9520) and a background refresh do to
// the queries that follow, step by step. dnsieve runs the same steps in
// internal/server/cache_state_test.go: keep the two alike.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { buildDnsQuery } from "../../src/dns.js";
import { FAILED_LOOKUPS, REFRESH_PAUSED_UNTIL, STALE_RECHECK_UNTIL } from "../../src/handler.js";
import { dispatch, makeFakeCache, wirePost, bodyBytes } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery } from "../helpers/wire.js";

const NAME = "p.example.com";
const TWO = JSON.stringify(["a", "b"].map(name => ({ name, address: `https://${name}.example/dns-query`, block_signals: ["null_ip"] })));
const a = (data, TTL) => ({ Answer: [{ name: `${NAME}.`, type: 1, TTL, data }] });
const down = () => new Response("down", { status: 503 });
const later = (json) => async (q) => { await new Promise(r => setTimeout(r, 30)); return wireReplyResponse(json, q); };

const UPSTREAM = {
  "one": (q) => wireReplyResponse(a("192.0.2.1", 100), q),
  // The same answer, not to be cached.
  "zero": (q) => wireReplyResponse(a("192.0.2.1", 0), q),
  "nx": (q) => wireReplyResponse({ Status: 3, Authority: [{ name: "example.com.", type: 6, TTL: 7200, data: "ns.example.com. h.example.com. 1 2 3 4 150" }] }, q),
  "block": (q) => wireReplyResponse(a("0.0.0.0", 100), q),
  "late block": later(a("0.0.0.0", 100)),
  "servfail": (q) => wireReplyResponse({ Status: 2 }, q),
  "fail": down,
};

// Each step is one client query: [seconds after the start, what the two
// upstreams do, the reply, how many upstream queries it causes, counting a
// background refresh].
const TESTS = [
  ["a block replaces the old answer though another upstream failed first", {}, [
    [0, "one", "one", "one", 2],
    [95, "fail", "late block", "one", 2],
    [96, "fail", "fail", "blocked", 0],
  ]],
  ["a first lookup keeps a block found after a failure", {}, [
    [0, "fail", "late block", "blocked", 2],
    [1, "fail", "fail", "blocked", 0],
  ]],
  ["a block that is not cached removes the old answer", { WORKER_BLOCKED_CACHE_TTL_SECONDS: "0" }, [
    [0, "one", "one", "one", 2],
    [95, "block", "block", "one", 2],
    [96, "block", "block", "blocked", 2],
    [97, "fail", "fail", "servfail", 2],
  ]],
  ["an answer that is not cached removes the old one", { WORKER_CACHE_TTL_SECONDS: "0" }, [
    [0, "one", "one", "one", 2],
    [95, "zero", "zero", "one", 2],
    [96, "zero", "zero", "one", 2],
    [97, "fail", "fail", "servfail", 2],
  ]],
  ["a refresh only some upstreams answered is not repeated at once", { STALE_RECHECK: "3" }, [
    [0, "one", "one", "one", 2],
    [92, "one", "fail", "one", 2],
    [93, "one", "fail", "one", 0],
    [94, "one", "fail", "one", 0],
    [96, "one", "fail", "one", 2],
    [97, "one", "fail", "one", 0],
    // Expired: the pause is for refreshes only, and the upstreams answer, so
    // nothing is stale.
    [101, "one", "fail", "one", 2],
    [102, "one", "fail", "one", 2],
  ]],
  ["a refresh no upstream answered is a failed lookup", {}, [
    [0, "one", "one", "one", 2],
    [95, "fail", "servfail", "one", 2],
    [96, "one", "one", "one", 0],
    [101, "one", "one", "stale", 0],
    [124, "one", "one", "stale", 0],
    [126, "one", "one", "one", 2],
    [127, "fail", "fail", "one", 0],
  ]],
  ["a failed lookup is not repeated at once, and later each time", {}, [
    [0, "fail", "servfail", "servfail", 2],
    [1, "one", "one", "servfail", 0],
    [2, "fail", "fail", "servfail", 2],
    [5, "one", "one", "servfail", 0],
    [6, "fail", "fail", "servfail", 2],
    [13, "one", "one", "servfail", 0],
    [14, "one", "one", "one", 2],
    [15, "fail", "fail", "one", 0],
  ]],
  ["the wait stops growing at the recheck time", { FAILURE_TTL: "20" }, [
    [0, "fail", "fail", "servfail", 2],
    [19, "fail", "fail", "servfail", 0],
    [20, "fail", "fail", "servfail", 2],
    [49, "fail", "fail", "servfail", 0],
    [50, "fail", "fail", "servfail", 2],
    [79, "fail", "fail", "servfail", 0],
    [80, "fail", "fail", "servfail", 2],
  ]],
  ["a failure time above the recheck time is cut to it", { FAILURE_TTL: "40" }, [
    [0, "fail", "fail", "servfail", 2],
    [29, "fail", "fail", "servfail", 0],
    [30, "fail", "fail", "servfail", 2],
    [59, "fail", "fail", "servfail", 0],
    [60, "fail", "fail", "servfail", 2],
  ]],
  ["a failure long after the last one starts over", {}, [
    [0, "fail", "fail", "servfail", 2],
    [2, "fail", "fail", "servfail", 2],
    [36, "fail", "fail", "servfail", 2],
    [37, "fail", "fail", "servfail", 0],
    [38, "fail", "fail", "servfail", 2],
  ]],
  ["an answer ends the failures in a row", {}, [
    [0, "fail", "fail", "servfail", 2],
    [2, "fail", "fail", "servfail", 2],
    [6, "one", "fail", "one", 2], // not cached
    [7, "fail", "fail", "servfail", 2],
    [8, "fail", "fail", "servfail", 0],
    [9, "fail", "fail", "servfail", 2],
  ]],
  ["a negative answer is kept for the SOA MINIMUM", {}, [
    [0, "nx", "nx", "nx", 2],
    [130, "fail", "fail", "nx", 0],
    [151, "nx", "nx", "nx", 2],
  ]],
];

const START = 1_800_000_000_000;
let originalFetch;
beforeEach(() => {
  originalFetch = globalThis.fetch;
  // Only the clock is fake: upstream delays stay real.
  vi.useFakeTimers({ toFake: ["Date"], now: START });
});
afterEach(() => { globalThis.fetch = originalFetch; vi.useRealTimers(); vi.restoreAllMocks(); });

const upstreams = (first, second) => vi.fn(async (u, i) =>
  UPSTREAM[String(u.url || u).includes("//a.") ? first : second](sentQuery(u, i)));

async function replyOf(response) {
  if (response.headers.get("X-Stale") === "true") return "stale";
  if (response.headers.get("X-Blocked") === "true") return "blocked";
  return { 0: "one", 2: "servfail", 3: "nx" }[(await bodyBytes(response))[3] & 0x0f];
}

describe("cache state", () => {
  it.each(TESTS)("%s", async (_, settings, steps) => {
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: TWO, WORKER_CACHE_TTL_SECONDS: "100", ...settings };
    for (const [at, first, second, reply, asked] of steps) {
      vi.setSystemTime(START + at * 1000);
      globalThis.fetch = upstreams(first, second);
      const { response } = await dispatch(wirePost(buildDnsQuery(NAME, 1)), { cache, env });
      expect([at, await replyOf(response), globalThis.fetch.mock.calls.length]).toEqual([at, reply, asked]);
    }
  });
});

describe("a refresh whose answer could not be written to the cache", () => {
  const fails = async () => { throw new Error("cache unavailable"); };
  const nameOnly = (put) => (key, resp) => (key.url.includes("/name/") ? fails() : put(key, resp));

  // Each case caches an answer, then breaks the cache. A query near its end
  // starts a refresh; asked is how many upstream queries the next one, a second
  // later, makes, and then one after the pause.
  it.each([
    ["a failed write", {}, "one", (c) => { c.put = fails; }, "one", 0, 2],
    ["a failed removal of an answer", { WORKER_CACHE_TTL_SECONDS: "0" }, "zero", (c) => { c.delete = fails; }, "one", 0, 2],
    ["a failed removal for a block", { WORKER_BLOCKED_CACHE_TTL_SECONDS: "0" }, "block", (c) => { c.delete = fails; }, "one", 0, 2],
    // The answer itself was stored: the refresh succeeded.
    ["a failed write of the name block only", {}, "block", (c) => { c.put = nameOnly(c.put); }, "blocked", 0, 0],
  ])("%s", async (_, settings, then, breakCache, reply, soon, later) => {
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: TWO, WORKER_CACHE_TTL_SECONDS: "100", STALE_RECHECK: "3", ...settings };
    const ask = async (at, upstream) => {
      vi.setSystemTime(START + at * 1000);
      globalThis.fetch = upstreams(upstream, upstream);
      const { response } = await dispatch(wirePost(buildDnsQuery(NAME, 1)), { cache, env });
      return [await replyOf(response), globalThis.fetch.mock.calls.length];
    };
    expect(await ask(0, "one")).toEqual(["one", 2]);
    breakCache(cache);
    expect(await ask(92, then)).toEqual(["one", 2]);
    expect(await ask(93, then)).toEqual([reply, soon]);
    // The upstreams answered, so nothing counts as a failed lookup.
    expect(FAILED_LOOKUPS.size).toBe(0);
    expect(STALE_RECHECK_UNTIL.size).toBe(0);
    expect(await ask(96, then)).toEqual([reply, later]);
  });

  it("does not hold back client queries", async () => {
    const cache = makeFakeCache();
    cache.put = fails;
    for (let i = 0; i < 2; i++) {
      globalThis.fetch = upstreams("one", "one");
      const { response } = await dispatch(wirePost(buildDnsQuery(NAME, 1)), { cache, env: { UPSTREAM_SERVERS: TWO } });
      expect([await replyOf(response), globalThis.fetch.mock.calls.length]).toEqual(["one", 2]);
    }
  });

  it("is not one that had nothing to remove", async () => {
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: TWO, WORKER_CACHE_TTL_SECONDS: "0" };
    globalThis.fetch = upstreams("one", "one");
    await dispatch(wirePost(buildDnsQuery(NAME, 1)), { cache, env });
    vi.setSystemTime(START + 95_000);
    globalThis.fetch = upstreams("zero", "zero");
    cache.delete = async () => false;
    await dispatch(wirePost(buildDnsQuery(NAME, 1)), { cache, env });
    expect(REFRESH_PAUSED_UNTIL.size).toBe(0);
  });
});

describe("a remembered failure", () => {
  const env = { UPSTREAM_SERVERS: TWO };
  const json = () => new Request(`https://w.example/dns-query?name=${NAME}&type=A`, { headers: { Accept: "application/dns-json" } });

  it("is answered like the failure itself, for JSON and wire clients", async () => {
    globalThis.fetch = upstreams("fail", "fail");
    for (const request of [json, () => wirePost(buildDnsQuery(NAME, 1, 0x1234))]) {
      FAILED_LOOKUPS.clear();
      const replies = [];
      for (let i = 0; i < 2; i++) {
        const { response } = await dispatch(request(), { env });
        expect(response.status).toBe(200);
        expect(response.headers.get("Cache-Control")).toBe("no-store");
        replies.push([...(await bodyBytes(response))]);
      }
      expect(replies[1]).toEqual(replies[0]);
    }
    expect(globalThis.fetch).toHaveBeenCalledTimes(4);
  });

  it("is of that query only", async () => {
    globalThis.fetch = upstreams("fail", "fail");
    await dispatch(wirePost(buildDnsQuery(NAME, 1)), { env });
    for (const q of [buildDnsQuery(NAME, 28), buildDnsQuery("other.example.com", 1)]) {
      globalThis.fetch = upstreams("fail", "fail");
      await dispatch(wirePost(q), { env });
      expect(globalThis.fetch).toHaveBeenCalledTimes(2);
    }
  });

  it("counts lookups that failed at the same time once", async () => {
    // Every query is sent before the first failure arrives.
    globalThis.fetch = vi.fn(async () => { await new Promise(r => setTimeout(r, 30)); return down(); });
    await Promise.all(Array.from({ length: 5 }, () => dispatch(wirePost(buildDnsQuery(NAME, 1)), { env })));
    expect(globalThis.fetch).toHaveBeenCalledTimes(10);
    expect([...FAILED_LOOKUPS.values()]).toEqual([{ until: START + 2000, hold: 2000 }]);
  });

  it("does not grow without bound", async () => {
    for (let i = 0; i < 4096; i++) {
      FAILED_LOOKUPS.set(`k${i}`, { until: 0, hold: 1 });
      REFRESH_PAUSED_UNTIL.set(`k${i}`, 0);
    }
    globalThis.fetch = upstreams("fail", "fail");
    await dispatch(wirePost(buildDnsQuery(NAME, 1)), { env });
    expect(FAILED_LOOKUPS.size).toBe(4096);
    expect(FAILED_LOOKUPS.has("k0")).toBe(false);
  });
});
