// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/integration/serve_stale.test.js
// Serve-stale (RFC 8767): an expired answer is served only when the upstreams
// fail, are slow, or failed moments ago; with STALE_TTL on every record, AD=0
// and EDE 3 (or 19 for NXDOMAIN); never to RD=0 queries, never from 0-TTL
// answers; a blocked entry stays blocked.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { buildDnsQuery, buildDnsQueryWithDo, parseOpt, wireToJson } from "../../src/dns.js";
import { INFLIGHT_REFRESH, STALE_RECHECK_UNTIL } from "../../src/handler.js";
import { dispatch, makeFakeCache, wirePost, bodyBytes, ageCache } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery, edeOptions } from "../helpers/wire.js";

const ONE = JSON.stringify([{ name: "U", address: "https://u.example/dns-query", block_signals: ["null_ip"] }]);
const post = wirePost;
const bytes = bodyBytes;
const answer = (ip = "192.0.2.1", TTL = 300, extra = {}) => ({ Status: 0, AD: true, Answer: [{ name: "example.com.", type: 1, TTL, data: ip }], ...extra });
const edeCodes = (b) => edeOptions(b).map(o => o.code);

const good = (json = answer()) => vi.fn(async (u, i) => wireReplyResponse(json, sentQuery(u, i)));
const down = () => vi.fn(async () => new Response("down", { status: 503 }));
const slow = (ms, json = answer("192.0.2.2")) => vi.fn(async (u, i) => { await new Promise(r => setTimeout(r, ms)); return wireReplyResponse(json, sentQuery(u, i)); });

// Moves every answer entry (not name blocks) seconds into the past.
// Ages the stored answers, leaving name blocks as they are.
const age = (cache, seconds) => ageCache(cache, seconds, k => !k.includes("/name/"));

// Caches an answer and lets it expire (1800 s worker lifetime by default).
async function expired(env, json = answer(), q = buildDnsQuery("example.com", 1)) {
  const cache = makeFakeCache();
  globalThis.fetch = good(json);
  await dispatch(post(q), { cache, env });
  await age(cache, 1900);
  return cache;
}

const ENV = { UPSTREAM_SERVERS: ONE, DEBUG: "true" };

let originalFetch;
beforeEach(() => { originalFetch = globalThis.fetch; INFLIGHT_REFRESH.clear(); });
afterEach(() => { globalThis.fetch = originalFetch; vi.restoreAllMocks(); });

describe("an expired entry", () => {
  it("is kept STALE_MAX_AGE past its lifetime", async () => {
    const cache = makeFakeCache();
    globalThis.fetch = good();
    await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env: ENV });
    const h = cache.store.get(cache.answerKeys()[0]).headers;
    expect(h.get("Cache-Control")).toBe(`public, max-age=${1800 + 86400}`);
  });

  it("is not served while the upstreams answer: they are asked first", async () => {
    const cache = await expired(ENV);
    globalThis.fetch = good(answer("192.0.2.2"));
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env: ENV });
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect(response.headers.get("X-Stale")).toBeNull();
    expect([...(await bytes(response)).slice(-4)]).toEqual([192, 0, 2, 2]);
  });

  it("is served when every upstream fails, with STALE_TTL on every record", async () => {
    const cache = await expired(ENV);
    globalThis.fetch = down();
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1, 0x5555)), { cache, env: ENV });
    const b = await bytes(response);
    expect(response.headers.get("X-Stale")).toBe("true");
    expect((b[0] << 8) | b[1]).toBe(0x5555);
    expect(wireToJson(b).Answer).toEqual([{ name: "example.com.", type: 1, TTL: 30, data: "192.0.2.1" }]);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=30");
  });

  it("is not served once SERVE_STALE is turned off, though it was stored with a stale window", async () => {
    const cache = await expired(ENV);
    globalThis.fetch = down();
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env: { ...ENV, SERVE_STALE: "false" } });
    expect(response.headers.get("X-Stale")).toBeNull();
    expect((await bytes(response))[3] & 0x0f).toBe(2); // SERVFAIL
  });

  it("is not served past a STALE_MAX_AGE lowered after it was stored", async () => {
    const cache = await expired(ENV); // stored with 86400 s, 100 s past its lifetime
    globalThis.fetch = down();
    const env = { ...ENV, STALE_MAX_AGE: "60" };
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env });
    expect(response.headers.get("X-Stale")).toBeNull();
    const kept = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env: { ...ENV, STALE_MAX_AGE: "200" } });
    expect(kept.response.headers.get("X-Stale")).toBe("true");
  });

  it("carries EDE 3 (Stale Answer) and AD=0 for an EDNS client (RFC 8914 Section 4.4)", async () => {
    const q = buildDnsQueryWithDo("example.com", 1, 0, true);
    const cache = await expired(ENV, answer(), q);
    globalThis.fetch = down();
    const b = await bytes((await dispatch(post(q), { cache, env: ENV })).response);
    expect(edeCodes(b)).toEqual([3]);
    expect(b[3] & 0x20).toBe(0);
  });

  it("carries EDE 19 (Stale NXDOMAIN Answer) for NXDOMAIN (RFC 8914 Section 4.20)", async () => {
    const q = buildDnsQueryWithDo("example.com", 1, 0, false);
    const nx = { Status: 3, Authority: [{ name: "example.com.", type: 6, TTL: 900, data: "ns.example.com. h.example.com. 1 2 3 4 900" }] };
    const cache = await expired(ENV, nx, q);
    globalThis.fetch = down();
    const b = await bytes((await dispatch(post(q), { cache, env: ENV })).response);
    expect(b[3] & 0x0f).toBe(3);
    expect(edeCodes(b)).toEqual([19]);
    expect(wireToJson(b).Authority[0].TTL).toBe(30);
  });

  it("is served to a JSON client with AD false and TTL 30", async () => {
    const cache = makeFakeCache();
    globalThis.fetch = good();
    const req = () => new Request("https://w.example/dns-query?name=example.com&type=A");
    await dispatch(req(), { cache, env: ENV });
    await age(cache, 1900);
    globalThis.fetch = down();
    const { response } = await dispatch(req(), { cache, env: ENV });
    const j = await response.json();
    expect(response.headers.get("X-Stale")).toBe("true");
    expect(j.AD).toBe(false);
    expect(j.Answer[0].TTL).toBe(30);
  });

  it("keeps any EDE it had and adds the stale one alongside", async () => {
    const q = buildDnsQueryWithDo("ads.example", 1, 0, false);
    const cache = makeFakeCache();
    globalThis.fetch = good({ Status: 0, Answer: [{ name: "ads.example.", type: 1, TTL: 60, data: "0.0.0.0" }] });
    const env = { ...ENV, BLOCKING_EDE_CODE: "15", WORKER_BLOCKED_CACHE_TTL_SECONDS: "100" };
    await dispatch(post(q), { cache, env });
    await age(cache, 200);
    globalThis.fetch = down();
    const { response } = await dispatch(post(q), { cache, env });
    expect(edeCodes(await bytes(response))).toEqual([15, 3]);
  });

  it("stays blocked when the blocked entry is stale", async () => {
    const cache = makeFakeCache();
    globalThis.fetch = good({ Status: 0, Answer: [{ name: "ads.example.", type: 1, TTL: 60, data: "0.0.0.0" }] });
    const env = { ...ENV, WORKER_BLOCKED_CACHE_TTL_SECONDS: "100" };
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    await age(cache, 200);
    globalThis.fetch = down();
    const { response } = await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    expect(response.headers.get("X-Stale")).toBe("true");
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect([...(await bytes(response)).slice(-4)]).toEqual([0, 0, 0, 0]);
  });
});

describe("when it is not served", () => {
  it("never to a query without RD (RFC 8767 Section 5)", async () => {
    const cache = await expired(ENV);
    globalThis.fetch = down();
    const q = buildDnsQuery("example.com", 1);
    q[2] &= ~0x01;
    const b = await bytes((await dispatch(post(q), { cache, env: ENV })).response);
    expect(b[3] & 0x0f).toBe(2);
  });

  it("never from an answer with a 0-second TTL (RFC 8767 Section 7)", async () => {
    const cache = makeFakeCache();
    globalThis.fetch = good(answer("192.0.2.1", 0));
    await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env: ENV });
    expect(cache.store.get(cache.answerKeys()[0]).headers.get("X-Worker-Stale-TTL")).toBeNull();
    await age(cache, 1900);
    globalThis.fetch = down();
    const b = await bytes((await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env: ENV })).response);
    expect(b[3] & 0x0f).toBe(2);
  });

  it("not past STALE_MAX_AGE", async () => {
    const env = { ...ENV, STALE_MAX_AGE: "60" };
    const cache = await expired(env);
    await age(cache, 1800 + 61);
    globalThis.fetch = down();
    const b = await bytes((await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env })).response);
    expect(b[3] & 0x0f).toBe(2);
  });

  it("not with SERVE_STALE off", async () => {
    const env = { ...ENV, SERVE_STALE: "false" };
    const cache = await expired(env);
    globalThis.fetch = down();
    const b = await bytes((await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env })).response);
    expect(b[3] & 0x0f).toBe(2);
  });
});

describe("the client response timer (STALE_CLIENT_TIMEOUT_MS)", () => {
  it("serves the stale answer when the upstreams are slow, and the lookup refreshes the cache", async () => {
    const env = { ...ENV, STALE_CLIENT_TIMEOUT_MS: "80" };
    const cache = await expired(env);
    globalThis.fetch = slow(300);
    const started = Date.now();
    const { response, waitUntilTasks } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env, awaitBackground: false });
    expect(Date.now() - started).toBeLessThan(250);
    expect(response.headers.get("X-Stale")).toBe("true");
    expect([...(await bytes(response)).slice(-4)]).toEqual([192, 0, 2, 1]);

    await Promise.allSettled(waitUntilTasks);
    globalThis.fetch = down();
    const next = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env });
    expect(next.response.headers.get("X-Stale")).toBeNull();
    expect([...(await bytes(next.response)).slice(-4)]).toEqual([192, 0, 2, 2]);
  });

  it("does not wait for the timer when the upstreams answer first", async () => {
    const env = { ...ENV, STALE_CLIENT_TIMEOUT_MS: "1500" };
    const cache = await expired(env);
    globalThis.fetch = slow(10);
    const started = Date.now();
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env });
    expect(Date.now() - started).toBeLessThan(1000);
    expect(response.headers.get("X-Stale")).toBeNull();
  });

  it("is off at 0: the stale answer waits for the upstreams to fail", async () => {
    const env = { ...ENV, STALE_CLIENT_TIMEOUT_MS: "0" };
    const cache = await expired(env);
    globalThis.fetch = slow(150);
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env });
    expect(response.headers.get("X-Stale")).toBeNull();
  });

  it("does not apply to a cache miss", async () => {
    const env = { ...ENV, STALE_CLIENT_TIMEOUT_MS: "20" };
    globalThis.fetch = slow(100);
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { env });
    expect(response.headers.get("X-Stale")).toBeNull();
    expect([...(await bytes(response)).slice(-4)]).toEqual([192, 0, 2, 2]);
  });
});

describe("the failure recheck timer (STALE_RECHECK)", () => {
  it("serves the stale answer without asking again for STALE_RECHECK seconds after a failure", async () => {
    const cache = await expired(ENV);
    globalThis.fetch = down();
    await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env: ENV });
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect(STALE_RECHECK_UNTIL.size).toBe(1);
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env: ENV });
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect(response.headers.get("X-Stale")).toBe("true");
  });

  it("asks again once it runs out", async () => {
    const env = { ...ENV, STALE_RECHECK: "1" };
    const cache = await expired(env);
    globalThis.fetch = down();
    await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env });
    const until = [...STALE_RECHECK_UNTIL.values()][0];
    vi.spyOn(Date, "now").mockReturnValue(until + 1);
    globalThis.fetch = good(answer("192.0.2.3"));
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env });
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect(response.headers.get("X-Stale")).toBeNull();
  });

  it("is started by a lookup that fails after the client timer served the stale answer", async () => {
    const env = { ...ENV, STALE_CLIENT_TIMEOUT_MS: "20" };
    const cache = await expired(env);
    globalThis.fetch = vi.fn(async () => { await new Promise(r => setTimeout(r, 100)); return new Response("down", { status: 503 }); });
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env });
    expect(response.headers.get("X-Stale")).toBe("true");
    expect(STALE_RECHECK_UNTIL.size).toBe(1);
  });

  it("is cleared by a lookup that succeeds", async () => {
    const env = { ...ENV, STALE_RECHECK: "1" };
    const cache = await expired(env);
    globalThis.fetch = down();
    await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env });
    const key = [...STALE_RECHECK_UNTIL.keys()][0];
    // Past the window, a good answer is cached and the timer forgotten.
    vi.spyOn(Date, "now").mockReturnValue(STALE_RECHECK_UNTIL.get(key) + 1);
    globalThis.fetch = good();
    await dispatch(post(buildDnsQuery("example.com", 1)), { cache, env });
    expect(STALE_RECHECK_UNTIL.has(key)).toBe(false);
  });
});
