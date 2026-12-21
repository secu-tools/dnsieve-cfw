// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/integration/name_block.test.js
// BLOCK_ALL_TYPES: a block of a name's A, AAAA or HTTPS record blocks every
// record type of the name until an unblocked answer for that type lifts it.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { buildDnsQuery, buildDnsQueryWithDo, wireToJson } from "../../src/dns.js";
import { INFLIGHT_REFRESH } from "../../src/handler.js";
import { dispatch, makeFakeCache, wirePost, bodyBytes, ageCache } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery, describeQuery, edeOptions } from "../helpers/wire.js";

const ONE = JSON.stringify([{ name: "Filter", address: "https://u.example/dns-query", block_signals: ["null_ip"] }]);
const post = wirePost;
const bytes = bodyBytes;
const age = ageCache;

// An upstream blocking A and AAAA (null IPs) and answering other types.
function upstream({ blockA = true } = {}) {
  return vi.fn(async (u, i) => {
    const q = sentQuery(u, i);
    const { qtype } = describeQuery(q);
    const name = "ads.example.";
    if (qtype === 1) return wireReplyResponse({ Answer: [{ name, type: 1, TTL: 300, data: blockA ? "0.0.0.0" : "192.0.2.10" }] }, q);
    if (qtype === 28) return wireReplyResponse({ Answer: [{ name, type: 28, TTL: 300, data: "::" }] }, q);
    return wireReplyResponse({ Answer: [{ name, type: qtype === 15 ? 15 : 16, TTL: 300, data: qtype === 15 ? "10 mail.ads.example." : "txt" }] }, q);
  });
}

// Sets every stored entry's insertion time seconds into the past.

let originalFetch;
beforeEach(() => { originalFetch = globalThis.fetch; INFLIGHT_REFRESH.clear(); });
afterEach(() => { globalThis.fetch = originalFetch; vi.restoreAllMocks(); });

describe("a block of A, AAAA or HTTPS", () => {
  it.each([1, 28])("blocks every other type of the name (block by type %i)", async (qtype) => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, DEBUG: "true" };
    await dispatch(post(buildDnsQuery("ads.example", qtype)), { cache, env });
    expect(cache.nameKeys()).toEqual(["https://doh-cache.internal/000000/name/ads.example"]);
    globalThis.fetch.mockClear();

    const { response } = await dispatch(post(buildDnsQuery("ADS.example", 15)), { cache, env });
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect(response.headers.get("X-Block-Source")).toBe("Filter");
    expect(response.headers.get("X-Block-Signal")).toBe("null_ip");
    const j = wireToJson(await bytes(response));
    // Null mode: NODATA with the SOA for MX; the question keeps the client's spelling.
    expect(j.Status).toBe(0);
    expect(j.Answer).toBeUndefined();
    expect(j.Authority[0].type).toBe(6);
    expect(j.Question[0].name).toBe("ADS.example.");
  });

  it("answers A from the block an AAAA lookup made, with the null A answer", async () => {
    globalThis.fetch = upstream({ blockA: false });
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, BLOCKING_IPV4: "192.0.2.99" };
    await dispatch(post(buildDnsQuery("ads.example", 28)), { cache, env });
    globalThis.fetch.mockClear();
    const { response } = await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect([...(await bytes(response)).slice(-4)]).toEqual([192, 0, 2, 99]);
  });

  it("answers JSON clients from it", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, BLOCKING_MODE: "nxdomain" };
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    globalThis.fetch.mockClear();
    const j = await (await dispatch(new Request("https://w.example/dns-query?name=ads.example&type=TXT"), { cache, env })).response.json();
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(j.Status).toBe(3);
    expect(j.Question).toEqual([{ name: "ads.example.", type: 16 }]);
  });

  it("answers an ANY query with the block, not with HINFO", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, DEBUG: "true" };
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    const { response } = await dispatch(post(buildDnsQuery("ads.example", 255)), { cache, env });
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect(wireToJson(await bytes(response)).Answer).toBeUndefined();
  });

  it("carries the configured EDE for an EDNS client", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, BLOCKING_EDE_CODE: "17" };
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    const b = await bytes((await dispatch(post(buildDnsQueryWithDo("ads.example", 16)), { cache, env })).response);
    expect(new TextDecoder().decode(b)).toContain("Blocked (Filter)");
  });

  it("gives the client no TTL past the time the block has left", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    await age(cache, 86000);
    const { response } = await dispatch(post(buildDnsQuery("ads.example", 15)), { cache, env });
    const ttl = wireToJson(await bytes(response)).Authority[0].TTL;
    expect(ttl).toBeLessThanOrEqual(400);
    expect(ttl).toBeGreaterThan(0);
  });

  it("does not cover another profile", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };
    await dispatch(post(buildDnsQuery("ads.example", 1), "/p-aaaaaa/dns-query"), { cache, env });
    globalThis.fetch.mockClear();
    await dispatch(post(buildDnsQuery("ads.example", 15), "/p-bbbbbb/dns-query"), { cache, env });
    expect(globalThis.fetch).toHaveBeenCalled();
  });
});

describe("what makes no name block", () => {
  it("a block of another type", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 5 }, sentQuery(u, i)));
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: JSON.stringify([{ address: "https://u.example/dns-query", block_signals: ["refused"] }]) };
    await dispatch(post(buildDnsQuery("ads.example", 15)), { cache, env });
    expect(cache.nameKeys()).toEqual([]);
  });

  it("BLOCK_ALL_TYPES false", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, BLOCK_ALL_TYPES: "false" };
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    expect(cache.nameKeys()).toEqual([]);
    globalThis.fetch.mockClear();
    await dispatch(post(buildDnsQuery("ads.example", 15)), { cache, env });
    expect(globalThis.fetch).toHaveBeenCalled();
  });

  it("WORKER_BLOCKED_CACHE_TTL_SECONDS 0 (blocks are not cached)", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env: { UPSTREAM_SERVERS: ONE, WORKER_BLOCKED_CACHE_TTL_SECONDS: "0" } });
    expect(cache.store.size).toBe(0);
  });

  it("a block that is not cacheable (another upstream failed before it)", async () => {
    let n = 0;
    globalThis.fetch = vi.fn(async (u, i) => {
      if (n++ === 0) return new Response("down", { status: 503 });
      await new Promise(r => setTimeout(r, 10));
      return wireReplyResponse({ Answer: [{ name: "ads.example.", type: 1, TTL: 60, data: "0.0.0.0" }] }, sentQuery(u, i));
    });
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: JSON.stringify(["https://a.example/dns-query", { address: "https://b.example/dns-query", block_signals: ["null_ip"] }]) };
    const { response } = await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env: { ...env, DEBUG: "true" } });
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect(cache.store.size).toBe(0);
  });
});

describe("lifting a name block", () => {
  it("an unblocked answer for the type that made it removes it", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    // The A entry expires; the name is no longer on the blocklist.
    for (const k of cache.answerKeys()) cache.store.delete(k);
    globalThis.fetch = upstream({ blockA: false });
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    expect(cache.nameKeys()).toEqual([]);
    globalThis.fetch.mockClear();
    const { response } = await dispatch(post(buildDnsQuery("ads.example", 15)), { cache, env });
    expect(globalThis.fetch).toHaveBeenCalled();
    expect(wireToJson(await bytes(response)).Answer[0].type).toBe(15);
  });

  it("an unblocked answer for another of the three types does not", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };
    await dispatch(post(buildDnsQuery("ads.example", 28)), { cache, env });
    // The A lookup is answered from the AAAA block, so it is never asked.
    globalThis.fetch = upstream({ blockA: false });
    const { response } = await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env: { ...env, DEBUG: "true" } });
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect(cache.nameKeys()).toHaveLength(1);
  });

  it("it ends when the blocked lifetime runs out", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE };
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    await age(cache, 86400, k => k.includes("/name/"));
    globalThis.fetch.mockClear();
    await dispatch(post(buildDnsQuery("ads.example", 15)), { cache, env });
    expect(globalThis.fetch).toHaveBeenCalled();
  });

  it("a background refresh that finds the name unblocked removes it", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, WORKER_BLOCKED_CACHE_TTL_SECONDS: "1000", CACHE_RENEW_PERCENT: "50" };
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    await age(cache, 600, k => !k.includes("/name/")); // the A entry is in its renewal window
    globalThis.fetch = upstream({ blockA: false });
    await dispatch(post(buildDnsQuery("ads.example", 1)), { cache, env });
    expect(globalThis.fetch).toHaveBeenCalled();
    expect(cache.nameKeys()).toEqual([]);
  });
});

describe("an upstream named outside printable ASCII", () => {
  const NAMED = JSON.stringify([{ name: "\u5317\u4eac DNS", address: "https://u.example/dns-query", block_signals: ["null_ip"] }]);
  const env = { UPSTREAM_SERVERS: NAMED, BLOCKING_EDE_CODE: "15" };
  const edeText = (b) => edeOptions(b).map(o => o.text);

  it("is named in the EDE text as UTF-8, and its block still answers", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    const { response } = await dispatch(post(buildDnsQueryWithDo("ads.example", 1)), { cache, env });
    expect(response.status).toBe(200);
    expect(edeText(await bytes(response))).toEqual(["Blocked (\u5317\u4eac DNS)"]);
    // The header value is percent-encoded: header values are byte strings.
    expect(response.headers.get("X-Block-Source")).toBe(encodeURIComponent("\u5317\u4eac DNS"));
  });

  it("keeps the name in the block of the whole name", async () => {
    globalThis.fetch = upstream();
    const cache = makeFakeCache();
    await dispatch(post(buildDnsQueryWithDo("ads.example", 1)), { cache, env });
    expect(cache.nameKeys().length).toBe(1);
    const { response } = await dispatch(post(buildDnsQueryWithDo("ads.example", 16)), { cache, env });
    expect(edeText(await bytes(response))).toEqual(["Blocked (\u5317\u4eac DNS)"]);
  });
});
