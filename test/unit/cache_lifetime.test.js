// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/cache_lifetime.test.js
// Edge cache lifetimes: the 7-day cap, the serve-stale extension, entry
// states, and the name-block key.

import { describe, it, expect, vi, afterEach } from "vitest";
import { cacheLifetime, staleLifetime, putCache, cacheState, buildNameBlockKey, buildCacheKey, stripCacheBookkeeping } from "../../src/cache.js";
import { getConfig, MAX_CACHE_LIFETIME_SECONDS } from "../../src/config.js";
import { buildDnsQuery, buildDnsQueryWithDo, buildDnsResponse } from "../../src/dns.js";
import { makeFakeCache } from "../helpers/worker.js";

afterEach(() => { vi.restoreAllMocks(); });

const wireResult = (ttl) => ({ wire: true, raw: buildDnsResponse("example.com", "192.0.2.1", ttl) });

describe("cacheLifetime", () => {
  const cfg = getConfig({});

  it("caps an answer at 7 days, like dnsieve's cache", () => {
    expect(MAX_CACHE_LIFETIME_SECONDS).toBe(604800);
    expect(cacheLifetime(wireResult(2147483647), false, cfg)).toBe(604800);
    expect(cacheLifetime(wireResult(604801), false, cfg)).toBe(604800);
    expect(cacheLifetime(wireResult(604800), false, cfg)).toBe(604800);
  });

  it("keeps the 1800 s floor", () => {
    expect(cacheLifetime(wireResult(60), false, cfg)).toBe(1800);
    expect(cacheLifetime(wireResult(3600), false, cfg)).toBe(3600);
  });

  it("lets a floor above 7 days win (the operator asked for it)", () => {
    expect(cacheLifetime(wireResult(60), false, getConfig({ WORKER_CACHE_TTL_SECONDS: "700000" }))).toBe(700000);
  });

  it("caps JSON results too", () => {
    expect(cacheLifetime({ wire: false, json: { Status: 0, Answer: [{ name: "a.", type: 1, TTL: 9999999, data: "192.0.2.1" }] } }, false, cfg)).toBe(604800);
  });

  it("uses the blocked lifetime for a block", () => {
    expect(cacheLifetime(wireResult(60), true, cfg)).toBe(86400);
  });
});

describe("staleLifetime", () => {
  it("is STALE_MAX_AGE with serve-stale on", () => {
    expect(staleLifetime(wireResult(300), false, getConfig({}))).toBe(86400);
    expect(staleLifetime(wireResult(300), false, getConfig({ STALE_MAX_AGE: "60" }))).toBe(60);
  });

  it("is 0 with serve-stale off", () => {
    expect(staleLifetime(wireResult(300), false, getConfig({ SERVE_STALE: "false" }))).toBe(0);
  });

  it("is 0 for an answer with a 0-second TTL (RFC 8767 Section 7)", () => {
    expect(staleLifetime(wireResult(0), false, getConfig({}))).toBe(0);
  });

  it("applies to blocks: a blocked name stays blocked when stale", () => {
    expect(staleLifetime(wireResult(0), true, getConfig({}))).toBe(86400);
  });
});

describe("putCache and cacheState", () => {
  const key = new Request("https://doh-cache.internal/x");

  it("keeps the entry for its TTL plus the stale time", async () => {
    const cache = makeFakeCache();
    await putCache(cache, key, new Response("x"), 300, 86400);
    const h = cache.store.get(key.url).headers;
    expect(h.get("Cache-Control")).toBe("public, max-age=86700");
    expect(h.get("X-Worker-Cache-TTL")).toBe("300");
    expect(h.get("X-Worker-Stale-TTL")).toBe("86400");
  });

  it("adds no stale header without a stale time", async () => {
    const cache = makeFakeCache();
    await putCache(cache, key, new Response("x"), 300);
    expect(cache.store.get(key.url).headers.get("X-Worker-Stale-TTL")).toBeNull();
    expect(cache.store.get(key.url).headers.get("Cache-Control")).toBe("public, max-age=300");
  });

  it("does not store an entry with no lifetime, whatever its stale time", async () => {
    const cache = makeFakeCache();
    await putCache(cache, key, new Response("x"), 0, 86400);
    expect(cache.store.size).toBe(0);
  });

  it("reports fresh, stale and expired", () => {
    const now = 1_000_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);
    const at = (age, ttl, stale) => new Headers({
      "x-cache-inserted-at": String(now / 1000 - age),
      "x-worker-cache-ttl": String(ttl),
      ...(stale ? { "x-worker-stale-ttl": String(stale) } : {}),
    });
    expect(cacheState(at(0, 300, 100))).toBe("fresh");
    expect(cacheState(at(299, 300, 100))).toBe("fresh");
    expect(cacheState(at(300, 300, 100))).toBe("stale");
    expect(cacheState(at(399, 300, 100))).toBe("stale");
    expect(cacheState(at(400, 300, 100))).toBe("expired");
    expect(cacheState(at(300, 300, 0))).toBe("expired");
  });

  it("treats an entry without bookkeeping headers as fresh", () => {
    expect(cacheState(new Headers())).toBe("fresh");
  });

  it("never sends the stale bookkeeping header to clients", () => {
    const h = new Headers({ "X-Worker-Stale-TTL": "1", "X-Worker-Cache-TTL": "2", "X-Cache-Inserted-At": "3" });
    stripCacheBookkeeping(h);
    expect([...h.keys()]).toEqual([]);
  });
});

describe("buildNameBlockKey", () => {
  const url = (q) => new URL(`https://w.example/dns-query${q}`);

  it("keys a name without its record type", async () => {
    const a = buildNameBlockKey("000000", url(""), buildDnsQuery("Ads.Example", 1));
    const mx = buildNameBlockKey("000000", url(""), buildDnsQuery("ads.example", 15));
    expect(a.url).toBe("https://doh-cache.internal/000000/name/ads.example");
    expect(mx.url).toBe(a.url);
  });

  it("keeps it apart from every name+type key", async () => {
    const block = buildNameBlockKey("000000", url(""), buildDnsQuery("ads.example", 1));
    const typed = await buildCacheKey("000000", url(""), buildDnsQuery("ads.example", 1), null);
    expect(block.url).not.toBe(typed.url);
  });

  it("separates profiles, the CD bit and the ECS subnet", () => {
    const cd = buildDnsQuery("ads.example", 1);
    cd[3] |= 0x10;
    const keys = [
      buildNameBlockKey("000000", url(""), buildDnsQuery("ads.example", 1)),
      buildNameBlockKey("abcdef", url(""), buildDnsQuery("ads.example", 1)),
      buildNameBlockKey("000000", url(""), cd),
      buildNameBlockKey("000000", url(""), buildDnsQuery("ads.example", 1), "192.0.2.0/24"),
    ].map(k => k.url);
    expect(new Set(keys).size).toBe(4);
  });

  it("cannot be forged by a name ending in a flag suffix", () => {
    const cd = buildDnsQuery("ads.example", 1);
    cd[3] |= 0x10;
    const pairs = [
      [buildNameBlockKey("000000", url(""), cd), buildNameBlockKey("000000", url(""), buildDnsQuery("ads.example!c1", 1))],
      [buildNameBlockKey("000000", url(""), cd), buildNameBlockKey("000000", url("?name=ads.example!c1&type=A"), null)],
      [buildNameBlockKey("000000", url(""), buildDnsQuery("ads.example", 1), "192.0.2.0/24"),
       buildNameBlockKey("000000", url(""), buildDnsQuery("ads.example!e192.0.2.0/24", 1))],
    ];
    for (const [real, forged] of pairs) expect(forged.url).not.toBe(real.url);
  });

  it("gives a JSON query the same key as a wire one", () => {
    const json = buildNameBlockKey("000000", url("?name=ADS.example.&type=AAAA"), null);
    expect(json.url).toBe(buildNameBlockKey("000000", url(""), buildDnsQueryWithDo("ads.example", 28)).url);
  });

  it("is null for a query the name+type key cannot describe", () => {
    const notify = buildDnsQuery("ads.example", 1);
    notify[2] |= 0x20; // opcode 4
    expect(buildNameBlockKey("000000", url(""), notify)).toBeNull();
  });
});
