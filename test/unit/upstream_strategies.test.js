// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/upstream_strategies.test.js
// Server selection within an upstream group: the five strategies, passive
// health and slow servers.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { getConfig } from "../../src/config.js";
import { askUpstreams, orderServers, rankServers, ServerHealth, UPSTREAM_HEALTH } from "../../src/upstream.js";
import { buildDnsQuery } from "../../src/dns.js";
import { setSocketConnect } from "../../src/dot.js";
import { wireReplyResponse, sentQuery } from "../helpers/wire.js";
import { fakeDot, dotAnswer } from "../helpers/dot.js";

const A = (h) => `https://${h}.example/dns-query`;
const ANSWER = { Status: 0, Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "192.0.2.1" }] };
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

// One upstream group of the given servers and strategy.
function group(strategy, hosts, extra = {}) {
  const cfg = getConfig({
    UPSTREAM_SERVERS: JSON.stringify([{ name: "G", strategy, servers: hosts.map(A) }]),
    UPSTREAM_TIMEOUT_MS: "1000",
    ...extra,
  });
  expect(cfg.CONFIG_ERRORS).toEqual([]);
  return { cfg, up: cfg.UPSTREAMS[0] };
}

function request() {
  return {
    method: "POST",
    url: new URL("https://w.example/dns-query"),
    bodyBytes: buildDnsQuery("example.com", 1),
    wireGetBytes: null,
    clientWantsJson: false,
    profileId: "000000",
  };
}

// A fetch mock routed by host: each route gives { delay, fail, hang }.
// Records the order in which hosts were asked.
function routes(table) {
  const asked = [];
  const fn = vi.fn(async (url, init) => {
    const host = new URL(typeof url === "string" ? url : url.url).hostname.split(".")[0];
    asked.push(host);
    const r = table[host] || {};
    if (r.hang) {
      await new Promise((_, reject) => init.signal.addEventListener("abort", () => reject(new Error("aborted"))));
    }
    if (r.delay) await sleep(r.delay);
    if (r.fail) return new Response("down", { status: 503 });
    return wireReplyResponse(ANSWER, sentQuery(url, init));
  });
  fn.asked = asked;
  return fn;
}

// Runs one lookup and waits for every server query it started.
async function lookup(up, cfg) {
  const stragglers = [];
  const res = await askUpstreams([up], request(), cfg, stragglers)[0];
  await Promise.allSettled(stragglers);
  return res;
}

const host = (res) => new URL(res.server).hostname.split(".")[0];

let originalFetch;
beforeEach(() => { originalFetch = globalThis.fetch; });
afterEach(() => { globalThis.fetch = originalFetch; vi.restoreAllMocks(); });

describe("ServerHealth", () => {
  it("marks a server down after 2 failures in a row, for 5 s", () => {
    const h = new ServerHealth();
    h.failed(1000);
    expect(h.take(1000)).toEqual({ usable: true, trial: false });
    h.failed(1000);
    expect(h.take(1000)).toEqual({ usable: false, trial: false });
    expect(h.take(5999)).toEqual({ usable: false, trial: false });
  });

  it("gives one query a trial once the cooldown ends", () => {
    const h = new ServerHealth();
    h.failed(0); h.failed(0);
    expect(h.take(5000)).toEqual({ usable: true, trial: true });
    // Another query meanwhile does not try it too.
    expect(h.take(5000)).toEqual({ usable: false, trial: false });
    h.release();
    expect(h.take(5000)).toEqual({ usable: true, trial: true });
  });

  it("lets another query try the server when a trial never reports back", () => {
    // The runtime cancels a trial query with the request of a client that
    // disconnected, so neither answered(), failed() nor release() follows.
    const h = new ServerHealth();
    h.failed(0); h.failed(0);
    expect(h.take(5000)).toEqual({ usable: true, trial: true });
    h.started(5010);
    expect(h.take(35009)).toEqual({ usable: false, trial: false });
    expect(h.take(35010)).toEqual({ usable: true, trial: true });
  });

  it("doubles the cooldown with each further failure, up to 5 minutes", () => {
    const h = new ServerHealth();
    h.failed(0); h.failed(0);
    expect(h.downUntil).toBe(5000);
    h.failed(0);
    expect(h.downUntil).toBe(10000);
    h.failed(0);
    expect(h.downUntil).toBe(20000);
    for (let i = 0; i < 20; i++) h.failed(0);
    expect(h.downUntil).toBe(300000);
  });

  it("is healthy again after one reply", () => {
    const h = new ServerHealth();
    h.failed(0); h.failed(0);
    h.answered(20);
    expect(h.fails).toBe(0);
    expect(h.take(0)).toEqual({ usable: true, trial: false });
  });

  it("tracks response times", () => {
    const h = new ServerHealth();
    h.answered(100);
    expect([h.srtt, h.rttvar]).toEqual([100, 50]);
    h.answered(200);
    // Second sample.
    expect([h.srtt, h.rttvar]).toEqual([112.5, 62.5]);
  });

  it("bounds the wait before the next server is asked", () => {
    const h = new ServerHealth();
    expect(h.hedgeAfter(5000)).toBe(1000);
    expect(h.hedgeAfter(400)).toBe(400);
    h.answered(100);
    expect(h.hedgeAfter(5000)).toBe(300);
    const fast = new ServerHealth();
    fast.answered(2);
    expect(fast.hedgeAfter(5000)).toBe(50);
    expect(fast.hedgeAfter(20)).toBe(20);
  });

  it("updates the score with each reply", () => {
    const h = new ServerHealth();
    h.rate(100, true);
    expect(h.score).toBe(100);
    h.rate(1000, true);
    expect(h.score).toBe(112.5);
    h.rate(12.5, true);
    expect(h.score).toBe(87.5);
  });

  it("counts an unusable reply against the score", () => {
    const h = new ServerHealth();
    h.rate(10, false);
    expect(h.score).toBe(60);
    h.rate(1, false);
    expect(h.score).toBe(67.5);
  });
});

describe("orderServers", () => {
  it("keeps the listed order for fastest and failover while all are healthy", () => {
    for (const strategy of ["fastest", "failover"]) {
      const { up } = group(strategy, ["a", "b", "c"]);
      const { order, ready } = orderServers(up, Date.now());
      expect(order.map(s => s.address)).toEqual([A("a"), A("b"), A("c")]);
      expect(ready).toBe(3);
    }
  });

  it("puts servers that are down last and does not count them ready", () => {
    const { up } = group("failover", ["a", "b", "c"]);
    const h = new ServerHealth();
    h.failed(Date.now()); h.failed(Date.now());
    UPSTREAM_HEALTH.set(up.servers[0].key, h);
    const { order, ready } = orderServers(up, Date.now());
    expect(order.map(s => s.address)).toEqual([A("b"), A("c"), A("a")]);
    expect(ready).toBe(2);
  });

  it("rotates the start for round_robin", () => {
    const { up } = group("round_robin", ["a", "b", "c"]);
    const firsts = [0, 1, 2, 3].map(() => orderServers(up, Date.now()).order[0].address);
    expect(firsts).toEqual([A("a"), A("b"), A("c"), A("a")]);
  });

  it("shuffles the healthy servers for random", () => {
    const { up } = group("random", ["a", "b"]);
    vi.spyOn(Math, "random").mockReturnValue(0);
    expect(orderServers(up, Date.now()).order.map(s => s.address)).toEqual([A("b"), A("a")]);
    Math.random.mockReturnValue(0.99);
    expect(orderServers(up, Date.now()).order.map(s => s.address)).toEqual([A("a"), A("b")]);
  });
});

describe("rankServers (adaptive)", () => {
  it("asks a server with no score yet alongside the best one", () => {
    const { up } = group("adaptive", ["a", "b"]);
    const { order, ready, trials } = orderServers(up, Date.now());
    expect(rankServers(up, order, ready, trials)).toBe(1);
  });

  it("puts the lowest score first and asks it alone", () => {
    const { up } = group("adaptive", ["a", "b"]);
    const slow = new ServerHealth(); slow.rate(200, true);
    const fast = new ServerHealth(); fast.rate(20, true);
    UPSTREAM_HEALTH.set(up.servers[0].key, slow);
    UPSTREAM_HEALTH.set(up.servers[1].key, fast);
    const { order, ready, trials } = orderServers(up, Date.now());
    expect(rankServers(up, order, ready, trials)).toBe(0);
    expect(order[0].address).toBe(A("b"));
  });

  it("puts a server whose last query failed behind one whose did not", () => {
    const { up } = group("adaptive", ["a", "b"]);
    const failing = new ServerHealth(); failing.rate(5, true); failing.failed(Date.now());
    const ok = new ServerHealth(); ok.rate(500, true);
    UPSTREAM_HEALTH.set(up.servers[0].key, failing);
    UPSTREAM_HEALTH.set(up.servers[1].key, ok);
    const { order, ready, trials } = orderServers(up, Date.now());
    rankServers(up, order, ready, trials);
    expect(order[0].address).toBe(A("b"));
  });

  it("asks nothing extra with a single ready server", () => {
    const { up } = group("adaptive", ["a", "b"]);
    const down = new ServerHealth(); down.failed(Date.now()); down.failed(Date.now());
    UPSTREAM_HEALTH.set(up.servers[1].key, down);
    const { order, ready, trials } = orderServers(up, Date.now());
    expect(ready).toBe(1);
    expect(rankServers(up, order, ready, trials)).toBe(0);
  });
});

describe("askUpstreams strategies", () => {
  it("fastest asks every server at once and takes the first usable answer", async () => {
    const { cfg, up } = group("fastest", ["a", "b"]);
    globalThis.fetch = routes({ a: { delay: 60 }, b: {} });
    const res = await lookup(up, cfg);
    expect(res.ok).toBe(true);
    expect(host(res)).toBe("b");
    expect(globalThis.fetch.asked.sort()).toEqual(["a", "b"]);
  });

  it("fastest falls back to a slower server when the faster one fails", async () => {
    const { cfg, up } = group("fastest", ["a", "b"]);
    globalThis.fetch = routes({ a: { fail: true }, b: { delay: 20 } });
    const res = await lookup(up, cfg);
    expect(res.ok).toBe(true);
    expect(host(res)).toBe("b");
  });

  it("fails once every server has failed", async () => {
    for (const strategy of ["fastest", "adaptive", "failover", "round_robin", "random"]) {
      UPSTREAM_HEALTH.clear();
      const { cfg, up } = group(strategy, ["a", "b"]);
      globalThis.fetch = routes({ a: { fail: true }, b: { fail: true } });
      const res = await lookup(up, cfg);
      expect(res.ok, strategy).toBe(false);
      expect(globalThis.fetch.asked.sort(), strategy).toEqual(["a", "b"]);
    }
  });

  it("failover asks the first server only while it answers", async () => {
    const { cfg, up } = group("failover", ["a", "b"]);
    globalThis.fetch = routes({});
    for (let i = 0; i < 3; i++) expect(host(await lookup(up, cfg))).toBe("a");
    expect(globalThis.fetch.asked).toEqual(["a", "a", "a"]);
  });

  it("failover moves on when the first server fails, and skips it while it is down", async () => {
    const { cfg, up } = group("failover", ["a", "b"]);
    globalThis.fetch = routes({ a: { fail: true } });
    expect(host(await lookup(up, cfg))).toBe("b");
    expect(host(await lookup(up, cfg))).toBe("b");
    expect(globalThis.fetch.asked).toEqual(["a", "b", "a", "b"]);
    // Two failures in a row: a is skipped during its cooldown.
    expect(host(await lookup(up, cfg))).toBe("b");
    expect(globalThis.fetch.asked.slice(4)).toEqual(["b"]);
  });

  it("tries a server again once its cooldown ends", async () => {
    const { cfg, up } = group("failover", ["a", "b"]);
    globalThis.fetch = routes({ a: { fail: true } });
    await lookup(up, cfg);
    await lookup(up, cfg);
    const later = Date.now() + 6000;
    vi.spyOn(Date, "now").mockReturnValue(later);
    globalThis.fetch = routes({});
    expect(host(await lookup(up, cfg))).toBe("a");
    expect(UPSTREAM_HEALTH.get(up.servers[0].key).fails).toBe(0);
  });

  it("a 4xx/5xx reply counts as no reply; an unusable DNS reply counts as a reply", async () => {
    const { cfg, up } = group("failover", ["a", "b"]);
    globalThis.fetch = vi.fn(async (url, init) => {
      const h = new URL(url).hostname.split(".")[0];
      return h === "a" ? wireReplyResponse({ Status: 2 }, sentQuery(url, init)) : new Response("x", { status: 500 });
    });
    await lookup(up, cfg);
    expect(UPSTREAM_HEALTH.get(up.servers[0].key).fails).toBe(0); // SERVFAIL is a reply
    expect(UPSTREAM_HEALTH.get(up.servers[1].key).fails).toBe(1);
  });

  it("round_robin takes the servers in turn", async () => {
    // Servers of its own: the turn is kept per upstream for the isolate's life.
    const { cfg, up } = group("round_robin", ["p", "q", "r"]);
    globalThis.fetch = routes({});
    const got = [];
    for (let i = 0; i < 6; i++) got.push(host(await lookup(up, cfg)));
    expect(got).toEqual(["p", "q", "r", "p", "q", "r"]);
  });

  it("round_robin skips a server that is down", async () => {
    const { cfg, up } = group("round_robin", ["a", "b", "c"]);
    const down = new ServerHealth(); down.failed(Date.now()); down.failed(Date.now());
    UPSTREAM_HEALTH.set(up.servers[1].key, down);
    globalThis.fetch = routes({});
    const got = [];
    for (let i = 0; i < 4; i++) got.push(host(await lookup(up, cfg)));
    expect(got).not.toContain("b");
  });

  it("random asks the server the shuffle puts first", async () => {
    const { cfg, up } = group("random", ["a", "b"]);
    globalThis.fetch = routes({});
    vi.spyOn(Math, "random").mockReturnValue(0);
    expect(host(await lookup(up, cfg))).toBe("b");
    Math.random.mockReturnValue(0.99);
    expect(host(await lookup(up, cfg))).toBe("a");
    expect(globalThis.fetch.asked).toEqual(["b", "a"]);
  });

  it("random spreads queries over the servers", async () => {
    const { cfg, up } = group("random", ["a", "b"]);
    globalThis.fetch = routes({});
    for (let i = 0; i < 40; i++) await lookup(up, cfg);
    const counts = globalThis.fetch.asked.reduce((m, h) => ({ ...m, [h]: (m[h] || 0) + 1 }), {});
    expect(counts.a).toBeGreaterThan(0);
    expect(counts.b).toBeGreaterThan(0);
  });

  it("adaptive learns the faster server, then prefers it", async () => {
    const { cfg, up } = group("adaptive", ["a", "b"]);
    globalThis.fetch = routes({ a: { delay: 40 } });
    // Lookup 0: neither has a score, so both are asked.
    await lookup(up, cfg);
    expect(globalThis.fetch.asked.sort()).toEqual(["a", "b"]);
    globalThis.fetch.asked.length = 0;
    for (let i = 1; i < 40; i++) expect(host(await lookup(up, cfg))).toBe("b");
    expect(globalThis.fetch.asked.filter(h => h === "a")).toHaveLength(2);
    expect(globalThis.fetch.asked.filter(h => h === "b")).toHaveLength(39);
  });

  it("adaptive replaces its best server when that one fails", async () => {
    const { cfg, up } = group("adaptive", ["a", "b"]);
    const best = new ServerHealth(); best.rate(5, true);
    const other = new ServerHealth(); other.rate(50, true);
    UPSTREAM_HEALTH.set(up.servers[0].key, best);
    UPSTREAM_HEALTH.set(up.servers[1].key, other);
    globalThis.fetch = routes({ a: { fail: true } });
    const res = await lookup(up, cfg);
    expect(res.ok).toBe(true);
    expect(host(res)).toBe("b");
  });

  it("a slow server gets the next one asked alongside it", async () => {
    const { cfg, up } = group("failover", ["a", "b"], { UPSTREAM_TIMEOUT_MS: "400" });
    globalThis.fetch = routes({ a: { hang: true } });
    const started = Date.now();
    const res = await askUpstreams([up], request(), cfg, [])[0];
    const took = Date.now() - started;
    expect(host(res)).toBe("b");
    // No sample yet.
    expect(took).toBeGreaterThanOrEqual(150);
    expect(took).toBeLessThan(400);
  });

  it("adaptive waits as long as its best server warrants, wherever it is listed", async () => {
    const { cfg, up } = group("adaptive", ["a", "b"], { UPSTREAM_TIMEOUT_MS: "4000" });
    const slow = new ServerHealth(); slow.answered(3000); slow.rate(3000, true);
    const best = new ServerHealth();
    for (let i = 0; i < 20; i++) { best.answered(5); best.rate(5, true); }
    UPSTREAM_HEALTH.set(up.servers[0].key, slow);
    UPSTREAM_HEALTH.set(up.servers[1].key, best);
    expect(slow.hedgeAfter(2000)).toBeGreaterThan(1500);
    globalThis.fetch = routes({ b: { hang: true } });
    const started = Date.now();
    const res = await askUpstreams([up], request(), cfg, [])[0];
    expect(globalThis.fetch.asked).toEqual(["b", "a"]);
    expect(host(res)).toBe("a");
    expect(Date.now() - started).toBeLessThan(1500);
  });

  it("asks every server when all are down", async () => {
    const { cfg, up } = group("failover", ["a", "b"]);
    for (const s of up.servers) {
      const h = new ServerHealth(); h.failed(Date.now()); h.failed(Date.now());
      UPSTREAM_HEALTH.set(s.key, h);
    }
    globalThis.fetch = routes({ a: { fail: true } });
    const res = await lookup(up, cfg);
    expect(res.ok).toBe(true);
    expect(globalThis.fetch.asked).toEqual(["a", "b"]);
  });

  it("gives back a trial it did not use", async () => {
    const { cfg, up } = group("failover", ["a", "b"]);
    const h = new ServerHealth(); h.failed(0); h.failed(0); // cooldown long over
    UPSTREAM_HEALTH.set(up.servers[1].key, h);
    globalThis.fetch = routes({});
    expect(host(await lookup(up, cfg))).toBe("a");
    expect(h.trialUntil).toBe(0);
  });

  it("hands queries still running to the caller as stragglers", async () => {
    const { cfg, up } = group("fastest", ["a", "b"]);
    globalThis.fetch = routes({ a: { delay: 50 } });
    const stragglers = [];
    const res = await askUpstreams([up], request(), cfg, stragglers)[0];
    expect(host(res)).toBe("b");
    expect(stragglers).toHaveLength(2);
    await Promise.allSettled(stragglers);
    // The slower server's reply still counts for its health.
    expect(UPSTREAM_HEALTH.get(up.servers[0].key).sampled).toBe(true);
  });

  it("names the result by the group's name", async () => {
    const { cfg, up } = group("fastest", ["a", "b"]);
    globalThis.fetch = routes({});
    expect((await lookup(up, cfg)).source).toBe("G");
  });

  it("does not track health for an upstream of one server", async () => {
    const cfg = getConfig({ UPSTREAM_SERVERS: JSON.stringify([A("solo")]) });
    globalThis.fetch = routes({ solo: { fail: true } });
    await lookup(cfg.UPSTREAMS[0], cfg);
    await lookup(cfg.UPSTREAMS[0], cfg);
    expect(UPSTREAM_HEALTH.size).toBe(0);
  });
});

describe("a group mixing DoH and DoT", () => {
  // Quad9 as a group of its DoH and DoT servers, as the commented-out
  // example in wrangler.toml sets it up.
  const quad9Group = () => getConfig({ UPSTREAM_SERVERS: JSON.stringify([{
    name: "Quad9", strategy: "fastest",
    servers: [
      { address: "https://dns.quad9.net/dns-query", protocol: "doh" },
      { address: "dns.quad9.net:853", protocol: "dot" },
    ],
  }]) });

  it("answers over DoT when the DoH server fails", async () => {
    const cfg = getConfig({ UPSTREAM_SERVERS: JSON.stringify([{
      name: "Mixed", strategy: "failover",
      servers: [{ address: A("doh"), protocol: "doh" }, { address: "dot.example", protocol: "dot" }],
    }]) });
    globalThis.fetch = routes({ doh: { fail: true } });
    const dot = fakeDot(dotAnswer(ANSWER));
    setSocketConnect(dot.connect);
    const res = await lookup(cfg.UPSTREAMS[0], cfg);
    expect(res.ok).toBe(true);
    expect(res.server).toBe("dot.example:853");
    expect(dot.calls).toHaveLength(1);
  });

  it("answers over DoH when the DoT server cannot connect", async () => {
    const cfg = quad9Group();
    globalThis.fetch = routes({});
    const res = await lookup(cfg.UPSTREAMS[0], cfg);
    expect(res.ok).toBe(true);
    expect(res.server).toBe("https://dns.quad9.net/dns-query");
    expect(res.source).toBe("Quad9");
  });

  it("skips the failing DoT server once it is down", async () => {
    const cfg = quad9Group();
    globalThis.fetch = routes({});
    const up = cfg.UPSTREAMS[0];
    await lookup(up, cfg);
    await lookup(up, cfg);
    const dotKey = up.servers[1].key;
    expect(UPSTREAM_HEALTH.get(dotKey).fails).toBe(2);
    expect(orderServers(up, Date.now()).ready).toBe(1);
  });
});

describe("several upstreams", () => {
  // The hosts a lookup of the given groups asks first.
  function askedFirst(groups, prepare = () => {}) {
    const cfg = getConfig({
      UPSTREAM_SERVERS: JSON.stringify(groups.map(([strategy, ...hosts]) => (
        hosts.length > 1 ? { strategy, servers: hosts.map(A) } : { address: A(hosts[0]) }))),
    });
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    prepare(cfg.UPSTREAMS);
    globalThis.fetch = routes({});
    const stragglers = [];
    const results = askUpstreams(cfg.UPSTREAMS, request(), cfg, stragglers);
    const asked = [...globalThis.fetch.asked];
    return Promise.allSettled([...results, ...stragglers]).then(() => asked);
  }

  it("asks fastest groups and a single server", async () => {
    expect(await askedFirst([["fastest", "a1", "a2", "a3"], ["", "b1"], ["fastest", "c1", "c2"]]))
      .toEqual(["a1", "b1", "c1", "a2", "c2", "a3"]);
  });

  it("asks groups of different strategies", async () => {
    expect(await askedFirst([["fastest", "a1", "a2"], ["failover", "b1", "b2"], ["adaptive", "c1", "c2"]]))
      .toEqual(["a1", "b1", "c1", "a2", "c2"]);
  });

  it("skips a server that is down", async () => {
    const down = ([up]) => {
      const h = new ServerHealth();
      h.failed(Date.now()); h.failed(Date.now());
      UPSTREAM_HEALTH.set(up.servers[0].key, h);
    };
    expect(await askedFirst([["fastest", "a1", "a2", "a3"], ["fastest", "b1", "b2"]], down))
      .toEqual(["a2", "b1", "a3", "b2"]);
  });

  it("answers when one upstream is silent", async () => {
    const hosts = (g) => [1, 2, 3, 4, 5, 6].map(k => `${g}${k}`);
    let free = 6;
    const waiting = [];
    globalThis.fetch = vi.fn(async (url, init) => {
      const aborted = new Promise((_, reject) => init.signal.addEventListener("abort", () => reject(new Error("aborted"))));
      if (free > 0) free--;
      else await Promise.race([new Promise(r => waiting.push(r)), aborted]);
      try {
        await (new URL(url).hostname.startsWith("silent") ? aborted : Promise.race([sleep(20), aborted]));
        return wireReplyResponse(ANSWER, sentQuery(url, init));
      } finally {
        const next = waiting.shift();
        if (next) next(); else free++;
      }
    });
    const cfg = getConfig({
      UPSTREAM_SERVERS: JSON.stringify(["silent", "good"].map(g => ({ strategy: "fastest", servers: hosts(g).map(A) }))),
      UPSTREAM_TIMEOUT_MS: "300",
    });
    const stragglers = [];
    const [silent, good] = await Promise.all(askUpstreams(cfg.UPSTREAMS, request(), cfg, stragglers));
    await Promise.allSettled(stragglers);
    expect(silent.ok).toBe(false);
    expect(good.ok).toBe(true);
  });
});
