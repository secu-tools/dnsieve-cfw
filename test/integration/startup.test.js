// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/integration/startup.test.js
// The deployed entry point with the settings of wrangler.toml and the real
// Cache API: a worker that starts, accepts its settings and answers.

import { afterEach, describe, it, expect } from "vitest";
import { env } from "cloudflare:workers";
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import worker from "../../src/index.js";
import { buildUpstreamUrl, getConfig } from "../../src/config.js";
import { buildDnsQuery, wireToJson } from "../../src/dns.js";
import { wireReplyResponse, sentQuery } from "../helpers/wire.js";
import { wirePost, bodyBytes } from "../helpers/worker.js";

const cfg = getConfig(env);
const servers = cfg.UPSTREAMS.flatMap(u => u.servers);

// An address without its query string.
const bare = url => new URL(url).href.split("?")[0];

const originalFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = originalFetch; });

async function ask(request) {
  const ctx = createExecutionContext();
  const response = await worker.fetch(request, env, ctx);
  await waitOnExecutionContext(ctx);
  return response;
}

describe("worker with the settings of wrangler.toml", () => {
  it("answers localhost by itself", async () => {
    const response = await ask(new Request("https://w.example/dns-query?name=localhost&type=A", {
      headers: { Accept: "application/dns-json" },
    }));
    expect(response.status).toBe(200);
    expect((await response.json()).Answer).toMatchObject([{ name: "localhost.", type: 1, data: "127.0.0.1" }]);
  });

  // A deployment may add upstreams of its own (such as NextDNS, whose address
  // holds the profile ID, or several servers under one name). The fake fetch
  // stands in for DoH servers only.
  it.skipIf(servers.some(s => s.protocol !== "doh"))("asks every configured upstream and answers a repeat from the cache", async () => {
    const asked = [];
    globalThis.fetch = async (url, init) => {
      asked.push(bare(url.url ?? url));
      return wireReplyResponse({ Answer: [{ name: "startup.example.", type: 1, TTL: 3600, data: "192.0.2.1" }] }, sentQuery(url, init));
    };
    const query = async () => {
      const response = await ask(wirePost(buildDnsQuery("startup.example", 1)));
      expect(response.status).toBe(200);
      expect(wireToJson(await bodyBytes(response)).Answer.map(r => r.data)).toEqual(["192.0.2.1"]);
    };
    await query();
    const first = [...asked];
    const addresses = u => u.servers.map(s => bare(buildUpstreamUrl(s.address, cfg.GENERAL_PROFILE_ID)));
    for (const u of cfg.UPSTREAMS) expect(first.filter(a => addresses(u).includes(a)), u.name ?? "").not.toEqual([]);
    expect(cfg.UPSTREAMS.flatMap(addresses)).toEqual(expect.arrayContaining(first));
    expect(new Set(first).size).toBe(first.length);
    await query();
    expect(asked).toEqual(first);
  });
});
