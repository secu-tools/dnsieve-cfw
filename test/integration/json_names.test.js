// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/integration/json_names.test.js
// The queried name in JSON replies: spelled as the client sent it (RFC 4343),
// with a trailing dot, an IDN as punycode, and the same in every kind of reply.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { makeFakeCache, dispatch, wirePost, bodyBytes } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery } from "../helpers/wire.js";
import { buildDnsQuery, wireToJson } from "../../src/dns.js";
import { INFLIGHT_REFRESH } from "../../src/handler.js";

const env = { UPSTREAM_SERVERS: JSON.stringify(["https://u1.example.com/dns-query"]) };

// An upstream answering every A query for name with ip.
const upstream = (name, ip) => vi.fn(async (u, i) => wireReplyResponse({
  Status: 0, Answer: [{ name, type: 1, TTL: 300, data: ip }],
}, sentQuery(u, i)));

async function ask(name, opts = {}) {
  const url = new URL("https://w.example/dns-query?type=A");
  url.searchParams.set("name", name);
  const { response } = await dispatch(new Request(url), { ...opts, env: { ...env, ...opts.env } });
  expect(response.status).toBe(200);
  return response.json();
}

let originalFetch;
beforeEach(() => { originalFetch = globalThis.fetch; INFLIGHT_REFRESH.clear(); });
afterEach(() => { globalThis.fetch = originalFetch; vi.restoreAllMocks(); INFLIGHT_REFRESH.clear(); });

describe("the name in JSON replies", () => {
  const cases = [
    // sent, shown, asked upstream
    ["example.com", "example.com.", "example.com."],
    ["example.com.", "example.com.", "example.com."],
    ["ExAmPle.COM", "ExAmPle.COM.", "example.com."],
    ["_DMARC.Example.com", "_DMARC.Example.com.", "_dmarc.example.com."],
    ["b\u00fccher.example", "xn--bcher-kva.example.", "xn--bcher-kva.example."],
    ["B\u00dcCHER.Example", "xn--bcher-kva.example.", "xn--bcher-kva.example."],
    ["XN--bcher-kva.example", "XN--bcher-kva.example.", "xn--bcher-kva.example."],
  ];

  it.each(cases)("answer: %s", async (sent, shown, asked) => {
    globalThis.fetch = upstream(asked, "192.0.2.1");
    const j = await ask(sent);
    expect(j.Question).toEqual([{ name: shown, type: 1 }]);
    expect(j.Answer).toMatchObject([{ name: shown, data: "192.0.2.1" }]);
  });

  it.each(cases)("null block: %s", async (sent, shown, asked) => {
    globalThis.fetch = upstream(asked, "0.0.0.0");
    const j = await ask(sent);
    expect(j.Question).toEqual([{ name: shown, type: 1 }]);
    expect(j.Answer).toMatchObject([{ name: shown, data: "0.0.0.0" }]);
  });

  it.each(cases)("nxdomain block: %s", async (sent, shown, asked) => {
    globalThis.fetch = upstream(asked, "0.0.0.0");
    const j = await ask(sent, { env: { BLOCKING_MODE: "nxdomain" } });
    expect(j.Status).toBe(3);
    expect(j.Question).toEqual([{ name: shown, type: 1 }]);
    expect(j.Authority[0].name).toBe(shown);
  });

  it.each(cases)("SERVFAIL: %s", async (sent, shown) => {
    globalThis.fetch = vi.fn(async () => new Response("down", { status: 503 }));
    const j = await ask(sent);
    expect(j.Status).toBe(2);
    expect(j.Question).toEqual([{ name: shown, type: 1 }]);
  });

  it("local answer", async () => {
    globalThis.fetch = vi.fn();
    const j = await ask("LocalHost");
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(j.Question[0].name).toBe("LocalHost.");
    expect(j.Answer[0].name).toBe("LocalHost.");
  });

  it.each([["an answer", "192.0.2.1"], ["a block", "0.0.0.0"]])("%s from the cache has each client's own spelling", async (_l, ip) => {
    globalThis.fetch = upstream("example.com.", ip);
    const cache = makeFakeCache();
    for (const name of ["Example.COM", "example.com", "EXAMPLE.com."]) {
      const shown = name.replace(/\.$/, "") + ".";
      const j = await ask(name, { cache });
      expect(j.Question[0].name).toBe(shown);
      expect(j.Answer[0].name).toBe(shown);
    }
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect(cache.answerKeys()).toHaveLength(1);
  });

  it("other names in the reply are left alone", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({
      Status: 0,
      Answer: [
        { name: "www.example.com.", type: 5, TTL: 300, data: "Host.Example.NET." },
        { name: "Host.Example.NET.", type: 1, TTL: 300, data: "192.0.2.1" },
      ],
    }, sentQuery(u, i)));
    const j = await ask("WWW.example.com");
    expect(j.Answer.map(r => [r.name, r.data])).toEqual([
      ["WWW.example.com.", "Host.Example.NET."],
      ["Host.Example.NET.", "192.0.2.1"],
    ]);
  });

  it.each([["an answer", false], ["SERVFAIL", true]])("escapes are read, and written in one form, in %s (RFC 4343 Section 2.1)", async (_l, down) => {
    globalThis.fetch = down
      ? vi.fn(async () => new Response("down", { status: 503 }))
      : vi.fn(async (u, i) => wireReplyResponse({ Status: 0 }, sentQuery(u, i)));
    for (const [sent, shown] of [
      ["A\\.b.example", "A\\.b.example."],
      ["A\\046b.example", "A\\.b.example."],
      ["A\\\\b.example", "A\\\\b.example."],
      ["A b.example", "A\\032b.example."],
      ["A\\ \\000\\255.example", "A\\032\\000\\255.example."],
      ["\\065\\b.example.", "Ab.example."],
      ["a@(\";$).example", "a@(\";$).example."],
    ]) expect((await ask(sent)).Question[0].name).toBe(shown);
  });

  it("the root name is one dot", async () => {
    globalThis.fetch = vi.fn(async () => new Response("down", { status: 503 }));
    expect((await ask(".")).Question[0].name).toBe(".");
  });

  it("wire replies keep the client's own question", async () => {
    globalThis.fetch = upstream("example.com.", "192.0.2.1");
    const { response } = await dispatch(wirePost(buildDnsQuery("ExAmPle.COM", 1)), { env });
    expect(wireToJson(await bodyBytes(response)).Question[0].name).toBe("ExAmPle.COM.");
  });
});
