// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/dot.test.js
// DNS over TLS (RFC 7858) transport: length framing, size cap, aborts, the
// query ID check, and DoT servers end to end through the handler.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { dotExchange, setSocketConnect } from "../../src/dot.js";
import { queryServer } from "../../src/upstream.js";
import { getConfig } from "../../src/config.js";
import { buildDnsQuery, buildDnsQueryWithDo } from "../../src/dns.js";
import { fakeDot, dotAnswer } from "../helpers/dot.js";
import { dispatch } from "../helpers/worker.js";

const ANSWER = { Status: 0, Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "192.0.2.53" }] };

let originalFetch;
beforeEach(() => {
  originalFetch = globalThis.fetch;
  // DoT tests must not reach a DoH server by accident.
  globalThis.fetch = vi.fn(async () => { throw new Error("no DoH in DoT tests"); });
});
afterEach(() => { globalThis.fetch = originalFetch; vi.restoreAllMocks(); });

const signal = () => new AbortController().signal;

describe("dotExchange", () => {
  it("opens a TLS socket to host:port", async () => {
    const dot = fakeDot(() => new Uint8Array([1, 2, 3]));
    setSocketConnect(dot.connect);
    await dotExchange("dns.example", 8853, new Uint8Array(12), signal(), 65535);
    expect(dot.calls).toHaveLength(1);
    expect(dot.calls[0].address).toEqual({ hostname: "dns.example", port: 8853 });
    expect(dot.calls[0].options.secureTransport).toBe("on");
  });

  it("sends the message with a two-octet length prefix (RFC 1035 Section 4.2.2)", async () => {
    const query = buildDnsQuery("example.com", 1, 0x4242);
    const dot = fakeDot(() => new Uint8Array(12));
    setSocketConnect(dot.connect);
    await dotExchange("dns.example", 853, query, signal(), 65535);
    expect([...dot.calls[0].query]).toEqual([...query]);
  });

  it("reads a reply that arrives in pieces", async () => {
    const reply = Uint8Array.from({ length: 300 }, (_, i) => i & 0xff);
    const dot = fakeDot(() => reply, { chunk: 1 });
    setSocketConnect(dot.connect);
    const got = await dotExchange("dns.example", 853, new Uint8Array(12), signal(), 65535);
    expect([...got]).toEqual([...reply]);
  });

  it("ignores bytes after the reply", async () => {
    const dot = fakeDot(() => ({ raw: new Uint8Array([0, 2, 7, 8, 9, 9, 9]) }));
    setSocketConnect(dot.connect);
    const got = await dotExchange("dns.example", 853, new Uint8Array(12), signal(), 65535);
    expect([...got]).toEqual([7, 8]);
  });

  it("closes the socket after the reply (one query per connection)", async () => {
    const dot = fakeDot(() => new Uint8Array(12));
    setSocketConnect(dot.connect);
    await dotExchange("dns.example", 853, new Uint8Array(12), signal(), 65535);
    expect(dot.calls[0].closed).toBe(true);
  });

  it("refuses a reply longer than the limit", async () => {
    const dot = fakeDot(() => ({ raw: new Uint8Array([0x10, 0x00, 1, 2, 3]) })); // claims 4096 bytes
    setSocketConnect(dot.connect);
    await expect(dotExchange("dns.example", 853, new Uint8Array(12), signal(), 512)).rejects.toThrow(RangeError);
  });

  it("fails when the server closes before the whole reply", async () => {
    const dot = fakeDot(() => ({ raw: new Uint8Array([0, 20, 1, 2, 3]) }));
    setSocketConnect(dot.connect);
    await expect(dotExchange("dns.example", 853, new Uint8Array(12), signal(), 65535)).rejects.toThrow(/closed/);
  });

  it("fails when the server closes without a reply", async () => {
    setSocketConnect(fakeDot(() => "close").connect);
    await expect(dotExchange("dns.example", 853, new Uint8Array(12), signal(), 65535)).rejects.toThrow();
  });

  it("stops and closes the socket when aborted", async () => {
    const dot = fakeDot(() => "hang");
    setSocketConnect(dot.connect);
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 20);
    await expect(dotExchange("dns.example", 853, new Uint8Array(12), ac.signal, 65535)).rejects.toThrow();
    expect(dot.calls[0].closed).toBe(true);
  });

  // workerd: closing a socket that is still connecting, or in its TLS
  // handshake, settles neither its write nor its read.
  it.each([
    ["the write (connecting, or in the TLS handshake)", { write: () => new Promise(() => {}) }],
    ["the read", {}],
  ])("ends %s when aborted, though closing the socket does not", async (_, sink) => {
    let closed = false;
    setSocketConnect(() => ({
      readable: new ReadableStream({}),
      writable: new WritableStream(sink),
      close: async () => { closed = true; },
    }));
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 20);
    const outcome = dotExchange("dns.example", 853, new Uint8Array(12), ac.signal, 65535)
      .then(() => "answered", () => "failed");
    const late = new Promise(resolve => setTimeout(resolve, 1000, "pending"));
    expect(await Promise.race([outcome, late])).toBe("failed");
    expect(closed).toBe(true);
  });

  it("does not connect when already aborted", async () => {
    const dot = fakeDot(() => new Uint8Array(12));
    setSocketConnect(dot.connect);
    const ac = new AbortController();
    ac.abort();
    await expect(dotExchange("dns.example", 853, new Uint8Array(12), ac.signal, 65535)).rejects.toThrow();
    expect(dot.calls).toHaveLength(0);
  });

  it("fails when the socket cannot be opened", async () => {
    setSocketConnect(() => { throw new Error("proxy request failed, cannot connect to the specified address"); });
    await expect(dotExchange("1.1.1.1", 853, new Uint8Array(12), signal(), 65535)).rejects.toThrow();
  });
});

describe("queryServer over DoT", () => {
  const cfg = getConfig({ UPSTREAM_SERVERS: JSON.stringify([{ name: "T", address: "dot.example:853", protocol: "dot" }]) });
  const up = cfg.UPSTREAMS[0];
  const req = (body = buildDnsQuery("example.com", 1)) => ({
    method: "POST", url: new URL("https://w.example/dns-query"), bodyBytes: body,
    wireGetBytes: null, clientWantsJson: false, profileId: "000000",
  });

  it("returns the reply with its ID zeroed (RFC 8484 Section 4.1)", async () => {
    setSocketConnect(fakeDot(dotAnswer(ANSWER)).connect);
    const res = await queryServer(0, up, up.servers[0], req(), cfg);
    expect(res.ok).toBe(true);
    expect(res.server).toBe("dot.example:853");
    expect(res.source).toBe("T");
    expect([res.raw[0], res.raw[1]]).toEqual([0, 0]);
  });

  it("connects to an IPv6 server with its address in brackets", async () => {
    const v6 = getConfig({ UPSTREAM_SERVERS: JSON.stringify([{ name: "T", address: "[2001:db8::53]:853", protocol: "dot" }]) });
    expect(v6.CONFIG_ERRORS).toEqual([]);
    const dot = fakeDot(dotAnswer(ANSWER));
    setSocketConnect(dot.connect);
    const res = await queryServer(0, v6.UPSTREAMS[0], v6.UPSTREAMS[0].servers[0], req(), v6);
    expect(res.ok).toBe(true);
    expect(dot.calls[0].address).toEqual({ hostname: "[2001:db8::53]", port: 853 });
  });

  it("sends a random query ID, not the client's", async () => {
    const ids = new Set();
    setSocketConnect(fakeDot((q) => { ids.add((q[0] << 8) | q[1]); return dotAnswer(ANSWER)(q); }).connect);
    for (let i = 0; i < 8; i++) await queryServer(0, up, up.servers[0], req(), cfg);
    expect(ids.size).toBeGreaterThan(1);
  });

  it("drops a reply whose ID does not match the query (RFC 5452)", async () => {
    setSocketConnect(fakeDot((q) => {
      const r = dotAnswer(ANSWER)(q);
      r[0] ^= 0xff;
      return r;
    }).connect);
    const res = await queryServer(0, up, up.servers[0], req(), cfg);
    expect(res.ok).toBe(false);
  });

  it("drops a reply to another question", async () => {
    setSocketConnect(fakeDot((q) => dotAnswer(ANSWER)(new Uint8Array([q[0], q[1], ...buildDnsQuery("other.example", 1).subarray(2)]))).connect);
    const res = await queryServer(0, up, up.servers[0], req(), cfg);
    expect(res.ok).toBe(false);
  });

  it("puts the profile ID into a DoT host", async () => {
    const pcfg = getConfig({ UPSTREAM_SERVERS: JSON.stringify([{ address: "{PROFILE_ID}.dot.example", protocol: "dot" }]) });
    const dot = fakeDot(dotAnswer(ANSWER));
    setSocketConnect(dot.connect);
    const res = await queryServer(0, pcfg.UPSTREAMS[0], pcfg.UPSTREAMS[0].servers[0], { ...req(), profileId: "abc123" }, pcfg);
    expect(res.ok).toBe(true);
    expect(dot.calls[0].address.hostname).toBe("abc123.dot.example");
  });

  it("times out a server that does not answer", async () => {
    const tcfg = getConfig({ UPSTREAM_SERVERS: JSON.stringify([{ address: "slow.example", protocol: "dot" }]), UPSTREAM_TIMEOUT_MS: "50" });
    setSocketConnect(fakeDot(() => "hang").connect);
    const started = Date.now();
    const res = await queryServer(0, tcfg.UPSTREAMS[0], tcfg.UPSTREAMS[0].servers[0], req(), tcfg);
    expect(res.ok).toBe(false);
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("applies the EDNS privacy modes to the query it sends", async () => {
    const dot = fakeDot(dotAnswer(ANSWER));
    setSocketConnect(dot.connect);
    await queryServer(0, up, up.servers[0], req(buildDnsQueryWithDo("example.com", 1, 0, false)), cfg);
    // DO=1 is always sent upstream, and the padding option is added.
    const q = dot.calls[0].query;
    expect(q.length % 128).toBe(0);
  });
});

describe("DoT through the handler", () => {
  const env = { UPSTREAM_SERVERS: JSON.stringify([{ name: "OnlyDoT", address: "dot.example", protocol: "dot" }]) };

  it("answers a wire query from a DoT upstream", async () => {
    setSocketConnect(fakeDot(dotAnswer(ANSWER)).connect);
    const { response } = await dispatch(new Request("https://w.example/dns-query", {
      method: "POST", headers: { "Content-Type": "application/dns-message" }, body: buildDnsQuery("example.com", 1, 0x1234),
    }), { env });
    const buf = new Uint8Array(await response.arrayBuffer());
    expect((buf[0] << 8) | buf[1]).toBe(0x1234);
    expect(buf[3] & 0x0f).toBe(0);
    expect([...buf.slice(-4)]).toEqual([192, 0, 2, 53]);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("answers a JSON query from a DoT upstream", async () => {
    setSocketConnect(fakeDot(dotAnswer(ANSWER)).connect);
    const { response } = await dispatch(new Request("https://w.example/dns-query?name=example.com&type=A"), { env });
    const json = await response.json();
    expect(json.Answer[0].data).toBe("192.0.2.53");
  });

  it("reports a block a DoT upstream signals", async () => {
    setSocketConnect(fakeDot(dotAnswer({ Status: 0, Answer: [{ name: "ads.example.", type: 1, TTL: 60, data: "0.0.0.0" }] })).connect);
    const { response } = await dispatch(new Request("https://w.example/dns-query?name=ads.example&type=A"), {
      env: { UPSTREAM_SERVERS: JSON.stringify([{ name: "OnlyDoT", address: "dot.example", protocol: "dot", block_signals: ["null_ip"] }]), DEBUG: "true" },
    });
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect(response.headers.get("X-Block-Source")).toBe("OnlyDoT");
  });

  it("answers SERVFAIL when the DoT upstream cannot be reached", async () => {
    const { response } = await dispatch(new Request("https://w.example/dns-query", {
      method: "POST", headers: { "Content-Type": "application/dns-message" }, body: buildDnsQuery("example.com", 1),
    }), { env });
    const buf = new Uint8Array(await response.arrayBuffer());
    expect(buf[3] & 0x0f).toBe(2);
  });
});
