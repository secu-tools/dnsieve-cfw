// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/integration/blocking_options.test.js
// BLOCKING_IPV4 / BLOCKING_IPV6, BLOCKING_EDE_CODE / BLOCKING_EDE_TEXT with
// the {source} upstream name, the SOA null mode gives other record types,
// the query screen (more than 8 records), removed MIN_WAIT_MS, and the
// validation of these settings.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { getConfig, DEPRECATED_SETTINGS } from "../../src/config.js";
import { buildBlockedResponse, buildDnsQuery, buildDnsQueryWithDo, parseOpt, queryScreen, MAX_QUERY_RECORDS, wireToJson } from "../../src/dns.js";
import { parseIP } from "../../src/ip.js";
import { dispatch, wirePost, bodyBytes } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery, edeOptions, sectionCounts } from "../helpers/wire.js";
import { setSocketConnect } from "../../src/dot.js";
import { fakeDot, dotAnswer } from "../helpers/dot.js";

const BLOCK = { Status: 0, Answer: [{ name: "ads.example.", type: 1, TTL: 60, data: "0.0.0.0" }] };
const ONE = (extra = {}) => JSON.stringify([{ address: "https://u.example/dns-query", block_signals: ["null_ip", "nodata"], ...extra }]);

const post = wirePost;
const bytes = bodyBytes;
const edeOf = edeOptions;
const counts = sectionCounts;

let originalFetch;
beforeEach(() => {
  originalFetch = globalThis.fetch;
  globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse(BLOCK, sentQuery(u, i)));
});
afterEach(() => { globalThis.fetch = originalFetch; vi.restoreAllMocks(); });

describe("buildBlockedResponse", () => {
  it("answers A and AAAA with the given addresses in null mode", () => {
    const a = buildBlockedResponse(buildDnsQuery("ads.example", 1), "null", { ttl: 60, ipv4: parseIP("192.0.2.66") });
    expect(wireToJson(a).Answer).toEqual([{ name: "ads.example.", type: 1, TTL: 60, data: "192.0.2.66" }]);
    const aaaa = buildBlockedResponse(buildDnsQuery("ads.example", 28), "null", { ttl: 60, ipv6: parseIP("2001:db8::66") });
    expect(wireToJson(aaaa).Answer[0]).toMatchObject({ type: 28, data: "2001:db8::66" });
  });

  it("defaults to 0.0.0.0 and :: in null mode", () => {
    expect([...buildBlockedResponse(buildDnsQuery("ads.example", 1), "null").slice(-4)]).toEqual([0, 0, 0, 0]);
    expect([...buildBlockedResponse(buildDnsQuery("ads.example", 28), "null").slice(-16)]).toEqual(new Array(16).fill(0));
  });

  it.each([15, 16, 65, 255, 6])("gives type %i NODATA with the synthesized SOA in null mode", (qtype) => {
    const r = buildBlockedResponse(buildDnsQuery("ads.example", qtype), "null", { ttl: 77 });
    expect(r[3] & 0x0f).toBe(0);
    expect(counts(r)).toEqual([0, 1, 0]);
    const soa = wireToJson(r).Authority[0];
    expect(soa.type).toBe(6);
    expect(soa.TTL).toBe(77);
    expect(soa.data.split(" ").pop()).toBe("77"); // MINIMUM = the blocked TTL
  });

  it("adds no EDE unless a code is given", () => {
    expect(parseOpt(buildBlockedResponse(buildDnsQueryWithDo("ads.example", 1), "null", {}))?.options.some(o => o.code === 15) ?? false).toBe(false);
  });

  it.each([15, 16, 17])("adds EDE code %i with its text", (edeCode) => {
    const r = buildBlockedResponse(buildDnsQueryWithDo("ads.example", 1), "nxdomain", { edeCode, edeText: "why" });
    expect(edeOf(r)).toEqual([{ code: edeCode, text: "why" }]);
  });

  it("still defaults to EDE 15 when only a text is given (older callers)", () => {
    expect(edeOf(buildBlockedResponse(buildDnsQueryWithDo("ads.example", 1), "null", { edeText: "t" }))[0].code).toBe(15);
  });
});

describe("blocked replies in the handler", () => {
  it("send BLOCKING_IPV4 and BLOCKING_IPV6 in null mode", async () => {
    const env = { UPSTREAM_SERVERS: ONE(), BLOCKING_IPV4: "192.0.2.1", BLOCKING_IPV6: "2001:db8::1" };
    const a = await bytes((await dispatch(post(buildDnsQuery("ads.example", 1)), { env })).response);
    expect([...a.slice(-4)]).toEqual([192, 0, 2, 1]);
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 0, Answer: [{ name: "ads.example.", type: 28, TTL: 60, data: "::" }] }, sentQuery(u, i)));
    const aaaa = await bytes((await dispatch(post(buildDnsQuery("ads.example", 28)), { env })).response);
    expect([...aaaa.slice(-16)]).toEqual([...parseIP("2001:db8::1")]);
  });

  it("send the addresses to JSON clients too", async () => {
    const env = { UPSTREAM_SERVERS: ONE(), BLOCKING_IPV4: "192.0.2.1" };
    const j = await (await dispatch(new Request("https://w.example/dns-query?name=ads.example&type=A"), { env })).response.json();
    expect(j.Answer).toEqual([{ name: "ads.example.", type: 1, TTL: 86400, data: "192.0.2.1" }]);
  });

  it("give a JSON client NODATA with the SOA for another type in null mode", async () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({ Status: 0 }, sentQuery(u, i))); // nodata = block
    const j = await (await dispatch(new Request("https://w.example/dns-query?name=ads.example&type=MX"), {
      env: { UPSTREAM_SERVERS: ONE(), BLOCK_ALL_TYPES: "false" },
    })).response.json();
    expect(j.Status).toBe(0);
    expect(j.Answer).toBeUndefined();
    expect(j.Authority).toEqual([{ name: "ads.example.", type: 6, TTL: 86400, data: expect.stringMatching(/ 86400$/) }]);
  });

  it("carry no EDE by default (BLOCKING_EDE_CODE 0, as dnsieve)", async () => {
    const b = await bytes((await dispatch(post(buildDnsQueryWithDo("ads.example", 1)), { env: { UPSTREAM_SERVERS: ONE() } })).response);
    expect(edeOf(b)).toEqual([]);
  });

  it("carry the configured EDE code and text, {source} being the upstream's name", async () => {
    const env = { UPSTREAM_SERVERS: ONE({ name: "Family Filter" }), BLOCKING_EDE_CODE: "17", BLOCKING_EDE_TEXT: "Filtered by {source}" };
    const b = await bytes((await dispatch(post(buildDnsQueryWithDo("ads.example", 1)), { env })).response);
    expect(edeOf(b)).toEqual([{ code: 17, text: "Filtered by Family Filter" }]);
  });

  it("name an unnamed DoH upstream by the URL it asked, as dnsieve does", async () => {
    const env = {
      UPSTREAM_SERVERS: JSON.stringify([{ address: "https://dns.example/{PROFILE_ID}/x", block_signals: ["null_ip"] }]),
      GENERAL_PROFILE_ID: "abcdef", BLOCKING_EDE_CODE: "15",
    };
    const b = await bytes((await dispatch(post(buildDnsQueryWithDo("ads.example", 1)), { env })).response);
    expect(edeOf(b)).toEqual([{ code: 15, text: "Blocked (https://dns.example/abcdef/x)" }]);
  });

  it.each([
    ["dot.example", "dot.example:853"],
    ["dot.example:8853", "dot.example:8853"],
    ["[2001:db8::53]", "[2001:db8::53]:853"],
  ])("name an unnamed DoT upstream %s as %s", async (address, shown) => {
    setSocketConnect(fakeDot(dotAnswer(BLOCK)).connect);
    const env = { UPSTREAM_SERVERS: JSON.stringify([{ address, protocol: "dot", block_signals: ["null_ip"] }]), BLOCKING_EDE_CODE: "15" };
    const b = await bytes((await dispatch(post(buildDnsQueryWithDo("ads.example", 1)), { env })).response);
    expect(edeOf(b)).toEqual([{ code: 15, text: `Blocked (${shown})` }]);
  });

  it("send the code without text when the text is empty", async () => {
    const env = { UPSTREAM_SERVERS: ONE(), BLOCKING_EDE_CODE: "16", BLOCKING_EDE_TEXT: "" };
    const b = await bytes((await dispatch(post(buildDnsQueryWithDo("ads.example", 1)), { env })).response);
    expect(edeOf(b)).toEqual([{ code: 16, text: "" }]);
  });

  it("carry no OPT (and so no EDE) for a client that sent none", async () => {
    const b = await bytes((await dispatch(post(buildDnsQuery("ads.example", 1)), { env: { UPSTREAM_SERVERS: ONE(), BLOCKING_EDE_CODE: "15" } })).response);
    expect(parseOpt(b)).toBeNull();
  });

  it("report the source in X-Block-Source with DEBUG on", async () => {
    const { response } = await dispatch(post(buildDnsQuery("ads.example", 1)), { env: { UPSTREAM_SERVERS: ONE({ name: "Named" }), DEBUG: "true" } });
    expect(response.headers.get("X-Block-Source")).toBe("Named");
  });
});

describe("the query screen", () => {
  const withCounts = (an, ns, ar, opcode = 0) => {
    const q = buildDnsQuery("example.com", 1, 0x0102);
    q[2] |= opcode << 3;
    q[6] = an >> 8; q[7] = an & 0xff;
    q[8] = ns >> 8; q[9] = ns & 0xff;
    q[10] = ar >> 8; q[11] = ar & 0xff;
    return q;
  };

  it(`allows up to ${MAX_QUERY_RECORDS} records after the question`, () => {
    expect(MAX_QUERY_RECORDS).toBe(8);
    expect(queryScreen(withCounts(0, 0, 1))).toBeNull();
    expect(queryScreen(withCounts(3, 3, 2))).toBeNull();
  });

  it("refuses more with FORMERR, or NOTIMP for another opcode", () => {
    expect(queryScreen(withCounts(0, 0, 9))).toBe(1);
    expect(queryScreen(withCounts(4, 4, 1))).toBe(1);
    expect(queryScreen(withCounts(0xffff, 0xffff, 0xffff))).toBe(1);
    expect(queryScreen(withCounts(9, 0, 0, 5))).toBe(4);
  });

  it("answers in the handler without an upstream, with the client's ID and no OPT", async () => {
    const { response } = await dispatch(post(withCounts(0, 0, 9)));
    const b = await bytes(response);
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(response.status).toBe(200);
    expect((b[0] << 8) | b[1]).toBe(0x0102);
    expect(b[3] & 0x0f).toBe(1);
    expect(counts(b)).toEqual([0, 0, 0]);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
  });
});

describe("settings validation", () => {
  const errors = (env) => getConfig(env).CONFIG_ERRORS;

  it.each([
    [{ BLOCKING_IPV4: "::1" }, 'BLOCKING_IPV4="::1" is not an IPv4 address'],
    [{ BLOCKING_IPV4: "300.1.1.1" }, 'BLOCKING_IPV4="300.1.1.1" is not an IPv4 address'],
    [{ BLOCKING_IPV6: "0.0.0.0" }, 'BLOCKING_IPV6="0.0.0.0" is not an IPv6 address'],
    [{ BLOCKING_IPV6: "::ffff:192.0.2.1" }, 'BLOCKING_IPV6="::ffff:192.0.2.1" is not an IPv6 address'],
    [{ BLOCKING_EDE_CODE: "18" }, 'BLOCKING_EDE_CODE="18" is invalid, must be 0 (none), 15 (Blocked), 16 (Censored) or 17 (Filtered)'],
    [{ BLOCKING_EDE_CODE: "15", BLOCKING_EDE_TEXT: "x".repeat(129) }, "BLOCKING_EDE_TEXT is longer than 128 bytes"],
    [{ BLOCKING_EDE_CODE: "15", BLOCKING_EDE_TEXT: "bad\ttext" }, "BLOCKING_EDE_TEXT must not contain control characters"],
    [{ BLOCKING_EDE_CODE: "15", BLOCKING_EDE_TEXT: "by {upstream}" }, "BLOCKING_EDE_TEXT may contain no braces except the {source} placeholder"],
    [{ BLOCKING_MODE: "sinkhole" }, 'BLOCKING_MODE="sinkhole" is invalid, must be null, nxdomain, nodata or refused'],
    [{ ANY_QUERIES: "drop" }, 'ANY_QUERIES="drop" is invalid, must be "minimal", "minimal_udp" or "forward"'],
    [{ LOCAL_ZONES_EXCLUDE: "home.arpa" }, "LOCAL_ZONES_EXCLUDE must be a JSON array of strings"],
    [{ LOCAL_ZONES_EXCLUDE: "[1]" }, "LOCAL_ZONES_EXCLUDE must be a JSON array of strings"],
    [{ STALE_MAX_AGE: "0" }, 'STALE_MAX_AGE="0" is invalid, must be 1 to 604800'],
    [{ STALE_MAX_AGE: "604801" }, 'STALE_MAX_AGE="604801" is invalid, must be 1 to 604800'],
    [{ STALE_TTL: "0" }, 'STALE_TTL="0" is invalid, must be 1 to 3600 (RFC 8767 requires more than 0)'],
    [{ STALE_RECHECK: "301" }, 'STALE_RECHECK="301" is invalid, must be 1 to 300'],
    [{ FAILURE_TTL: "0" }, 'FAILURE_TTL="0" is invalid, must be 1 to 300 (RFC 9520)'],
    [{ FAILURE_TTL: "301" }, 'FAILURE_TTL="301" is invalid, must be 1 to 300 (RFC 9520)'],
    [{ STALE_CLIENT_TIMEOUT_MS: "-1" }, 'STALE_CLIENT_TIMEOUT_MS="-1" is invalid, must be 0 to 2147483647 (0 = off)'],
  ])("rejects %j", (env, message) => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(errors(env)).toEqual([message]);
  });

  it("accepts the documented values", () => {
    const cfg = getConfig({
      BLOCKING_IPV4: "192.0.2.1", BLOCKING_IPV6: "2001:db8::1", BLOCKING_EDE_CODE: "16",
      BLOCKING_EDE_TEXT: "Censored ({source}) {source}", ANY_QUERIES: "minimal_udp", ANY_TTL: "0",
      LOCAL_ZONES_EXCLUDE: '["home.arpa"]', STALE_MAX_AGE: "604800", STALE_TTL: "3600", STALE_RECHECK: "1", FAILURE_TTL: "300",
    });
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    expect([cfg.BLOCKING_IPV4, cfg.BLOCKING_IPV6, cfg.BLOCKING_EDE_CODE]).toEqual(["192.0.2.1", "2001:db8::1", 16]);
    expect(cfg.LOCAL_ZONES_EXCLUDE).toEqual(["home.arpa"]);
  });

  it("has dnsieve's defaults, with serve-stale on", () => {
    const cfg = getConfig({});
    expect(cfg).toMatchObject({
      BLOCKING_IPV4: "0.0.0.0", BLOCKING_IPV6: "::", BLOCKING_EDE_CODE: 0, BLOCKING_EDE_TEXT: "Blocked ({source})",
      BLOCK_ALL_TYPES: true, ANY_QUERIES: "minimal", ANY_TTL: 3600, SCRUB_RESPONSES: true,
      LOCAL_ZONES_ENABLED: true, LOCAL_ZONES_EXCLUDE: [],
      SERVE_STALE: true, STALE_MAX_AGE: 86400, STALE_TTL: 30, STALE_RECHECK: 30, FAILURE_TTL: 2, STALE_CLIENT_TIMEOUT_MS: 1800,
      UPSTREAM_TIMEOUT_MS: 2000,
    });
  });

  it("turns the default client timer off when it is not below the upstream timeout", () => {
    expect(getConfig({ UPSTREAM_TIMEOUT_MS: "1500" }).STALE_CLIENT_TIMEOUT_MS).toBe(0);
    expect(getConfig({ UPSTREAM_TIMEOUT_MS: "1801" }).STALE_CLIENT_TIMEOUT_MS).toBe(1800);
  });

  it("keeps an explicit client timer but warns that it cannot fire", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const cfg = getConfig({ UPSTREAM_TIMEOUT_MS: "1000", STALE_CLIENT_TIMEOUT_MS: "1200" });
    expect(cfg.STALE_CLIENT_TIMEOUT_MS).toBe(1200);
    expect(warn.mock.calls.map(c => c[0])).toContain("[DoH] STALE_CLIENT_TIMEOUT_MS=1200 is not below UPSTREAM_TIMEOUT_MS=1000, so it never fires before the upstreams time out");
  });

  it("warns about settings that have no effect", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    getConfig({ BLOCKING_MODE: "nxdomain", BLOCKING_IPV4: "192.0.2.99" });
    getConfig({ BLOCKING_EDE_TEXT: "unused text" });
    getConfig({ LOCAL_ZONES_EXCLUDE: '["example.com"]' });
    getConfig({ STALE_RECHECK: "5" });
    getConfig({ FAILURE_TTL: "31" });
    const lines = warn.mock.calls.map(c => c[0]);
    expect(lines).toContain('[DoH] BLOCKING_IPV4 has no effect with BLOCKING_MODE="nxdomain"; it is the answer of null mode');
    expect(lines).toContain("[DoH] BLOCKING_EDE_TEXT has no effect with BLOCKING_EDE_CODE = 0 (no EDE)");
    expect(lines).toContain('[DoH] LOCAL_ZONES_EXCLUDE: "example.com" is not a locally served zone; it has no effect');
    expect(lines.some(l => l.startsWith("[DoH] STALE_RECHECK=5 is below the 30 seconds"))).toBe(true);
    expect(lines).toContain("[DoH] FAILURE_TTL=31 is above STALE_RECHECK=30, which is used instead");
  });
});

describe("MIN_WAIT_MS is removed", () => {
  it("is listed as deprecated with its reason", () => {
    expect(DEPRECATED_SETTINGS).toContainEqual({ key: "MIN_WAIT_MS", reason: "a block ends the wait whenever it arrives" });
  });

  it("is not part of the config", () => {
    expect("MIN_WAIT_MS" in getConfig({ MIN_WAIT_MS: "500" })).toBe(false);
  });

  it("does not delay a late block: it is returned as soon as it arrives", async () => {
    let calls = 0;
    globalThis.fetch = vi.fn(async (u, i) => {
      const n = calls++;
      if (n === 0) { await new Promise(r => setTimeout(r, 300)); return wireReplyResponse({ Status: 0, Answer: [{ name: "ads.example.", type: 1, TTL: 60, data: "192.0.2.1" }] }, sentQuery(u, i)); }
      await new Promise(r => setTimeout(r, 30));
      return wireReplyResponse(BLOCK, sentQuery(u, i));
    });
    const env = { UPSTREAM_SERVERS: JSON.stringify(["https://slow.example/dns-query", { address: "https://fast.example/dns-query", block_signals: ["null_ip"] }]), DEBUG: "true" };
    const started = Date.now();
    const { response } = await dispatch(post(buildDnsQuery("ads.example", 1)), { env, awaitBackground: false });
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect(Date.now() - started).toBeLessThan(250);
  });
});
