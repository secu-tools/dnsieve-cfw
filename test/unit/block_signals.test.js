// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Per-upstream block signals and the
// block, caching and reply rules that go with them:
//   - parsing, canonical spelling, dedup, errors and warnings
//   - matching wire and JSON replies, in order: failure checks, then
//     signals (whatever the rcode), then NOERROR/NXDOMAIN as answers
//   - the default set: ede:15, ede:16, ede:17, null_ip, nxdomain_no_soa, refused
//   - configuration through UPSTREAM_SERVERS, and HTTP 500 on an invalid list
//   - early blocks cached at once; NXDOMAIN disagreement not cached
//   - ECS forward mode: non-public subnets are not forwarded; forwarded ones
//     are cached per subnet

import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { makeFakeCache, dispatch } from "../helpers/worker.js";
import {
  buildDnsQuery,
  buildDnsResponse,
  buildBlockedResponse,
  processEdnsOutgoing,
  forwardedEcsSubnet,
  forwardedJsonEcsSubnet,
  wireToJson,
} from "../../src/dns.js";
import {
  DEFAULT_BLOCK_SIGNAL_NAMES,
  parseBlockSignals,
  defaultBlockSignals,
  noBlockSignals,
  signalNames,
  blockSignalWarnings,
  inspectWireResponse,
} from "../../src/signals.js";
import { parseIP, parsePrefix, isPublicUnicast, formatPrefix } from "../../src/ip.js";
import { env } from "cloudflare:workers";
import { getConfig, UPSTREAM_SERVERS } from "../../src/config.js";
import { INFLIGHT_REFRESH } from "../../src/handler.js";
import { asWireUpstream, wireReply } from "../helpers/wire.js";
import { buildDnsQueryWithDo } from "../../src/dns.js";

// ---------------------------------------------------------------------------
// Wire reply builder
// ---------------------------------------------------------------------------

function encodeName(name) {
  const out = [];
  for (const l of name.replace(/\.$/, "").split(".")) {
    if (!l) continue;
    out.push(l.length, ...[...l].map(c => c.charCodeAt(0)));
  }
  out.push(0);
  return out;
}

const SOA_RDATA = [0, 0, ...new Array(20).fill(0)]; // root MNAME/RNAME, zero timers

// A reply to (name, qtype). answers: [{ type, rdata }], owned by the question
// name. ede: EDE info codes; ext: the OPT's extended-rcode octet.
function reply(name, qtype, { rcode = 0, answers = [], soa = 0, ede = [], ext = 0, tc = false } = {}) {
  const question = [...buildDnsQuery(name, qtype).subarray(12)];
  const rrs = [];
  for (const a of answers) {
    rrs.push(0xc0, 0x0c, a.type >> 8, a.type & 0xff, 0, 1, 0, 0, 0, 60, a.rdata.length >> 8, a.rdata.length & 0xff, ...a.rdata);
  }
  for (let i = 0; i < soa; i++) {
    rrs.push(0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 60, 0, SOA_RDATA.length, ...SOA_RDATA);
  }
  let arcount = 0;
  if (ede.length || ext) {
    const opts = [];
    for (const code of ede) opts.push(0, 15, 0, 2, code >> 8, code & 0xff);
    rrs.push(0, 0, 41, 0x10, 0, ext, 0, 0, 0, opts.length >> 8, opts.length & 0xff, ...opts);
    arcount = 1;
  }
  const header = [0, 0, 0x81 | (tc ? 0x02 : 0), 0x80 | (rcode & 0x0f), 0, 1, 0, answers.length, 0, soa, 0, arcount];
  return new Uint8Array([...header, ...question, ...rrs]);
}

const A = (ip) => ({ type: 1, rdata: [...parseIP(ip)] });
const AAAA = (ip) => ({ type: 28, rdata: [...parseIP(ip)] });
const CNAME = (target) => ({ type: 5, rdata: encodeName(target) });

const set = (...entries) => parseBlockSignals(entries);

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

describe("parseBlockSignals", () => {
  it("uses the default set when the list is absent or empty", () => {
    for (const v of [undefined, null, []]) {
      expect(parseBlockSignals(v)).toBe(defaultBlockSignals());
    }
    expect(signalNames(defaultBlockSignals())).toEqual([...DEFAULT_BLOCK_SIGNAL_NAMES]);
    expect(signalNames(null)).toEqual([...DEFAULT_BLOCK_SIGNAL_NAMES]);
  });

  it("has the documented default set", () => {
    expect(DEFAULT_BLOCK_SIGNAL_NAMES).toEqual(["ede:15", "ede:16", "ede:17", "null_ip", "nxdomain_no_soa", "refused"]);
  });

  it("expands default, ignores case and spaces, and keeps a repeat once", () => {
    expect(signalNames(set(" REFUSED ", "default", "Null_IP", "ip:1.2.3.4"))).toEqual([
      "refused", "ede:15", "ede:16", "ede:17", "null_ip", "nxdomain_no_soa", "ip:1.2.3.4",
    ]);
  });

  it("accepts none alone, as a set that never blocks", () => {
    expect(signalNames(set("none"))).toEqual(["none"]);
    expect(signalNames(noBlockSignals())).toEqual(["none"]);
  });

  it.each([
    ["RCODE:NotImp", "rcode:notimpl"],
    ["rcode:5", "rcode:refused"],
    ["rcode:badcookie", "rcode:badcookie"],
    ["rcode:4000", "rcode:4000"],
    ["ede:015", "ede:15"],
    ["ip:10.9.8.7/8", "ip:10.0.0.0/8"],
    ["ip:146.112.61.104/29", "ip:146.112.61.104/29"],
    ["ip:::1", "ip:::1"],
    ["ip:2001:DB8::/32", "ip:2001:db8::/32"],
    ["cname:Block.Example.COM.", "cname:block.example.com"],
    ["cname:b\u00fccher.example", "cname:xn--bcher-kva.example"],
    ["servfail + ede:18", "servfail+ede:18"],
    ["nxdomain_no_soa+rcode:nxdomain", "nxdomain_no_soa+rcode:nxdomain"],
  ])("spells %s as %s", (entry, text) => {
    expect(signalNames(set(entry))).toEqual([text]);
  });

  it.each([
    "bogus", "", "servfail+", "+servfail", "default+refused", "none+refused",
    "rcode:", "rcode:4096", "rcode:nosuch", "rcode:-1",
    "ede:", "ede:70000", "ede:1x", "ede:+5",
    "ip:", "ip:1.2.3", "ip:1.2.3.4/33", "ip:01.2.3.4", "ip:fe80::1%eth0", "ip:1.2.3.4/x",
    "cname:", "cname:a..b", "cname:bad name.example", `cname:${"a".repeat(64)}.example`,
    "nxdomain+nodata", "refused+rcode:servfail",
  ])("rejects %j", (entry) => {
    expect(() => parseBlockSignals([entry])).toThrow();
  });

  it("reports every invalid entry, with its position", () => {
    let err;
    try { parseBlockSignals(["refused", "bogus", 7, "ede:x"]); } catch (e) { err = e; }
    expect(err.errors).toHaveLength(3);
    expect(err.errors[0]).toMatch(/^block_signals\[1\] "bogus": unknown signal/);
    expect(err.errors[1]).toMatch(/^block_signals\[2\] 7: must be a string/);
    expect(err.errors[2]).toMatch(/^block_signals\[3\] "ede:x"/);
  });

  it("rejects none alongside other entries", () => {
    expect(() => parseBlockSignals(["none", "refused"])).toThrow(/must be the only entry/);
  });

  it("rejects a list that is not an array", () => {
    expect(() => parseBlockSignals("refused")).toThrow(/array/);
  });
});

describe("blockSignalWarnings", () => {
  it.each(["nodata", "nxdomain", "servfail", "rcode:noerror", "ip:0.0.0.0/0", "ip:::/0"])(
    "warns that %s blocks names the upstream did not mean to block", (entry) => {
      expect(blockSignalWarnings(set(entry))).toHaveLength(1);
    });

  it("does not warn for the defaults or a narrowed signal", () => {
    expect(blockSignalWarnings(null)).toEqual([]);
    expect(blockSignalWarnings(set("servfail+ede:18", "nxdomain+ede:15", "ip:10.0.0.0/8"))).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Wire matching
// ---------------------------------------------------------------------------

describe("inspectWireResponse with the default signals", () => {
  it("blocks REFUSED", () => {
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 5 })))
      .toEqual({ blocked: true, servfail: false, signal: "refused", nxdomain: false });
  });

  it("blocks on EDE 15, 16 and 17 whatever the rcode", () => {
    for (const [code, rcode] of [[15, 0], [16, 5], [17, 2]]) {
      expect(inspectWireResponse(reply("x.example", 1, { rcode, ede: [code] })))
        .toMatchObject({ blocked: true, signal: `ede:${code}` });
    }
  });

  it("does not block on another EDE code", () => {
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 2, ede: [18] })))
      .toMatchObject({ blocked: false, servfail: true });
  });

  it("blocks NXDOMAIN without SOA but not with one", () => {
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 3 })))
      .toEqual({ blocked: true, servfail: false, signal: "nxdomain_no_soa", nxdomain: true });
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 3, soa: 1 })))
      .toEqual({ blocked: false, servfail: false, signal: "", nxdomain: true });
  });

  it("blocks 0.0.0.0 and ::, not other addresses", () => {
    expect(inspectWireResponse(reply("x.example", 1, { answers: [A("0.0.0.0")] })).signal).toBe("null_ip");
    expect(inspectWireResponse(reply("x.example", 28, { answers: [AAAA("::")] })).signal).toBe("null_ip");
    expect(inspectWireResponse(reply("x.example", 1, { answers: [A("1.2.3.4")] })).blocked).toBe(false);
    expect(inspectWireResponse(reply("x.example", 28, { answers: [AAAA("::ffff:0.0.0.0")] })).blocked).toBe(false);
  });

  it("treats SERVFAIL and FORMERR without a matching signal as failures", () => {
    for (const rcode of [1, 2, 4]) {
      expect(inspectWireResponse(reply("x.example", 1, { rcode })).servfail).toBe(true);
    }
  });

  it("treats TC=1 as a failure even when a signal would match", () => {
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 5, tc: true })))
      .toMatchObject({ blocked: false, servfail: true });
  });

  it("treats records that run past the end as a failure", () => {
    const full = reply("x.example", 1, { answers: [A("0.0.0.0")] });
    expect(inspectWireResponse(full.subarray(0, full.length - 2)).servfail).toBe(true);
    const lying = reply("x.example", 1, { rcode: 3 });
    lying[9] = 1; // NSCOUNT=1 with no authority record
    expect(inspectWireResponse(lying).servfail).toBe(true);
  });
});

describe("inspectWireResponse with configured signals", () => {
  it("treats REFUSED as a failure when refused is not a signal", () => {
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 5 }), set("nxdomain_no_soa")))
      .toMatchObject({ blocked: false, servfail: true });
  });

  it("never blocks with none", () => {
    const none = set("none");
    expect(inspectWireResponse(reply("x.example", 1, { answers: [A("0.0.0.0")] }), none))
      .toMatchObject({ blocked: false, servfail: false });
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 3 }), none))
      .toEqual({ blocked: false, servfail: false, signal: "", nxdomain: true });
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 5 }), none).servfail).toBe(true);
  });

  it("matches ip: prefixes, including an IPv4-mapped AAAA against an IPv4 prefix", () => {
    const s = set("ip:146.112.61.104/29", "ip:2001:db8::/32");
    expect(inspectWireResponse(reply("x.example", 1, { answers: [A("146.112.61.110")] }), s).signal)
      .toBe("ip:146.112.61.104/29");
    expect(inspectWireResponse(reply("x.example", 1, { answers: [A("146.112.61.112")] }), s).blocked).toBe(false);
    expect(inspectWireResponse(reply("x.example", 28, { answers: [AAAA("::ffff:146.112.61.105")] }), s).blocked).toBe(true);
    expect(inspectWireResponse(reply("x.example", 28, { answers: [AAAA("2001:db8::5")] }), s).signal).toBe("ip:2001:db8::/32");
  });

  it("matches cname: on the domain and its subdomains only", () => {
    const s = set("cname:block.example");
    const via = (target) => reply("x.example", 1, { answers: [CNAME(target), A("1.2.3.4")] });
    expect(inspectWireResponse(via("Block.Example."), s).signal).toBe("cname:block.example");
    expect(inspectWireResponse(via("a.b.block.example."), s).blocked).toBe(true);
    expect(inspectWireResponse(via("notblock.example."), s).blocked).toBe(false);
  });

  it("matches nodata only on an empty NOERROR answer", () => {
    const s = set("nodata");
    expect(inspectWireResponse(reply("x.example", 28), s).signal).toBe("nodata");
    expect(inspectWireResponse(reply("x.example", 1, { answers: [A("1.2.3.4")] }), s).blocked).toBe(false);
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 3 }), s).blocked).toBe(false);
  });

  it("requires every condition of a joined signal", () => {
    const s = set("servfail+ede:18");
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 2, ede: [18] }), s).signal).toBe("servfail+ede:18");
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 2 }), s).servfail).toBe(true);
    expect(inspectWireResponse(reply("x.example", 1, { rcode: 0, ede: [18] }), s).blocked).toBe(false);
  });

  it("matches the full rcode, extended bits included", () => {
    // BADCOOKIE (23) = extended octet 1, header rcode 7.
    const badCookie = reply("x.example", 1, { rcode: 7, ext: 1 });
    expect(inspectWireResponse(badCookie, set("rcode:badcookie")).signal).toBe("rcode:badcookie");
    expect(inspectWireResponse(badCookie).servfail).toBe(true);
  });

  it("matches the first signal in configured order", () => {
    const r = reply("x.example", 1, { rcode: 5, ede: [16] });
    expect(inspectWireResponse(r, set("refused", "ede:16")).signal).toBe("refused");
    expect(inspectWireResponse(r, set("ede:16", "refused")).signal).toBe("ede:16");
  });
});

// ---------------------------------------------------------------------------
// JSON matching
// ---------------------------------------------------------------------------

describe("matching on whole replies", () => {
  // Answers given in JSON form, classified as the wire replies they describe.
  const inspectAnswer = (json, signals = null) =>
    inspectWireResponse(wireReply(json, buildDnsQueryWithDo("example.com", 1, 0, true)), signals);

  it("reads EDE from the OPT record", () => {
    expect(inspectAnswer({ Status: 0, extended_dns_errors: [{ info_code: 17, extra_text: "x" }] }).signal).toBe("ede:17");
    expect(inspectAnswer({ Status: 2, extended_dns_errors: [{ info_code: 16, extra_text: "Censored" }] }).signal).toBe("ede:16");
    expect(inspectAnswer({ Status: 2, extended_dns_errors: [{ info_code: 9 }] }).servfail).toBe(true);
  });

  it("matches addresses, CNAMEs and empty authority", () => {
    const s = set("ip:10.0.0.0/8", "cname:block.example", "nxdomain_no_soa", "null_ip");
    expect(inspectAnswer({ Status: 0, Answer: [{ name: "example.com.", type: 1, data: "10.1.2.3" }] }, s).signal).toBe("ip:10.0.0.0/8");
    expect(inspectAnswer({ Status: 0, Answer: [{ name: "example.com.", type: 5, data: "x.Block.Example." }] }, s).signal).toBe("cname:block.example");
    expect(inspectAnswer({ Status: 3, Authority: [] }, s).signal).toBe("nxdomain_no_soa");
    expect(inspectAnswer({ Status: 0, Answer: [{ name: "example.com.", type: 28, data: "::0" }] }, s).signal).toBe("null_ip");
  });

  it("treats REFUSED as a failure when refused is not a signal", () => {
    expect(inspectAnswer({ Status: 5 }, set("null_ip")).servfail).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// The suggested signals for each provider, checked against the replies those
// providers were seen to send for blocked and normal names.
describe("suggested provider signals", () => {
  const quad9 = set("ede:15", "ede:16", "ede:17", "nxdomain_no_soa");
  const cloudflare = set("ede:15", "ede:16", "ede:17", "null_ip", "refused");
  const nextdns = set("ede:15", "ede:16", "ede:17", "null_ip");
  const nxdomain = reply("x.example", 1, { rcode: 3, soa: 1 });
  const nodata = reply("x.example", 15, { soa: 1 });
  const cases = [
    ["Quad9 block: NXDOMAIN, no SOA, EDE 17", quad9, reply("x.example", 1, { rcode: 3, ede: [17] }), true],
    ["Quad9 NXDOMAIN", quad9, nxdomain, false],
    ["Quad9 NODATA", quad9, nodata, false],
    ["Cloudflare A block: 0.0.0.0, EDE 16", cloudflare, reply("x.example", 1, { answers: [A("0.0.0.0")], ede: [16] }), true],
    ["Cloudflare AAAA block: ::, EDE 16", cloudflare, reply("x.example", 28, { answers: [AAAA("::")], ede: [16] }), true],
    ["Cloudflare MX block: REFUSED", cloudflare, reply("x.example", 15, { rcode: 5 }), true],
    ["Cloudflare HTTPS block: answer with EDE 16", cloudflare, reply("x.example", 1, { answers: [A("192.0.2.1")], ede: [16] }), true],
    ["Cloudflare NXDOMAIN", cloudflare, nxdomain, false],
    ["Cloudflare NODATA", cloudflare, nodata, false],
    ["NextDNS A block: 0.0.0.0, EDE 17", nextdns, reply("x.example", 1, { answers: [A("0.0.0.0")], ede: [17] }), true],
    ["NextDNS MX block: NODATA, no SOA, EDE 17", nextdns, reply("x.example", 15, { ede: [17] }), true],
    ["NextDNS NXDOMAIN", nextdns, nxdomain, false],
    ["NextDNS NODATA", nextdns, nodata, false],
    ["NextDNS answer", nextdns, reply("x.example", 1, { answers: [A("192.0.2.1")] }), false],
  ];
  for (const [name, signals, wire, blocked] of cases) {
    it(name, () => {
      const r = inspectWireResponse(wire, signals);
      expect(r.blocked, `signal ${r.signal || "none"}`).toBe(blocked);
      expect(r.servfail).toBe(false);
    });
  }
});

describe("UPSTREAM_SERVERS with block_signals", () => {
  it("accepts URL strings and { address, block_signals } objects", () => {
    const cfg = getConfig({ UPSTREAM_SERVERS: JSON.stringify([
      "https://a.example/dns-query",
      { address: "https://b.example/dns-query", block_signals: ["nxdomain_no_soa"] },
      { address: "https://c.example/dns-query" },
    ]) });
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    expect(cfg.UPSTREAM_SERVERS).toEqual(["https://a.example/dns-query", "https://b.example/dns-query", "https://c.example/dns-query"]);
    expect(cfg.UPSTREAM_COUNT).toBe(3);
    expect(cfg.UPSTREAM_BLOCK_SIGNALS.map(signalNames)).toEqual([
      [...DEFAULT_BLOCK_SIGNAL_NAMES], ["nxdomain_no_soa"], [...DEFAULT_BLOCK_SIGNAL_NAMES],
    ]);
  });

  it("gives every built-in upstream its own explicit signals", () => {
    const cfg = getConfig({});
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    expect(cfg.UPSTREAM_SERVERS).toEqual(UPSTREAM_SERVERS.map(u => u.address));
    expect(cfg.UPSTREAM_BLOCK_SIGNALS.map(signalNames)).toEqual(UPSTREAM_SERVERS.map(u => u.block_signals));
    for (const u of UPSTREAM_SERVERS) expect(u.block_signals).not.toContain("default");
  });

  it("wrangler.toml gives every upstream its own explicit signals", () => {
    expect(getConfig(env).CONFIG_ERRORS).toEqual([]);
    for (const u of JSON.parse(env.UPSTREAM_SERVERS)) {
      expect(u.block_signals?.length, u.address ?? u).toBeGreaterThan(0);
      expect(u.block_signals).not.toContain("default");
    }
  });

  it("reports invalid entries as config errors", () => {
    const cfg = getConfig({ UPSTREAM_SERVERS: JSON.stringify([
      { address: "https://a.example/dns-query", block_signals: ["bogus"] },
      { block_signals: ["refused"] },
      42,
    ]) });
    expect(cfg.CONFIG_ERRORS).toHaveLength(3);
    expect(cfg.CONFIG_ERRORS[0]).toMatch(/^upstream\[0\] https:\/\/a\.example\/dns-query: block_signals\[0\] "bogus"/);
    expect(cfg.CONFIG_ERRORS[1]).toMatch(/^upstream\[1\]: needs a URL/);
  });
});

// ---------------------------------------------------------------------------
// Handler: block, cache and reply rules
// ---------------------------------------------------------------------------

const U1 = "https://u1.example.com/dns-query";
const U2 = "https://u2.example.com/dns-query";

const wirePost = (name, qtype = 1) => new Request("https://w.example.com/dns-query", {
  method: "POST",
  headers: { "Content-Type": "application/dns-message" },
  body: buildDnsQuery(name, qtype),
});

const wireResp = (body) => new Response(body, {
  status: 200, headers: { "Content-Type": "application/dns-message" },
});

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

// fetch mock answering per upstream host: handlers.u1 / handlers.u2 return a
// Response (or a promise of one).
// A handler may answer in JSON DoH form; it is sent back as the wire reply to
// the query the fetch carried, as upstreams are always asked over wire.
function routeFetch(handlers) {
  return vi.fn(async (u, init) => {
    const host = new URL(u.toString()).hostname.split(".")[0];
    return asWireUpstream(await handlers[host](u, init), u, init);
  });
}

let originalFetch;
beforeEach(() => {
  originalFetch = globalThis.fetch;
  INFLIGHT_REFRESH.clear();
});
afterEach(() => {
  globalThis.fetch = originalFetch;
  vi.restoreAllMocks();
  INFLIGHT_REFRESH.clear();
});

describe("handler: per-upstream signals", () => {
  it("blocks on REFUSED from an upstream with the default signals", async () => {
    globalThis.fetch = routeFetch({
      u1: () => wireResp(reply("x.example", 1, { rcode: 5 })),
      u2: () => wireResp(buildDnsResponse("x.example", "1.2.3.4", 300)),
    });
    const { response } = await dispatch(wirePost("x.example"), { env: { UPSTREAM_SERVERS: JSON.stringify([U1, U2]) } });
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect(response.headers.get("X-Block-Signal")).toBe("refused");
  });

  it("serves the other upstream's answer when REFUSED is not a signal there", async () => {
    globalThis.fetch = routeFetch({
      u1: () => wireResp(reply("x.example", 1, { rcode: 5 })),
      u2: () => wireResp(buildDnsResponse("x.example", "1.2.3.4", 300)),
    });
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: JSON.stringify([{ address: U1, block_signals: ["nxdomain_no_soa"] }, U2]) };
    const { response } = await dispatch(wirePost("x.example"), { cache, env });
    expect(response.headers.get("X-Blocked")).toBe("false");
    expect(response.headers.get("X-Upstream-Index")).toBe("1");
    // u1 failed, so the fan-out is incomplete and the answer is not cached.
    expect(cache.store.size).toBe(0);
  });

  it("blocks with a custom ip: signal", async () => {
    globalThis.fetch = routeFetch({
      u1: () => wireResp(buildDnsResponse("x.example", "146.112.61.106", 300)),
    });
    const env = { UPSTREAM_SERVERS: JSON.stringify([{ address: U1, block_signals: ["ip:146.112.61.104/29"] }]) };
    const { response } = await dispatch(wirePost("x.example"), { env });
    expect(response.headers.get("X-Block-Signal")).toBe("ip:146.112.61.104/29");
  });

  it("answers HTTP 500 without querying upstreams when the list is invalid", async () => {
    globalThis.fetch = vi.fn();
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const env = { UPSTREAM_SERVERS: JSON.stringify([{ address: U1, block_signals: ["no-such-signal"] }]) };
    const { response } = await dispatch(wirePost("x.example"), { env });
    expect(response.status).toBe(500);
    expect(await response.text()).not.toMatch(/no-such-signal/);
    expect(globalThis.fetch).not.toHaveBeenCalled();
    expect(errors).toHaveBeenCalled();
  });

  it.each([
    ["malformed JSON", '["https://u1.example/dns-query",]'],
    ["a JSON object", '{"address":"https://u1.example/dns-query"}'],
    ["an empty list", "[]"],
    ["a plain http upstream", '["http://u1.example/dns-query"]'],
  ])("answers HTTP 500 for %s rather than using the built-in upstreams", async (_, value) => {
    globalThis.fetch = vi.fn();
    vi.spyOn(console, "error").mockImplementation(() => {});
    const { response } = await dispatch(wirePost("x.example"), { env: { UPSTREAM_SERVERS: value } });
    expect(response.status).toBe(500);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("omits X-Block-Signal without DEBUG", async () => {
    globalThis.fetch = routeFetch({ u1: () => wireResp(reply("x.example", 1, { rcode: 5 })) });
    const { response } = await dispatch(wirePost("x.example"), { env: { UPSTREAM_SERVERS: JSON.stringify([U1]), DEBUG: "false" } });
    expect(response.headers.get("X-Block-Signal")).toBeNull();
  });
});

describe("handler: caching rules", () => {
  it("caches an early block at once, even if another upstream then fails", async () => {
    globalThis.fetch = routeFetch({
      u1: () => wireResp(buildDnsResponse("ads.example", "0.0.0.0", 300)),
      u2: async () => { await sleep(30); return new Response("down", { status: 503 }); },
    });
    const cache = makeFakeCache();
    const { response } = await dispatch(wirePost("ads.example"), {
      cache, env: { UPSTREAM_SERVERS: JSON.stringify([U1, U2]), MIN_WAIT_MS: "1000" },
    });
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect(cache.store.size).toBe(1);
  });

  it("does not cache a block seen only after every upstream settled, if one failed", async () => {
    globalThis.fetch = routeFetch({
      u1: () => new Response("down", { status: 503 }),
      u2: async () => { await sleep(5); return wireResp(buildDnsResponse("ads.example", "0.0.0.0", 300)); },
    });
    const cache = makeFakeCache();
    const { response } = await dispatch(wirePost("ads.example"), {
      cache, env: { UPSTREAM_SERVERS: JSON.stringify([U1, U2]), MIN_WAIT_MS: "1000" },
    });
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect(cache.store.size).toBe(0);
  });

  it("does not cache when the upstreams disagree on NXDOMAIN", async () => {
    globalThis.fetch = routeFetch({
      u1: () => wireResp(buildDnsResponse("x.example", "", 300, 3, 1)),
      u2: () => wireResp(buildDnsResponse("x.example", "1.2.3.4", 300)),
    });
    const cache = makeFakeCache();
    const { response } = await dispatch(wirePost("x.example"), { cache, env: { UPSTREAM_SERVERS: JSON.stringify([U1, U2]) } });
    expect(new Uint8Array(await response.arrayBuffer())[3] & 0x0f).toBe(3);
    expect(cache.store.size).toBe(0);
  });

  it("caches when every upstream agrees on NXDOMAIN", async () => {
    globalThis.fetch = routeFetch({
      u1: () => wireResp(buildDnsResponse("x.example", "", 300, 3, 1)),
      u2: () => wireResp(buildDnsResponse("x.example", "", 300, 3, 1)),
    });
    const cache = makeFakeCache();
    await dispatch(wirePost("x.example"), { cache, env: { UPSTREAM_SERVERS: JSON.stringify([U1, U2]) } });
    expect(cache.store.size).toBe(1);
  });

  it("background refresh caches an early block too", async () => {
    const cache = makeFakeCache();
    const env = {
      UPSTREAM_SERVERS: JSON.stringify([U1, U2]),
      WORKER_CACHE_TTL_SECONDS: "100", CACHE_RENEW_PERCENT: "90", MIN_CACHE_TTL_FLOOR: "60", MIN_WAIT_MS: "1000",
    };
    globalThis.fetch = routeFetch({
      u1: () => wireResp(buildDnsResponse("new.example", "1.2.3.4", 300)),
      u2: () => wireResp(buildDnsResponse("new.example", "1.2.3.4", 300)),
    });
    await dispatch(wirePost("new.example"), { cache, env });
    expect(cache.store.size).toBe(1);

    // Age the entry into the renewal window.
    const key = [...cache.store.keys()][0];
    const stored = cache.store.get(key);
    const headers = new Headers(stored.headers);
    headers.set("x-cache-inserted-at", String(Math.floor(Date.now() / 1000) - 50));
    cache.store.set(key, new Response(await stored.arrayBuffer(), { status: 200, headers }));

    // The name is now blocked by u1, while u2 is slow and then fails.
    globalThis.fetch = routeFetch({
      u1: () => wireResp(buildDnsResponse("new.example", "0.0.0.0", 300)),
      u2: async () => { await sleep(30); return new Response("down", { status: 503 }); },
    });
    await dispatch(wirePost("new.example"), { cache, env });
    expect(cache.store.get(key).headers.get("X-Blocked")).toBe("true");
  });
});

describe("handler: blocked reply shape", () => {
  it("adds a synthesized SOA to nodata and nxdomain blocks, for wire and JSON", async () => {
    for (const mode of ["nodata", "nxdomain"]) {
      const wire = buildBlockedResponse(buildDnsQuery("ads.example", 1), mode, { edeText: "Blocked (u1)" });
      const json = wireToJson(wire);
      expect(json.Authority).toHaveLength(1);
      expect(json.Authority[0].data).toMatch(/^ns\.dnsieve\.invalid\. hostmaster\.dnsieve\.invalid\. 1 3600 600 86400 86400$/);

      globalThis.fetch = routeFetch({
        u1: () => new Response(JSON.stringify({
          Status: 0, Question: [{ name: "ads.example.", type: 1 }],
          Answer: [{ name: "ads.example.", type: 1, TTL: 60, data: "0.0.0.0" }],
        }), { headers: { "Content-Type": "application/dns-json" } }),
      });
      const { response } = await dispatch(new Request("https://w.example.com/dns-query?name=ads.example&type=A"),
        { env: { UPSTREAM_SERVERS: JSON.stringify([U1]), BLOCKING_MODE: mode } });
      const body = await response.json();
      expect(body.Authority).toHaveLength(1);
      expect(body.Authority[0]).toMatchObject({ name: "ads.example.", type: 6 });
      expect(body.Authority[0].TTL).toBeGreaterThan(0); // stamped at egress
    }
  });

  it("does not add an SOA to null-mode or refused-mode blocks", () => {
    for (const mode of ["null", "refused"]) {
      const wire = buildBlockedResponse(buildDnsQuery("ads.example", 1), mode);
      expect((wire[8] << 8) | wire[9]).toBe(0);
    }
  });
});

// ---------------------------------------------------------------------------
// ECS forward mode
// ---------------------------------------------------------------------------

// A query carrying an ECS option with the given family, source length and
// address bytes.
function queryWithEcs(family, bits, addr) {
  const q = buildDnsQuery("cdn.example", 1);
  const data = [0, family, bits, 0, ...addr];
  // OPT: root name, TYPE 41, CLASS 4096, TTL 0, RDLENGTH, then the option.
  const opt = [0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 4 + data.length, 0, 8, 0, data.length, ...data];
  const out = new Uint8Array(q.length + opt.length);
  out.set(q);
  out.set(opt, q.length);
  out[11] = 1;
  return out;
}

describe("ECS forward mode", () => {
  const cfg = { PRIVACY_ECS_MODE: "forward", PRIVACY_COOKIES_MODE: "strip", PRIVACY_NSID_MODE: "strip" };

  it.each([
    ["1.2.3.0/24", 1, 24, [1, 2, 3], "1.2.3.0/24"],
    ["2a00:1450::/32", 2, 32, [0x2a, 0x00, 0x14, 0x50], "2a00:1450::/32"],
    ["0.0.0.0/0", 1, 0, [], "0.0.0.0/0"],
  ])("forwards the public subnet %s", (_label, family, bits, addr, text) => {
    const q = queryWithEcs(family, bits, addr);
    expect(forwardedEcsSubnet(q)).toBe(text);
    // The client's OPT is rebuilt with the same ECS option, so the size holds.
    expect(processEdnsOutgoing(q, cfg, null).length).toBe(q.length);
  });

  it.each([
    ["10.1.2.0/24", 1, 24, [10, 1, 2]],
    ["192.168.0.0/16", 1, 16, [192, 168]],
    ["127.0.0.0/8", 1, 8, [127]],
    ["100.64.0.0/10", 1, 10, [100, 64]],
    ["203.0.113.0/24", 1, 24, [203, 0, 113]],
    ["fd00::/8", 2, 8, [0xfd]],
    ["fe80::/10", 2, 10, [0xfe, 0x80]],
    ["::ffff:1.2.3.0/120", 2, 120, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3]],
    ["address longer than the length covers", 1, 16, [1, 2, 3]],
    ["length past the family width", 1, 33, [1, 2, 3, 4, 5]],
    ["unknown family", 3, 8, [1]],
  ])("drops %s", (_label, family, bits, addr) => {
    const q = queryWithEcs(family, bits, addr);
    expect(forwardedEcsSubnet(q)).toBeNull();
    const out = processEdnsOutgoing(q, cfg, null);
    // The ECS option (4-byte header, 4-byte prefix fields, address) is gone.
    expect(out.length).toBe(q.length - (8 + addr.length));
  });

  it("canonicalises a JSON subnet and drops non-public ones", () => {
    expect(forwardedJsonEcsSubnet("1.2.3.77/24")).toBe("1.2.3.0/24");
    expect(forwardedJsonEcsSubnet("8.8.8.8")).toBe("8.8.8.8/32");
    expect(forwardedJsonEcsSubnet("2A00:1450:4001::1/48")).toBe("2a00:1450:4001::/48");
    expect(forwardedJsonEcsSubnet("::/0")).toBe("::/0");
    for (const v of [null, "", "192.168.1.0/24", "1.2.3.4/40", "junk", "1.2.3/24"]) {
      expect(forwardedJsonEcsSubnet(v)).toBeNull();
    }
  });

  it("keys wire answers per forwarded subnet", async () => {
    globalThis.fetch = routeFetch({ u1: () => wireResp(buildDnsResponse("cdn.example", "1.2.3.4", 300)) });
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: JSON.stringify([U1]), PRIVACY_ECS_MODE: "forward" };
    const post = (body) => new Request("https://w.example.com/dns-query", {
      method: "POST", headers: { "Content-Type": "application/dns-message" }, body,
    });

    await dispatch(post(queryWithEcs(1, 24, [1, 2, 3])), { cache, env });
    await dispatch(post(queryWithEcs(1, 24, [5, 6, 7])), { cache, env });
    await dispatch(post(queryWithEcs(1, 24, [10, 0, 0])), { cache, env }); // private: plain key
    await dispatch(post(buildDnsQuery("cdn.example", 1)), { cache, env });   // hit on the plain key

    expect(cache.store.size).toBe(3);
    expect(globalThis.fetch).toHaveBeenCalledTimes(3);
    expect([...cache.store.keys()].some(k => k.includes("!e1.2.3.0%2F24"))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// IP helpers
// ---------------------------------------------------------------------------

describe("ip helpers", () => {
  it.each(["1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "1.2.3.4 ", "1.2.3.4x", "", "::g", "1::2::3", "fe80::1%1"])(
    "parseIP rejects %j", (v) => {
      expect(parseIP(v)).toBeNull();
    });

  it("parses IPv4, IPv6 and embedded dotted quads", () => {
    expect([...parseIP("1.2.3.4")]).toEqual([1, 2, 3, 4]);
    expect(parseIP("::ffff:1.2.3.4").subarray(10)).toEqual(new Uint8Array([0xff, 0xff, 1, 2, 3, 4]));
    expect(parseIP("2001:db8::1")).toHaveLength(16);
  });

  it("clears host bits and rejects out-of-range lengths", () => {
    expect(formatPrefix(parsePrefix("10.9.8.7/12"))).toBe("10.0.0.0/12");
    expect(parsePrefix("10.9.8.7")).toBeNull();
    expect(formatPrefix(parsePrefix("10.9.8.7", true))).toBe("10.9.8.7/32");
    expect(parsePrefix("::/129")).toBeNull();
    expect(parsePrefix("1.2.3.4/024")).toBeNull();
  });

  it.each([
    ["8.8.8.8", true], ["1.1.1.1", true], ["2606:4700::1111", true], ["::ffff:8.8.8.8", true],
    ["10.0.0.1", false], ["172.31.0.1", false], ["192.168.0.1", false], ["127.0.0.1", false],
    ["169.254.1.1", false], ["100.64.0.1", false], ["192.0.2.1", false], ["198.18.0.1", false],
    ["224.0.0.1", false], ["255.255.255.255", false], ["0.1.2.3", false],
    ["::1", false], ["::", false], ["fc00::1", false], ["fe80::1", false], ["ff02::1", false],
    ["2001:db8::1", false], ["::ffff:10.0.0.1", false],
  ])("isPublicUnicast(%s) is %s", (ip, expected) => {
    expect(isPublicUnicast(parseIP(ip))).toBe(expected);
  });
});

describe("substitute ECS subnet check", () => {
  it.each([
    ["10.0.0.0/24", /not publicly routable/],
    ["203.0.113.0/24", /not publicly routable/],
    ["not-a-prefix", /not a valid CIDR prefix/],
  ])("warns once about %s", (subnet, message) => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    getConfig({ PRIVACY_ECS_MODE: "substitute", PRIVACY_ECS_SUBNET: subnet });
    getConfig({ PRIVACY_ECS_MODE: "substitute", PRIVACY_ECS_SUBNET: subnet });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0][0]).toMatch(message);
  });

  it("does not warn about a public subnet, /0 or another mode", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    getConfig({ PRIVACY_ECS_MODE: "substitute", PRIVACY_ECS_SUBNET: "8.8.4.0/24" });
    getConfig({ PRIVACY_ECS_MODE: "substitute", PRIVACY_ECS_SUBNET: "0.0.0.0/0" });
    getConfig({ PRIVACY_ECS_MODE: "strip", PRIVACY_ECS_SUBNET: "10.1.0.0/24" });
    expect(warn).not.toHaveBeenCalled();
  });
});
