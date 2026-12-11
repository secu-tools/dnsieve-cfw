// SPDX-License-Identifier: MIT
// dnsieve-cfw - Client-facing TTL policy tests
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// The client TTL policy:
//   fresh answer   each record gets max(TTL, MIN_CACHE_TTL_FLOOR); no upper cap
//   cache hit      each record gets max(min(TTL, time left), MIN_CACHE_TTL_FLOOR)
//   negative       an authority SOA's TTL (and, without DNSSEC, its MINIMUM)
//                  is raised to MIN_NEGATIVE_TTL
//   blocked        records and SOA carry CLIENT_BLOCKED_CACHE_TTL_SECONDS,
//                  capped at the time left on a cache hit
//
// These cover the primitives; test/integration/client_ttl_policy.test.js and
// test/integration/data_usage.test.js cover the real request path.

import { describe, it, expect, vi, afterEach } from "vitest";
import {
  shapeTtlsWire,
  shapeTtlsJson,
  buildBlockedResponse,
  blockedSoaData,
  DEFAULT_BLOCKED_TTL,
  extractMinTtlWire,
  buildDnsQuery,
  buildDnsResponse,
  buildDnsQueryWithDo,
  hasDoBit,
  skipName,
} from "../../src/dns.js";
import { cacheLifetime, cacheTimeLeft } from "../../src/cache.js";

const nowSec = () => Math.floor(Date.now() / 1000);
const FRESH = (over = {}) => ({ cap: null, floor: 600, negMin: 600, negMinimum: true, ...over });

// Every record of a wire message: section, type, TTL and, for an SOA, MINIMUM.
function records(buf) {
  const an = (buf[6] << 8) | buf[7];
  const ns = (buf[8] << 8) | buf[9];
  const ar = (buf[10] << 8) | buf[11];
  let off = 12;
  for (let q = 0; q < ((buf[4] << 8) | buf[5]); q++) off = skipName(buf, off) + 4;
  const u32 = (o) => ((buf[o] << 24) | (buf[o + 1] << 16) | (buf[o + 2] << 8) | buf[o + 3]) >>> 0;
  const out = [];
  for (let r = 0; r < an + ns + ar; r++) {
    off = skipName(buf, off);
    const type = (buf[off] << 8) | buf[off + 1];
    const end = off + 10 + ((buf[off + 8] << 8) | buf[off + 9]);
    const section = r < an ? "an" : r < an + ns ? "ns" : "ar";
    const rec = { section, type, ttl: u32(off + 4) };
    if (type === 6) rec.minimum = u32(end - 4);
    out.push(rec);
    off = end;
  }
  return out;
}

// A negative reply whose authority SOA has the given TTL and MINIMUM.
function negative(rcode, ttl, minimum) {
  const buf = buildDnsResponse("missing.example.com", "", ttl, 3, 1);
  buf[3] = (buf[3] & 0xf0) | rcode;
  const m = buf.length - 4;
  buf[m] = (minimum >>> 24) & 0xff; buf[m + 1] = (minimum >>> 16) & 0xff;
  buf[m + 2] = (minimum >>> 8) & 0xff; buf[m + 3] = minimum & 0xff;
  return buf;
}

// An answer whose A record has aTtl and which also carries an authority SOA
// with soaTtl / soaMin.
function answerWithSoa(aTtl, soaTtl, soaMin) {
  const ans = buildDnsResponse("a.example.com", "1.2.3.4", aTtl);
  const neg = negative(3, soaTtl, soaMin);
  const soa = neg.subarray(skipName(neg, 12) + 4);
  const out = new Uint8Array(ans.length + soa.length);
  out.set(ans); out.set(soa, ans.length);
  out[9] = 1;
  return out;
}

describe("shapeTtlsWire: fresh answers", () => {
  it("raises a short record TTL to the floor", () => {
    const { buf, minTtl } = shapeTtlsWire(buildDnsResponse("a.example.com", "1.2.3.4", 5), FRESH());
    expect(extractMinTtlWire(buf)).toBe(600);
    expect(minTtl).toBe(600);
  });

  it("keeps a long upstream TTL: there is no upper cap", () => {
    const input = buildDnsResponse("a.example.com", "1.2.3.4", 86400);
    const { buf, minTtl } = shapeTtlsWire(input, FRESH());
    expect(buf).toBe(input);
    expect(minTtl).toBe(86400);
  });

  it("passes upstream TTLs through with a floor of 0", () => {
    const input = buildDnsResponse("a.example.com", "1.2.3.4", 5);
    const { buf, minTtl } = shapeTtlsWire(input, FRESH({ floor: 0, negMin: 0 }));
    expect(buf).toBe(input);
    expect(minTtl).toBe(5);
  });

  it("keeps a TTL of 0 at 0 with a floor of 0", () => {
    expect(shapeTtlsWire(buildDnsResponse("a.example.com", "1.2.3.4", 0), FRESH({ floor: 0 })).minTtl).toBe(0);
  });

  it("never writes to its input", () => {
    const input = buildDnsResponse("a.example.com", "1.2.3.4", 5);
    const copy = input.slice();
    shapeTtlsWire(input, FRESH());
    expect(input).toEqual(copy);
  });

  it("changes nothing but the TTL octets", () => {
    const input = buildDnsResponse("a.example.com", "1.2.3.4", 5);
    const { buf } = shapeTtlsWire(input, FRESH());
    const diff = [];
    for (let i = 0; i < input.length; i++) if (input[i] !== buf[i]) diff.push(i);
    const ttlAt = input.length - 10; // TTL(4) RDLENGTH(2) RDATA(4) end the message
    for (const i of diff) expect(i >= ttlAt && i < ttlAt + 4).toBe(true);
  });

  it("leaves the OPT pseudo-record alone (RFC 6891 S.6.1.3)", () => {
    const opt = buildDnsQueryWithDo("a.example.com", 1, 0, true);
    const optRr = opt.subarray(skipName(opt, 12) + 4);
    const ans = buildDnsResponse("a.example.com", "1.2.3.4", 5);
    const withOpt = new Uint8Array(ans.length + optRr.length);
    withOpt.set(ans); withOpt.set(optRr, ans.length);
    withOpt[11] = 1;
    const { buf } = shapeTtlsWire(withOpt, FRESH());
    expect(hasDoBit(buf)).toBe(true);
    expect(records(buf).find(r => r.type === 41).ttl).toBe(records(withOpt).find(r => r.type === 41).ttl);
  });

  it("clamps fractional and negative settings", () => {
    const input = buildDnsResponse("a.example.com", "1.2.3.4", 5);
    expect(shapeTtlsWire(input, FRESH({ floor: 60.9 })).minTtl).toBe(60);
    expect(shapeTtlsWire(input, FRESH({ floor: -10 })).minTtl).toBe(5);
  });

  it("returns short, empty, null or truncated buffers unchanged", () => {
    const tiny = new Uint8Array(5);
    expect(shapeTtlsWire(tiny, FRESH())).toEqual({ buf: tiny, minTtl: null, soaMinimum: null });
    expect(shapeTtlsWire(null, FRESH())).toEqual({ buf: null, minTtl: null, soaMinimum: null });
    const cut = buildDnsResponse("a.example.com", "1.2.3.4", 5).subarray(0, 40);
    expect(shapeTtlsWire(cut, FRESH())).toEqual({ buf: cut, minTtl: null, soaMinimum: null });
  });

  it("reports null as the lowest TTL of a message with no records", () => {
    const q = buildDnsQuery("a.example.com", 1);
    q[2] |= 0x80;
    expect(shapeTtlsWire(q, FRESH()).minTtl).toBe(null);
  });
});

describe("shapeTtlsWire: cache hits", () => {
  it("caps a record at the time the entry has left", () => {
    const { minTtl } = shapeTtlsWire(buildDnsResponse("a.example.com", "1.2.3.4", 86400), FRESH({ cap: 3600 }));
    expect(minTtl).toBe(3600);
  });

  it("keeps a record TTL below the time left", () => {
    const { minTtl } = shapeTtlsWire(buildDnsResponse("a.example.com", "1.2.3.4", 900), FRESH({ cap: 3600 }));
    expect(minTtl).toBe(900);
  });

  it("applies the floor after the cap", () => {
    // max(min(1800, 5), 600)
    const { minTtl } = shapeTtlsWire(buildDnsResponse("a.example.com", "1.2.3.4", 1800), FRESH({ cap: 5 }));
    expect(minTtl).toBe(600);
  });

  it("never serves 0 from an expiring entry with no floor", () => {
    const { minTtl } = shapeTtlsWire(buildDnsResponse("a.example.com", "1.2.3.4", 1800), FRESH({ cap: 0, floor: 0 }));
    expect(minTtl).toBe(1);
  });
});

describe("shapeTtlsWire: negative answers (RFC 2308)", () => {
  it.each([[3, "NXDOMAIN"], [0, "NODATA"]])("raises the SOA TTL and MINIMUM for rcode %i (%s)", (rcode) => {
    const { buf, minTtl } = shapeTtlsWire(negative(rcode, 60, 60), FRESH({ floor: 0 }));
    expect(records(buf)).toEqual([{ section: "ns", type: 6, ttl: 600, minimum: 600 }]);
    expect(minTtl).toBe(600);
  });

  it("raises the SOA TTL but not MINIMUM for a DNSSEC client", () => {
    const { buf } = shapeTtlsWire(negative(3, 60, 60), FRESH({ floor: 0, negMinimum: false }));
    expect(records(buf)).toEqual([{ section: "ns", type: 6, ttl: 600, minimum: 60 }]);
  });

  it("keeps an SOA already above the minimum", () => {
    const input = negative(3, 3600, 7200);
    expect(shapeTtlsWire(input, FRESH()).buf).toBe(input);
  });

  it("leaves the SOA as the domain owner set it with negMin 0", () => {
    const input = negative(3, 60, 30);
    const { buf } = shapeTtlsWire(input, FRESH({ floor: 0, negMin: 0 }));
    expect(buf).toBe(input);
  });

  it("uses negMin, not the floor, for the SOA when negMin is higher", () => {
    const { buf } = shapeTtlsWire(negative(3, 60, 60), FRESH({ floor: 100, negMin: 900 }));
    expect(records(buf)[0]).toEqual({ section: "ns", type: 6, ttl: 900, minimum: 900 });
  });

  it("gives the SOA the floor when the floor is higher than negMin", () => {
    const { buf } = shapeTtlsWire(negative(3, 60, 60), FRESH({ floor: 1200, negMin: 600 }));
    expect(records(buf)[0].ttl).toBe(1200);
    expect(records(buf)[0].minimum).toBe(600);
  });

  it("only floors an SOA in the answer section", () => {
    // An SOA query's answer is data, not a negative answer.
    const input = negative(0, 60, 60);
    input[7] = 1; input[9] = 0;
    const { buf } = shapeTtlsWire(input, FRESH({ floor: 120 }));
    expect(records(buf)).toEqual([{ section: "an", type: 6, ttl: 120, minimum: 60 }]);
  });

  it("raises every authority SOA and floors the answer next to it", () => {
    const { buf, minTtl } = shapeTtlsWire(answerWithSoa(30, 60, 60), FRESH({ floor: 300 }));
    expect(records(buf)).toEqual([
      { section: "an", type: 1, ttl: 300 },
      { section: "ns", type: 6, ttl: 600, minimum: 600 },
    ]);
    expect(minTtl).toBe(300);
  });

  it("caps the SOA at the time left before applying negMin", () => {
    const { buf } = shapeTtlsWire(negative(3, 3600, 3600), FRESH({ cap: 100 }));
    expect(records(buf)[0]).toEqual({ section: "ns", type: 6, ttl: 600, minimum: 3600 });
  });
});

describe("shapeTtlsWire: SOA MINIMUM of a reply with no answers (RFC 8484 S.5.1)", () => {
  it.each([[3, "NXDOMAIN"], [0, "NODATA"]])("reports MINIMUM for rcode %i (%s)", (rcode) => {
    const { minTtl, soaMinimum } = shapeTtlsWire(negative(rcode, 3600, 300), FRESH({ floor: 0, negMin: 0 }));
    expect(minTtl).toBe(3600);
    expect(soaMinimum).toBe(300);
  });

  it("reports MINIMUM as raised for a client without DNSSEC", () => {
    expect(shapeTtlsWire(negative(3, 60, 60), FRESH()).soaMinimum).toBe(600);
  });

  it("reports the unchanged MINIMUM for a DNSSEC client", () => {
    const { minTtl, soaMinimum } = shapeTtlsWire(negative(3, 60, 60), FRESH({ negMinimum: false }));
    expect(minTtl).toBe(600);
    expect(soaMinimum).toBe(60);
  });

  it("is null when the answer section has records", () => {
    expect(shapeTtlsWire(answerWithSoa(30, 60, 60), FRESH()).soaMinimum).toBe(null);
  });

  it("is null for an SOA in the answer section", () => {
    const input = negative(0, 60, 60);
    input[7] = 1; input[9] = 0;
    expect(shapeTtlsWire(input, FRESH()).soaMinimum).toBe(null);
  });

  it("is null for a reply without an SOA or one it cannot parse", () => {
    expect(shapeTtlsWire(buildDnsResponse("a.example.com", "1.2.3.4", 60), FRESH()).soaMinimum).toBe(null);
    expect(shapeTtlsWire(negative(3, 60, 60).subarray(0, 40), FRESH()).soaMinimum).toBe(null);
  });
});

describe("shapeTtlsWire: blocked replies", () => {
  const BLOCKED = (cap = null) => ({ cap, floor: 0, negMin: 0, negMinimum: false });

  it.each([["A", 1, "0.0.0.0"], ["AAAA", 28, "::"]])("null mode %s carries the blocked TTL", (_l, qtype) => {
    const blocked = buildBlockedResponse(buildDnsQuery("ads.example.com", qtype, 0x1234), "null", { ttl: 3600 });
    const { buf, minTtl } = shapeTtlsWire(blocked, BLOCKED());
    expect(buf).toBe(blocked);
    expect(minTtl).toBe(3600);
  });

  it("caps a blocked reply at the time its cached entry has left", () => {
    const blocked = buildBlockedResponse(buildDnsQuery("ads.example.com", 1), "nxdomain", { ttl: 86400 });
    const { buf, minTtl } = shapeTtlsWire(blocked, BLOCKED(500));
    expect(minTtl).toBe(500);
    expect(records(buf).find(r => r.type === 6)).toEqual({ section: "ns", type: 6, ttl: 500, minimum: 86400 });
  });

  it("does not raise a small blocked TTL", () => {
    const blocked = buildBlockedResponse(buildDnsQuery("ads.example.com", 1), "nxdomain", { ttl: 10 });
    expect(shapeTtlsWire(blocked, BLOCKED()).minTtl).toBe(10);
  });

  it("finds no records in a refused reply", () => {
    const blocked = buildBlockedResponse(buildDnsQuery("ads.example.com", 1), "refused", { ttl: 3600 });
    expect(shapeTtlsWire(blocked, BLOCKED()).minTtl).toBe(null);
  });
});

describe("shapeTtlsJson", () => {
  const json = () => ({
    Status: 0,
    Question: [{ name: "a.example.com.", type: 1 }],
    Answer: [{ name: "a.example.com.", type: 1, TTL: 5, data: "1.2.3.4" }],
    Authority: [{ name: "example.com.", type: 6, TTL: 60, data: "ns.example.com. host.example.com. 1 7200 900 1209600 60" }],
    Additional: [{ name: "ns.example.com.", type: 1, TTL: 2, data: "5.6.7.8" }],
  });

  it("floors every section and raises the authority SOA", () => {
    const { json: out, minTtl } = shapeTtlsJson(json(), FRESH({ floor: 300 }));
    expect(out.Answer[0].TTL).toBe(300);
    expect(out.Authority[0].TTL).toBe(600);
    expect(out.Authority[0].data).toBe("ns.example.com. host.example.com. 1 7200 900 1209600 600");
    expect(out.Additional[0].TTL).toBe(300);
    expect(minTtl).toBe(300);
  });

  it("leaves MINIMUM alone for a DNSSEC client", () => {
    const { json: out } = shapeTtlsJson(json(), FRESH({ negMinimum: false }));
    expect(out.Authority[0].data.endsWith(" 60")).toBe(true);
    expect(out.Authority[0].TTL).toBe(600);
  });

  it("keeps a long TTL and caps it on a cache hit", () => {
    const long = { Status: 0, Answer: [{ name: "a.", type: 1, TTL: 86400, data: "1.2.3.4" }] };
    expect(shapeTtlsJson(long, FRESH()).minTtl).toBe(86400);
    expect(shapeTtlsJson(long, FRESH({ cap: 4000 })).minTtl).toBe(4000);
  });

  it("leaves Additional out of the lowest TTL", () => {
    const { minTtl } = shapeTtlsJson(json(), FRESH({ floor: 0, negMin: 0 }));
    expect(minTtl).toBe(5);
  });

  it("reports MINIMUM when there is no Answer section (RFC 8484 S.5.1)", () => {
    const neg = json();
    delete neg.Answer;
    neg.Authority[0].TTL = 3600;
    neg.Authority[0].data = "ns.example.com. host.example.com. 1 7200 900 1209600 300";
    const { minTtl, soaMinimum } = shapeTtlsJson(neg, FRESH({ floor: 0, negMin: 0 }));
    expect(minTtl).toBe(3600);
    expect(soaMinimum).toBe(300);
    expect(shapeTtlsJson({ ...neg, Answer: [] }, FRESH({ floor: 0, negMin: 0 })).soaMinimum).toBe(300);
  });

  it("reports MINIMUM as the client sees it", () => {
    const neg = json();
    delete neg.Answer;
    expect(shapeTtlsJson(neg, FRESH()).soaMinimum).toBe(600);
    expect(shapeTtlsJson(neg, FRESH({ negMinimum: false })).soaMinimum).toBe(60);
  });

  it("reports no MINIMUM next to answers or for SOA data it cannot read", () => {
    expect(shapeTtlsJson(json(), FRESH()).soaMinimum).toBe(null);
    const odd = json();
    delete odd.Answer;
    odd.Authority[0].data = "garbled";
    expect(shapeTtlsJson(odd, FRESH()).soaMinimum).toBe(null);
  });

  it("leaves an SOA data string it cannot read as it was", () => {
    const odd = json();
    odd.Authority[0].data = "garbled";
    expect(shapeTtlsJson(odd, FRESH()).json.Authority[0].data).toBe("garbled");
  });

  it("does not mutate the input", () => {
    const input = json();
    const copy = structuredClone(input);
    shapeTtlsJson(input, FRESH());
    expect(input).toEqual(copy);
  });

  it("tolerates missing sections, records without a TTL and non-object input", () => {
    const sparse = { Status: 0, Answer: [null, { name: "a.", type: 1, data: "1.2.3.4" }] };
    const { json: out, minTtl } = shapeTtlsJson(sparse, FRESH());
    expect(out.Answer).toEqual(sparse.Answer);
    expect(minTtl).toBe(null);
    expect(shapeTtlsJson(null, FRESH())).toEqual({ json: null, minTtl: null, soaMinimum: null });
    expect(shapeTtlsJson(undefined, FRESH())).toEqual({ json: undefined, minTtl: null, soaMinimum: null });
  });
});

describe("buildBlockedResponse TTL", () => {
  const query = () => buildDnsQuery("ads.example.com", 1, 0x1234);

  it("defaults to 86400 for records, SOA TTL and SOA MINIMUM", () => {
    expect(DEFAULT_BLOCKED_TTL).toBe(86400);
    expect(records(buildBlockedResponse(query(), "null"))).toEqual([{ section: "an", type: 1, ttl: 86400 }]);
    expect(records(buildBlockedResponse(query(), "nxdomain")).filter(r => r.type === 6))
      .toEqual([{ section: "ns", type: 6, ttl: 86400, minimum: 86400 }]);
  });

  it.each(["nxdomain", "nodata"])("writes a configured TTL into the %s SOA", (mode) => {
    expect(records(buildBlockedResponse(query(), mode, { ttl: 300 })).filter(r => r.type === 6))
      .toEqual([{ section: "ns", type: 6, ttl: 300, minimum: 300 }]);
  });

  it("honours a TTL of 0", () => {
    expect(records(buildBlockedResponse(query(), "null", { ttl: 0 }))[0].ttl).toBe(0);
  });

  it("keeps the query transaction ID", () => {
    const out = buildBlockedResponse(query(), "null", { ttl: 300 });
    expect([out[0], out[1]]).toEqual([0x12, 0x34]);
  });

  it("formats the JSON SOA data with the TTL as MINIMUM", () => {
    expect(blockedSoaData(300).split(" ").at(-1)).toBe("300");
  });
});

describe("cacheTimeLeft", () => {
  const headers = (o) => new Headers(o);

  it("is null for a response that did not come from the edge cache", () => {
    expect(cacheTimeLeft(headers({}))).toBe(null);
  });

  it("is the full lifetime for a fresh entry", () => {
    expect(cacheTimeLeft(headers({ "X-Worker-Cache-TTL": "1800", "X-Cache-Inserted-At": String(nowSec()) }))).toBe(1800);
  });

  it("subtracts the entry's age", () => {
    expect(cacheTimeLeft(headers({ "X-Worker-Cache-TTL": "1800", "X-Cache-Inserted-At": String(nowSec() - 500) }))).toBe(1300);
  });

  it("never drops below 1 for an over-aged entry", () => {
    expect(cacheTimeLeft(headers({ "X-Worker-Cache-TTL": "60", "X-Cache-Inserted-At": String(nowSec() - 9999) }))).toBe(1);
  });

  it("treats an insertion time in the future as age 0", () => {
    expect(cacheTimeLeft(headers({ "X-Worker-Cache-TTL": "60", "X-Cache-Inserted-At": String(nowSec() + 500) }))).toBe(60);
  });

  it("is null for malformed bookkeeping", () => {
    expect(cacheTimeLeft(headers({ "X-Worker-Cache-TTL": "abc", "X-Cache-Inserted-At": String(nowSec()) }))).toBe(null);
    expect(cacheTimeLeft(headers({ "X-Worker-Cache-TTL": "-5", "X-Cache-Inserted-At": String(nowSec()) }))).toBe(null);
    expect(cacheTimeLeft(headers({ "X-Worker-Cache-TTL": "60", "X-Cache-Inserted-At": "x" }))).toBe(null);
  });
});

describe("cacheLifetime", () => {
  const cfg = { WORKER_CACHE_TTL_SECONDS: 1800, WORKER_BLOCKED_CACHE_TTL_SECONDS: 86400 };
  const wire = (ttl) => ({ wire: true, raw: buildDnsResponse("a.example.com", "1.2.3.4", ttl) });

  it("raises a short answer to the server floor", () => {
    expect(cacheLifetime(wire(60), false, cfg)).toBe(1800);
  });

  it("keeps a long answer for its own TTL", () => {
    expect(cacheLifetime(wire(86400), false, cfg)).toBe(86400);
  });

  it("uses the floor for a reply with no records", () => {
    const empty = { wire: false, json: { Status: 0 } };
    expect(cacheLifetime(empty, false, cfg)).toBe(1800);
  });

  it("reads JSON results", () => {
    const json = { wire: false, json: { Status: 0, Answer: [{ type: 1, TTL: 7200, data: "1.2.3.4" }] } };
    expect(cacheLifetime(json, false, cfg)).toBe(7200);
  });

  it("uses the blocked lifetime for a block whatever the records say", () => {
    expect(cacheLifetime(wire(5), true, cfg)).toBe(86400);
    expect(cacheLifetime(wire(5), true, { ...cfg, WORKER_BLOCKED_CACHE_TTL_SECONDS: 120 })).toBe(120);
  });

  it("falls back to the module defaults without a cfg", () => {
    expect(cacheLifetime(wire(60), false)).toBe(1800);
    expect(cacheLifetime(wire(60), true)).toBe(86400);
  });
});

describe("deprecated settings", () => {
  afterEach(() => vi.restoreAllMocks());

  it("warns once about CLIENT_CACHE_TTL_SECONDS", async () => {
    const { getConfig } = await import("../../src/config.js");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    getConfig({ CLIENT_CACHE_TTL_SECONDS: "1800" });
    getConfig({ CLIENT_CACHE_TTL_SECONDS: "1800" });
    const hits = warn.mock.calls.filter(c => String(c[0]).includes("CLIENT_CACHE_TTL_SECONDS"));
    // Once per isolate: another test file may already have triggered it.
    expect(hits.length).toBeLessThanOrEqual(1);
    for (const h of hits) expect(h[0]).toBe("[DoH] Deprecated setting: CLIENT_CACHE_TTL_SECONDS");
    const cfg = getConfig({ CLIENT_CACHE_TTL_SECONDS: "1800" });
    expect(cfg.CLIENT_CACHE_TTL_SECONDS).toBe(undefined);
  });
});
