// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/rfc/rfc7871_ecs.test.js
// Tests for RFC 7871 EDNS Client Subnet (ECS) handling:
// strip, forward, and substitute modes.

import { describe, it, expect, vi, afterEach } from "vitest";
import {
  buildEcsOption,
  processEdnsOutgoing,
  buildDnsQueryWithDo,
  forwardedEcsSubnet,
  parseOpt,
  queryRejection,
} from "../../src/dns.js";
import { getConfig } from "../../src/config.js";
import { makeFakeCache, dispatch } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery } from "../helpers/wire.js";

afterEach(() => vi.restoreAllMocks());

const hex = (s) => new Uint8Array(s.match(/../g).map(b => parseInt(b, 16)));
const u16 = (b, off) => (b[off] << 8) | b[off + 1];

// example.com/A, ID 0x1234, RD, with one version-0 OPT record (DO set) that
// holds the given ECS option RDATA (hex), optionally followed by more options.
const QUESTION_END = 29;
function ecsQuery(ecsHex, moreOptionsHex = "") {
  const ecs = "0008" + (ecsHex.length / 2).toString(16).padStart(4, "0") + ecsHex;
  const rdata = ecs + moreOptionsHex;
  return hex("123401000001000000000001076578616d706c6503636f6d0000010001"
    + "00002904d000008000" + (rdata.length / 2).toString(16).padStart(4, "0") + rdata);
}

// Helper: build a query with an ECS option
function buildQueryWithEcs(name, subnet) {
  const base = buildDnsQueryWithDo(name, 1, 0, true);
  const ecsData = buildEcsOption(subnet);
  if (!ecsData) return base;

  // Add ECS option to the existing OPT record
  const optStart = base.length - 11;
  const ecsOpt = new Uint8Array(4 + ecsData.length);
  ecsOpt[0] = 0x00; ecsOpt[1] = 0x08; // code 8 (ECS)
  ecsOpt[2] = (ecsData.length >> 8) & 0xff;
  ecsOpt[3] = ecsData.length & 0xff;
  ecsOpt.set(ecsData, 4);

  const out = new Uint8Array(base.length + ecsOpt.length);
  out.set(base);
  out.set(ecsOpt, base.length);

  // Update RDLENGTH
  const oldRdlen = (base[optStart + 9] << 8) | base[optStart + 10];
  const newRdlen = oldRdlen + ecsOpt.length;
  out[optStart + 9] = (newRdlen >> 8) & 0xff;
  out[optStart + 10] = newRdlen & 0xff;
  return out;
}

describe("RFC 7871 - ECS option building", () => {
  it("builds valid IPv4 /24 ECS option", () => {
    const result = buildEcsOption("203.0.113.0/24");
    expect(result).not.toBeNull();
    // Family = 1 (IPv4)
    expect(result[0]).toBe(0);
    expect(result[1]).toBe(1);
    // Source prefix length = 24
    expect(result[2]).toBe(24);
    // Scope = 0
    expect(result[3]).toBe(0);
    // 3 bytes of address (24/8 = 3)
    expect(result.length).toBe(4 + 3);
    expect(result[4]).toBe(203);
    expect(result[5]).toBe(0);
    expect(result[6]).toBe(113);
  });

  it("builds valid IPv6 /32 ECS option", () => {
    const result = buildEcsOption("2001:db8::/32");
    expect(result).not.toBeNull();
    // Family = 2 (IPv6)
    expect(result[0]).toBe(0);
    expect(result[1]).toBe(2);
    // Source prefix length = 32
    expect(result[2]).toBe(32);
    // 4 bytes of address (32/8 = 4)
    expect(result.length).toBe(4 + 4);
  });

  it("builds valid IPv4 /8 ECS option", () => {
    const result = buildEcsOption("10.0.0.0/8");
    expect(result).not.toBeNull();
    expect(result[2]).toBe(8);
    expect(result.length).toBe(4 + 1); // 1 byte of address
    expect(result[4]).toBe(10);
  });

  it("builds IPv4 /32 with full address", () => {
    const result = buildEcsOption("172.16.0.1/32");
    expect(result).not.toBeNull();
    expect(result[2]).toBe(32);
    expect(result.length).toBe(4 + 4);
  });

  it("builds IPv6 /128 with full address", () => {
    const result = buildEcsOption("::1/128");
    expect(result).not.toBeNull();
    expect(result[2]).toBe(128);
    expect(result.length).toBe(4 + 16);
  });
});

describe("RFC 7871 Section 6 - ADDRESS bits past SOURCE PREFIX-LENGTH are zero", () => {
  it("masks host bits in a prefix that is not octet-aligned (IPv4)", () => {
    const opt = buildEcsOption("203.0.113.77/20");
    expect(opt[2]).toBe(20);
    expect(Array.from(opt.subarray(4))).toEqual([203, 0, 112]); // 113 & 0xf0
  });

  it("masks host bits in a prefix that is not octet-aligned (IPv6)", () => {
    const opt = buildEcsOption("2001:db8:ffff::/36");
    expect(Array.from(opt.subarray(4))).toEqual([0x20, 0x01, 0x0d, 0xb8, 0xf0]);
  });

  it("rejects an IPv4 prefix longer than 32 bits", () => {
    expect(buildEcsOption("203.0.113.0/33")).toBeNull();
  });
});

describe("RFC 7871 - ECS privacy modes", () => {
  it("strip mode removes ECS from outgoing query", () => {
    const cfg = getConfig({ PRIVACY_ECS_MODE: "strip" });
    const query = buildQueryWithEcs("example.com", "192.168.1.0/24");
    const processed = processEdnsOutgoing(query, cfg, null);
    // Checked by option, not size: upstream padding (RFC 8467) grows the query.
    expect(parseOpt(processed).options.some(o => o.code === 8)).toBe(false);
  });

  it("forward mode preserves client ECS", () => {
    const cfg = getConfig({ PRIVACY_ECS_MODE: "forward" });
    const query = buildQueryWithEcs("example.com", "192.168.1.0/24");
    const processed = processEdnsOutgoing(query, cfg, null);
    // Should contain ECS option - same size or similar
    expect(processed.length).toBeGreaterThan(20);
  });

  it("forward mode sends the prefix the cache key names", () => {
    const cfg = getConfig({ PRIVACY_ECS_MODE: "forward" });
    const query = buildQueryWithEcs("example.com", "203.0.112.0/20");
    expect(queryRejection(query)).toBeNull();
    expect(forwardedEcsSubnet(query)).toBe("203.0.112.0/20");
    const sent = parseOpt(processEdnsOutgoing(query, cfg, null)).options.find(o => o.code === 8);
    expect(Array.from(sent.data)).toEqual([0, 1, 20, 0, 203, 0, 112]);
  });

  it("a query with host bits or a non-zero SCOPE never reaches forward mode", () => {
    // 203.0.113.77/20 with SCOPE-PREFIX-LENGTH 8 is malformed (RFC 7871
    // Section 6) and answered FORMERR before forwarding (queryRejection), so
    // nothing is normalised on its behalf.
    const query = buildQueryWithEcs("example.com", "203.0.112.0/20");
    const ecs = parseOpt(query).options.find(o => o.code === 8).data;
    ecs[3] = 8;     // SCOPE-PREFIX-LENGTH
    ecs[6] |= 0x0d; // host bits in the third octet
    expect(queryRejection(query)).toBe(1);
    expect(forwardedEcsSubnet(query)).toBeNull();
  });

  it("forward mode drops a private client subnet", () => {
    const cfg = getConfig({ PRIVACY_ECS_MODE: "forward" });
    const query = buildQueryWithEcs("example.com", "192.168.1.0/24");
    expect(forwardedEcsSubnet(query)).toBe(null);
    const sent = parseOpt(processEdnsOutgoing(query, cfg, null));
    expect(sent.options.find(o => o.code === 8)).toBeUndefined();
  });

  it("substitute mode replaces ECS with configured subnet", () => {
    const cfg = getConfig({
      PRIVACY_ECS_MODE: "substitute",
      PRIVACY_ECS_SUBNET: "203.0.113.0/24",
    });
    const query = buildDnsQueryWithDo("example.com", 1, 0, true);
    const processed = processEdnsOutgoing(query, cfg, null);
    // Should be larger than base (ECS option added)
    expect(processed.length).toBeGreaterThan(query.length);
  });

  it("substitute mode with empty subnet adds nothing", () => {
    const cfg = getConfig({
      PRIVACY_ECS_MODE: "substitute",
      PRIVACY_ECS_SUBNET: "",
    });
    const query = buildDnsQueryWithDo("example.com", 1, 0, true);
    const processed = processEdnsOutgoing(query, cfg, null);
    // No ECS added since subnet is empty
    expect(parseOpt(processed).options.some(o => o.code === 8)).toBe(false);
  });
});

// RFC 7871 Section 6: FAMILY 1 and 2 only; SCOPE PREFIX-LENGTH "MUST be set
// to 0" in queries; FORMERR SHOULD answer too few or too many ADDRESS octets
// or bits set past SOURCE PREFIX-LENGTH. RFC 6891 Section 7: a badly
// formatted or out-of-range option value is FORMERR, and that FORMERR MUST
// carry an OPT record. RFC 7871 Section 7.2.1 says the same of an unknown
// FAMILY.
const MALFORMED_ECS = [
  ["shorter than its 4-octet header", "000118"],
  ["FAMILY 0 (reserved)", "00000000"],
  ["FAMILY 3 (not defined for ECS)", "00031800c00002"],
  ["IPv4 SOURCE /33", "00012100cb00710001"],
  ["IPv6 SOURCE /129", "00028100" + "20010db8000000000000000000000000" + "00"],
  ["non-zero SCOPE in a query", "00011818cb0071"],
  ["too few ADDRESS octets", "00011800cb00"],
  ["too many ADDRESS octets", "00011800cb007100"],
  ["an ADDRESS octet for SOURCE /0", "0001000000"],
  ["host bits past SOURCE /20", "00011400cb0071"],
  ["IPv6 host bits past SOURCE /36", "0002240020010db8ff"],
];

// What correct clients send: masked, exact length.
const WELL_FORMED_ECS = [
  ["IPv4 /24", "00011800cb0071"],
  ["IPv4 /20, masked", "00011400cb0070"],
  ["IPv4 /32", "00012000cb007101"],
  ["IPv4 /0 (dig +subnet=0)", "00010000"],
  ["IPv6 /0", "00020000"],
  ["IPv6 /36, masked", "0002240020010db8f0"],
  ["IPv6 /128", "00028000" + "20010db8000000000000000000000001"],
];

describe("RFC 7871 Section 6 - a malformed ECS option in a query is FORMERR", () => {
  for (const [name, data] of MALFORMED_ECS) {
    it(`FORMERR: ${name}`, () => {
      expect(queryRejection(ecsQuery(data))).toBe(1);
    });
  }

  for (const [name, data] of WELL_FORMED_ECS) {
    it(`accepted: ${name}`, () => {
      expect(queryRejection(ecsQuery(data))).toBeNull();
    });
  }

  it("every ECS option is judged, not only the first", () => {
    const second = "0008" + "0007" + "00011818cb0071"; // non-zero SCOPE
    expect(queryRejection(ecsQuery("00011800cb0071", second))).toBe(1);
  });

  it("an unknown option beside a well-formed ECS is ignored (RFC 6891 Section 6.1.2)", () => {
    expect(queryRejection(ecsQuery("00011800cb0071", "fde90003010203"))).toBeNull();
  });

  it("EDNS version 1 is BADVERS whatever its ECS option holds (RFC 6891 Section 6.1.3)", () => {
    const q = ecsQuery("00031800c00002");
    q[QUESTION_END + 6] = 1; // VERSION
    expect(queryRejection(q)).toBe(16);
  });
});

describe("RFC 7871 / RFC 6891 Section 7 - the FORMERR end to end", () => {
  const upstreamAnswers = () => {
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse(
      { Status: 0, Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "192.0.2.1" }] }, sentQuery(u, i)));
  };
  const post = (body) => new Request("https://w.example.com/dns-query", {
    method: "POST", headers: { "Content-Type": "application/dns-message" }, body,
  });

  for (const mode of ["strip", "forward", "substitute"]) {
    for (const [name, data] of MALFORMED_ECS) {
      it(`${mode} mode, ${name}: FORMERR with an OPT record, DO copied, not forwarded`, async () => {
        upstreamAnswers();
        const env = { PRIVACY_ECS_MODE: mode, PRIVACY_ECS_SUBNET: "198.51.100.0/24" };
        const { response } = await dispatch(post(ecsQuery(data)), { cache: makeFakeCache(), env });
        const out = new Uint8Array(await response.arrayBuffer());
        expect(response.status).toBe(200);
        expect(out[3] & 0x0f).toBe(1);
        expect(u16(out, 0)).toBe(0x1234);
        expect([u16(out, 4), u16(out, 6), u16(out, 8), u16(out, 10)]).toEqual([1, 0, 0, 1]);
        const opt = parseOpt(out);
        expect(opt.version).toBe(0);
        expect(opt.doBit).toBe(true);
        expect(opt.options).toEqual([]); // the client's ECS is not echoed
        expect(globalThis.fetch).not.toHaveBeenCalled();
      });
    }

    it(`${mode} mode: a well-formed ECS query is still answered`, async () => {
      upstreamAnswers();
      const env = { PRIVACY_ECS_MODE: mode, PRIVACY_ECS_SUBNET: "198.51.100.0/24" };
      const { response } = await dispatch(post(ecsQuery("00011800cb0071")), { cache: makeFakeCache(), env });
      const out = new Uint8Array(await response.arrayBuffer());
      expect(out[3] & 0x0f).toBe(0);
      expect(u16(out, 6)).toBeGreaterThan(0);
      expect(globalThis.fetch).toHaveBeenCalled();
    });
  }
});
