// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/rfc/rfc8484_base64url.test.js
// RFC 8484 Section 6: the GET ?dns= value is base64url (RFC 4648 Section 5)
// with the padding omitted. A complete RFC 4648 padding is tolerated, since
// some clients send it; anything else that is not base64url is HTTP 400.
//
// The decoder cases are the same as dnsieve's TestDecodeBase64URL
// (internal/server/server_test.go), so both must agree.

import { describe, it, expect, vi, afterEach } from "vitest";
import { buildDnsQuery, base64urlToBytes } from "../../src/dns.js";
import { dispatch } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery, describeQuery } from "../helpers/wire.js";

afterEach(() => { vi.restoreAllMocks(); });

// [name, input, wantErr, wantLen]
const CASES = [
  ["valid base64url", "AAABAAABAAAAAAAAAAEA", false, 15],
  ["empty string", "", false, 0],
  ["invalid base64", "!@#$%", true, 0],
  ["3-char raw base64url", "AAE", false, 2],
  ["2-char raw base64url", "AA", false, 1],
  ["padded base64url", "AAE=", false, 2],
  ["double padded base64url", "AA==", false, 1],
  ["non-zero trailing bits", "AAF=", false, 2],
  ["excess padding", "AAE==", true, 0],
  ["partial padding", "AA=", true, 0],
  ["triple padding", "AA===", true, 0],
  ["padding only", "==", true, 0],
  ["padding in the middle", "AA=A", true, 0],
  ["single leftover char", "A", true, 0],
  ["standard alphabet rejected", "AA+/", true, 0],
  ["space rejected", "AA AA", true, 0],
  ["line feed rejected", "AA\nAA", true, 0],
  ["carriage return rejected", "AA\rAA", true, 0],
];

describe("base64urlToBytes (same cases as dnsieve)", () => {
  for (const [name, input, wantErr, wantLen] of CASES) {
    it(name, () => {
      if (wantErr) {
        expect(() => base64urlToBytes(input)).toThrow(TypeError);
      } else {
        expect(base64urlToBytes(input).length).toBe(wantLen);
      }
    });
  }

  it("a too-large payload is still a RangeError (HTTP 413), not a TypeError", () => {
    expect(() => base64urlToBytes("AAAAAAAA", 5)).toThrow(RangeError);
  });

  it("padded and unpadded forms decode to the same bytes", () => {
    for (const len of [28, 29, 30]) {
      const bytes = Uint8Array.from({ length: len }, (_, i) => (i * 37 + 11) & 0xff);
      const padded = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_");
      const raw = padded.replace(/=/g, "");
      expect(base64urlToBytes(raw)).toEqual(bytes);
      expect(base64urlToBytes(padded)).toEqual(bytes);
    }
  });
});

// A real query whose standard base64 ends in `padCount` "=". With `wantPlus`
// the DNS ID is 0xF800, whose first six bits (111110) encode as "+" in the
// standard alphabet and "-" in base64url.
function query(padCount, wantPlus = false) {
  for (let i = 0; i < 100; i++) {
    const name = `${"n".repeat(1 + (i % 3))}${i}.example.com`;
    const q = buildDnsQuery(name, 1, wantPlus ? 0xf800 : 0);
    const std = btoa(String.fromCharCode(...q));
    if ((std.match(/=/g) || []).length === padCount && (!wantPlus || std.includes("+"))) {
      return { q, name, std, url: std.replace(/\+/g, "-").replace(/\//g, "_") };
    }
  }
  throw new Error("no matching test query");
}

function upstreamOk() {
  globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({
    Status: 0, Answer: [{ name: "n.example.com.", type: 1, TTL: 300, data: "192.0.2.1" }],
  }, sentQuery(u, i)));
}

async function get(dnsParam) {
  return (await dispatch(new Request(`https://w.example.com/dns-query?dns=${dnsParam}`))).response;
}

describe("RFC 8484 GET ?dns= through the worker", () => {
  for (const pad of [1, 2]) {
    it(`accepts a complete padding of ${pad} "=" and forwards the same question as unpadded`, async () => {
      // Compared by question: upstream padding (RFC 8467) adds random
      // jitter, so the forwarded bytes differ between any two requests.
      const { name, url } = query(pad);
      upstreamOk();
      expect((await get(url)).status).toBe(200);
      const paddedSent = describeQuery(sentQuery(...globalThis.fetch.mock.calls[0]));
      upstreamOk();
      expect((await get(url.replace(/=/g, ""))).status).toBe(200);
      const rawSent = describeQuery(sentQuery(...globalThis.fetch.mock.calls[0]));
      expect(paddedSent).toEqual(rawSent);
      expect(paddedSent.name).toBe(name);
      expect(paddedSent.qtype).toBe(1);
    });
  }

  for (const padCount of [1, 2]) {
    it(`accepts ${padCount} percent-encoded padding character(s) (%3D)`, async () => {
      const { url } = query(padCount);
      upstreamOk();
      expect((await get(url.replace(/=/g, "%3D"))).status).toBe(200);
    });
  }

  const rejects = {
    "excess padding": () => query(1).url + "=",
    "partial padding": () => query(2).url.slice(0, -1),
    "padding in the middle": () => { const u = query(0).url; return u.slice(0, 8) + "%3D" + u.slice(8); },
    "standard alphabet + sent as %2B": () => query(0, true).std.replace(/=/g, "").replace(/\+/g, "%2B"),
    "standard alphabet + sent raw (arrives as a space)": () => query(0, true).std.replace(/=/g, ""),
    "whitespace": () => { const u = query(0).url; return u.slice(0, 8) + "%20" + u.slice(8); },
    "line feed": () => { const u = query(0).url; return u.slice(0, 8) + "%0A" + u.slice(8); },
  };
  for (const [name, build] of Object.entries(rejects)) {
    it(`answers HTTP 400 and queries no upstream for ${name}`, async () => {
      upstreamOk();
      const res = await get(build());
      expect(res.status).toBe(400);
      expect(globalThis.fetch).not.toHaveBeenCalled();
    });
  }
});
