// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// RFC 1035 Section 4.1.1 - a query that cannot be interpreted is answered
// FORMERR. Here: a query whose header and question are fine but whose records
// after the question cannot be read, or that has bytes after its last record.
//
//   - It is answered locally, never forwarded.
//   - The FORMERR echoes the ID and question, and an OPT record with the DO
//     bit copied when the query's OPT record can be read (RFC 6891 Sections
//     6.1.1 and 7).
//   - The tables below are the same bytes as dnsieve's
//     internal/server/formerr_test.go, so both must agree.

import { describe, it, expect, vi, afterEach } from "vitest";
import { buildDnsQuery, queryRejection, recordsReadable } from "../../src/dns.js";
import { makeFakeCache, dispatch } from "../helpers/worker.js";
import { wireReplyResponse, sentQuery } from "../helpers/wire.js";
import { toBase64url } from "../helpers/base64url.js";

afterEach(() => vi.restoreAllMocks());

const hex = (s) => new Uint8Array(s.match(/../g).map(b => parseInt(b, 16)));

// example.com/A with ID 0x1234 and RD, then the records under test.
const LONG_OWNER = ("3f" + "61".repeat(63)).repeat(4) + "0461616161" + "00"; // 262 octets

// [name, query hex, whether the FORMERR carries an OPT record]
const UNREADABLE = [
  ["truncated additional record", "123401000001000000000001076578616d706c6503636f6d000001000100002904d0", false],
  ["two OPT records", "123401000001000000000002076578616d706c6503636f6d000001000100002904d000000000000000002904d0000000000000", true],
  ["RDLENGTH past the end", "123401000001000000000001076578616d706c6503636f6d000001000100002904d000000000000a", false],
  ["ARCOUNT above the records present", "123401000001000000000002076578616d706c6503636f6d000001000100002904d0000000000000", true],
  ["trailing bytes after the last record", "123401000001000000000001076578616d706c6503636f6d000001000100002904d000000000000000", true],
  ["trailing bytes with no records", "123401000001000000000000076578616d706c6503636f6d000001000100", false],
  ["OPT option longer than its record", "123401000001000000000001076578616d706c6503636f6d000001000100002904d0000000000006000a00080102", true],
  ["OPT option header cut short", "123401000001000000000001076578616d706c6503636f6d000001000100002904d0000000000002000a", true],
  ["A record of 3 octets", "123401000001000000000002076578616d706c6503636f6d0000010001c00c000100010000003c000301020300002904d0000000000000", true],
  ["A record of 5 octets", "123401000001000000000002076578616d706c6503636f6d0000010001c00c000100010000003c0005010203040500002904d0000000000000", true],
  ["AAAA record of 4 octets", "123401000001000000000002076578616d706c6503636f6d0000010001c00c001c00010000003c00040102030400002904d0000000000000", true],
  ["forward compression pointer", "123401000001000000000001076578616d706c6503636f6d0000010001c060000100010000003c000401020304", false],
  ["pointer into a label", "123401000001000000000001076578616d706c6503636f6d0000010001c00d000100010000003c000401020304", false],
  ["reserved label type 0x40", "123401000001000000000001076578616d706c6503636f6d00000100014100000100010000003c000401020304", false],
  ["reserved label type 0x80", "123401000001000000000001076578616d706c6503636f6d00000100018100000100010000003c000401020304", false],
  ["compression pointer loop", "123401000001000000000001076578616d706c6503636f6d00000100010161c01d000100010000003c000401020304", false],
  ["owner name over 255 octets", "123401000001000000000001076578616d706c6503636f6d0000010001" + LONG_OWNER + "00010001" + "0000003c000401020304", false],
];

const READABLE = [
  ["no additional record", "123401000001000000000000076578616d706c6503636f6d0000010001"],
  ["one OPT record", "123401000001000000000001076578616d706c6503636f6d000001000100002904d0000000000000"],
  ["one OPT record with a cookie", "123401000001000000000001076578616d706c6503636f6d000001000100002904d000000000000c000a00080102030405060708"],
  ["A record before the OPT record", "123401000001000000000002076578616d706c6503636f6d0000010001c00c000100010000003c0004c000020100002904d0000000000000"],
  ["A record with empty RDATA", "123401000001000000000001076578616d706c6503636f6d0000010001c00c000100010000003c0000"],
  ["AAAA record of 16 octets", "123401000001000000000001076578616d706c6503636f6d0000010001c00c001c00010000003c001001010101010101010101010101010101"],
  ["record in the answer section", "123401000001000100000001076578616d706c6503636f6d0000010001c00c000100010000003c0004c000020100002904d0000000000000"],
  ["unknown type RDATA", "123401000001000000000001076578616d706c6503636f6d000001000100ff0000010000003c00020102"],
  ["pointer to a suffix of the question name", "123401000001000000000001076578616d706c6503636f6d0000010001c014000100010000003c0004c0000201"],
  ["label then pointer to the question name", "123401000001000000000001076578616d706c6503636f6d00000100010161c00c000100010000003c0004c0000201"],
];

const QUESTION = hex("076578616d706c6503636f6d0000010001");
const QUESTION_END = 12 + QUESTION.length;

const post = (body) => new Request("https://w.example.com/dns-query", {
  method: "POST", headers: { "Content-Type": "application/dns-message" }, body,
});
const get = (body) => new Request(`https://w.example.com/dns-query?dns=${toBase64url(body)}`, {
  headers: { Accept: "application/dns-message" },
});
const bytes = async (response) => new Uint8Array(await response.arrayBuffer());
const u16 = (b, off) => (b[off] << 8) | b[off + 1];

const upstreamAnswers = () => {
  globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse(
    { Status: 0, Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "192.0.2.1" }] }, sentQuery(u, i)));
};

// A version-0 OPT record with no options: CLASS 4096, DO clear.
const BARE_OPT = hex("0000291000000000000000");

// A FORMERR that echoes the query's ID, RD and question, then either nothing
// or the given OPT record.
function expectFormErr(out, opt = null) {
  expect(out[3] & 0x0f).toBe(1);
  expect(u16(out, 0)).toBe(0x1234);
  expect(out[2] & 0x81).toBe(0x81); // QR, RD
  expect(u16(out, 4)).toBe(1);
  expect(out.subarray(12, QUESTION_END)).toEqual(QUESTION);
  expect([u16(out, 6), u16(out, 8), u16(out, 10)]).toEqual([0, 0, opt ? 1 : 0]);
  expect(out.subarray(QUESTION_END)).toEqual(opt || new Uint8Array(0));
}

describe("RFC 1035 Section 4.1.1 - records after the question that cannot be read", () => {
  it("every case carries the same example.com/A question", () => {
    for (const [, h] of READABLE) expect(hex(h).subarray(12, QUESTION_END)).toEqual(QUESTION);
    for (const [, h] of UNREADABLE) expect(hex(h).subarray(12, QUESTION_END)).toEqual(QUESTION);
    expect(hex(LONG_OWNER).length).toBe(262);
  });

  for (const [name, h] of UNREADABLE) {
    it(`FORMERR: ${name}`, () => {
      expect(queryRejection(hex(h))).toBe(1);
    });
  }

  for (const [name, h] of READABLE) {
    it(`forwarded: ${name}`, () => {
      expect(recordsReadable(hex(h), QUESTION_END)).toBe(true);
      expect(queryRejection(hex(h))).toBeNull();
    });
  }

  it("is checked before the EDNS version: an unreadable tail is FORMERR, not BADVERS", () => {
    // OPT with EDNS version 1, then a stray byte.
    const q = hex("123401000001000000000001076578616d706c6503636f6d000001000100002904d0000100000000" + "00");
    expect(queryRejection(q)).toBe(1);
    expect(queryRejection(q.subarray(0, q.length - 1))).toBe(16);
  });

  it("a name that loops through a pointer back into itself is never followed forever", () => {
    // Label "a", then a pointer back to that label: the 255-octet limit ends it.
    expect(recordsReadable(hex(UNREADABLE.find(([n]) => n === "compression pointer loop")[1]), QUESTION_END)).toBe(false);
  });
});

describe("end to end: answered FORMERR locally", () => {
  for (const [name, h, withOpt] of UNREADABLE) {
    for (const [method, build] of [["POST", post], ["GET", get]]) {
      it(`${method} ${name}: ${withOpt ? "with" : "without"} an OPT record`, async () => {
        upstreamAnswers();
        const { response } = await dispatch(build(hex(h)), { cache: makeFakeCache() });
        expect(response.status).toBe(200); // RFC 8484 Section 4.2.1
        expect(response.headers.get("content-type")).toBe("application/dns-message");
        expect(response.headers.get("cache-control")).toBe("no-store");
        expectFormErr(await bytes(response), withOpt ? BARE_OPT : null);
        expect(globalThis.fetch).not.toHaveBeenCalled();
      });
    }
  }

  it("two OPT records, the first asking for DO and padding: the FORMERR copies DO and is padded", async () => {
    upstreamAnswers();
    const opt = "00002904d0000080000004000c0000"; // DO=1, empty padding option
    const q = hex("123401000001000000000002076578616d706c6503636f6d0000010001" + opt + opt);
    const { response } = await dispatch(post(q), { cache: makeFakeCache() });
    const out = await bytes(response);
    expect(out[3] & 0x0f).toBe(1);
    expect(u16(out, 10)).toBe(1);
    expect(out.subarray(QUESTION_END, QUESTION_END + 9)).toEqual(hex("000029100000008000")); // version 0, DO
    expect(u16(out, QUESTION_END + 11)).toBe(12); // Padding option (RFC 7830 Section 4)
    expect(out.length % 468).toBe(0);              // RFC 8467 Section 4.1 block
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("the DO bit of a FORMERR follows the query's first OPT record (RFC 3225 Section 3)", async () => {
    const doOff = "00002904d0000000000000";
    const doOn = "00002904d0000080000000";
    for (const [first, second, want] of [[doOff, doOn, 0], [doOn, doOff, 0x80]]) {
      const q = hex("123401000001000000000002076578616d706c6503636f6d0000010001" + first + second);
      const out = await bytes((await dispatch(post(q), { cache: makeFakeCache() })).response);
      expect(out[3] & 0x0f).toBe(1);
      expect(out[QUESTION_END + 7]).toBe(want);
    }
  });

  it("other local errors still carry the client's OPT record (NOTIMP, BADVERS)", async () => {
    const notimp = hex("123429000001000000000001076578616d706c6503636f6d000001000100002904d0000000000000");
    const out = await bytes((await dispatch(post(notimp), { cache: makeFakeCache() })).response);
    expect(out[3] & 0x0f).toBe(4);
    expect(u16(out, 10)).toBe(1);
    const badvers = hex("123401000001000000000001076578616d706c6503636f6d000001000100002904d0000100000000");
    const out2 = await bytes((await dispatch(post(badvers), { cache: makeFakeCache() })).response);
    expect(u16(out2, 10)).toBe(1);
    expect(out2[QUESTION_END + 5]).toBe(1); // extended RCODE: BADVERS (16) >> 4
  });

  for (const [name, h] of READABLE) {
    it(`forwarded and answered: ${name}`, async () => {
      upstreamAnswers();
      const { response } = await dispatch(post(hex(h)), { cache: makeFakeCache() });
      const out = await bytes(response);
      expect(out[3] & 0x0f).toBe(0);
      expect(u16(out, 6)).toBeGreaterThan(0);
      expect(globalThis.fetch).toHaveBeenCalled();
    });
  }

  it("a plain query is still forwarded", async () => {
    upstreamAnswers();
    const { response } = await dispatch(post(buildDnsQuery("example.com", 1)), { cache: makeFakeCache() });
    expect((await bytes(response))[3] & 0x0f).toBe(0);
  });
});
