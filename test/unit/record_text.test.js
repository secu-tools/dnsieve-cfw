// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/record_text.test.js
// The text of names, types and record data in JSON (RFC 1035 Section 5.1, RFC
// 3597 Section 5, RFC 4343 Section 2.1 and the RFC of each type).

import { describe, it, expect } from "vitest";
import {
  buildJsonWireQuery, extractQueryNameType, jsonQtype, normalizeType, parseRdata, presentName, wireToJson,
} from "../../src/dns.js";

const bytes = (hex) => Uint8Array.from(hex.match(/../g) || [], h => parseInt(h, 16));
const text = (type, hex) => parseRdata(bytes(hex), 0, type, hex.length / 2);

describe("record data", () => {
  it.each([
    // defined by, type, RDATA, text
    ["RFC 5952", 28, "00000000000000000000000000000000", "::"],
    ["RFC 5952", 28, "20010db8000000010001000100010001", "2001:db8:0:1:1:1:1:1"],
    ["RFC 5952", 28, "20010db8000000000001000000000001", "2001:db8::1:0:0:1"],
    ["RFC 5952", 28, "20010000000000010000000000000001", "2001:0:0:1::1"],
    ["RFC 5952", 28, "00000000000000000000000001020304", "::102:304"],
    ["RFC 1035", 5, "00", "."],
    ["RFC 4343", 17, "03612e6204746573740000", "a\\.b.test. ."],
    ["RFC 1035", 16, "06017f7e20803b", "\"\\001\\127~ \\128;\""],
    ["RFC 1035", 16, "0000", "\"\" \"\""],
    ["RFC 1035", 13, "0122015c", "\"\\\"\" \"\\\\\""],
    ["RFC 3403", 35, "000100020175034532550c215e282e2a2924215c31222100", "1 2 \"u\" \"E2U\" \"!^(.*)$!\\\\1\\\"!\" ."],
    ["RFC 8659", 257, "800569737375656122625c633bff2064", "128 issue \"a\\\"b\\\\c;\\255 d\""],
    ["RFC 8659", 257, "00056973737565", "0 issue \"\""],
    ["RFC 7553", 256, "0001000261225c2062ff", "1 2 \"a\\\"\\\\ b\\255\""],
    ["RFC 9460", 64, "00010000000002000100010003026832000200000003000201bb00040008010203040506070800050004deadbeef0006001020010db8000000000000000000000001000700052f717b3f7d", "1 . mandatory=\"alpn\" alpn=\"h2\" no-default-alpn=\"\" port=\"443\" ipv4hint=\"1.2.3.4,5.6.7.8\" ech=\"3q2+7w==\" ipv6hint=\"2001:db8::1\" dohpath=\"/q{?}\""],
    ["RFC 9460", 64, "000100029b00036122ff029c0000", "1 . key667=\"a\\\"\\255\" key668=\"\""],
    ["RFC 9460", 65, "0001000001000605612c5c2207", "1 . alpn=\"a\\\\\\044\\\\\\092\\\"\\007\""],
    ["RFC 9540", 65, "0001000008000000090004001d0017", "1 . ohttp=\"\" key9=\"\\000\\029\\000\\023\""],
    ["RFC 9460", 65, "0001000006001000000000000000000000ffffc0000201", "1 . ipv6hint=\"::ffff:192.0.2.1\""],
    ["RFC 4034", 59, "09290d02abababababababababababababababababababababababababababababababab", "2345 13 2 ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"],
    ["RFC 8078", 60, "0000030000", "0 3 0 AA=="],
    ["RFC 8078", 59, "0000000000", "0 0 0 00"],
    ["RFC 4034", 46, "00010d020000012c6a00000069ff0000092900abababababababababababababababababababababababababababababababab", "A 13 2 300 20260510034816 20260509093600 2345 . q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s="],
    ["RFC 4034", 46, "ff780d020000012cea00000069ff0000092900abababababababababababababababababababababababababababababababab", "TYPE65400 13 2 300 20940528070224 20260509093600 2345 . q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s="],
    ["RFC 4034", 47, "016600000740000000000003", "f. A TYPE54 HIP"],
    ["RFC 4034", 47, "00ff0180", ". TYPE65280"],
    ["RFC 5155", 50, "0101000a02abcd14a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5000140", "1 1 10 ABCD KMIQB9D5KMIQB9D5KMIQB9D5KMIQB9D5 A"],
    ["RFC 5155", 50, "010000000014a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", "1 0 0 - KMIQB9D5KMIQB9D5KMIQB9D5KMIQB9D5"],
    ["RFC 5155", 51, "0100000000", "1 0 0 -"],
    ["RFC 8162", 53, "030101abababababababababababababababababababababababababababababababab", "3 1 1 abababababababababababababababababababababababababababababababab"],
    ["RFC 7929", 61, "abababababababababababababababababababababababababababababababab", "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s="],
    ["RFC 8976", 63, "000000010101abababababababababababababababababababababababababababababababab", "1 1 1 abababababababababababababababababababababababababababababababab"],
    ["RFC 7477", 62, "000000420003000460000008", "66 3 A NS AAAA"],
    ["RFC 4701", 49, "abababababababababababababababababababababababababababababababab", "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s="],
    ["RFC 2230", 36, "000a016600", "10 f."],
    ["RFC 2163", 26, "0001016600016700", "1 f. g."],
    ["RFC 9606", 261, "03613d62", "\"a=b\""],
    ["RFC 1876", 29, "00123513891704e870bf2e1400988cbc", "42 21 43.528 N 71 05 6.284 W -25m 1m 3000m 10m"],
    ["RFC 1876", 29, "00121613800000008000000000989680", "00 00 0.000 S 00 00 0.000 W 0m 1m 10000m 10m"],
    ["RFC 1876", 29, "01121613800000008000000000989680", "\\# 16 01121613800000008000000000989680"],
    ["RFC 3597", 10, "abcd", "\\# 2 abcd"],
    ["RFC 3597", 65400, "0abc", "\\# 2 0abc"],
    ["RFC 3597", 65400, "", "\\# 0"],
    ["RFC 1035", 16, "0568656c6c6f05776f726c64", "\"hello\" \"world\""],
    ["RFC 1035", 15, "000a026d78016500", "10 mx.e."],
    ["RFC 4255", 44, "0401abcd", "4 1 ABCD"],
    ["RFC 6698", 52, "030101abcd", "3 1 1 abcd"],
    ["RFC 4034", 43, "09290d02abcd", "2345 13 2 ABCD"],
    ["RFC 4398", 37, "000109290dabcd", "PKIX 2345 13 q80="],
    ["RFC 4398", 37, "000400000012", "IPKIX 0 0 Eg=="],
    ["RFC 4398", 37, "006300010200", "99 1 2 AA=="],
    ["RFC 8005", 55, "02020002abcd1234016600", "2 abcd EjQ= f."],
    ["RFC 8005", 55, "02020002abcd12340166000267ff00", "2 abcd EjQ= f. g\\255."],
    ["RFC 7043", 108, "00005e00532a", "00-00-5e-00-53-2a"],
    ["RFC 7043", 109, "00005eef1000002a", "00-00-5e-ef-10-00-00-2a"],
    ["RFC 6742", 104, "000a00144fffff20ee64", "10 0014:4fff:ff20:ee64"],
    ["RFC 6742", 105, "000a0a010200", "10 10.1.2.0"],
    ["RFC 6742", 106, "000a20010db811401000", "10 2001:0DB8:1140:1000"],
    ["RFC 6742", 107, "000a016600", "10 f."],
    ["RFC 1183", 19, "03313233", "\"123\""],
    ["RFC 1183", 20, "0331323303303034", "\"123\" \"004\""],
    ["RFC 1712", 27, "022d330131022210", "\"-3\" \"1\" \"\\\"\\016\""],
    ["RFC 9859", 66, "003b0114eb016600", "CDS NOTIFY 5355 f."],
    ["RFC 9859", 66, "003b8014eb016600", "CDS 128 5355 f."],
    ["RFC 1706", 23, "016600", "f."],
    ["RFC 2931", 24, "00000d020000012c6a00000069ff0000092900abcd", "TYPE0 13 2 300 20260510034816 20260509093600 2345 . q80="],
    ["RFC 9758", 264, "ffffffffffffffff", "18446744073709551615"],
    ["RFC 8659", 257, "0003692073", "\\# 5 0003692073"],
  ])("%s: type %i, %s is %s", (_rfc, type, hex, data) => expect(text(type, hex)).toBe(data));

  it("ISDN may have no subaddress (RFC 1183 Section 3.2)", () => {
    expect(text(20, "03313233")).toBe('"123"');
  });

  it("reads a compressed name", () => {
    const buf = new Uint8Array([1, 0x65, 0, 0, 10, 2, 0x6d, 0x78, 0xc0, 0]);
    expect(parseRdata(buf, 3, 15, 7)).toBe("10 mx.e.");
  });
});

describe("record data that does not fit its type is in the generic form (RFC 3597 Section 5)", () => {
  it.each([
    ["A, 3 octets", 1, "c00002"],
    ["A, 5 octets", 1, "c000020101"],
    ["AAAA, 4 octets", 28, "20010db8"],
    ["AAAA, 17 octets", 28, "20010db800000000000000000000000100"],
    ["MX without a name", 15, "000a"],
    ["MX with an octet left over", 15, "000a0001"],
    ["CNAME cut short", 5, "0561"],
    ["CNAME without its root label", 5, "0161"],
    ["CNAME pointing past the message", 5, "c0ff"],
    ["TXT string cut short", 16, "0561"],
    ["TXT with no strings", 16, ""],
    ["CAA tag cut short", 257, "0009697373"],
    ["CAA tag of other characters", 257, "0003692073"],
    ["DS cut short", 43, "0929"],
    ["RRSIG cut short", 46, "00010d02"],
    ["NSEC bit map with no octets in a window", 47, "000000"],
    ["NSEC bit map cut short", 47, "00000640"],
    ["NSEC bit map window over 32 octets", 47, "000021" + "ff".repeat(33)],
    ["NSEC3 salt cut short", 50, "01000001ff"],
    ["SVCB keys out of order", 64, "00010000040004c00002010003000201bb"],
    ["SVCB key twice", 64, "000100" + "0003000201bb".repeat(2)],
    ["SVCB value cut short", 64, "0001000003000301bb"],
    ["SVCB port of 3 octets", 64, "0001000003000301bb00"],
    ["SVCB alpn with an empty id", 64, "00010000010001" + "00"],
    ["SVCB alpn with no ids", 64, "00010000010000"],
    ["SVCB ipv4hint of 3 octets", 64, "00010000040003c00002"],
    ["SVCB no-default-alpn with a value", 64, "0001000002000100"],
    ["LOC cut short", 29, "0012"],
    ["HIP without a key", 55, "02020000abcd"],
    ["HIP without a tag", 55, "000200021234"],
    ["HIP cut short", 55, "02020002abcd12"],
    ["HIP server cut short", 55, "02020002abcd12340166"],
    ["CERT cut short", 37, "00010929"],
    ["EUI48 of 8 octets", 108, "00005eef1000002a"],
    ["EUI64 of 6 octets", 109, "00005e00532a"],
    ["NID cut short", 104, "000a00144fffff20"],
    ["L32 with an IPv6 address", 105, "000a20010db8000000000000000000000001"],
    ["L64 too long", 106, "000a20010db81140100000"],
    ["ISDN with three strings", 20, "013101320133"],
    ["NXT, an obsolete type", 30, "0040"],
  ])("%s", (_name, type, hex) => {
    expect(text(type, hex)).toBe(`\\# ${hex.length / 2}${hex && " " + hex}`);
  });
});

describe("names", () => {
  const label = (...octets) => [octets.length, ...octets];
  const query = (...labels) => new Uint8Array([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...labels.flat(), 0, 0, 1, 0, 1]);
  const shown = (q) => wireToJson(q).Question[0].name;

  it("escapes a dot or backslash in a label, and octets that are not printable ASCII", () => {
    expect(shown(query(label(0x61, 0x2e, 0x62), label(0x63)))).toBe("a\\.b.c.");
    expect(shown(query(label(0x61, 0x5c)))).toBe("a\\\\.");
    expect(shown(query(label(0, 0x20, 0x7f, 0xc3, 0xbc, 0xff)))).toBe("\\000\\032\\127\\195\\188\\255.");
    expect(shown(query(label(0x22, 0x24, 0x40, 0x3b, 0x28, 0x7e)))).toBe('"$@;(~.');
  });

  it("asks for the octets the escapes stand for", () => {
    const labels = (name) => {
      const q = buildJsonWireQuery(name, 1, false);
      return q && [...q.subarray(12, q.length - 4)];
    };
    expect(labels("a\\.b.c")).toEqual([...label(0x61, 0x2e, 0x62), ...label(0x63), 0]);
    expect(labels("a\\046b.c")).toEqual([...label(0x61, 0x2e, 0x62), ...label(0x63), 0]);
    expect(labels("a\\\\.c")).toEqual([...label(0x61, 0x5c), ...label(0x63), 0]);
    expect(labels("\\000\\255\\x")).toEqual([...label(0, 255, 0x78), 0]);
  });

  it.each(["a\\", "a\\1", "a\\12", "a\\1x2", "a\\256", "a\\999.b", "a\\\u00fc", ".", "..", ".a", "a..b", "a..",
    "a".repeat(64), "\\097".repeat(64)].filter(n => n !== "."))("%j is not a name", (name) => {
    expect(presentName(name)).toBeNull();
    expect(buildJsonWireQuery(name, 1, false)).toBeNull();
  });

  it("allows 63 octets in a label and 255 in a name, however they are written", () => {
    const name = [63, 63, 63, 61].map(n => "a".repeat(n)).join(".");
    expect(presentName(name)).toBe(name + ".");
    expect(presentName(name + ".")).toBe(name + ".");
    expect(presentName(name.replaceAll("a", "\\097"))).toBe(name + ".");
    expect(presentName(name + "a")).toBeNull();
  });

  it("the shown name of a query reads back as the same query", () => {
    for (let b = 0; b < 256; b++) {
      const q = query(label(b, 0x61, b), label(b));
      expect([...buildJsonWireQuery(shown(q), 1, false)]).toEqual([...q]);
      expect(extractQueryNameType(q).qtype).toBe(1);
    }
  });
});

describe("types", () => {
  it("one type has one name, however it is written", () => {
    for (const t of ["HTTPS", "https", "65", "065", "TYPE65", "type65"]) expect(normalizeType(t)).toBe("HTTPS");
    expect(normalizeType("TYPE65400")).toBe("65400");
  });

  it.each([["TYPE1", 1], ["TYPE65535", 65535], ["65400", 65400], ["axfr", 252], ["ds", 43]])("%s is QTYPE %i", (type, n) => {
    expect(jsonQtype(normalizeType(type))).toBe(n);
  });

  it.each(["0", "TYPE0", "1abc", "TYPE", "TYPE1x", "65536", "-1", "+1", "1.0", " 1", "0x1", "constructor", "toString"])("%j is not a type", (type) => {
    expect(jsonQtype(normalizeType(type))).toBeNull();
  });
});
