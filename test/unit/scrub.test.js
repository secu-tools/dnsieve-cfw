// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/scrub.test.js
// Response scrubbing (dnsieve's dnsmsg Scrub): records that do not answer the
// question are removed before an answer is cached or returned.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { scrubWire } from "../../src/scrub.js";
import { buildDnsQuery, buildDnsQueryWithDo, buildDnsResponse, wireToJson } from "../../src/dns.js";
import { wireReply, wireReplyResponse, sentQuery } from "../helpers/wire.js";
import { dispatch } from "../helpers/worker.js";

const rr = (name, type, data, TTL = 300) => ({ name, type, TTL, data });
// An RRSIG covering type, signed by the root (the placeholder RDATA shape).
const sig = (name, type) => rr(name, 46, new Uint8Array([0, type, 8, 2, 0, 0, 1, 44, 0x60, 0, 0, 0, 0x5f, 0, 0, 0, 4, 210, 0, 0xde, 0xad]));

// The name at off (following pointers) and the offset past it.
function readName(buf, off) {
  const labels = [];
  let end = -1;
  for (;;) {
    const len = buf[off];
    if (len === 0) { if (end < 0) end = off + 1; break; }
    if ((len & 0xc0) === 0xc0) { if (end < 0) end = off + 2; off = ((len & 0x3f) << 8) | buf[off + 1]; continue; }
    labels.push(String.fromCharCode(...buf.subarray(off + 1, off + 1 + len)));
    off += 1 + len;
  }
  return { name: labels.join(".") + ".", end };
}

// Section contents of a message, as "name type" strings, OPT left out
// (wireToJson has no additional section).
function sections(buf) {
  let off = readName(buf, 12).end + 4;
  const out = [[], [], []];
  for (let sec = 0; sec < 3; sec++) {
    const n = (buf[6 + sec * 2] << 8) | buf[7 + sec * 2];
    for (let i = 0; i < n; i++) {
      const { name, end } = readName(buf, off);
      const type = (buf[end] << 8) | buf[end + 1];
      if (type !== 41) out[sec].push(`${name} ${type}`);
      off = end + 10 + ((buf[end + 8] << 8) | buf[end + 9]);
    }
  }
  return out;
}

const scrub = (json, name, qtype, edns = false) => {
  const query = edns ? buildDnsQueryWithDo(name, qtype, 0, true) : buildDnsQuery(name, qtype);
  return scrubWire(wireReply(json, query));
};

describe("scrubWire keeps", () => {
  it("a plain answer unchanged", () => {
    const reply = wireReply({ Answer: [rr("example.com.", 1, "192.0.2.1"), rr("example.com.", 1, "192.0.2.2")] }, buildDnsQuery("example.com", 1));
    expect([...scrubWire(reply)]).toEqual([...reply]);
  });

  it("a negative answer with the zone's SOA unchanged", () => {
    const reply = wireReply({ Status: 3, Authority: [rr("example.com.", 6, "ns.example.com. host.example.com. 1 2 3 4 5")] }, buildDnsQuery("nope.example.com", 1));
    expect([...scrubWire(reply)]).toEqual([...reply]);
  });

  it("a CNAME chain and the answer at its end", () => {
    const out = scrub({ Answer: [
      rr("www.example.com.", 5, "cdn.example.net."),
      rr("cdn.example.net.", 5, "edge.example.org."),
      rr("edge.example.org.", 1, "192.0.2.7"),
    ] }, "www.example.com", 1);
    expect(sections(out)[0]).toEqual(["www.example.com. 5", "cdn.example.net. 5", "edge.example.org. 1"]);
  });

  it("a DNAME, the CNAME it implies and the answer (RFC 6672)", () => {
    const out = scrub({ Answer: [
      rr("example.com.", 39, "example.net."),
      rr("www.example.com.", 5, "www.example.net."),
      rr("www.example.net.", 1, "192.0.2.8"),
    ] }, "www.example.com", 1);
    expect(sections(out)[0]).toEqual(["example.com. 39", "www.example.com. 5", "www.example.net. 1"]);
  });

  it("every type at the name for an ANY query", () => {
    const out = scrub({ Answer: [rr("example.com.", 1, "192.0.2.1"), rr("example.com.", 16, "v=spf1 -all"), rr("example.com.", 15, "10 mail.example.com.")] }, "example.com", 255);
    expect(sections(out)[0]).toHaveLength(3);
  });

  it("the NS records of a zone above the name and the glue of their targets", () => {
    const out = scrub({
      Answer: [rr("example.com.", 1, "192.0.2.1")],
      Authority: [rr("example.com.", 2, "ns1.example.com.")],
      Additional: [rr("ns1.example.com.", 1, "192.0.2.53"), rr("ns1.example.com.", 28, "2001:db8::53")],
    }, "example.com", 1);
    expect(sections(out)).toEqual([["example.com. 1"], ["example.com. 2"], ["ns1.example.com. 1", "ns1.example.com. 28"]]);
  });

  it("the addresses of an MX target in the additional section", () => {
    const out = scrub({ Answer: [rr("example.com.", 15, "10 mail.example.com.")], Additional: [rr("mail.example.com.", 1, "192.0.2.25")] }, "example.com", 15);
    expect(sections(out)[2]).toEqual(["mail.example.com. 1"]);
  });

  it("an RRSIG with the RRset it covers", () => {
    const out = scrub({ Answer: [rr("example.com.", 1, "192.0.2.1"), sig("example.com.", 1)] }, "example.com", 1, true);
    expect(sections(out)[0]).toEqual(["example.com. 1", "example.com. 46"]);
  });

  it("the OPT record", () => {
    const out = scrub({ Answer: [rr("example.com.", 1, "192.0.2.1"), rr("evil.example.", 1, "6.6.6.6")] }, "example.com", 1, true);
    expect((out[10] << 8) | out[11]).toBe(1);
    expect(out[out.length - 11 + 1] << 8 | out[out.length - 11 + 2]).toBe(41);
  });
});

describe("scrubWire removes", () => {
  it("an answer record at another name", () => {
    const out = scrub({ Answer: [rr("example.com.", 1, "192.0.2.1"), rr("bank.example.", 1, "6.6.6.6")] }, "example.com", 1);
    expect(sections(out)[0]).toEqual(["example.com. 1"]);
  });

  it("an answer record of another type at the name", () => {
    const out = scrub({ Answer: [rr("example.com.", 1, "192.0.2.1"), rr("example.com.", 16, "injected")] }, "example.com", 1);
    expect(sections(out)[0]).toEqual(["example.com. 1"]);
  });

  it("a CNAME that is not on the chain", () => {
    const out = scrub({ Answer: [rr("other.example.", 5, "example.com."), rr("example.com.", 1, "192.0.2.1")] }, "example.com", 1);
    expect(sections(out)[0]).toEqual(["example.com. 1"]);
  });

  it("authority records of an unrelated zone", () => {
    const out = scrub({
      Answer: [rr("example.com.", 1, "192.0.2.1")],
      Authority: [rr("bank.example.", 2, "ns.attacker.example."), rr("bank.example.", 6, "a. b. 1 2 3 4 5")],
    }, "example.com", 1);
    expect(sections(out)[1]).toEqual([]);
  });

  it("additional addresses no kept record points to", () => {
    const out = scrub({
      Answer: [rr("example.com.", 1, "192.0.2.1")],
      Additional: [rr("bank.example.", 1, "6.6.6.6"), rr("ns.example.com.", 1, "192.0.2.53")],
    }, "example.com", 1);
    expect(sections(out)[2]).toEqual([]);
  });

  it("an RRSIG whose RRset was removed", () => {
    const out = scrub({ Answer: [rr("example.com.", 1, "192.0.2.1"), sig("example.com.", 15)] }, "example.com", 1, true);
    expect(sections(out)[0]).toEqual(["example.com. 1"]);
  });

  it("the end of a CNAME chain longer than 64 links", () => {
    const chain = [];
    for (let i = 0; i < 70; i++) chain.push(rr(`c${i}.example.`, 5, `c${i + 1}.example.`));
    chain.push(rr("c70.example.", 1, "192.0.2.70"));
    const out = scrub({ Answer: chain }, "c0.example", 1);
    const kept = sections(out)[0];
    expect(kept.length).toBeLessThan(chain.length);
    expect(kept).not.toContain("c70.example. 1");
  });
});

describe("scrubWire rebuilds a valid message", () => {
  it("with compressed names resolved", () => {
    // buildDnsResponse names its answer with a pointer to the question.
    const base = buildDnsResponse("example.com", "192.0.2.1", 300);
    const extra = [...[4, 0x65, 0x76, 0x69, 0x6c, 0], 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 6, 6, 6, 6]; // evil. A 6.6.6.6
    const msg = new Uint8Array([...base, ...extra]);
    msg[7] += 1; // ANCOUNT
    const out = scrubWire(msg);
    const j = wireToJson(out);
    expect(j.Answer).toEqual([{ name: "example.com.", type: 1, TTL: 300, data: "192.0.2.1" }]);
    expect(j.Question[0].name).toBe("example.com.");
  });

  it("keeping the header flags and the client's spelling of the question", () => {
    const q = buildDnsQuery("ExAmple.COM", 1);
    const reply = wireReply({ AD: true, Answer: [rr("example.com.", 1, "192.0.2.1"), rr("x.example.", 1, "6.6.6.6")] }, q);
    const out = scrubWire(reply);
    expect(out[2]).toBe(reply[2]);
    expect(out[3]).toBe(reply[3]);
    expect(wireToJson(out).Question[0].name).toBe("ExAmple.COM.");
  });
});

describe("scrubWire leaves alone", () => {
  it("a message it cannot read", () => {
    const bad = new Uint8Array([0, 0, 0x81, 0x80, 0, 1, 0, 5, 0, 0, 0, 0, 3, 0x61, 0x62]);
    expect(scrubWire(bad)).toBe(bad);
  });

  it("a message with trailing bytes", () => {
    const reply = wireReply({ Answer: [rr("example.com.", 1, "192.0.2.1"), rr("x.example.", 1, "6.6.6.6")] }, buildDnsQuery("example.com", 1));
    const padded = new Uint8Array([...reply, 0, 0]);
    expect(scrubWire(padded)).toBe(padded);
  });
});

describe("SCRUB_RESPONSES in the handler", () => {
  let originalFetch;
  beforeEach(() => {
    originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn(async (u, i) => wireReplyResponse({
      Answer: [rr("example.com.", 1, "192.0.2.1"), rr("bank.example.", 1, "6.6.6.6")],
    }, sentQuery(u, i)));
  });
  afterEach(() => { globalThis.fetch = originalFetch; });

  const ask = (env) => dispatch(new Request("https://w.example/dns-query?name=example.com&type=A"), { env: { UPSTREAM_SERVERS: '["https://u.example/dns-query"]', ...env } });

  it("removes the injected record by default", async () => {
    const j = await (await ask({})).response.json();
    expect(j.Answer.map(r => r.name)).toEqual(["example.com."]);
  });

  it("keeps it when turned off", async () => {
    const j = await (await ask({ SCRUB_RESPONSES: "false" })).response.json();
    expect(j.Answer.map(r => r.name)).toEqual(["example.com.", "bank.example."]);
  });
});
