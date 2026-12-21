// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// RFC 6891 Section 7: a request without an OPT record means the requestor
// implements no part of EDNS, and the responder MUST NOT include an OPT record
// in its response. RFC 8914 Section 2: EDE is carried only in responses to
// queries that included an OPT. The worker always talks EDNS to its upstreams
// and caches replies with their OPT, so the record is removed as the reply
// leaves, for clients that sent none.

import { describe, it, expect, vi, afterEach } from "vitest";
import { makeFakeCache, dispatch } from "../helpers/worker.js";
import { toBase64url } from "../helpers/base64url.js";
import {
  buildDnsQuery,
  buildDnsQueryWithDo,
  buildDnsResponse,
  hasOptRecord,
  stripOptRecord,
  wireToJson,
} from "../../src/dns.js";
import { inspectWireResponse, parseBlockSignals } from "../../src/signals.js";

const ONE = JSON.stringify(["https://u1.example.com/dns-query"]);

// An upstream reply carrying an OPT record with DO=1, as upstreams answer the
// worker's DO=1 queries.
function withOpt(buf) {
  const opt = [0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0];
  const out = new Uint8Array(buf.length + opt.length);
  out.set(buf);
  out.set(opt, buf.length);
  out[11] += 1;
  return out;
}

function upstream(ip) {
  return vi.fn(async () => new Response(withOpt(buildDnsResponse("a.example.com", ip, 300)), {
    headers: { "Content-Type": "application/dns-message" },
  }));
}

const post = (body) => new Request("https://w.example.com/dns-query", {
  method: "POST", headers: { "Content-Type": "application/dns-message" }, body,
});

const plainQuery = () => buildDnsQuery("a.example.com", 1, 0x1234);
const ednsQuery = () => buildDnsQueryWithDo("a.example.com", 1, 0x1234, false);

const arcount = (buf) => (buf[10] << 8) | buf[11];
const body = async (response) => new Uint8Array(await response.arrayBuffer());

let originalFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = originalFetch;
  vi.restoreAllMocks();
});

describe("RFC 6891 Section 7: no OPT record for a client that sent none", () => {
  it("removes the upstream's OPT from an answer", async () => {
    globalThis.fetch = upstream("1.2.3.4");
    const buf = await body((await dispatch(post(plainQuery()), { env: { UPSTREAM_SERVERS: ONE } })).response);
    expect(arcount(buf)).toBe(0);
    expect(hasOptRecord(buf)).toBe(false);
    expect(wireToJson(buf).Answer[0].data).toBe("1.2.3.4");
    expect((buf[0] << 8) | buf[1]).toBe(0x1234);
  });

  it("removes the OPT, and with it the EDE, from a blocked reply", async () => {
    globalThis.fetch = upstream("0.0.0.0");
    const { response } = await dispatch(post(plainQuery()), { env: { UPSTREAM_SERVERS: ONE } });
    const buf = await body(response);
    expect(response.headers.get("X-Blocked")).toBe("true");
    expect(arcount(buf)).toBe(0);
    expect(inspectWireResponse(buf, parseBlockSignals(["ede:15"])).blocked).toBe(false);
    expect(wireToJson(buf).Answer[0].data).toBe("0.0.0.0");
  });

  it("does the same for wire GET", async () => {
    globalThis.fetch = upstream("0.0.0.0");
    const req = new Request(`https://w.example.com/dns-query?dns=${toBase64url(plainQuery())}`);
    const buf = await body((await dispatch(req, { env: { UPSTREAM_SERVERS: ONE } })).response);
    expect(arcount(buf)).toBe(0);
  });

  it("keeps the OPT and EDE for a client that sent an OPT", async () => {
    globalThis.fetch = upstream("0.0.0.0");
    const buf = await body((await dispatch(post(ednsQuery()), { env: { UPSTREAM_SERVERS: ONE, BLOCKING_EDE_CODE: "15" } })).response);
    expect(arcount(buf)).toBe(1);
    expect(hasOptRecord(buf)).toBe(true);
    // The OPT carries EDE 15 (Blocked).
    expect(inspectWireResponse(buf, parseBlockSignals(["ede:15"])).blocked).toBe(true);
  });

  it("strips at egress only: one cached entry serves both kinds of client", async () => {
    globalThis.fetch = upstream("0.0.0.0");
    const cache = makeFakeCache();
    const env = { UPSTREAM_SERVERS: ONE, BLOCKING_EDE_CODE: "15" };

    const first = await body((await dispatch(post(plainQuery()), { cache, env })).response);
    expect(arcount(first)).toBe(0);
    expect(cache.answerKeys()).toHaveLength(1);

    const hit = await body((await dispatch(post(ednsQuery()), { cache, env })).response);
    expect(globalThis.fetch).toHaveBeenCalledTimes(1); // served from cache
    expect(arcount(hit)).toBe(1);

    const again = await body((await dispatch(post(plainQuery()), { cache, env })).response);
    expect(arcount(again)).toBe(0);
  });

  it("sends no OPT with a local SERVFAIL", async () => {
    globalThis.fetch = vi.fn(async () => new Response("down", { status: 503 }));
    const buf = await body((await dispatch(post(plainQuery()), { env: { UPSTREAM_SERVERS: ONE } })).response);
    expect(buf[3] & 0x0f).toBe(2);
    expect(arcount(buf)).toBe(0);
  });
});

describe("stripOptRecord / hasOptRecord", () => {
  it("removes only the OPT record and fixes ARCOUNT", () => {
    const plain = buildDnsResponse("a.example.com", "1.2.3.4", 300);
    const stripped = stripOptRecord(withOpt(plain));
    expect(stripped).toEqual(plain);
  });

  it("leaves a message without an OPT untouched", () => {
    const plain = buildDnsResponse("a.example.com", "1.2.3.4", 300);
    expect(stripOptRecord(plain)).toBe(plain);
    expect(stripOptRecord(new Uint8Array(4))).toHaveLength(4);
  });

  it("tells EDNS queries from plain ones", () => {
    expect(hasOptRecord(ednsQuery())).toBe(true);
    expect(hasOptRecord(plainQuery())).toBe(false);
    expect(hasOptRecord(null)).toBe(false);
  });
});
