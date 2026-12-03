// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// RFC 2308: a negative answer (NXDOMAIN or NODATA) is cached for the lesser of
// the authority SOA's TTL and its MINIMUM field. MIN_NEGATIVE_TTL raises both:
// the TTL for every client, MINIMUM only for clients that did not ask for
// DNSSEC (MINIMUM is covered by the SOA's signature). The primitive is covered in
// test/unit/client_ttl.test.js.

import { describe, it, expect, vi, afterEach } from "vitest";
import { makeFakeCache, dispatch } from "../helpers/worker.js";
import { buildDnsQuery, buildDnsQueryWithDo, buildDnsResponse, skipName } from "../../src/dns.js";

const ONE = JSON.stringify(["https://u1.example.com/dns-query"]);

// MINIMUM and TTL of each SOA in the authority section.
function authoritySoas(buf) {
  const an = (buf[6] << 8) | buf[7];
  const ns = (buf[8] << 8) | buf[9];
  let off = skipName(buf, 12) + 4;
  const out = [];
  for (let r = 0; r < an + ns; r++) {
    off = skipName(buf, off);
    const type = (buf[off] << 8) | buf[off + 1];
    const ttl = ((buf[off + 4] << 24) | (buf[off + 5] << 16) | (buf[off + 6] << 8) | buf[off + 7]) >>> 0;
    const end = off + 10 + ((buf[off + 8] << 8) | buf[off + 9]);
    if (r >= an && type === 6) {
      out.push({ ttl, minimum: ((buf[end - 4] << 24) | (buf[end - 3] << 16) | (buf[end - 2] << 8) | buf[end - 1]) >>> 0 });
    }
    off = end;
  }
  return out;
}

// A reply whose authority SOA has the given TTL and MINIMUM (rcode 3 =
// NXDOMAIN, 0 = NODATA).
function negative(rcode, ttl, minimum, nscount = 1) {
  const buf = buildDnsResponse("missing.example.com", "", ttl, 3, nscount);
  buf[3] = (buf[3] & 0xf0) | rcode;
  if (rcode === 0) { buf[6] = 0; buf[7] = 0; }
  // The fixture's SOAs end the message; MINIMUM is each one's last 4 octets.
  const soaLen = (buf.length - (skipName(buf, 12) + 4)) / nscount;
  for (let i = 1; i <= nscount; i++) {
    const m = buf.length - (nscount - i) * soaLen - 4;
    buf[m] = (minimum >>> 24) & 0xff; buf[m + 1] = (minimum >>> 16) & 0xff;
    buf[m + 2] = (minimum >>> 8) & 0xff; buf[m + 3] = minimum & 0xff;
  }
  return buf;
}

describe("negative answers follow MIN_NEGATIVE_TTL", () => {
  let originalFetch = globalThis.fetch;
  afterEach(() => { globalThis.fetch = originalFetch; vi.restoreAllMocks(); });

  const post = (body) => new Request("https://w.example.com/dns-query", {
    method: "POST", headers: { "Content-Type": "application/dns-message" }, body,
  });
  const upstream = (reply) => vi.fn(async () => new Response(reply, {
    headers: { "Content-Type": "application/dns-message" },
  }));
  const send = async (query, env, cache) =>
    new Uint8Array(await (await dispatch(post(query), { cache, env: { UPSTREAM_SERVERS: ONE, ...env } })).response.arrayBuffer());

  it.each([[3, "NXDOMAIN"], [0, "NODATA"]])("raises a 60s SOA to the 600s default for rcode %i (%s)", async (rcode) => {
    globalThis.fetch = upstream(negative(rcode, 60, 60));
    const buf = await send(buildDnsQuery("missing.example.com", 1), {});
    expect(authoritySoas(buf)).toEqual([{ ttl: 600, minimum: 600 }]);
  });

  it("follows a configured MIN_NEGATIVE_TTL", async () => {
    globalThis.fetch = upstream(negative(3, 60, 60));
    const buf = await send(buildDnsQuery("missing.example.com", 1), { MIN_CACHE_TTL_FLOOR: "0", MIN_NEGATIVE_TTL: "120" });
    expect(authoritySoas(buf)).toEqual([{ ttl: 120, minimum: 120 }]);
  });

  it("is independent of MIN_CACHE_TTL_FLOOR", async () => {
    globalThis.fetch = upstream(negative(3, 60, 60));
    const buf = await send(buildDnsQuery("missing.example.com", 1), { MIN_CACHE_TTL_FLOOR: "0", MIN_NEGATIVE_TTL: "900" });
    expect(authoritySoas(buf)).toEqual([{ ttl: 900, minimum: 900 }]);
  });

  it("leaves the SOA as the domain owner set it with both settings at 0", async () => {
    globalThis.fetch = upstream(negative(3, 45, 30));
    const env = { MIN_CACHE_TTL_FLOOR: "0", MIN_NEGATIVE_TTL: "0" };
    const buf = await send(buildDnsQuery("missing.example.com", 1), env);
    expect(authoritySoas(buf)).toEqual([{ ttl: 45, minimum: 30 }]);
  });

  it("keeps an SOA longer than the minimum", async () => {
    globalThis.fetch = upstream(negative(3, 3600, 7200));
    const buf = await send(buildDnsQuery("missing.example.com", 1), {});
    expect(authoritySoas(buf)).toEqual([{ ttl: 3600, minimum: 7200 }]);
  });

  it("raises the TTL but not MINIMUM for a client that asked for DNSSEC", async () => {
    globalThis.fetch = upstream(negative(3, 60, 60));
    const buf = await send(buildDnsQueryWithDo("missing.example.com", 1, 0, true), {});
    expect(authoritySoas(buf)).toEqual([{ ttl: 600, minimum: 60 }]);
  });

  it("sets Cache-Control from the raised SOA TTL", async () => {
    globalThis.fetch = upstream(negative(3, 60, 60));
    const { response } = await dispatch(post(buildDnsQuery("missing.example.com", 1)), { env: { UPSTREAM_SERVERS: ONE, MIN_NEGATIVE_TTL: "700" } });
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=700");
  });

  it("keeps the cached copy as the upstream sent it", async () => {
    globalThis.fetch = upstream(negative(3, 60, 60));
    const cache = makeFakeCache();
    const plain = await send(buildDnsQuery("missing.example.com", 1), {}, cache);
    expect(authoritySoas(plain)[0].minimum).toBe(600);
    const stored = new Uint8Array(await cache.store.values().next().value.clone().arrayBuffer());
    expect(authoritySoas(stored)).toEqual([{ ttl: 60, minimum: 60 }]);

    // A DNSSEC client served from the same entry sees the original MINIMUM.
    const signed = await send(buildDnsQueryWithDo("missing.example.com", 1, 0, true), {}, cache);
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect(authoritySoas(signed)[0].minimum).toBe(60);
  });
});
