// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/live/worker.live.test.js
// End-to-end checks against a running worker: the fan-out, block consensus,
// edge cache and client reply, with the real upstreams behind it.
//
// Skipped unless LIVE_DOH_URL names the worker's DoH endpoint:
//   LIVE_DOH_URL=https://<your-worker>/dns-query npm run test:live
//   LIVE_DOH_URL=http://127.0.0.1:8787/dns-query npm run test:live   (wrangler dev)
//
// Against a deployed worker this is the check that every upstream is
// reachable from Cloudflare: a name only one upstream blocks gets through
// whenever that upstream fails.

import { describe, it, expect } from "vitest";
import { buildDnsQueryWithDo, bytesToBase64url, parseOpt, wireToJson } from "../../src/dns.js";
import { SAFE_DOMAINS, UPSTREAM_TEST_DOMAINS } from "./domains.js";

const BASE = process.env.LIVE_DOH_URL;
const LOCAL = !!BASE && ["localhost", "127.0.0.1", "[::1]"].includes(new URL(BASE).hostname);

// Each answer as the client sees it: A addresses and, for wire, EDE codes.
async function ask(name, mode) {
  if (mode === "JSON") {
    const url = new URL(BASE);
    url.searchParams.set("name", name);
    url.searchParams.set("type", "A");
    const res = await fetch(url, { headers: { accept: "application/dns-json" } });
    expect(res.status, `HTTP status for ${name}`).toBe(200);
    const json = await res.json();
    return { status: json.Status, ips: (json.Answer || []).filter((a) => a.type === 1).map((a) => a.data), ede: null };
  }
  // An EDNS query: EDE (and so the Blocked code) only comes back to one.
  const query = buildDnsQueryWithDo(name, 1, 0x4d2, false);
  const res = mode === "wire GET"
    ? await fetch(`${BASE}?dns=${bytesToBase64url(query)}`, { headers: { accept: "application/dns-message" } })
    : await fetch(BASE, {
      method: "POST",
      headers: { "content-type": "application/dns-message", accept: "application/dns-message" },
      body: query,
    });
  expect(res.status, `HTTP status for ${name}`).toBe(200);
  const buf = new Uint8Array(await res.arrayBuffer());
  expect((buf[0] << 8) | buf[1], "the reply carries the query's ID").toBe(0x4d2);
  const json = wireToJson(buf);
  const opt = parseOpt(buf);
  const ede = (opt ? opt.options : []).filter((o) => o.code === 15).map((o) => (o.data[0] << 8) | o.data[1]);
  return { status: json.Status, ips: (json.Answer || []).filter((a) => a.type === 1).map((a) => a.data), ede };
}

const MODES = ["wire POST", "wire GET", "JSON"];

describe.skipIf(!BASE)(`worker at ${BASE || "(set LIVE_DOH_URL)"}`, () => {
  for (const name of SAFE_DOMAINS) {
    for (const mode of MODES) {
      it(`${mode}: ${name} resolves to real addresses`, async () => {
        const r = await ask(name, mode);
        expect(r.status).toBe(0);
        expect(r.ips.length, "at least one A record").toBeGreaterThan(0);
        expect(r.ips).not.toContain("0.0.0.0");
      });
    }
  }

  for (const [upstream, name] of Object.entries(UPSTREAM_TEST_DOMAINS)) {
    // The local workerd runtime sends HTTP/1.1, which Quad9's DoH server
    // refuses, so a name only Quad9 blocks may get through `wrangler dev`.
    const skip = LOCAL && upstream === "Quad9";
    const title = skip
      ? `${name} (blocked only by ${upstream}) -- skipped on wrangler dev, whose HTTP/1.1 fetch Quad9 refuses`
      : `${name} (blocked only by ${upstream}) is blocked, fresh and from cache`;

    it.skipIf(skip)(title, async () => {
      for (const pass of ["first", "repeat"]) {
        for (const mode of MODES) {
          const r = await ask(name, mode);
          expect(r.ips, `${pass} ${mode}: answer for ${name}`).toEqual(["0.0.0.0"]);
          // No EDE with BLOCKING_EDE_CODE 0 (the default); otherwise the
          // configured blocking code.
          if (r.ede && r.ede.length) expect(r.ede.some((c) => [15, 16, 17].includes(c)), `${pass} ${mode}: EDE`).toBe(true);
        }
      }
    });
  }
});
