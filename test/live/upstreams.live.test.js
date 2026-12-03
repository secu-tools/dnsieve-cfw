// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/live/upstreams.live.test.js
// Runs the worker's own upstream code (queryUpstream: query building, EDNS
// privacy processing, upstream padding, reply filtering and block-signal
// inspection) against the real default upstreams. The mocked suites check
// the logic; this checks it against what the upstreams actually send today.
//
// Run with: npm run test:live

import { describe, it, expect } from "vitest";
import { queryUpstream } from "../../src/upstream.js";
import { getConfig, UPSTREAM_SERVERS } from "../../src/config.js";
import { buildDnsQueryWithDo, bytesToBase64url } from "../../src/dns.js";
import { SAFE_DOMAINS, UPSTREAM_TEST_DOMAINS } from "./domains.js";

// The three ways a client reaches the upstreams: wire POST, wire GET and a
// JSON client (sent upstream as wire, then converted).
const MODES = ["wire POST", "wire GET", "JSON"];

function ask(cfg, index, name, mode) {
  const upstream = cfg.UPSTREAM_SERVERS[index];
  if (mode === "JSON") {
    const url = new URL(`https://worker.test/dns-query?name=${name}&type=A`);
    return queryUpstream(index, upstream, "GET", url, null, true, cfg);
  }
  const query = buildDnsQueryWithDo(name, 1, 0, false);
  if (mode === "wire GET") {
    const url = new URL(`https://worker.test/dns-query?dns=${bytesToBase64url(query)}`);
    return queryUpstream(index, upstream, "GET", url, null, false, cfg, query);
  }
  return queryUpstream(index, upstream, "POST", new URL("https://worker.test/dns-query"), query, false, cfg);
}

it("every default upstream has a test domain it blocks", () => {
  for (const { address: url } of UPSTREAM_SERVERS) {
    expect(UPSTREAM_TEST_DOMAINS[url], `add a test domain for ${url} to test/live/domains.js`).toBeTruthy();
  }
});

// Upstream padding (RFC 7830) is on by default; both settings must reach
// every upstream and give the same verdicts.
for (const padding of ["true", "false"]) {
  describe(`PRIVACY_UPSTREAM_PADDING=${padding}`, () => {
    const cfg = getConfig({ PRIVACY_UPSTREAM_PADDING: padding, UPSTREAM_TIMEOUT_MS: "10000" });

    cfg.UPSTREAM_SERVERS.forEach((url, index) => {
      const host = new URL(url).host;
      const blocked = UPSTREAM_TEST_DOMAINS[url];

      for (const mode of MODES) {
        it(`${host}, ${mode}: ${blocked} is detected as blocked`, async () => {
          const r = await ask(cfg, index, blocked, mode);
          expect(r.ok, "the upstream gave a usable answer").toBe(true);
          expect(r.blocked, `block signal: ${r.signal || "none"}`).toBe(true);
        });

        for (const name of SAFE_DOMAINS) {
          it(`${host}, ${mode}: ${name} is not blocked`, async () => {
            const r = await ask(cfg, index, name, mode);
            expect(r.ok, "the upstream gave a usable answer").toBe(true);
            expect(r.blocked, `block signal: ${r.signal || "none"}`).toBe(false);
          });
        }
      }
    });
  });
}
