// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/live/upstreams.live.test.js
// Runs the worker's own upstream code (queryServer and askUpstream: query
// building, EDNS privacy processing, upstream padding, reply filtering and
// block-signal inspection) against the real default upstreams, over each of
// their servers. The defaults are DoH only, so Quad9 is also asked as a group
// with its DoT server added, as the commented-out example in wrangler.toml
// sets it up. The mocked suites check the logic; this checks it against what
// the upstreams actually send today.
//
// These run in Node, so the DoT servers are reached through node:tls (see
// sockets-node.js), as a deployed Worker reaches them through
// cloudflare:sockets.
//
// Run with: npm run test:live

import { describe, it, expect } from "vitest";
import { queryServer, askUpstream } from "../../src/upstream.js";
import { getConfig, UPSTREAM_SERVERS } from "../../src/config.js";
import { buildDnsQueryWithDo, bytesToBase64url } from "../../src/dns.js";
import { SAFE_DOMAINS, UPSTREAM_TEST_DOMAINS } from "./domains.js";

// The default upstreams, with Quad9 made a group of its DoH and DoT servers
// so DoT is checked too.
const WITH_DOT = UPSTREAM_SERVERS.map(u => u.name !== "Quad9" ? u : {
  name: u.name, strategy: "fastest", block_signals: u.block_signals,
  servers: [{ address: u.address, protocol: "doh" }, { address: "dns.quad9.net:853", protocol: "dot" }],
});

// The three ways a client reaches the upstreams: wire POST, wire GET and a
// JSON client (sent upstream as wire, then converted).
const MODES = ["wire POST", "wire GET", "JSON"];

function request(name, mode) {
  const base = { wireGetBytes: null, bodyBytes: null, clientWantsJson: false, profileId: "000000" };
  if (mode === "JSON") {
    return { ...base, method: "GET", url: new URL(`https://worker.test/dns-query?name=${name}&type=A`), clientWantsJson: true };
  }
  const query = buildDnsQueryWithDo(name, 1, 0, false);
  if (mode === "wire GET") {
    return { ...base, method: "GET", url: new URL(`https://worker.test/dns-query?dns=${bytesToBase64url(query)}`), wireGetBytes: query };
  }
  return { ...base, method: "POST", url: new URL("https://worker.test/dns-query"), bodyBytes: query };
}

it("every default upstream has a test domain it blocks", () => {
  for (const { name } of UPSTREAM_SERVERS) {
    expect(UPSTREAM_TEST_DOMAINS[name], `add a test domain for ${name} to test/live/domains.js`).toBeTruthy();
  }
});

// Upstream padding (RFC 7830) is on by default; both settings must reach
// every server and give the same verdicts.
for (const padding of ["true", "false"]) {
  describe(`PRIVACY_UPSTREAM_PADDING=${padding}`, () => {
    const cfg = getConfig({ PRIVACY_UPSTREAM_PADDING: padding, UPSTREAM_TIMEOUT_MS: "10000", UPSTREAM_SERVERS: JSON.stringify(WITH_DOT) });

    cfg.UPSTREAMS.forEach((upstream, index) => {
      const blocked = UPSTREAM_TEST_DOMAINS[upstream.name];

      for (const server of upstream.servers) {
        const label = `${upstream.name} ${server.protocol} ${server.address}`;
        for (const mode of MODES) {
          it(`${label}, ${mode}: ${blocked} is detected as blocked`, async () => {
            const r = await queryServer(index, upstream, server, request(blocked, mode), cfg);
            expect(r.ok, "the server gave a usable answer").toBe(true);
            expect(r.blocked, `block signal: ${r.signal || "none"}`).toBe(true);
          });

          for (const name of SAFE_DOMAINS) {
            it(`${label}, ${mode}: ${name} is not blocked`, async () => {
              const r = await queryServer(index, upstream, server, request(name, mode), cfg);
              expect(r.ok, "the server gave a usable answer").toBe(true);
              expect(r.blocked, `block signal: ${r.signal || "none"}`).toBe(false);
            });
          }
        }
      }

      it(`${upstream.name} as a group (${upstream.strategy}): ${blocked} is blocked, ${SAFE_DOMAINS[0]} is not`, async () => {
        const stragglers = [];
        const b = await askUpstream(index, upstream, request(blocked, "wire POST"), cfg, stragglers);
        const s = await askUpstream(index, upstream, request(SAFE_DOMAINS[0], "wire POST"), cfg, stragglers);
        await Promise.allSettled(stragglers);
        expect(b.ok && b.blocked, `block signal: ${b.signal || "none"}`).toBe(true);
        expect(s.ok && !s.blocked).toBe(true);
      });
    });
  });
}
