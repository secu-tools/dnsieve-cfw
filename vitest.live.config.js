// SPDX-License-Identifier: MIT
// dnsieve-cfw - Vitest configuration for the live tests (test/live/)
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Live tests query real DNS upstreams over the internet, so they are kept out
// of `npm test` and run with `npm run test:live`.
//
// They run in Node rather than workerd. The local workerd runtime sends its
// outbound fetches over HTTP/1.1, which Quad9 refuses (HTTP 505), so no
// Quad9 answer would ever reach the code under test there. Node's fetch
// negotiates HTTP/2 and reaches every default upstream.
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    // DoT servers are reached through cloudflare:sockets, which Node lacks;
    // a node:tls version stands in for it.
    alias: { "cloudflare:sockets": fileURLToPath(new URL("./test/live/sockets-node.js", import.meta.url)) },
  },
  test: {
    include: ["test/live/**/*.live.test.js"],
    environment: "node",
    testTimeout: 30000,
    // One file at a time: the suites are small, and serial queries are
    // gentler on the public resolvers.
    fileParallelism: false,
  },
});
