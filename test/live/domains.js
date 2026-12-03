// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/live/domains.js
// Domains the live tests query. Each default upstream is paired with a test
// name it blocks (its operator publishes it for checking the filter). If an
// upstream stops blocking its name, the live tests fail and the name needs
// replacing; if UPSTREAM_SERVERS gains an upstream, it needs an entry here.

export const UPSTREAM_TEST_DOMAINS = {
  // Quad9's block test name: NXDOMAIN with no SOA and EDE 17.
  "https://dns.quad9.net/dns-query": "isitblocked.org",
  // Cloudflare's malware test name: 0.0.0.0 / :: with EDE 16.
  "https://security.cloudflare-dns.com/dns-query": "malware.testcategory.com",
};

// Names no filtering upstream should block.
export const SAFE_DOMAINS = ["example.com", "wikipedia.org"];
