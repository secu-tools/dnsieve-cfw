// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Runs before every test. Tests never reach the network: a test that
// asks an upstream sets globalThis.fetch to its own mock, and one that does not
// but still fetches fails. DoT servers (the built-in upstreams have one each)
// get a socket that fails at once, unless a test installs its own with
// setSocketConnect. A mock or server failure of one test does not carry over to
// the next.

import { afterEach, beforeEach } from "vitest";
import { setSocketConnect } from "../../src/dot.js";
import { UPSTREAM_HEALTH } from "../../src/upstream.js";
import { FAILED_LOOKUPS, REFRESH_PAUSED_UNTIL, STALE_RECHECK_UNTIL } from "../../src/handler.js";

export function failingSocket() {
  throw new Error("no network in tests");
}

let unexpected = [];

async function unexpectedFetch(request) {
  unexpected.push(new URL(request.url ?? request).origin);
  throw new Error("no network in tests");
}

globalThis.fetch = unexpectedFetch; // also what test files save as the original

// The worker handles a failed fetch, so the rejection alone would go unnoticed.
afterEach(() => {
  const origins = unexpected;
  unexpected = [];
  if (origins.length) throw new Error(`the test sent requests without a fetch mock: ${origins.join(", ")}`);
});

beforeEach(() => {
  globalThis.fetch = unexpectedFetch;
  setSocketConnect(failingSocket);
  UPSTREAM_HEALTH.clear();
  STALE_RECHECK_UNTIL.clear();
  REFRESH_PAUSED_UNTIL.clear();
  FAILED_LOOKUPS.clear();
});
