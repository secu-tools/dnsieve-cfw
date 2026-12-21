// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// Runs before every test file. Tests never reach the network: DoT servers
// (the built-in upstreams have one each) get a socket that fails at once,
// unless a test installs its own with setSocketConnect. Server health is
// reset so one file's failures do not steer another's lookups.

import { beforeEach } from "vitest";
import { setSocketConnect } from "../../src/dot.js";
import { UPSTREAM_HEALTH } from "../../src/upstream.js";
import { STALE_RECHECK_UNTIL } from "../../src/handler.js";

export function failingSocket() {
  throw new Error("no network in tests");
}

beforeEach(() => {
  setSocketConnect(failingSocket);
  UPSTREAM_HEALTH.clear();
  STALE_RECHECK_UNTIL.clear();
});
