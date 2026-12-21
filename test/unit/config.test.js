// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/config.test.js
// Unit tests for configuration constants (src/config.js)

import { describe, it, expect } from "vitest";
import {
  GENERAL_PROFILE_ID,
  UPSTREAM_TIMEOUT_MS,
  MIN_CACHE_TTL_FLOOR,
  WORKER_CACHE_TTL_SECONDS,
  WORKER_BLOCKED_CACHE_TTL_SECONDS,
  MIN_NEGATIVE_TTL,
  CLIENT_BLOCKED_CACHE_TTL_SECONDS,
  UPSTREAM_SERVERS,
  MAX_DNS_MESSAGE_SIZE,
  PRIVACY_ECS_MODE,
  PRIVACY_ECS_SUBNET,
  PRIVACY_COOKIES_MODE,
  PRIVACY_NSID_MODE,
  PRIVACY_NSID_VALUE,
  BLOCKING_MODE,
  CACHE_RENEW_PERCENT,
  getConfig,
} from "../../src/config.js";

// Every DoH server of the built-in upstreams: a group's servers, or a single
// entry's address (DoH unless it says otherwise).
const DEFAULT_DOH = UPSTREAM_SERVERS
  .flatMap(u => u.servers || [{ address: u.address, protocol: u.protocol || "doh" }])
  .filter(s => s.protocol === "doh");

describe("Configuration constants", () => {
  it("GENERAL_PROFILE_ID is a 6-hex-char string", () => {
    expect(GENERAL_PROFILE_ID).toMatch(/^[0-9a-f]{6}$/);
  });

  it("UPSTREAM_TIMEOUT_MS defaults to 2000", () => {
    expect(UPSTREAM_TIMEOUT_MS).toBe(2000);
  });

  it("MIN_WAIT_MS is no longer a setting", () => {
    expect("MIN_WAIT_MS" in getConfig({ MIN_WAIT_MS: "200" })).toBe(false);
  });

  it("MIN_CACHE_TTL_FLOOR is at least 1", () => {
    expect(MIN_CACHE_TTL_FLOOR).toBeGreaterThanOrEqual(1);
  });

  it("has the documented TTL defaults", () => {
    expect(MIN_CACHE_TTL_FLOOR).toBe(600);
    expect(MIN_NEGATIVE_TTL).toBe(600);
    expect(WORKER_CACHE_TTL_SECONDS).toBe(1800);
    expect(WORKER_BLOCKED_CACHE_TTL_SECONDS).toBe(86400);
    expect(CLIENT_BLOCKED_CACHE_TTL_SECONDS).toBe(86400);
  });

  it("blocked cache lifetime is longer than the normal floor", () => {
    expect(WORKER_BLOCKED_CACHE_TTL_SECONDS).toBeGreaterThan(WORKER_CACHE_TTL_SECONDS);
  });

  it("getConfig reads MIN_NEGATIVE_TTL and drops CLIENT_CACHE_TTL_SECONDS", () => {
    const cfg = getConfig({ MIN_NEGATIVE_TTL: "42", CLIENT_CACHE_TTL_SECONDS: "1800" });
    expect(cfg.MIN_NEGATIVE_TTL).toBe(42);
    expect("CLIENT_CACHE_TTL_SECONDS" in cfg).toBe(false);
    expect(getConfig({}).MIN_NEGATIVE_TTL).toBe(600);
    expect(getConfig({ MIN_NEGATIVE_TTL: "" }).MIN_NEGATIVE_TTL).toBe(600);
  });

  it("UPSTREAM_SERVERS is a non-empty array", () => {
    expect(Array.isArray(UPSTREAM_SERVERS)).toBe(true);
    expect(UPSTREAM_SERVERS.length).toBeGreaterThan(0);
  });

  it("getConfig reports the upstream count", () => {
    const cfg = getConfig({});
    expect(cfg.UPSTREAM_COUNT).toBe(cfg.UPSTREAMS.length);
    expect(cfg.UPSTREAM_COUNT).toBe(2);
  });

  it("every built-in DoH server is a valid HTTPS URL", () => {
    for (const { address } of DEFAULT_DOH) {
      expect(new URL(address.replace("{PROFILE_ID}", "aabbcc")).protocol).toBe("https:");
    }
  });

  it("MAX_DNS_MESSAGE_SIZE is 65535", () => {
    expect(MAX_DNS_MESSAGE_SIZE).toBe(65535);
  });

  it("UPSTREAM_SERVERS strings contain valid HTTPS URLs (profile placeholder is optional)", () => {
    // {PROFILE_ID} is an optional placeholder supported by buildUpstreamUrl().
    // Default upstream entries do not use it; profile-based resolvers (e.g. NextDNS)
    // can add it. We only assert that every URL is a valid HTTPS string.
    for (const { address } of DEFAULT_DOH) expect(address).toMatch(/^https:\/\//i);
  });

  it("TTLs conform to reasonable real-world bounds", () => {
    // Arbitrary sanity checks for bounds
    expect(WORKER_CACHE_TTL_SECONDS).toBeLessThanOrEqual(86400 * 30); 
    expect(CLIENT_BLOCKED_CACHE_TTL_SECONDS).toBeLessThanOrEqual(86400 * 30);
  });
});

// ---------------------------------------------------------------------------
// Privacy mode constants
// ---------------------------------------------------------------------------

describe("Privacy mode constants", () => {
  it("PRIVACY_ECS_MODE defaults to 'strip'", () => {
    expect(PRIVACY_ECS_MODE).toBe("strip");
  });

  it("PRIVACY_ECS_SUBNET defaults to empty string", () => {
    expect(PRIVACY_ECS_SUBNET).toBe("");
  });

  it("PRIVACY_COOKIES_MODE defaults to 'reoriginate'", () => {
    expect(PRIVACY_COOKIES_MODE).toBe("reoriginate");
  });

  it("PRIVACY_NSID_MODE defaults to 'strip'", () => {
    expect(PRIVACY_NSID_MODE).toBe("strip");
  });

  it("PRIVACY_NSID_VALUE defaults to empty string", () => {
    expect(PRIVACY_NSID_VALUE).toBe("");
  });
});

// ---------------------------------------------------------------------------
// getConfig - privacy bindings
// ---------------------------------------------------------------------------

describe("getConfig - privacy env bindings", () => {
  it("uses module defaults when no env bindings are provided", () => {
    const cfg = getConfig({});
    expect(cfg.PRIVACY_ECS_MODE).toBe("strip");
    expect(cfg.PRIVACY_ECS_SUBNET).toBe("");
    expect(cfg.PRIVACY_COOKIES_MODE).toBe("reoriginate");
    expect(cfg.PRIVACY_NSID_MODE).toBe("strip");
    expect(cfg.PRIVACY_NSID_VALUE).toBe("");
  });

  it("respects PRIVACY_ECS_MODE override from env", () => {
    const cfg = getConfig({ PRIVACY_ECS_MODE: "forward" });
    expect(cfg.PRIVACY_ECS_MODE).toBe("forward");
  });

  it("respects PRIVACY_ECS_SUBNET override from env", () => {
    const cfg = getConfig({ PRIVACY_ECS_SUBNET: "198.51.100.0/24" });
    expect(cfg.PRIVACY_ECS_SUBNET).toBe("198.51.100.0/24");
  });

  it("respects PRIVACY_COOKIES_MODE override from env", () => {
    const cfg = getConfig({ PRIVACY_COOKIES_MODE: "reoriginate" });
    expect(cfg.PRIVACY_COOKIES_MODE).toBe("reoriginate");
  });

  it("respects PRIVACY_NSID_MODE override from env", () => {
    const cfg = getConfig({ PRIVACY_NSID_MODE: "substitute" });
    expect(cfg.PRIVACY_NSID_MODE).toBe("substitute");
  });

  it("respects PRIVACY_NSID_VALUE override from env", () => {
    const cfg = getConfig({ PRIVACY_NSID_VALUE: "dnsieve-cfw-01" });
    expect(cfg.PRIVACY_NSID_VALUE).toBe("dnsieve-cfw-01");
  });

  it("all five privacy fields are present in the returned config object", () => {
    const cfg = getConfig({});
    expect(Object.prototype.hasOwnProperty.call(cfg, "PRIVACY_ECS_MODE")).toBe(true);
    expect(Object.prototype.hasOwnProperty.call(cfg, "PRIVACY_ECS_SUBNET")).toBe(true);
    expect(Object.prototype.hasOwnProperty.call(cfg, "PRIVACY_COOKIES_MODE")).toBe(true);
    expect(Object.prototype.hasOwnProperty.call(cfg, "PRIVACY_NSID_MODE")).toBe(true);
    expect(Object.prototype.hasOwnProperty.call(cfg, "PRIVACY_NSID_VALUE")).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Blocking mode constants
// ---------------------------------------------------------------------------

describe("Blocking mode constants", () => {
  it("BLOCKING_MODE defaults to 'null'", () => {
    expect(BLOCKING_MODE).toBe("null");
  });
});

// ---------------------------------------------------------------------------
// getConfig - blocking env bindings
// ---------------------------------------------------------------------------

describe("getConfig - blocking env bindings", () => {
  it("uses module defaults for blocking when no env bindings", () => {
    const cfg = getConfig({});
    expect(cfg.BLOCKING_MODE).toBe("null");
  });

  it("respects BLOCKING_MODE override from env", () => {
    const cfg = getConfig({ BLOCKING_MODE: "nxdomain" });
    expect(cfg.BLOCKING_MODE).toBe("nxdomain");
  });

  it("BLOCKING_MODE field is present in config", () => {
    const cfg = getConfig({});
    expect(Object.prototype.hasOwnProperty.call(cfg, "BLOCKING_MODE")).toBe(true);
  });

  it("BLOCKING_EDE_TEXT defaults to 'Blocked ({source})' and BLOCKING_EDE_CODE to 0", () => {
    const cfg = getConfig({});
    expect(cfg.BLOCKING_EDE_TEXT).toBe("Blocked ({source})");
    expect(cfg.BLOCKING_EDE_CODE).toBe(0);
  });

  it("DNSSEC_PREFERENCE is not a config field (behaviour is hardcoded)", () => {
    const cfg = getConfig({});
    expect(Object.prototype.hasOwnProperty.call(cfg, "DNSSEC_PREFERENCE")).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// CACHE_RENEW_PERCENT constant
// ---------------------------------------------------------------------------

describe("CACHE_RENEW_PERCENT constant", () => {
  it("default is 10", () => {
    expect(CACHE_RENEW_PERCENT).toBe(10);
  });

  it("is a number between 0 and 99 (inclusive)", () => {
    expect(CACHE_RENEW_PERCENT).toBeGreaterThanOrEqual(0);
    expect(CACHE_RENEW_PERCENT).toBeLessThanOrEqual(99);
  });
});

// ---------------------------------------------------------------------------
// getConfig - CACHE_RENEW_PERCENT env binding
// ---------------------------------------------------------------------------

describe("getConfig - CACHE_RENEW_PERCENT env binding", () => {
  it("defaults to CACHE_RENEW_PERCENT when not set", () => {
    const cfg = getConfig({});
    expect(cfg.CACHE_RENEW_PERCENT).toBe(CACHE_RENEW_PERCENT);
  });

  it("respects CACHE_RENEW_PERCENT override from env", () => {
    const cfg = getConfig({ CACHE_RENEW_PERCENT: "25" });
    expect(cfg.CACHE_RENEW_PERCENT).toBe(25);
  });

  it("accepts 0 to disable background refresh", () => {
    const cfg = getConfig({ CACHE_RENEW_PERCENT: "0" });
    expect(cfg.CACHE_RENEW_PERCENT).toBe(0);
  });

  it("CACHE_RENEW_PERCENT field is present in config object", () => {
    const cfg = getConfig({});
    expect(Object.prototype.hasOwnProperty.call(cfg, "CACHE_RENEW_PERCENT")).toBe(true);
  });

  it("stores as a number even when env binding is a string", () => {
    const cfg = getConfig({ CACHE_RENEW_PERCENT: "15" });
    expect(typeof cfg.CACHE_RENEW_PERCENT).toBe("number");
    expect(cfg.CACHE_RENEW_PERCENT).toBe(15);
  });
});
