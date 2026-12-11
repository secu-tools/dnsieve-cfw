// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/config_validation.test.js
// Tests for configuration validation edge cases: NaN values, invalid types,
// extreme ranges, and malformed environment bindings.

import { describe, it, expect } from "vitest";
import { getConfig, GENERAL_PROFILE_ID, UPSTREAM_SERVERS } from "../../src/config.js";

describe("getConfig - invalid environment bindings", () => {
  // A NaN timeout aborts every fetch on the first tick, turning one typo in a
  // dashboard variable into SERVFAIL for every query.
  it("NaN UPSTREAM_TIMEOUT_MS falls back to the default", () => {
    const cfg = getConfig({ UPSTREAM_TIMEOUT_MS: "not-a-number" });
    expect(cfg.UPSTREAM_TIMEOUT_MS).toBe(1500);
  });

  it("NaN MIN_WAIT_MS falls back to the default", () => {
    const cfg = getConfig({ MIN_WAIT_MS: "abc" });
    expect(cfg.MIN_WAIT_MS).toBe(200);
  });

  it("NaN MIN_CACHE_TTL_FLOOR falls back to the default", () => {
    const cfg = getConfig({ MIN_CACHE_TTL_FLOOR: "xyz" });
    expect(cfg.MIN_CACHE_TTL_FLOOR).toBe(600);
  });

  // `x > NaN` is always false, so a NaN here disables both size gates.
  it("NaN MAX_DNS_MESSAGE_SIZE falls back to the default", () => {
    const cfg = getConfig({ MAX_DNS_MESSAGE_SIZE: "large" });
    expect(cfg.MAX_DNS_MESSAGE_SIZE).toBe(65535);
  });

  it("no numeric config value is ever NaN", () => {
    const cfg = getConfig({
      MIN_WAIT_MS: "a", UPSTREAM_TIMEOUT_MS: "b", MIN_CACHE_TTL_FLOOR: "c",
      WORKER_CACHE_TTL_SECONDS: "d", WORKER_BLOCKED_CACHE_TTL_SECONDS: "e",
      MIN_NEGATIVE_TTL: "f", CLIENT_BLOCKED_CACHE_TTL_SECONDS: "g",
      MAX_DNS_MESSAGE_SIZE: "h", CACHE_RENEW_PERCENT: "i",
    });
    for (const [k, v] of Object.entries(cfg)) {
      if (typeof v === "number") expect(Number.isFinite(v), `${k} is not finite`).toBe(true);
    }
  });

  it("negative timeout value is accepted as-is", () => {
    const cfg = getConfig({ UPSTREAM_TIMEOUT_MS: "-500" });
    expect(cfg.UPSTREAM_TIMEOUT_MS).toBe(-500);
  });

  it("zero timeout is accepted", () => {
    const cfg = getConfig({ UPSTREAM_TIMEOUT_MS: "0" });
    expect(cfg.UPSTREAM_TIMEOUT_MS).toBe(0);
  });

  it("extremely large numeric values are accepted", () => {
    const cfg = getConfig({ WORKER_CACHE_TTL_SECONDS: "999999999" });
    expect(cfg.WORKER_CACHE_TTL_SECONDS).toBe(999999999);
  });

  it("empty or blank numeric field falls back to the default", () => {
    // Number("") is 0: a cleared dashboard field would otherwise become a 0 ms
    // upstream timeout and turn every query into SERVFAIL.
    expect(getConfig({ UPSTREAM_TIMEOUT_MS: "" }).UPSTREAM_TIMEOUT_MS).toBe(1500);
    expect(getConfig({ MAX_DNS_MESSAGE_SIZE: "  " }).MAX_DNS_MESSAGE_SIZE).toBe(65535);
  });

  it("float string is accepted as float", () => {
    const cfg = getConfig({ MIN_CACHE_TTL_FLOOR: "30.5" });
    expect(cfg.MIN_CACHE_TTL_FLOOR).toBe(30.5);
  });
});

describe("getConfig - UPSTREAM_SERVERS parsing", () => {
  // A value that is set but unusable is a config error (HTTP 500), never a
  // silent switch to the built-in resolvers.
  const rejected = (value, pattern) => {
    const cfg = getConfig({ UPSTREAM_SERVERS: value });
    expect(cfg.UPSTREAM_SERVERS).toEqual([]);
    expect(cfg.UPSTREAM_COUNT).toBe(0);
    expect(cfg.CONFIG_ERRORS).toHaveLength(1);
    expect(cfg.CONFIG_ERRORS[0]).toMatch(pattern);
  };

  it("invalid JSON is a config error", () => {
    rejected("not json", /^UPSTREAM_SERVERS is not valid JSON/);
  });

  it("a trailing comma is a config error", () => {
    rejected('["https://dns.example.com/dns-query",]', /^UPSTREAM_SERVERS is not valid JSON/);
  });

  it("an empty JSON array is a config error", () => {
    rejected("[]", /^no upstream servers configured/);
  });

  it("a JSON object (not array) is a config error", () => {
    rejected('{"a":"b"}', /must be a JSON array/);
  });

  it("JSON null is a config error", () => {
    expect(() => getConfig({ UPSTREAM_SERVERS: "null" })).not.toThrow();
    rejected("null", /must be a JSON array/);
  });

  it("an unset or blank binding uses the built-in list", () => {
    for (const value of [undefined, null, "", "   "]) {
      const cfg = getConfig({ UPSTREAM_SERVERS: value });
      expect(cfg.UPSTREAM_SERVERS).toEqual(UPSTREAM_SERVERS.map(u => u.address));
      expect(cfg.CONFIG_ERRORS).toEqual([]);
    }
  });

  it("single-element array", () => {
    const cfg = getConfig({ UPSTREAM_SERVERS: '["https://dns.example.com/dns-query"]' });
    expect(cfg.UPSTREAM_SERVERS).toEqual(["https://dns.example.com/dns-query"]);
    expect(cfg.UPSTREAM_COUNT).toBe(1);
    expect(cfg.CONFIG_ERRORS).toEqual([]);
  });

  // RFC 8484 Section 5: DoH must use the https scheme. A plain http upstream
  // would carry every query from Cloudflare to the resolver unencrypted.
  it.each([
    ["plain http", "http://dns.example.com/dns-query"],
    ["plain http, upper case", "HTTP://dns.example.com/dns-query"],
    ["another scheme", "ftp://dns.example.com/dns-query"],
    ["no scheme", "dns.example.com/dns-query"],
    ["no host", "https://"],
    ["not a URL", "not a url"],
  ])("rejects an upstream that is not an https URL: %s", (_, address) => {
    for (const entry of [address, { address }]) {
      const cfg = getConfig({ UPSTREAM_SERVERS: JSON.stringify([entry]) });
      expect(cfg.CONFIG_ERRORS).toEqual([`upstream[0] ${address}: must be an https URL`]);
      expect(cfg.UPSTREAM_SERVERS).toEqual([]);
    }
  });

  it("names the upstream in the https error", () => {
    const cfg = getConfig({ UPSTREAM_SERVERS: '["https://a.example/dns-query", "http://b.example/dns-query"]' });
    expect(cfg.CONFIG_ERRORS).toEqual(["upstream[1] http://b.example/dns-query: must be an https URL"]);
  });

  it.each([
    "HTTPS://dns.example.com/dns-query",
    "https://dns.example.com:8443/dns-query",
    "https://dns.nextdns.io/{PROFILE_ID}",
    "https://{PROFILE_ID}.dns.example/dns-query",
    "https://[2001:db8::1]/dns-query",
  ])("accepts the https URL %s", (address) => {
    const cfg = getConfig({ UPSTREAM_SERVERS: JSON.stringify([address]) });
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    expect(cfg.UPSTREAM_SERVERS).toEqual([address]);
  });

  it("accepts a binding that is already an array (a TOML array in [vars])", () => {
    const cfg = getConfig({ UPSTREAM_SERVERS: ["https://dns.example.com/dns-query"] });
    expect(cfg.UPSTREAM_SERVERS).toEqual(["https://dns.example.com/dns-query"]);
    expect(cfg.CONFIG_ERRORS).toEqual([]);
  });
});

describe("getConfig - boolean and string bindings", () => {
  it('DEBUG is true only when env.DEBUG === "true"', () => {
    expect(getConfig({ DEBUG: "true" }).DEBUG).toBe(true);
    expect(getConfig({ DEBUG: "false" }).DEBUG).toBe(false);
    expect(getConfig({ DEBUG: "1" }).DEBUG).toBe(false);
    expect(getConfig({ DEBUG: "yes" }).DEBUG).toBe(false);
    expect(getConfig({}).DEBUG).toBe(false);
  });

  it("PRIVACY_ECS_MODE defaults to strip", () => {
    expect(getConfig({}).PRIVACY_ECS_MODE).toBe("strip");
  });

  it("PRIVACY_COOKIES_MODE defaults to reoriginate", () => {
    expect(getConfig({}).PRIVACY_COOKIES_MODE).toBe("reoriginate");
  });

  it("PRIVACY_NSID_MODE defaults to strip", () => {
    expect(getConfig({}).PRIVACY_NSID_MODE).toBe("strip");
  });

  it("BLOCKING_MODE defaults to null", () => {
    expect(getConfig({}).BLOCKING_MODE).toBe("null");
  });

  it("overrides BLOCKING_MODE from env", () => {
    expect(getConfig({ BLOCKING_MODE: "nxdomain" }).BLOCKING_MODE).toBe("nxdomain");
  });

  it("overrides GENERAL_PROFILE_ID from env", () => {
    const cfg = getConfig({ GENERAL_PROFILE_ID: "ff00aa" });
    expect(cfg.GENERAL_PROFILE_ID).toBe("ff00aa");
  });
});

describe("getConfig - all fields have defaults when env is empty", () => {
  it("returns complete config with no env", () => {
    const cfg = getConfig();
    expect(cfg.GENERAL_PROFILE_ID).toBe(GENERAL_PROFILE_ID);
    expect(typeof cfg.MIN_WAIT_MS).toBe("number");
    expect(typeof cfg.UPSTREAM_TIMEOUT_MS).toBe("number");
    expect(typeof cfg.MIN_CACHE_TTL_FLOOR).toBe("number");
    expect(typeof cfg.WORKER_CACHE_TTL_SECONDS).toBe("number");
    expect(typeof cfg.WORKER_BLOCKED_CACHE_TTL_SECONDS).toBe("number");
    expect(typeof cfg.MIN_NEGATIVE_TTL).toBe("number");
    expect(typeof cfg.CLIENT_BLOCKED_CACHE_TTL_SECONDS).toBe("number");
    expect(Array.isArray(cfg.UPSTREAM_SERVERS)).toBe(true);
    expect(typeof cfg.UPSTREAM_COUNT).toBe("number");
    expect(typeof cfg.MAX_DNS_MESSAGE_SIZE).toBe("number");
    expect(typeof cfg.DEBUG).toBe("boolean");
    expect(typeof cfg.PRIVACY_ECS_MODE).toBe("string");
    expect(typeof cfg.PRIVACY_ECS_SUBNET).toBe("string");
    expect(typeof cfg.PRIVACY_COOKIES_MODE).toBe("string");
    expect(typeof cfg.PRIVACY_NSID_MODE).toBe("string");
    expect(typeof cfg.PRIVACY_NSID_VALUE).toBe("string");
    expect(typeof cfg.BLOCKING_MODE).toBe("string");
  });
});
