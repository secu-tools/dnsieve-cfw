// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/upstream_groups_config.test.js
// UPSTREAM_SERVERS with upstream groups: several DoH and DoT servers of one
// provider, a strategy, a name; DoT address parsing; validation errors and
// warnings; the built-in default.

import { describe, it, expect, vi, afterEach } from "vitest";
import { env } from "cloudflare:workers";
import {
  getConfig,
  parseDotAddress,
  UPSTREAM_SERVERS,
  STRATEGIES,
  DEFAULT_STRATEGY,
  MAX_UPSTREAM_SERVERS,
  DOT_DEFAULT_PORT,
} from "../../src/config.js";
import { signalNames } from "../../src/signals.js";

afterEach(() => { vi.restoreAllMocks(); });

const config = (list) => getConfig({ UPSTREAM_SERVERS: JSON.stringify(list) });

// Warnings are logged once per distinct value (the compiled list is memoized
// per isolate), so each test gives a value of its own.
function warningsFor(list) {
  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  const cfg = config(list);
  return { cfg, warnings: warn.mock.calls.map(c => String(c[0])) };
}

describe("parseDotAddress", () => {
  it.each([
    ["dns.quad9.net", "dns.quad9.net", 853],
    ["dns.quad9.net:853", "dns.quad9.net", 853],
    ["dns.quad9.net:8853", "dns.quad9.net", 8853],
    ["DNS.Example.COM.", "DNS.Example.COM.", 853],
    ["9.9.9.9", "9.9.9.9", 853],
    ["9.9.9.9:853", "9.9.9.9", 853],
    ["[2620:fe::fe]", "2620:fe::fe", 853],
    ["[2620:fe::fe]:8853", "2620:fe::fe", 8853],
    ["{PROFILE_ID}.dns.nextdns.io", "{PROFILE_ID}.dns.nextdns.io", 853],
    ["dot.example:1", "dot.example", 1],
    ["dot.example:65535", "dot.example", 65535],
  ])("accepts %s", (address, host, port) => {
    expect(parseDotAddress(address)).toEqual({ host, port });
  });

  it.each([
    ["an empty string", ""],
    ["surrounding space", " dns.quad9.net"],
    ["an IPv6 address without brackets", "2620:fe::fe"],
    ["an IPv4 address in brackets", "[9.9.9.9]:853"],
    ["port 0", "dns.quad9.net:0"],
    ["a port above 65535", "dns.quad9.net:65536"],
    ["a port that is not a number", "dns.quad9.net:dot"],
    ["an empty port", "dns.quad9.net:"],
    ["a URL", "https://dns.quad9.net/dns-query"],
    ["a label starting with a hyphen", "-bad.example"],
    ["an empty label", "a..example"],
    ["a path", "dns.quad9.net/dns-query"],
    ["not a string", 853],
  ])("rejects %s", (_, address) => {
    expect(parseDotAddress(address)).toBeNull();
  });

  it("defaults the port to 853 (RFC 7858 Section 3.1)", () => {
    expect(DOT_DEFAULT_PORT).toBe(853);
  });
});

describe("upstream groups", () => {
  it("compiles a group mixing DoH and DoT servers", () => {
    const cfg = config([{
      name: "Example", strategy: "failover", block_signals: ["ede:15"],
      servers: [
        { address: "https://DNS.Example/Dns-Query", protocol: "doh" },
        { address: "dns.example:853", protocol: "dot" },
        { address: "[2001:db8::53]", protocol: "dot" },
        "https://backup.example/dns-query",
      ],
    }]);
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    expect(cfg.UPSTREAM_COUNT).toBe(1);
    const up = cfg.UPSTREAMS[0];
    expect(up.name).toBe("Example");
    expect(up.strategy).toBe("failover");
    expect(signalNames(up.signals)).toEqual(["ede:15"]);
    expect(up.servers).toEqual([
      // The scheme and host fold case; the path may hold a case-sensitive ID.
      { protocol: "doh", address: "https://DNS.Example/Dns-Query", host: null, port: null, key: "doh https://dns.example/Dns-Query" },
      { protocol: "dot", address: "dns.example:853", host: "dns.example", port: 853, key: "dot dns.example:853" },
      { protocol: "dot", address: "[2001:db8::53]", host: "2001:db8::53", port: 853, key: "dot [2001:db8::53]" },
      { protocol: "doh", address: "https://backup.example/dns-query", host: null, port: null, key: "doh https://backup.example/dns-query" },
    ]);
  });

  it(`defaults the strategy to ${DEFAULT_STRATEGY}`, () => {
    expect(DEFAULT_STRATEGY).toBe("fastest");
    const cfg = config([{ servers: ["https://a.example/dns-query", "https://b.example/dns-query"] }]);
    expect(cfg.UPSTREAMS[0].strategy).toBe("fastest");
  });

  it.each(STRATEGIES)("accepts the strategy %s", (strategy) => {
    const cfg = config([{ strategy, servers: ["https://a.example/dns-query", "https://b.example/dns-query"] }]);
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    expect(cfg.UPSTREAMS[0].strategy).toBe(strategy);
  });

  it("lists the five strategies dnsieve has", () => {
    expect([...STRATEGIES]).toEqual(["fastest", "adaptive", "failover", "round_robin", "random"]);
  });

  it("accepts a single DoT server without a group", () => {
    const cfg = config([{ address: "dot.example", protocol: "dot", name: "Solo" }]);
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    expect(cfg.UPSTREAMS[0].servers).toEqual([{ protocol: "dot", address: "dot.example", host: "dot.example", port: 853, key: "dot dot.example" }]);
    expect(cfg.UPSTREAMS[0].name).toBe("Solo");
  });

  it("mixes URL strings, single servers and groups in one list", () => {
    const cfg = config([
      "https://a.example/dns-query",
      { address: "https://b.example/dns-query", block_signals: ["refused"] },
      { name: "C", servers: [{ address: "c.example", protocol: "dot" }] },
    ]);
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    expect(cfg.UPSTREAMS.map(u => [u.name, u.servers.length])).toEqual([["", 1], ["", 1], ["C", 1]]);
  });

  it("trims the name", () => {
    expect(config([{ name: "  Padded  ", address: "https://a.example/dns-query" }]).UPSTREAMS[0].name).toBe("Padded");
  });

  it(`accepts ${MAX_UPSTREAM_SERVERS} servers and rejects more`, () => {
    const servers = (n) => Array.from({ length: n }, (_, i) => `https://s${i}.example/dns-query`);
    expect(config([{ servers: servers(MAX_UPSTREAM_SERVERS) }]).CONFIG_ERRORS).toEqual([]);
    expect(config([{ servers: servers(MAX_UPSTREAM_SERVERS + 1) }]).CONFIG_ERRORS)
      .toEqual([`upstream[0] https://s0.example/dns-query: ${MAX_UPSTREAM_SERVERS + 1} servers, at most ${MAX_UPSTREAM_SERVERS}`]);
  });
});

describe("upstream group errors", () => {
  // Every error is fatal (HTTP 500): the worker never runs with settings the
  // operator did not ask for.
  it.each([
    ["udp", [{ address: "9.9.9.9:53", protocol: "udp" }],
      'upstream[0] 9.9.9.9:53: protocol "udp" is not available in a Worker (use doh or dot)'],
    ["an unknown protocol", [{ address: "https://a.example/dns-query", protocol: "doq" }],
      'upstream[0] https://a.example/dns-query: unsupported protocol "doq" (use doh or dot)'],
    ["a bad DoT address", [{ address: "2620:fe::fe", protocol: "dot" }],
      "upstream[0] 2620:fe::fe: must be a DoT address, host or host:port"],
    ["a DoT address given as DoH", [{ address: "dns.quad9.net:853" }],
      "upstream[0] dns.quad9.net:853: must be an https URL"],
    ["an empty server list", [{ name: "G", servers: [] }],
      "upstream[0] G: servers must be a non-empty array"],
    ["a server list that is not an array", [{ name: "G", servers: "https://a.example/dns-query" }],
      "upstream[0] G: servers must be a non-empty array"],
    ["an address on a group", [{ name: "G", address: "https://a.example/dns-query", servers: ["https://b.example/dns-query"] }],
      "upstream[0] G: address and protocol go in each entry of servers, not on the upstream"],
    ["a protocol on a group", [{ name: "G", protocol: "dot", servers: ["https://b.example/dns-query"] }],
      "upstream[0] G: address and protocol go in each entry of servers, not on the upstream"],
    ["an unknown strategy", [{ name: "G", strategy: "fastest-first", servers: ["https://a.example/dns-query", "https://b.example/dns-query"] }],
      'upstream[0] G: unsupported strategy "fastest-first" (use fastest, adaptive, failover, round_robin, random)'],
    ["a blank name", [{ name: "  ", address: "https://a.example/dns-query" }],
      "upstream[0] https://a.example/dns-query: name is blank; remove it to use the address"],
    ["a name that is not a string", [{ name: 7, address: "https://a.example/dns-query" }],
      "upstream[0] https://a.example/dns-query: name must be a string"],
    ["a name with a control character", [{ name: "Bad\nName", address: "https://a.example/dns-query" }],
      "upstream[0] Bad\nName: name must not contain control characters"],
    ["a name over 64 bytes", [{ name: "n".repeat(65), address: "https://a.example/dns-query" }],
      `upstream[0] ${"n".repeat(65)}: name is longer than 64 bytes`],
  ])("rejects %s", (_, list, error) => {
    const cfg = config(list);
    expect(cfg.CONFIG_ERRORS).toEqual([error]);
    expect(cfg.UPSTREAMS).toEqual([]);
  });

  it("accepts a name of exactly 64 bytes", () => {
    expect(config([{ name: "n".repeat(64), address: "https://a.example/dns-query" }]).CONFIG_ERRORS).toEqual([]);
  });

  it("names the server in a group by its position", () => {
    const cfg = config([{ name: "G", servers: ["https://a.example/dns-query", { address: "http://b.example/dns-query" }, { address: "bad host", protocol: "dot" }] }]);
    expect(cfg.CONFIG_ERRORS).toEqual([
      "upstream[0] server[1] http://b.example/dns-query: must be an https URL",
      "upstream[0] server[2] bad host: must be a DoT address, host or host:port",
    ]);
  });

  it("rejects a server entry that is neither a string nor an object", () => {
    expect(config([{ name: "G", servers: [42] }]).CONFIG_ERRORS)
      .toEqual(['upstream[0] server[0]: needs a URL string or an object with an "address"']);
  });

  it("makes every request answer HTTP 500", async () => {
    const { handleRequest } = await import("../../src/handler.js");
    vi.spyOn(console, "error").mockImplementation(() => {});
    const resp = await handleRequest(
      new Request("https://w.example/dns-query?name=example.com"),
      { UPSTREAM_SERVERS: JSON.stringify([{ address: "x", protocol: "udp" }]) },
      { waitUntil() {} });
    expect(resp.status).toBe(500);
  });
});

describe("upstream group warnings", () => {
  it("warns about a server listed twice in one upstream (case-insensitive host)", () => {
    const { cfg, warnings } = warningsFor([{ name: "Dup", servers: ["https://dup.example/dns-query", "https://DUP.example/dns-query"] }]);
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    expect(warnings).toContain("[DoH] upstream[0] server[1] https://DUP.example/dns-query: listed twice in this upstream");
  });

  it("warns about a strategy on a single server", () => {
    const { warnings } = warningsFor([{ name: "One", strategy: "random", servers: ["https://one-strategy.example/dns-query"] }]);
    expect(warnings).toContain("[DoH] upstream[0] One: strategy has no effect with a single server");
  });

  it("warns about more than 3 upstreams", () => {
    const list = ["a", "b", "c", "d"].map(h => `https://${h}.four.example/dns-query`);
    const { warnings } = warningsFor(list);
    expect(warnings).toContain("[DoH] 4 upstreams configured; more than 3 may slow lookups down");
  });

  it("does not warn about the same DoT host on two ports", () => {
    const { warnings } = warningsFor([{ name: "Ports", servers: [{ address: "ports.example:853", protocol: "dot" }, { address: "ports.example:8853", protocol: "dot" }] }]);
    expect(warnings.filter(w => w.includes("listed twice"))).toEqual([]);
  });
});

describe("the built-in default", () => {
  it("is Quad9 and Cloudflare Security, each over DoH", () => {
    expect(UPSTREAM_SERVERS.map(u => u.name)).toEqual(["Quad9", "Cloudflare Security"]);
    expect(UPSTREAM_SERVERS.map(u => u.address)).toEqual([
      "https://dns.quad9.net/dns-query",
      "https://security.cloudflare-dns.com/dns-query",
    ]);
  });

  // From a Worker each DoT query opens a new TCP and TLS connection, and
  // Cloudflare's own DoT servers cannot be reached at all.
  it("lists no DoT server", () => {
    const servers = getConfig({}).UPSTREAMS.flatMap(u => u.servers);
    expect(servers.map(s => s.protocol)).toEqual(["doh", "doh"]);
  });

  it("accepts Quad9 as a DoH and DoT group, as the wrangler.toml comment shows", () => {
    const group = {
      name: "Quad9", strategy: "fastest",
      block_signals: ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"],
      servers: [
        { address: "https://dns.quad9.net/dns-query", protocol: "doh" },
        { address: "dns.quad9.net:853", protocol: "dot" },
      ],
    };
    const cfg = getConfig({ UPSTREAM_SERVERS: JSON.stringify([group, UPSTREAM_SERVERS[1]]) });
    expect(cfg.CONFIG_ERRORS).toEqual([]);
    expect(cfg.UPSTREAMS[0].servers.map(s => s.protocol)).toEqual(["doh", "dot"]);
  });

  it("gives each group the provider's block signals", () => {
    expect(UPSTREAM_SERVERS.map(u => u.block_signals)).toEqual([
      ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"],
      ["ede:15", "ede:16", "ede:17", "null_ip", "refused"],
    ]);
  });

  it("is used when UPSTREAM_SERVERS is unset or blank", () => {
    for (const value of [undefined, null, "", "  \n "]) {
      const cfg = getConfig({ UPSTREAM_SERVERS: value });
      expect(cfg.CONFIG_ERRORS).toEqual([]);
      expect(cfg.UPSTREAMS.map(u => [u.name, u.strategy, u.servers.map(s => s.protocol)])).toEqual([
        ["Quad9", "fastest", ["doh"]],
        ["Cloudflare Security", "fastest", ["doh"]],
      ]);
    }
  });

  // A deployment may add upstreams of its own (such as NextDNS, which the
  // README suggests adding first), but keeps the built-in ones as they are.
  it("is in the list in wrangler.toml, in order", () => {
    const shown = u => ({ ...u, signals: signalNames(u.signals) });
    const fromToml = getConfig(env).UPSTREAMS.map(shown);
    const builtIn = getConfig({}).UPSTREAMS.map(shown);
    const byName = new Map(fromToml.map(u => [u.name, u]));
    expect(builtIn.map(u => byName.get(u.name))).toEqual(builtIn);
    const at = builtIn.map(u => fromToml.findIndex(t => t.name === u.name));
    expect(at).toEqual([...at].sort((a, b) => a - b));
  });
});
