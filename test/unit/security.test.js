// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/unit/security.test.js
// Security-focused tests covering CORS on error responses, internal error
// suppression, content-type case sensitivity, and input validation.

import { describe, it, expect, vi, afterEach } from "vitest";
import { handleRequest } from "../../src/handler.js";
import { buildDnsQuery } from "../../src/dns.js";
import { getConfig } from "../../src/config.js";
import { wireReplyResponse, sentQuery } from "../helpers/wire.js";

// Fake execution context for handler calls
function fakeCtx() {
  return { waitUntil: () => {} };
}

const originalFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = originalFetch; });

// Gives every upstream the answer 192.0.2.1.
function mockUpstreams() {
  globalThis.fetch = async (url, init) => wireReplyResponse(
    { Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "192.0.2.1" }] }, sentQuery(url, init));
}

// ---------------------------------------------------------------------------
// CORS headers on ALL error responses
// ---------------------------------------------------------------------------

describe("CORS on error responses", () => {
  it("405 response includes CORS header", async () => {
    const req = new Request("https://worker.example.com/dns-query?name=example.com&type=A", { method: "PUT" });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(405);
    expect(resp.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("415 response includes CORS header", async () => {
    const req = new Request("https://worker.example.com/dns-query", {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: "not dns",
    });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(415);
    expect(resp.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("400 invalid DoH request includes CORS header", async () => {
    const req = new Request("https://worker.example.com/dns-query", { method: "GET" });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(400);
    expect(resp.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("413 oversized POST includes CORS header", async () => {
    const bigBody = new Uint8Array(65536);
    // Set minimal DNS header so it doesn't fail on length < 12
    bigBody[5] = 1; // QDCOUNT=1
    const req = new Request("https://worker.example.com/dns-query", {
      method: "POST",
      headers: { "Content-Type": "application/dns-message" },
      body: bigBody,
    });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(413);
    expect(resp.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("413 stops reading a POST body at the size limit", async () => {
    // A streamed body declares no Content-Length, so only reading bounds it.
    const CHUNK = 16384, CHUNKS = 640; // 10 MB
    let pulled = 0;
    const body = new ReadableStream({
      pull(c) {
        if (pulled === CHUNKS) return c.close();
        pulled++;
        c.enqueue(new Uint8Array(CHUNK));
      },
    });
    const req = new Request("https://worker.example.com/dns-query", {
      method: "POST", headers: { "Content-Type": "application/dns-message" }, body, duplex: "half",
    });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(413);
    expect(pulled).toBeLessThan(20);
  });

  it("400 too-short POST includes CORS header", async () => {
    const shortBody = new Uint8Array(5);
    const req = new Request("https://worker.example.com/dns-query", {
      method: "POST",
      headers: { "Content-Type": "application/dns-message" },
      body: shortBody,
    });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(400);
    expect(resp.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("500 internal error includes CORS header and no details", async () => {
    vi.resetModules();
    vi.doMock("../../src/handler.js", () => ({
      handleRequest: async () => { throw new Error("secret detail"); },
    }));
    try {
      const worker = (await import("../../src/index.js")).default;
      const resp = await worker.fetch(new Request("https://worker.example.com/dns-query?name=example.com&type=A"), {}, fakeCtx());
      expect(resp.status).toBe(500);
      expect(resp.headers.get("access-control-allow-origin")).toBe("*");
      expect(await resp.json()).toEqual({ error: "Internal worker error" });
    } finally {
      vi.doUnmock("../../src/handler.js");
      vi.resetModules();
    }
  });
});

// ---------------------------------------------------------------------------
// Content-Type case-insensitive matching
// ---------------------------------------------------------------------------

describe("Content-Type case insensitivity", () => {
  it("POST with uppercase Content-Type is accepted", async () => {
    mockUpstreams();
    const body = buildDnsQuery("example.com", 1);
    const req = new Request("https://worker.example.com/dns-query", {
      method: "POST",
      headers: { "Content-Type": "Application/DNS-Message" },
      body: body,
    });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(200);
  });

  it("POST with mixed-case Content-Type is accepted", async () => {
    mockUpstreams();
    const body = buildDnsQuery("example.com", 1);
    const req = new Request("https://worker.example.com/dns-query", {
      method: "POST",
      headers: { "Content-Type": "application/DNS-MESSAGE" },
      body: body,
    });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(200);
  });

  it("POST with charset and mixed case is accepted", async () => {
    mockUpstreams();
    const body = buildDnsQuery("example.com", 1);
    const req = new Request("https://worker.example.com/dns-query", {
      method: "POST",
      headers: { "Content-Type": "Application/DNS-Message; charset=utf-8" },
      body: body,
    });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(200);
  });
});

// ---------------------------------------------------------------------------
// Wire GET size validation
// ---------------------------------------------------------------------------

describe("Wire GET oversized payload rejection", () => {
  it("returns 413 for oversized base64url dns parameter", async () => {
    // Create a very large payload > MAX_DNS_MESSAGE_SIZE (65535 bytes)
    const bigPayload = new Uint8Array(70000);
    // Set valid DNS header
    bigPayload[2] = 0x01; // RD=1
    bigPayload[4] = 0; bigPayload[5] = 1; // QDCOUNT=1
    let b64 = "";
    for (let i = 0; i < bigPayload.length; i++) b64 += String.fromCharCode(bigPayload[i]);
    const encoded = btoa(b64).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

    const req = new Request(`https://worker.example.com/dns-query?dns=${encoded}`, { method: "GET" });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(413);
    expect(resp.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("accepts wire GET within size limit", async () => {
    mockUpstreams();
    const query = buildDnsQuery("example.com", 1);
    let b64 = "";
    for (let i = 0; i < query.length; i++) b64 += String.fromCharCode(query[i]);
    const encoded = btoa(b64).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

    const req = new Request(`https://worker.example.com/dns-query?dns=${encoded}`, { method: "GET" });
    const resp = await handleRequest(req, {}, fakeCtx());
    expect(resp.status).toBe(200);
  });
});
