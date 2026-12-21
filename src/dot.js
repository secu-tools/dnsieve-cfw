// SPDX-License-Identifier: MIT
// dnsieve-cfw - DNS over TLS (RFC 7858) transport
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// One query per connection: a socket cannot outlive the request that opened
// it, so there is no connection to reuse across requests. The message is sent
// with the two-octet length prefix of DNS over TCP (RFC 1035 Section 4.2.2,
// RFC 7766 Section 8). The Workers runtime verifies the server certificate
// against public CAs and the host name.
//
// Workers cannot open TCP sockets to Cloudflare's own address ranges, so a
// DoT server hosted on them fails at once; its upstream's other servers then
// answer for it.

import { connect as cfConnect } from "cloudflare:sockets";

// The connect function, replaceable for tests (setSocketConnect).
let socketConnect = cfConnect;

/**
 * Replace the function DoT queries open sockets with; null restores the
 * runtime's connect(). For tests.
 *
 * @param {Function|null} fn - (address, options) => Socket
 */
export function setSocketConnect(fn) {
  socketConnect = fn || cfConnect;
}

/**
 * Send one DNS message over TLS and read the reply.
 *
 * @param {string} host - Server host name or address
 * @param {number} port
 * @param {Uint8Array} query - DNS message
 * @param {AbortSignal} signal - Aborts the exchange (timeout)
 * @param {number} maxBytes - Largest reply accepted
 * @returns {Promise<Uint8Array>} The reply message, without its length prefix
 */
export async function dotExchange(host, port, query, signal, maxBytes) {
  if (signal.aborted) throw new Error("aborted");
  const socket = socketConnect({ hostname: host, port }, { secureTransport: "on", allowHalfOpen: false });
  const close = () => { try { socket.close().catch(() => {}); } catch { /* already closed */ } };
  const onAbort = () => close();
  signal.addEventListener("abort", onAbort);
  try {
    const framed = new Uint8Array(2 + query.length);
    framed[0] = (query.length >> 8) & 0xff;
    framed[1] = query.length & 0xff;
    framed.set(query, 2);
    const writer = socket.writable.getWriter();
    await writer.write(framed);
    writer.releaseLock();

    const reader = socket.readable.getReader();
    const chunks = [];
    let total = 0;
    let need = -1;
    for (;;) {
      if (signal.aborted) throw new Error("aborted");
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
      if (need < 0 && total >= 2) {
        const head = concat(chunks, total);
        need = 2 + ((head[0] << 8) | head[1]);
        if (need - 2 > maxBytes) throw new RangeError("upstream response too large");
      }
      if (need >= 0 && total >= need) break;
    }
    if (need < 0 || total < need) throw new Error("connection closed before the reply was read");
    return concat(chunks, total).slice(2, need);
  } finally {
    signal.removeEventListener("abort", onAbort);
    close();
  }
}

function concat(chunks, total) {
  if (chunks.length === 1) return chunks[0];
  const out = new Uint8Array(total);
  let w = 0;
  for (const c of chunks) { out.set(c, w); w += c.byteLength; }
  return out;
}
