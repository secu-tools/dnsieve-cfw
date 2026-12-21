// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// A fake DNS over TLS server for tests, installed with setSocketConnect.
//
// respond(query, call) gets each query (without its length prefix) and
// returns the reply: a Uint8Array (framed and sent), { raw: bytes } (sent as
// is), "close" (the server closes without replying) or "hang" (no reply until
// the client gives up). It may be async.

import { wireReply } from "./wire.js";

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/**
 * @param {Function} respond
 * @param {{ chunk?: number }} [opts] - chunk splits the reply into pieces of
 *   that many bytes
 * @returns {{ connect: Function, calls: object[] }}
 */
export function fakeDot(respond, { chunk = 0 } = {}) {
  const calls = [];
  const connect = (address, options) => {
    const call = { address, options, query: null, closed: false };
    calls.push(call);
    let ctrl;
    const readable = new ReadableStream({ start(c) { ctrl = c; } });
    const end = () => { try { ctrl.close(); } catch { /* closed */ } };
    let buf = new Uint8Array(0);
    const writable = new WritableStream({
      async write(data) {
        buf = concat(buf, data);
        if (buf.length < 2) return;
        const len = (buf[0] << 8) | buf[1];
        if (buf.length < 2 + len) return;
        call.query = buf.slice(2, 2 + len);
        const out = await respond(call.query, call);
        if (out === "hang") return;
        if (out === "close" || out == null) return end();
        let bytes = out.raw;
        if (!bytes) {
          bytes = new Uint8Array(2 + out.length);
          bytes[0] = (out.length >> 8) & 0xff;
          bytes[1] = out.length & 0xff;
          bytes.set(out, 2);
        }
        const step = chunk > 0 ? chunk : bytes.length;
        for (let i = 0; i < bytes.length; i += step) ctrl.enqueue(bytes.slice(i, i + step));
        end();
      },
    });
    return {
      readable,
      writable,
      opened: Promise.resolve({}),
      close: async () => { call.closed = true; end(); },
    };
  };
  return { connect, calls };
}

/**
 * A respond function answering every query with the reply json describes
 * (see wireReply), carrying the query's ID as a DoT server does.
 *
 * @param {object} json
 * @returns {Function}
 */
export function dotAnswer(json) {
  return (query) => {
    const reply = wireReply(json, query);
    reply[0] = query[0];
    reply[1] = query[1];
    return reply;
  };
}
