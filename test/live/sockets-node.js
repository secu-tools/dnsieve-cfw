// SPDX-License-Identifier: MIT
// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
//
// test/live/sockets-node.js
// cloudflare:sockets for the live tests, which run in Node: connect() over
// node:tls with the same shape (readable, writable, opened, close) and the
// same checks (certificate verified against public CAs and the host name).
// Only what src/dot.js uses is provided.

import tls from "node:tls";
import { Readable, Writable } from "node:stream";

export function connect({ hostname, port }, options = {}) {
  if (options.secureTransport !== "on") throw new Error("only secureTransport \"on\" is provided");
  const host = hostname.replace(/^\[|\]$/g, ""); // an IPv6 address comes in brackets
  const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: true });
  const opened = new Promise((resolve, reject) => {
    socket.once("secureConnect", () => resolve({}));
    socket.once("error", reject);
  });
  const closed = new Promise((resolve) => socket.once("close", () => resolve()));
  return {
    readable: Readable.toWeb(socket),
    writable: Writable.toWeb(socket),
    opened,
    closed,
    close: async () => { socket.destroy(); await closed; },
  };
}
