/**
 * Kwikr — Cloudflare Pages Function: SSRF-Hardened WebSocket <-> TCP Gateway
 * Enables browser-native SSH2 (RFC 4251-4254) and VNC (RFB) to public hosts
 * using Cloudflare's native `cloudflare:sockets` outbound TCP API.
 * All SSH/VNC credentials and encryption stay strictly end-to-end in the browser.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
import { connect } from 'cloudflare:sockets';

const BLOCKED_PORTS = new Set([25, 445]);

function isPrivateOrBlockedHost(rawHost) {
  const host = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || /\s/.test(host) || host.length > 253) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan') ||
    host === 'metadata.google.internal'
  ) {
    return true;
  }

  // IPv4 literal check
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const a = Number(v4[1]), b = Number(v4[2]), c = Number(v4[3]), d = Number(v4[4]);
    if (a > 255 || b > 255 || c > 255 || d > 255) return true;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 169 && b === 254) return true;           // Link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;                         // Multicast / reserved
    return false;
  }

  // IPv6 literal check
  if (host.includes(':')) {
    if (
      host === '::' ||
      host === '::1' ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('fe80:') ||
      host.startsWith('ff') ||
      host.startsWith('::ffff:')
    ) {
      return true;
    }
  }
  return false;
}

export async function onRequest(context) {
  const { request } = context;
  const url = new URL(request.url);
  const host = (url.searchParams.get('host') || '').trim();
  const port = Number(url.searchParams.get('port') || '0');

  if (isPrivateOrBlockedHost(host)) {
    return new Response(JSON.stringify({ error: 'Target host is blocked on edge gateway (use local kwikr-server.mjs for LAN hosts).' }), {
      status: 403,
      headers: { 'content-type': 'application/json; charset=utf-8' }
    });
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535 || BLOCKED_PORTS.has(port)) {
    return new Response(JSON.stringify({ error: 'Invalid or blocked port' }), {
      status: 403,
      headers: { 'content-type': 'application/json; charset=utf-8' }
    });
  }

  const upgrade = request.headers.get('Upgrade');
  if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
    return new Response('Expected WebSocket upgrade', { status: 426 });
  }

  let tcpSocket;
  try {
    tcpSocket = connect({ hostname: host, port });
  } catch (err) {
    return new Response(JSON.stringify({ error: 'TCP connect failed: ' + String(err?.message || err) }), {
      status: 502,
      headers: { 'content-type': 'application/json; charset=utf-8' }
    });
  }

  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  const writer = tcpSocket.writable.getWriter();
  const reader = tcpSocket.readable.getReader();
  const enc = new TextEncoder();
  let closed = false;

  const closeAll = () => {
    if (closed) return;
    closed = true;
    try { reader.cancel().catch(() => {}); } catch (_) {}
    try { writer.close().catch(() => {}); } catch (_) {}
    try { tcpSocket.close().catch(() => {}); } catch (_) {}
    try { server.close(1000, 'closed'); } catch (_) {}
  };

  context.waitUntil((async () => {
    try {
      await tcpSocket.opened;
      while (!closed) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength && server.readyState === 1) {
          server.send(value);
        }
      }
    } catch (err) {
      try {
        if (server.readyState === 1) server.close(1011, String(err?.message || 'tcp error').slice(0, 120));
      } catch (_) {}
    } finally {
      closeAll();
    }
  })());

  server.addEventListener('message', (event) => {
    if (closed) return;
    const data = event.data;
    const chunk = data instanceof ArrayBuffer
      ? new Uint8Array(data)
      : (ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : enc.encode(String(data)));
    writer.write(chunk).catch(() => closeAll());
  });

  server.addEventListener('close', closeAll);
  server.addEventListener('error', closeAll);

  return new Response(null, { status: 101, webSocket: client });
}
