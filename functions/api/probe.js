/**
 * Kwikr — Cloudflare Pages Function: SSRF-Hardened TCP Service Probe
 * Tests reachability & RTT for public TCP ports using `cloudflare:sockets`.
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
  ) return true;
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const a = Number(v4[1]), b = Number(v4[2]), c = Number(v4[3]), d = Number(v4[4]);
    if (a > 255 || b > 255 || c > 255 || d > 255) return true;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }
  if (host.includes(':')) {
    if (
      host === '::' || host === '::1' ||
      host.startsWith('fc') || host.startsWith('fd') ||
      host.startsWith('fe80:') || host.startsWith('ff') ||
      host.startsWith('::ffff:')
    ) return true;
  }
  return false;
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
  });
}

export async function onRequestGet(context) {
  const url = new URL(context.request.url);
  const host = (url.searchParams.get('host') || '').trim();
  const port = Number(url.searchParams.get('port') || '0');

  if (isPrivateOrBlockedHost(host)) {
    return json({ ok: false, host, port, edgeBlocked: true, error: 'Private/loopback host blocked on edge (use local kwikr-server.mjs for LAN)' }, 403);
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535 || BLOCKED_PORTS.has(port)) {
    return json({ ok: false, host, port, error: 'Invalid or blocked port' }, 403);
  }

  const started = Date.now();
  let socket;
  let timer;
  try {
    socket = connect({ hostname: host, port });
    const timeout = new Promise((_, rej) => { timer = setTimeout(() => rej(new Error('timeout')), 3000); });
    await Promise.race([socket.opened, timeout]);
    const rttMs = Math.max(1, Date.now() - started);
    return json({ ok: true, host, port, rttMs, edge: true });
  } catch (err) {
    return json({ ok: false, host, port, edge: true, error: String(err?.message || err) });
  } finally {
    clearTimeout(timer);
    if (socket) { try { await socket.close(); } catch (_) {} }
  }
}
