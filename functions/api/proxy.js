/**
 * Kwikr — Cloudflare Pages Function: SSRF-Hardened WebDAV / S3 CORS Proxy
 * Forwards safe storage methods & headers for WebDAV / S3 endpoints lacking CORS.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

const ALLOWED_METHODS = new Set([
  'GET', 'HEAD', 'PUT', 'POST', 'DELETE',
  'PROPFIND', 'MKCOL', 'MOVE', 'COPY', 'OPTIONS'
]);

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, HEAD, PUT, POST, DELETE, PROPFIND, MKCOL, MOVE, COPY, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type, Depth, Destination, Overwrite, Range, If-None-Match, X-Amz-Date, X-Amz-Content-Sha256, X-Amz-Security-Token, X-Kwikr-Auth',
  'Access-Control-Expose-Headers': 'ETag, Content-Length, Content-Type, Last-Modified, Content-Range'
};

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
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const reqUrl = new URL(request.url);
  const targetRaw = reqUrl.searchParams.get('url') || '';
  let targetUrl;
  try {
    targetUrl = new URL(targetRaw);
  } catch (_) {
    return new Response(JSON.stringify({ error: 'Invalid target url' }), {
      status: 400,
      headers: { ...CORS_HEADERS, 'content-type': 'application/json; charset=utf-8' }
    });
  }

  if (targetUrl.protocol !== 'https:' && targetUrl.protocol !== 'http:') {
    return new Response(JSON.stringify({ error: 'Only http/https targets allowed' }), {
      status: 403,
      headers: { ...CORS_HEADERS, 'content-type': 'application/json; charset=utf-8' }
    });
  }
  if (isPrivateOrBlockedHost(targetUrl.hostname)) {
    return new Response(JSON.stringify({ error: 'Private/loopback hosts blocked on edge proxy (use local kwikr-server.mjs for LAN NAS).' }), {
      status: 403,
      headers: { ...CORS_HEADERS, 'content-type': 'application/json; charset=utf-8' }
    });
  }

  const method = request.method.toUpperCase();
  if (!ALLOWED_METHODS.has(method)) {
    return new Response(JSON.stringify({ error: 'Method not allowed: ' + method }), {
      status: 405,
      headers: { ...CORS_HEADERS, 'content-type': 'application/json; charset=utf-8' }
    });
  }

  const outHeaders = new Headers();
  const passthrough = [
    'authorization', 'content-type', 'depth', 'destination',
    'overwrite', 'range', 'if-none-match', 'accept',
    'x-amz-date', 'x-amz-content-sha256', 'x-amz-security-token'
  ];
  for (const h of passthrough) {
    const val = request.headers.get(h);
    if (val !== null) outHeaders.set(h, val);
  }
  const kwAuth = request.headers.get('x-kwikr-auth');
  if (kwAuth && !outHeaders.has('authorization')) {
    outHeaders.set('authorization', kwAuth);
  }

  const hasBody = method !== 'GET' && method !== 'HEAD';
  try {
    const upstream = await fetch(targetUrl.toString(), {
      method,
      headers: outHeaders,
      body: hasBody ? request.body : undefined,
      redirect: 'manual'
    });
    const resHeaders = new Headers(CORS_HEADERS);
    for (const h of ['content-type', 'etag', 'last-modified', 'content-range']) {
      const v = upstream.headers.get(h);
      if (v) resHeaders.set(h, v);
    }
    resHeaders.set('cache-control', 'no-store');
    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: resHeaders
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: String(err?.message || err) }), {
      status: 502,
      headers: { ...CORS_HEADERS, 'content-type': 'application/json; charset=utf-8' }
    });
  }
}
