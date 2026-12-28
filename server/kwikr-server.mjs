#!/usr/bin/env node
/**
 * Kwikr — Zero-Dependency Local Node.js Server (HTTP + RFC 6455 WebSocket)
 * Implements the exact same KTP/1 signaling & E2EE binary relay as src/worker.js.
 * Ideal for offline LAN self-hosting and automated E2E verification.
 *
 * Usage: node server/kwikr-server.mjs [--port 8787] [--host 0.0.0.0]
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../public');
const ENVELOPE_MAGIC = 0x12;
const STALE_PEER_MS = 120000;

function normalizeLanIp(raw) {
  const ip = String(raw || '').trim().toLowerCase();
  if (!ip) return 'local';
  if (ip.includes(':') && !ip.startsWith('::ffff:')) {
    const parts = ip.split(':');
    const left = ip.includes('::') ? ip.split('::')[0].split(':').filter(Boolean) : parts;
    return `${left.slice(0, 4).join(':')}::/64`;
  }
  return ip.replace(/^::ffff:/, '');
}

const args = process.argv.slice(2);
function getArg(flag, fallback) {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
}
const PORT = Number(getArg('--port', process.env.PORT || '8787'));
const HOST = getArg('--host', process.env.HOST || '0.0.0.0');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.webp': 'image/webp',
  '.zip': 'application/zip',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.py': 'text/x-python; charset=utf-8'
};

const PROXY_CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, HEAD, PUT, POST, DELETE, PROPFIND, MKCOL, MOVE, COPY, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type, Depth, Destination, Overwrite, Range, If-None-Match, X-Amz-Date, X-Amz-Content-Sha256, X-Amz-Security-Token, X-Kwikr-Auth',
  'Access-Control-Expose-Headers': 'ETag, Content-Length, Content-Type, Last-Modified, Content-Range'
};
const ALLOWED_PROXY_METHODS = new Set(['GET', 'HEAD', 'PUT', 'POST', 'DELETE', 'PROPFIND', 'MKCOL', 'MOVE', 'COPY', 'OPTIONS']);

function sanitizeSpace(raw) {
  if (!raw) return '';
  const cleaned = String(raw).toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (cleaned.length < 6 || cleaned.length > 32) return '';
  return cleaned;
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str).digest('hex');
}

/* Minimal, rock-solid RFC 6455 frame encoder & streaming decoder */
function encodeWsFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payloadBuf]);
}

function attachWsDecoder(socket, onMessage, onClose) {
  let buf = Buffer.alloc(0);
  let fragOpcode = 0;
  let fragParts = [];
  let closed = false;

  const sendText = (str) => {
    if (closed || socket.destroyed) return;
    try { socket.write(encodeWsFrame(0x1, Buffer.from(str, 'utf8'))); } catch (_) { close(); }
  };
  const sendBinary = (bin) => {
    if (closed || socket.destroyed) return;
    try { socket.write(encodeWsFrame(0x2, Buffer.isBuffer(bin) ? bin : Buffer.from(bin))); } catch (_) { close(); }
  };
  const close = (code, reason = '') => {
    if (closed) return;
    closed = true;
    let closePayload = Buffer.alloc(0);
    if (typeof code === 'number' && code >= 1000) {
      const rBuf = Buffer.from(String(reason || ''), 'utf8');
      closePayload = Buffer.allocUnsafe(2 + rBuf.length);
      closePayload.writeUInt16BE(code, 0);
      if (rBuf.length) rBuf.copy(closePayload, 2);
    }
    try { socket.write(encodeWsFrame(0x8, closePayload)); } catch (_) {}
    try { socket.end(); } catch (_) {}
    onClose();
  };

  socket.on('data', (chunk) => {
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
    while (buf.length >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;

      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        const bigLen = buf.readBigUInt64BE(2);
        if (bigLen > 32n * 1024n * 1024n) { close(); return; }
        len = Number(bigLen);
        off = 10;
      }

      const maskLen = masked ? 4 : 0;
      if (buf.length < off + maskLen + len) return;

      const mask = masked ? buf.subarray(off, off + 4) : null;
      off += maskLen;
      const payload = Buffer.from(buf.subarray(off, off + len));
      buf = buf.subarray(off + len);

      if (masked && mask) {
        for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      }

      if (opcode === 0x8) { // close
        close();
        return;
      } else if (opcode === 0x9) { // ping
        if (!closed && !socket.destroyed) {
          try { socket.write(encodeWsFrame(0xa, payload)); } catch (_) { close(); return; }
        }
      } else if (opcode === 0xa) { // pong
        continue;
      } else if (opcode === 0x0) { // continuation
        fragParts.push(payload);
        if (fin) {
          const full = Buffer.concat(fragParts);
          const op = fragOpcode;
          fragOpcode = 0;
          fragParts = [];
          onMessage(op === 0x2, full);
        }
      } else if (opcode === 0x1 || opcode === 0x2) {
        if (fin) {
          onMessage(opcode === 0x2, payload);
        } else {
          fragOpcode = opcode;
          fragParts = [payload];
        }
      }
    }
  });

  socket.on('close', () => {
    if (!closed) { closed = true; onClose(); }
  });
  socket.on('error', () => {
    if (!closed) { closed = true; onClose(); }
  });

  return { sendText, sendBinary, close };
}

/* Rooms map: roomName -> Map<peerId, peerObj> */
const rooms = new Map();

function getRoom(name) {
  if (!rooms.has(name)) rooms.set(name, new Map());
  return rooms.get(name);
}

function publicPeer(p) {
  return { id: p.id, deviceId: p.deviceId || '', name: p.name, os: p.os, browser: p.browser, pubKey: p.pubKey };
}

function broadcast(room, exceptId, obj) {
  const txt = JSON.stringify(obj);
  for (const peer of room.values()) {
    if (peer.id === exceptId || !peer.ready) continue;
    peer.ws.sendText(txt);
  }
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);

  if (url.pathname === '/api/health') {
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
    res.end(JSON.stringify({
      ok: true,
      protocol: 'KTP/1',
      edge: false,
      version: '4.2.0',
      capabilities: { tcp: true, proxy: true, lanTcp: true }
    }));
    return;
  }

  if (url.pathname === '/api/proxy') {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, PROXY_CORS);
      res.end();
      return;
    }
    const targetRaw = url.searchParams.get('url') || '';
    let targetUrl;
    try {
      targetUrl = new URL(targetRaw);
    } catch (_) {
      res.writeHead(400, { ...PROXY_CORS, 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Invalid target url' }));
      return;
    }
    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      res.writeHead(403, { ...PROXY_CORS, 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Only http/https allowed' }));
      return;
    }
    const method = (req.method || 'GET').toUpperCase();
    if (!ALLOWED_PROXY_METHODS.has(method)) {
      res.writeHead(405, { ...PROXY_CORS, 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Method not allowed: ' + method }));
      return;
    }
    const outHeaders = {};
    for (const h of [
      'authorization', 'content-type', 'depth', 'destination',
      'overwrite', 'range', 'if-none-match', 'accept',
      'x-amz-date', 'x-amz-content-sha256', 'x-amz-security-token'
    ]) {
      if (req.headers[h] !== undefined) outHeaders[h] = String(req.headers[h]);
    }
    if (req.headers['x-kwikr-auth'] && !outHeaders.authorization) {
      outHeaders.authorization = String(req.headers['x-kwikr-auth']);
    }

    (async () => {
      try {
        let body;
        if (method !== 'GET' && method !== 'HEAD') {
          const chunks = [];
          for await (const c of req) chunks.push(c);
          if (chunks.length) body = Buffer.concat(chunks);
        }
        const upstream = await fetch(targetUrl.toString(), {
          method,
          headers: outHeaders,
          body,
          redirect: 'manual'
        });
        const resHeaders = { ...PROXY_CORS, 'cache-control': 'no-store' };
        for (const h of ['content-type', 'etag', 'last-modified', 'content-range']) {
          const v = upstream.headers.get(h);
          if (v) resHeaders[h] = v;
        }
        const buf = Buffer.from(await upstream.arrayBuffer());
        resHeaders['content-length'] = String(buf.length);
        res.writeHead(upstream.status, resHeaders);
        res.end(buf);
      } catch (err) {
        res.writeHead(502, { ...PROXY_CORS, 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: String(err?.message || err) }));
      }
    })();
    return;
  }

  let rel = decodeURIComponent(url.pathname);
  if (rel === '/') rel = '/index.html';
  const filePath = path.resolve(PUBLIC_DIR, '.' + rel);
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  fs.stat(filePath, (err, st) => {
    if (err || !st.isFile()) {
      res.writeHead(404);
      res.end('Not Found');
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'content-type': MIME[ext] || 'application/octet-stream',
      'cache-control': ext === '.html' ? 'no-store' : 'public, max-age=300'
    });
    fs.createReadStream(filePath).pipe(res);
  });
});

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  if (url.pathname !== '/ws' && url.pathname !== '/tcp') {
    socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
    socket.destroy();
    return;
  }
  const key = req.headers['sec-websocket-key'];
  if (!key) {
    socket.destroy();
    return;
  }

  /* Local LAN/Public WebSocket <-> Raw TCP Bridge for SSH2 & VNC */
  if (url.pathname === '/tcp') {
    const host = (url.searchParams.get('host') || '').trim();
    const port = Number(url.searchParams.get('port') || '0');
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }
    const accept = crypto
      .createHash('sha1')
      .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
      .digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    socket.setNoDelay(true);

    let wsBridge = null;
    const tcp = net.createConnection({ host, port });
    tcp.setNoDelay(true);
    let closed = false;
    const teardown = () => {
      if (closed) return;
      closed = true;
      try { tcp.destroy(); } catch (_) {}
      try { if (wsBridge) wsBridge.close(); } catch (_) {}
    };
    tcp.on('data', (chunk) => {
      if (!closed && wsBridge) wsBridge.sendBinary(chunk);
    });
    tcp.on('end', teardown);
    tcp.on('close', teardown);
    tcp.on('error', teardown);

    wsBridge = attachWsDecoder(
      socket,
      (_isBinary, data) => {
        if (!closed && !tcp.destroyed) tcp.write(data);
      },
      teardown
    );
    return;
  }

  const accept = crypto
    .createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');

  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );
  socket.setNoDelay(true);

  const space = sanitizeSpace(url.searchParams.get('space'));
  let roomName, roomType, roomHint;
  if (space) {
    roomName = `space:${space}`;
    roomType = 'space';
    roomHint = space;
  } else {
    const rawIp =
      url.searchParams.get('simIp') ||
      req.headers['x-simulated-ip'] ||
      req.headers['cf-connecting-ip'] ||
      (req.headers['x-forwarded-for'] || '').toString().split(',')[0].trim() ||
      req.socket.remoteAddress ||
      'local';
    const ip = normalizeLanIp(rawIp);
    const hash = sha256Hex(`kwikr-lan-v1:${ip}`);
    roomName = `lan:${hash}`;
    roomType = 'lan';
    roomHint = hash.slice(0, 6).toUpperCase();
  }

  const peerId = crypto.randomUUID().replace(/-/g, '').slice(0, 16);
  const room = getRoom(roomName);
  const peer = {
    id: peerId,
    deviceId: '',
    name: 'Device',
    os: 'Web',
    browser: 'Browser',
    pubKey: null,
    ready: false,
    lastSeen: Date.now(),
    ws: null
  };
  room.set(peerId, peer);

  peer.ws = attachWsDecoder(
    socket,
    (isBinary, data) => {
      if (isBinary) {
        peer.lastSeen = Date.now();
        if (data.length < 4 || data[0] !== ENVELOPE_MAGIC) return;
        const toLen = data[1];
        if (2 + toLen + 1 > data.length) return;
        const targetId = data.subarray(2, 2 + toLen).toString('utf8');
        const fromLen = data[2 + toLen];
        const payloadOff = 2 + toLen + 1 + fromLen;
        if (payloadOff > data.length) return;
        const target = room.get(targetId);
        if (!target) return;

        const fromBytes = Buffer.from(peerId, 'utf8');
        const inner = data.subarray(payloadOff);
        const out = Buffer.allocUnsafe(2 + toLen + 1 + fromBytes.length + inner.length);
        out[0] = ENVELOPE_MAGIC;
        out[1] = toLen;
        data.copy(out, 2, 2, 2 + toLen);
        out[2 + toLen] = fromBytes.length;
        fromBytes.copy(out, 3 + toLen);
        inner.copy(out, 3 + toLen + fromBytes.length);
        target.ws.sendBinary(out);
        return;
      }

      let msg;
      try { msg = JSON.parse(data.toString('utf8')); } catch (_) { return; }
      if (!msg || typeof msg !== 'object') return;

      if (msg.type === 'ping') {
        const now = Date.now();
        peer.lastSeen = now;
        for (const other of Array.from(room.values())) {
          if (other.id === peerId || !other.ready) continue;
          if (now - (other.lastSeen || 0) > STALE_PEER_MS) {
            other.ready = false;
            room.delete(other.id);
            broadcast(room, other.id, { type: 'peer-leave', id: other.id });
            try { other.ws.close(); } catch (_) {}
          }
        }
        peer.ws.sendText(JSON.stringify({ type: 'pong', t: msg.t }));
        return;
      }

      if (msg.type === 'hello') {
        const now = Date.now();
        peer.deviceId = String(msg.deviceId || '').slice(0, 32);
        peer.name = String(msg.name || 'Device').slice(0, 48);
        peer.os = String(msg.os || 'Web').slice(0, 24);
        peer.browser = String(msg.browser || 'Browser').slice(0, 24);
        peer.pubKey = msg.pubKey && typeof msg.pubKey === 'object' ? msg.pubKey : null;
        peer.ready = true;
        peer.lastSeen = now;

        const peers = [];
        let replacedId = '';
        for (const other of Array.from(room.values())) {
          if (other.id === peerId || !other.ready) continue;
          const sameInstance = !!(peer.deviceId && other.deviceId && other.deviceId === peer.deviceId);
          const isStale = now - (other.lastSeen || 0) > STALE_PEER_MS;
          if (sameInstance) {
            replacedId = other.id;
            other.ready = false;
            room.delete(other.id);
            try { other.ws.close(4009, 'replaced'); } catch (_) {}
            continue;
          }
          if (isStale) {
            other.ready = false;
            room.delete(other.id);
            broadcast(room, other.id, { type: 'peer-leave', id: other.id });
            try { other.ws.close(); } catch (_) {}
            continue;
          }
          peers.push(publicPeer(other));
        }

        peer.ws.sendText(JSON.stringify({
          type: 'welcome',
          selfId: peerId,
          roomType,
          roomHint,
          peers
        }));
        const joinMsg = { type: 'peer-join', peer: publicPeer(peer) };
        if (replacedId) joinMsg.replacedId = replacedId;
        broadcast(room, peerId, joinMsg);
        return;
      }

      if (msg.type === 'update-profile') {
        if (typeof msg.name === 'string' && msg.name.trim()) {
          peer.name = msg.name.trim().slice(0, 48);
          broadcast(room, peerId, { type: 'peer-update', peer: publicPeer(peer) });
        }
        return;
      }

      if (msg.type === 'signal' && typeof msg.to === 'string') {
        peer.lastSeen = Date.now();
        const target = room.get(msg.to);
        if (!target) return;
        target.ws.sendText(JSON.stringify({
          type: 'signal',
          from: peerId,
          kind: msg.kind,
          payload: msg.payload
        }));
      }
    },
    () => {
      if (!room.has(peerId)) return;
      room.delete(peerId);
      if (peer.ready) {
        broadcast(room, peerId, { type: 'peer-leave', id: peerId });
      }
      if (room.size === 0) rooms.delete(roomName);
    }
  );
});

server.listen(PORT, HOST, () => {
  console.log(`Kwikr KTP/1 server listening at http://${HOST}:${PORT} (serving ${PUBLIC_DIR})`);
});
