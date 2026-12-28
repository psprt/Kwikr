/**
 * Kwikr — Cloudflare Worker + SQLite Durable Object (KTP/1)
 * Proxy-proof signaling & zero-knowledge E2EE binary relay.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

const ENVELOPE_MAGIC = 0x12;
const STALE_PEER_MS = 120000;
const enc = new TextEncoder();
const dec = new TextDecoder();

function normalizeLanIp(raw) {
  const ip = String(raw || '').trim().toLowerCase();
  if (!ip) return 'local';
  // Group IPv6 addresses by /64 prefix so privacy-extension rotations stay in the same LAN room
  if (ip.includes(':') && !ip.startsWith('::ffff:')) {
    const parts = ip.split(':');
    const left = ip.includes('::') ? ip.split('::')[0].split(':').filter(Boolean) : parts;
    return `${left.slice(0, 4).join(':')}::/64`;
  }
  return ip.replace(/^::ffff:/, '');
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function sanitizeSpace(raw) {
  if (!raw) return '';
  const cleaned = String(raw).toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (cleaned.length < 6 || cleaned.length > 32) return '';
  return cleaned;
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store'
    }
  });
}

export class KwikrRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    const upgrade = request.headers.get('Upgrade');
    if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
      return new Response('Expected WebSocket upgrade', { status: 426 });
    }

    const url = new URL(request.url);
    const roomType = url.searchParams.get('rt') === 'space' ? 'space' : 'lan';
    const roomHint = url.searchParams.get('rh') || '';
    const peerId = crypto.randomUUID().replace(/-/g, '').slice(0, 16);

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    this.ctx.acceptWebSocket(server, [peerId]);
    server.serializeAttachment({
      peerId,
      deviceId: '',
      roomType,
      roomHint,
      name: 'Device',
      os: 'Web',
      browser: 'Browser',
      pubKey: null,
      ready: false,
      joinedAt: Date.now(),
      lastSeen: Date.now()
    });

    return new Response(null, { status: 101, webSocket: client });
  }

  _getSocketByPeer(peerId) {
    const list = this.ctx.getWebSockets(peerId);
    return list && list.length ? list[0] : null;
  }

  _publicPeer(att) {
    return {
      id: att.peerId,
      deviceId: att.deviceId || '',
      name: att.name,
      os: att.os,
      browser: att.browser,
      pubKey: att.pubKey
    };
  }

  _broadcast(exceptId, obj) {
    const text = JSON.stringify(obj);
    for (const ws of this.ctx.getWebSockets()) {
      let att;
      try { att = ws.deserializeAttachment(); } catch (_) { continue; }
      if (!att || att.peerId === exceptId || !att.ready) continue;
      try { ws.send(text); } catch (_) {}
    }
  }

  async webSocketMessage(ws, message) {
    let att;
    try { att = ws.deserializeAttachment(); } catch (_) { return; }
    if (!att || !att.peerId) return;

    /* Binary KTP/1 Relay Envelope: [0x12, toLen, ...toId, fromLen, ...fromId, ...innerFrame] */
    if (message instanceof ArrayBuffer || ArrayBuffer.isView(message)) {
      const src = message instanceof ArrayBuffer
        ? new Uint8Array(message)
        : new Uint8Array(message.buffer, message.byteOffset, message.byteLength);
      if (src.byteLength < 4 || src[0] !== ENVELOPE_MAGIC) return;
      const toLen = src[1];
      if (2 + toLen + 1 > src.byteLength) return;
      const targetId = dec.decode(src.subarray(2, 2 + toLen));
      const fromLen = src[2 + toLen];
      const payloadOffset = 2 + toLen + 1 + fromLen;
      if (payloadOffset > src.byteLength) return;

      const targetWs = this._getSocketByPeer(targetId);
      if (!targetWs) return;

      // Re-stamp authenticated senderId to prevent spoofing
      const now = Date.now();
      if (!att.lastSeen || now - att.lastSeen > 10000) {
        att.lastSeen = now;
        try { ws.serializeAttachment(att); } catch (_) {}
      }
      const fromBytes = enc.encode(att.peerId);
      const inner = src.subarray(payloadOffset);
      const out = new Uint8Array(2 + toLen + 1 + fromBytes.byteLength + inner.byteLength);
      out[0] = ENVELOPE_MAGIC;
      out[1] = toLen;
      out.set(src.subarray(2, 2 + toLen), 2);
      out[2 + toLen] = fromBytes.byteLength;
      out.set(fromBytes, 3 + toLen);
      out.set(inner, 3 + toLen + fromBytes.byteLength);

      try { targetWs.send(out); } catch (_) {}
      return;
    }

    /* Text JSON signaling */
    let msg;
    try { msg = JSON.parse(String(message)); } catch (_) { return; }
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'ping') {
      const now = Date.now();
      att.lastSeen = now;
      try { ws.serializeAttachment(att); } catch (_) {}
      // Sweep stale zombie sockets left behind by silent proxy/TUN drops
      if (!this._lastSweepAt || now - this._lastSweepAt > 15000) {
        this._lastSweepAt = now;
        for (const other of this.ctx.getWebSockets()) {
          let oAtt;
          try { oAtt = other.deserializeAttachment(); } catch (_) { continue; }
          if (!oAtt || oAtt.peerId === att.peerId || !oAtt.ready) continue;
          if (now - (oAtt.lastSeen || oAtt.joinedAt || 0) > STALE_PEER_MS) {
            oAtt.ready = false;
            try { other.serializeAttachment(oAtt); } catch (_) {}
            this._broadcast(oAtt.peerId, { type: 'peer-leave', id: oAtt.peerId });
            try { other.close(4008, 'stale'); } catch (_) {}
          }
        }
      }
      try { ws.send(JSON.stringify({ type: 'pong', t: msg.t })); } catch (_) {}
      return;
    }

    if (msg.type === 'hello') {
      const now = Date.now();
      att.deviceId = String(msg.deviceId || '').slice(0, 32);
      att.name = String(msg.name || 'Device').slice(0, 48);
      att.os = String(msg.os || 'Web').slice(0, 24);
      att.browser = String(msg.browser || 'Browser').slice(0, 24);
      att.pubKey = msg.pubKey && typeof msg.pubKey === 'object' ? msg.pubKey : null;
      att.ready = true;
      att.lastSeen = now;
      ws.serializeAttachment(att);

      const peers = [];
      let replacedId = '';
      for (const other of this.ctx.getWebSockets()) {
        let oAtt;
        try { oAtt = other.deserializeAttachment(); } catch (_) { continue; }
        if (!oAtt || oAtt.peerId === att.peerId || !oAtt.ready) continue;
        // Deduplicate strictly by persistent deviceId (even after rename) and hand off seamlessly without peer-leave flicker
        const sameInstance = !!(att.deviceId && oAtt.deviceId && oAtt.deviceId === att.deviceId);
        const isStale = now - (oAtt.lastSeen || oAtt.joinedAt || 0) > STALE_PEER_MS;
        if (sameInstance) {
          replacedId = oAtt.peerId;
          oAtt.ready = false;
          try { other.serializeAttachment(oAtt); } catch (_) {}
          try { other.close(4009, 'replaced'); } catch (_) {}
          continue;
        }
        if (isStale) {
          oAtt.ready = false;
          try { other.serializeAttachment(oAtt); } catch (_) {}
          this._broadcast(oAtt.peerId, { type: 'peer-leave', id: oAtt.peerId });
          try { other.close(4008, 'stale'); } catch (_) {}
          continue;
        }
        peers.push(this._publicPeer(oAtt));
      }

      try {
        ws.send(JSON.stringify({
          type: 'welcome',
          selfId: att.peerId,
          roomType: att.roomType,
          roomHint: att.roomHint,
          peers
        }));
      } catch (_) {}

      const joinMsg = { type: 'peer-join', peer: this._publicPeer(att) };
      if (replacedId) joinMsg.replacedId = replacedId;
      this._broadcast(att.peerId, joinMsg);
      return;
    }

    if (msg.type === 'update-profile') {
      if (typeof msg.name === 'string' && msg.name.trim()) {
        att.name = msg.name.trim().slice(0, 48);
        ws.serializeAttachment(att);
        this._broadcast(att.peerId, { type: 'peer-update', peer: this._publicPeer(att) });
      }
      return;
    }

    if (msg.type === 'signal' && typeof msg.to === 'string') {
      const now = Date.now();
      if (!att.lastSeen || now - att.lastSeen > 10000) {
        att.lastSeen = now;
        try { ws.serializeAttachment(att); } catch (_) {}
      }
      const targetWs = this._getSocketByPeer(msg.to);
      if (!targetWs) return;
      try {
        targetWs.send(JSON.stringify({
          type: 'signal',
          from: att.peerId,
          kind: msg.kind,
          payload: msg.payload
        }));
      } catch (_) {}
    }
  }

  _handleLeave(ws) {
    let att;
    try { att = ws.deserializeAttachment(); } catch (_) { return; }
    if (!att || !att.peerId || !att.ready) return;
    att.ready = false;
    try { ws.serializeAttachment(att); } catch (_) {}
    this._broadcast(att.peerId, { type: 'peer-leave', id: att.peerId });
  }

  async webSocketClose(ws) {
    this._handleLeave(ws);
  }

  async webSocketError(ws) {
    this._handleLeave(ws);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/api/health') {
      return jsonResponse({ ok: true, protocol: 'KTP/1', edge: true, version: '4.3.0' });
    }

    if (url.pathname === '/ws') {
      const space = sanitizeSpace(url.searchParams.get('space'));
      let roomName;
      let rt;
      let rh;
      if (space) {
        roomName = `space:${space}`;
        rt = 'space';
        rh = space;
      } else {
        const rawIp =
          request.headers.get('CF-Connecting-IP') ||
          (request.headers.get('X-Forwarded-For') || '').split(',')[0].trim() ||
          'local';
        const ip = normalizeLanIp(rawIp);
        const hash = await sha256Hex(`kwikr-lan-v1:${ip}`);
        roomName = `lan:${hash}`;
        rt = 'lan';
        rh = hash.slice(0, 6).toUpperCase();
      }
      const id = env.KWIKR_ROOM.idFromName(roomName);
      const stub = env.KWIKR_ROOM.get(id);
      const forwardUrl = new URL(request.url);
      forwardUrl.searchParams.set('rt', rt);
      forwardUrl.searchParams.set('rh', rh);
      return stub.fetch(new Request(forwardUrl.toString(), request));
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response('Kwikr worker running', { status: 200 });
  }
};
