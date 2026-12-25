/**
 * Kwikr — KTP/1 Hybrid Dual-Transport & E2EE Protocol Core
 *
 * Designed for proxy-heavy environments (transparent proxy / Clash / TUN / Fake-IP):
 *  - Auto LAN discovery OR 6-digit Personal Space (proxy-IP independent)
 *  - Ephemeral ECDH P-256 + HKDF-SHA-256 + 4-char SAS verification code
 *  - Mandatory AES-256-GCM encryption for file chunks, metadata, and text
 *  - Happy-Eyeballs race: Direct WebRTC DataChannel (3.5s) + E2EE WSS Binary Relay
 *  - Streaming pure-JS SHA-256 integrity verification for arbitrary file sizes
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  const ENVELOPE_MAGIC = 0x12; // Relay envelope: [0x12, toLen, toId, fromLen, fromId, inner...]
  const KTP_MAGIC = 0x4b;      // Inner KTP/1 frame: 'K'
  const KTP_VERSION = 0x01;
  const FRAME_CHUNK = 0x01;
  const FLAG_FIRST = 0x01;
  const FLAG_LAST = 0x02;
  const HEADER_LEN = 28;       // [magic(1), ver(1), type(1), flags(1), txId(8), chunkIdx(4), iv(12)]
  const CHUNK_SIZE = 48 * 1024;
  const WINDOW_SIZE = 16;
  const P2P_TIMEOUT_MS = 3500;
  const ACK_EVERY = 4;

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  /* Pure-JS Streaming SHA-256 (FIPS 180-4) */
  const K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  class Sha256 {
    constructor() {
      this.h = new Uint32Array([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
      ]);
      this.w = new Uint32Array(64);
      this.buf = new Uint8Array(64);
      this.bufLen = 0;
      this.totalLen = 0;
    }

    _compress(block, offset) {
      const w = this.w;
      const h = this.h;
      for (let i = 0; i < 16; i++) {
        const j = offset + i * 4;
        w[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
      }
      for (let i = 16; i < 64; i++) {
        const x = w[i - 15];
        const y = w[i - 2];
        const s0 = (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) >>> 0;
        const s1 = (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) >>> 0;
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (let i = 0; i < 64; i++) {
        const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
        const ch = ((e & f) ^ ((~e) & g)) >>> 0;
        const t1 = (hh + S1 + ch + K256[i] + w[i]) >>> 0;
        const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
        const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        const t2 = (S0 + maj) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
      h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
    }

    update(chunk) {
      const data = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
      let off = 0;
      this.totalLen += data.byteLength;
      if (this.bufLen > 0) {
        const take = Math.min(64 - this.bufLen, data.byteLength);
        this.buf.set(data.subarray(0, take), this.bufLen);
        this.bufLen += take;
        off += take;
        if (this.bufLen === 64) {
          this._compress(this.buf, 0);
          this.bufLen = 0;
        }
      }
      while (off + 64 <= data.byteLength) {
        this._compress(data, off);
        off += 64;
      }
      if (off < data.byteLength) {
        this.buf.set(data.subarray(off), 0);
        this.bufLen = data.byteLength - off;
      }
      return this;
    }

    digestHex() {
      const bitLen = this.totalLen * 8;
      const pad = new Uint8Array(this.bufLen < 56 ? 64 - this.bufLen : 128 - this.bufLen);
      pad[0] = 0x80;
      const dv = new DataView(pad.buffer);
      dv.setUint32(pad.length - 8, Math.floor(bitLen / 0x100000000), false);
      dv.setUint32(pad.length - 4, bitLen >>> 0, false);
      this.update(pad);
      let hex = '';
      for (let i = 0; i < 8; i++) hex += this.h[i].toString(16).padStart(8, '0');
      return hex;
    }
  }

  /* Helpers */
  function bytesToBase64(u8) {
    let s = '';
    for (let i = 0; i < u8.byteLength; i++) s += String.fromCharCode(u8[i]);
    return btoa(s);
  }
  function base64ToBytes(b64) {
    const s = atob(b64);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }
  function randomBytes(n) {
    const u = new Uint8Array(n);
    crypto.getRandomValues(u);
    return u;
  }
  function txIdToBytes(idStr) {
    const out = new Uint8Array(8);
    for (let i = 0; i < 8; i++) {
      out[i] = parseInt(idStr.slice(i * 2, i * 2 + 2), 16) || 0;
    }
    return out;
  }
  function bytesToTxId(u8) {
    let s = '';
    for (let i = 0; i < 8; i++) s += u8[i].toString(16).padStart(2, '0');
    return s;
  }
  function newTxId() {
    return bytesToTxId(randomBytes(8));
  }

  function wrapRelayEnvelope(targetId, inner) {
    const toB = enc.encode(targetId);
    const out = new Uint8Array(2 + toB.byteLength + 1 + inner.byteLength);
    out[0] = ENVELOPE_MAGIC;
    out[1] = toB.byteLength;
    out.set(toB, 2);
    out[2 + toB.byteLength] = 0; // Server overwrites with authenticated senderId
    out.set(inner, 3 + toB.byteLength);
    return out;
  }

  function unwrapRelayEnvelope(buf) {
    const src = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    if (src.byteLength < 4 || src[0] !== ENVELOPE_MAGIC) return null;
    const toLen = src[1];
    if (2 + toLen + 1 > src.byteLength) return null;
    const fromLen = src[2 + toLen];
    const off = 3 + toLen + fromLen;
    if (off > src.byteLength) return null;
    return {
      fromId: dec.decode(src.subarray(3 + toLen, off)),
      inner: src.subarray(off)
    };
  }

  async function deriveSession(privateKey, peerPubJwk) {
    const peerPub = await crypto.subtle.importKey(
      'jwk',
      peerPubJwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
    const sharedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: peerPub },
      privateKey,
      256
    );
    const hkdfBase = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: enc.encode('Kwikr-KTP/1-Salt'),
        info: enc.encode('Kwikr-AES-256-GCM')
      },
      hkdfBase,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    const sasHash = await crypto.subtle.digest('SHA-256', sharedBits);
    const sasBytes = new Uint8Array(sasHash);
    const sas = ((sasBytes[0] << 8) | sasBytes[1]).toString(16).toUpperCase().padStart(4, '0');
    return { aesKey, sas };
  }

  async function encryptJson(aesKey, obj) {
    const iv = randomBytes(12);
    const plain = enc.encode(JSON.stringify(obj));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plain));
    const packed = new Uint8Array(12 + ct.byteLength);
    packed.set(iv, 0);
    packed.set(ct, 12);
    return bytesToBase64(packed);
  }

  async function decryptJson(aesKey, b64) {
    const packed = base64ToBytes(b64);
    const iv = packed.subarray(0, 12);
    const ct = packed.subarray(12);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
    return JSON.parse(dec.decode(plain));
  }

  async function encryptChunkFrame(aesKey, txId, chunkIndex, flags, plainU8) {
    const iv = randomBytes(12);
    const header = new Uint8Array(HEADER_LEN);
    header[0] = KTP_MAGIC;
    header[1] = KTP_VERSION;
    header[2] = FRAME_CHUNK;
    header[3] = flags;
    header.set(txIdToBytes(txId), 4);
    new DataView(header.buffer).setUint32(12, chunkIndex, false);
    header.set(iv, 16);
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: header }, aesKey, plainU8)
    );
    const frame = new Uint8Array(HEADER_LEN + ct.byteLength);
    frame.set(header, 0);
    frame.set(ct, HEADER_LEN);
    return frame;
  }

  async function decryptChunkFrame(aesKey, frameU8) {
    if (frameU8.byteLength < HEADER_LEN + 16 || frameU8[0] !== KTP_MAGIC || frameU8[1] !== KTP_VERSION) {
      throw new Error('Invalid KTP/1 frame header');
    }
    const header = frameU8.subarray(0, HEADER_LEN);
    const type = header[2];
    const flags = header[3];
    const txId = bytesToTxId(header.subarray(4, 12));
    const chunkIndex = new DataView(header.buffer, header.byteOffset, HEADER_LEN).getUint32(12, false);
    const iv = header.subarray(16, 28);
    const ct = frameU8.subarray(HEADER_LEN);
    const plain = new Uint8Array(
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: header }, aesKey, ct)
    );
    return { type, flags, txId, chunkIndex, plain };
  }

  /* Main KwikrClient */
  class KwikrClient {
    constructor(opts) {
      this.opts = Object.assign({
        name: 'Device',
        os: 'Web',
        browser: 'Browser',
        space: '',
        relayUrl: '',
        transportMode: 'auto', // 'auto' | 'relay' | 'p2p'
        autoAcceptInSpace: false
      }, opts || {});

      this.listeners = new Map();
      this.ws = null;
      this.selfId = null;
      this.roomType = 'lan';
      this.roomHint = '';
      this.rttMs = null;
      this.connected = false;
      this.destroyed = false;
      this.reconnectAttempt = 0;
      this.reconnectTimer = null;
      this.pingTimer = null;

      this.ecdhKeys = null;
      this.pubJwk = null;
      this.peers = new Map();     // peerId -> { id, name, os, browser, pubKey, sas, aesKey, route, pc, dc, iceState, candidateType, p2pTimer }
      this.outgoing = new Map();  // txId -> state
      this.incoming = new Map();  // txId -> state
      this.diag = {
        wsState: 'closed',
        lastError: '',
        p2pSupported: typeof RTCPeerConnection === 'function',
        iceProbe: 'idle'
      };
    }

    on(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, new Set());
      this.listeners.get(ev).add(fn);
      return () => this.listeners.get(ev)?.delete(fn);
    }

    _emit(ev, data) {
      const set = this.listeners.get(ev);
      if (!set) return;
      for (const fn of set) {
        try { fn(data); } catch (e) { console.error('[kwikr]', ev, e); }
      }
    }

    async initCrypto() {
      if (this.ecdhKeys) return;
      this.ecdhKeys = await crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' },
        false,
        ['deriveBits']
      );
      this.pubJwk = await crypto.subtle.exportKey('jwk', this.ecdhKeys.publicKey);
    }

    _buildWsUrl() {
      let base = (this.opts.relayUrl || '').trim();
      if (!base) {
        const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
        base = `${proto}//${location.host}/ws`;
      } else if (/^https?:\/\//i.test(base)) {
        base = base.replace(/^http/i, 'ws');
      }
      const u = new URL(base);
      if (this.opts.space) u.searchParams.set('space', this.opts.space);
      if (this.opts.simIp) u.searchParams.set('simIp', this.opts.simIp);
      return u.toString();
    }

    async connect() {
      this.destroyed = false;
      await this.initCrypto();
      this._cleanupSocket();

      const wsUrl = this._buildWsUrl();
      this.diag.wsState = 'connecting';
      this._emit('status', { state: 'connecting' });

      let ws;
      try {
        ws = new WebSocket(wsUrl);
      } catch (err) {
        this.diag.wsState = 'error';
        this.diag.lastError = String(err.message || err);
        this._scheduleReconnect();
        return;
      }
      ws.binaryType = 'arraybuffer';
      this.ws = ws;

      ws.addEventListener('open', () => {
        if (this.ws !== ws) return;
        this.reconnectAttempt = 0;
        this.diag.wsState = 'open';
        this.diag.lastError = '';
        ws.send(JSON.stringify({
          type: 'hello',
          name: this.opts.name,
          os: this.opts.os,
          browser: this.opts.browser,
          pubKey: this.pubJwk
        }));
        clearInterval(this.pingTimer);
        this.pingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'ping', t: performance.now() }));
          }
        }, 20000);
      });

      ws.addEventListener('message', async (e) => {
        if (this.ws !== ws) return;
        if (e.data instanceof ArrayBuffer) {
          const env = unwrapRelayEnvelope(e.data);
          if (env) this._handleBinaryFrame(env.fromId, env.inner, 'relay');
          return;
        }
        let msg;
        try { msg = JSON.parse(e.data); } catch (_) { return; }
        await this._handleJson(msg);
      });

      ws.addEventListener('close', () => {
        if (this.ws !== ws) return;
        this.connected = false;
        this.diag.wsState = 'closed';
        clearInterval(this.pingTimer);
        this._emit('status', { state: 'disconnected' });
        if (!this.destroyed) this._scheduleReconnect();
      });

      ws.addEventListener('error', () => {
        if (this.ws !== ws) return;
        this.diag.lastError = 'WebSocket error';
      });
    }

    _cleanupSocket() {
      clearTimeout(this.reconnectTimer);
      clearInterval(this.pingTimer);
      if (this.ws) {
        try { this.ws.close(); } catch (_) {}
        this.ws = null;
      }
      for (const peer of this.peers.values()) this._teardownPeer(peer);
      this.peers.clear();
      this.connected = false;
    }

    _scheduleReconnect() {
      clearTimeout(this.reconnectTimer);
      const delay = Math.min(8000, 1000 * Math.pow(1.5, this.reconnectAttempt++));
      this.reconnectTimer = setTimeout(() => {
        if (!this.destroyed) this.connect();
      }, delay);
    }

    disconnect() {
      this.destroyed = true;
      this._cleanupSocket();
      this._emit('status', { state: 'disconnected' });
    }

    async switchSpace(space) {
      this.opts.space = (space || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
      await this.connect();
    }

    setTransportMode(mode) {
      this.opts.transportMode = mode;
      for (const peer of this.peers.values()) {
        if (mode === 'relay') {
          this._teardownP2P(peer);
          peer.route = 'relay';
          this._emit('peer-update', this._peerPublic(peer));
        } else if (peer.route !== 'p2p' && (!peer.pc || peer.iceState === 'failed')) {
          this._startP2P(peer);
        }
      }
    }

    updateName(name) {
      this.opts.name = String(name || 'Device').slice(0, 48);
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.ws.send(JSON.stringify({ type: 'update-profile', name: this.opts.name }));
      }
    }

    _sendSignal(to, kind, payload) {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.ws.send(JSON.stringify({ type: 'signal', to, kind, payload }));
      }
    }

    _peerPublic(p) {
      return {
        id: p.id,
        name: p.name,
        os: p.os,
        browser: p.browser,
        sas: p.sas || '----',
        route: p.route,
        iceState: p.iceState || 'idle',
        candidateType: p.candidateType || 'none',
        e2eeReady: !!p.aesKey
      };
    }

    getPeers() {
      return Array.from(this.peers.values()).map((p) => this._peerPublic(p));
    }

    async _registerPeer(raw) {
      if (!raw || !raw.id || raw.id === this.selfId) return;
      const existing = this.peers.get(raw.id);
      if (existing) {
        existing.name = raw.name || existing.name;
        existing.os = raw.os || existing.os;
        existing.browser = raw.browser || existing.browser;
        if (raw.pubKey && !existing.aesKey) {
          existing.pubKey = raw.pubKey;
          await this._derivePeerKey(existing);
        }
        this._emit('peer-update', this._peerPublic(existing));
        return;
      }

      const peer = {
        id: raw.id,
        name: raw.name || 'Device',
        os: raw.os || 'Web',
        browser: raw.browser || 'Browser',
        pubKey: raw.pubKey || null,
        aesKey: null,
        sas: null,
        route: this.opts.transportMode === 'relay' ? 'relay' : 'probing',
        iceState: 'idle',
        candidateType: 'none',
        pc: null,
        dc: null,
        p2pTimer: null,
        makingOffer: false
      };
      this.peers.set(peer.id, peer);
      await this._derivePeerKey(peer);
      this._emit('peer-join', this._peerPublic(peer));

      if (this.opts.transportMode !== 'relay' && this.diag.p2pSupported) {
        this._startP2P(peer);
      }
    }

    async _derivePeerKey(peer) {
      if (!peer.pubKey || !this.ecdhKeys) return;
      try {
        const { aesKey, sas } = await deriveSession(this.ecdhKeys.privateKey, peer.pubKey);
        peer.aesKey = aesKey;
        peer.sas = sas;
        this._emit('peer-update', this._peerPublic(peer));
      } catch (e) {
        console.warn('[kwikr] ECDH derive failed', e);
      }
    }

    _teardownP2P(peer) {
      clearTimeout(peer.p2pTimer);
      peer.p2pTimer = null;
      if (peer.dc) {
        try { peer.dc.close(); } catch (_) {}
        peer.dc = null;
      }
      if (peer.pc) {
        try { peer.pc.close(); } catch (_) {}
        peer.pc = null;
      }
    }

    _teardownPeer(peer) {
      this._teardownP2P(peer);
    }

    /* Happy-Eyeballs WebRTC P2P negotiation with strict 3.5s fallback timer */
    _startP2P(peer) {
      if (!this.diag.p2pSupported || peer.pc) return;
      this.diag.iceProbe = 'probing';
      peer.route = 'probing';
      peer.iceState = 'checking';

      let pc;
      try {
        pc = new RTCPeerConnection({
          iceServers: [
            { urls: 'stun:stun.cloudflare.com:3478' },
            { urls: 'stun:stun.l.google.com:19302' }
          ]
        });
      } catch (_) {
        peer.route = 'relay';
        peer.iceState = 'failed';
        this.diag.iceProbe = 'unavailable';
        this._emit('peer-update', this._peerPublic(peer));
        return;
      }
      peer.pc = pc;

      peer.p2pTimer = setTimeout(() => {
        if (peer.route !== 'p2p') {
          peer.route = 'relay';
          this.diag.iceProbe = 'relay-fallback';
          this._emit('peer-update', this._peerPublic(peer));
        }
      }, P2P_TIMEOUT_MS);

      const bindDc = (dc) => {
        peer.dc = dc;
        dc.binaryType = 'arraybuffer';
        dc.addEventListener('open', async () => {
          clearTimeout(peer.p2pTimer);
          peer.route = 'p2p';
          peer.iceState = 'connected';
          this.diag.iceProbe = 'p2p-direct';
          try {
            const stats = await pc.getStats();
            for (const s of stats.values()) {
              if (s.type === 'candidate-pair' && s.state === 'succeeded') {
                const local = stats.get(s.localCandidateId);
                if (local && local.candidateType) peer.candidateType = local.candidateType;
                break;
              }
            }
          } catch (_) {}
          this._emit('peer-update', this._peerPublic(peer));
        });
        dc.addEventListener('close', () => {
          if (peer.dc === dc) peer.dc = null;
          if (peer.route === 'p2p') {
            peer.route = 'relay';
            this._emit('peer-update', this._peerPublic(peer));
          }
        });
        dc.addEventListener('message', (ev) => {
          if (ev.data instanceof ArrayBuffer) {
            this._handleBinaryFrame(peer.id, new Uint8Array(ev.data), 'p2p');
          }
        });
      };

      pc.addEventListener('icecandidate', (ev) => {
        if (ev.candidate) {
          this._sendSignal(peer.id, 'rtc-ice', ev.candidate.toJSON());
        }
      });

      pc.addEventListener('iceconnectionstatechange', () => {
        peer.iceState = pc.iceConnectionState;
        if (pc.iceConnectionState === 'failed' || pc.iceConnectionState === 'disconnected') {
          if (peer.route !== 'relay') {
            peer.route = 'relay';
            this.diag.iceProbe = 'relay-fallback';
          }
        }
        this._emit('peer-update', this._peerPublic(peer));
      });

      pc.addEventListener('datachannel', (ev) => bindDc(ev.channel));

      // Deterministic offerer to avoid glare
      if (this.selfId && this.selfId < peer.id) {
        bindDc(pc.createDataChannel('ktp-1', { ordered: true }));
        peer.makingOffer = true;
        pc.createOffer()
          .then((offer) => pc.setLocalDescription(offer))
          .then(() => this._sendSignal(peer.id, 'rtc-sdp', pc.localDescription.toJSON()))
          .catch(() => {
            peer.route = 'relay';
            this._emit('peer-update', this._peerPublic(peer));
          })
          .finally(() => { peer.makingOffer = false; });
      }
    }

    async _handleRtcSignal(peer, kind, payload) {
      if (this.opts.transportMode === 'relay') return;
      if (!peer.pc) this._startP2P(peer);
      const pc = peer.pc;
      if (!pc) return;
      try {
        if (kind === 'rtc-sdp') {
          await pc.setRemoteDescription(new RTCSessionDescription(payload));
          if (payload.type === 'offer') {
            const ans = await pc.createAnswer();
            await pc.setLocalDescription(ans);
            this._sendSignal(peer.id, 'rtc-sdp', pc.localDescription.toJSON());
          }
        } else if (kind === 'rtc-ice' && payload) {
          await pc.addIceCandidate(new RTCIceCandidate(payload));
        }
      } catch (_) {}
    }

    async _handleJson(msg) {
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === 'pong') {
        this.rttMs = Math.max(1, Math.round(performance.now() - Number(msg.t || 0)));
        this._emit('rtt', { rttMs: this.rttMs });
        return;
      }
      if (msg.type === 'welcome') {
        this.selfId = msg.selfId;
        this.roomType = msg.roomType;
        this.roomHint = msg.roomHint;
        this.connected = true;
        this._emit('status', {
          state: 'connected',
          selfId: this.selfId,
          roomType: this.roomType,
          roomHint: this.roomHint
        });
        for (const p of msg.peers || []) await this._registerPeer(p);
        return;
      }
      if (msg.type === 'peer-join') {
        await this._registerPeer(msg.peer);
        return;
      }
      if (msg.type === 'peer-update') {
        const peer = this.peers.get(msg.peer?.id);
        if (peer) {
          peer.name = msg.peer.name || peer.name;
          this._emit('peer-update', this._peerPublic(peer));
        }
        return;
      }
      if (msg.type === 'peer-leave') {
        const peer = this.peers.get(msg.id);
        if (peer) {
          this._teardownPeer(peer);
          this.peers.delete(msg.id);
          this._emit('peer-leave', { id: msg.id });
        }
        return;
      }
      if (msg.type === 'signal') {
        const peer = this.peers.get(msg.from);
        if (!peer) return;
        if (msg.kind === 'rtc-sdp' || msg.kind === 'rtc-ice') {
          await this._handleRtcSignal(peer, msg.kind, msg.payload);
          return;
        }
        await this._handleKtpSignal(peer, msg.kind, msg.payload);
      }
    }

    async _sendChunkBinary(peer, tx, frameU8) {
      if (this.opts.transportMode !== 'relay' && peer.dc && peer.dc.readyState === 'open') {
        while (peer.dc.bufferedAmount > 512 * 1024 && !tx.cancelled) {
          await new Promise((r) => setTimeout(r, 15));
        }
        try {
          peer.dc.send(frameU8);
          return 'p2p';
        } catch (_) {}
      }
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        while (this.ws.bufferedAmount > 768 * 1024 && !tx.cancelled) {
          await new Promise((r) => setTimeout(r, 15));
        }
        this.ws.send(wrapRelayEnvelope(peer.id, frameU8));
        return 'relay';
      }
      throw new Error('No transport available');
    }

    /* Send encrypted text / clipboard message */
    async sendText(peerId, text) {
      const peer = this.peers.get(peerId);
      if (!peer || !peer.aesKey) throw new Error('Peer E2EE key not ready');
      const cipher = await encryptJson(peer.aesKey, { text: String(text), ts: Date.now() });
      this._sendSignal(peerId, 'ktp-text', { cipher });
    }

    /* Initiate encrypted file transfer */
    async sendFiles(peerId, files) {
      const peer = this.peers.get(peerId);
      if (!peer || !peer.aesKey) throw new Error('Peer E2EE key not ready');
      const list = Array.from(files || []);
      const txIds = [];
      for (const file of list) {
        const txId = newTxId();
        const tx = {
          txId,
          peerId,
          peerName: peer.name,
          direction: 'out',
          file,
          name: file.name,
          size: file.size,
          mime: file.type || 'application/octet-stream',
          route: peer.route === 'p2p' ? 'p2p' : 'relay',
          totalChunks: Math.max(1, Math.ceil(file.size / CHUNK_SIZE)),
          acked: 0,
          sentBytes: 0,
          cancelled: false,
          status: 'waiting',
          startedAt: Date.now(),
          sha256: ''
        };
        this.outgoing.set(txId, tx);
        const metaCipher = await encryptJson(peer.aesKey, {
          name: tx.name,
          size: tx.size,
          mime: tx.mime,
          totalChunks: tx.totalChunks
        });
        this._sendSignal(peerId, 'ktp-offer', { txId, metaCipher });
        this._emit('tx-update', this._txSummary(tx));
        txIds.push(txId);
      }
      return txIds;
    }

    acceptTransfer(txId) {
      const tx = this.incoming.get(txId);
      if (!tx) return;
      tx.status = 'transferring';
      tx.startedAt = Date.now();
      this._sendSignal(tx.peerId, 'ktp-accept', { txId });
      this._emit('tx-update', this._txSummary(tx));
    }

    rejectTransfer(txId) {
      const tx = this.incoming.get(txId);
      if (!tx) return;
      tx.status = 'rejected';
      this._sendSignal(tx.peerId, 'ktp-reject', { txId });
      this._emit('tx-update', this._txSummary(tx));
      this.incoming.delete(txId);
    }

    cancelTransfer(txId) {
      const out = this.outgoing.get(txId);
      if (out) {
        out.cancelled = true;
        out.status = 'cancelled';
        this._sendSignal(out.peerId, 'ktp-cancel', { txId });
        this._emit('tx-update', this._txSummary(out));
        this.outgoing.delete(txId);
        return;
      }
      const inc = this.incoming.get(txId);
      if (inc) {
        inc.cancelled = true;
        inc.status = 'cancelled';
        this._sendSignal(inc.peerId, 'ktp-cancel', { txId });
        this._emit('tx-update', this._txSummary(inc));
        this.incoming.delete(txId);
      }
    }

    _txSummary(tx) {
      const elapsed = Math.max(0.05, (Date.now() - tx.startedAt) / 1000);
      const bytes = tx.direction === 'out' ? tx.sentBytes : tx.recvBytes || 0;
      const pct = tx.size === 0 ? 100 : Math.min(100, Math.round((bytes / tx.size) * 100));
      return {
        txId: tx.txId,
        peerId: tx.peerId,
        peerName: tx.peerName,
        direction: tx.direction,
        name: tx.name,
        size: tx.size,
        bytes,
        pct,
        speedBps: bytes / elapsed,
        route: tx.route,
        status: tx.status,
        sha256: tx.sha256 || '',
        verified: !!tx.verified,
        blobUrl: tx.blobUrl || ''
      };
    }

    async _handleKtpSignal(peer, kind, payload) {
      if (!payload || !peer.aesKey) return;

      if (kind === 'ktp-text') {
        try {
          const obj = await decryptJson(peer.aesKey, payload.cipher);
          this._emit('text-msg', {
            peerId: peer.id,
            peerName: peer.name,
            sas: peer.sas,
            text: obj.text,
            ts: obj.ts || Date.now()
          });
        } catch (e) {
          console.warn('[kwikr] failed to decrypt text', e);
        }
        return;
      }

      if (kind === 'ktp-offer') {
        let meta;
        try { meta = await decryptJson(peer.aesKey, payload.metaCipher); } catch (_) { return; }
        const tx = {
          txId: payload.txId,
          peerId: peer.id,
          peerName: peer.name,
          direction: 'in',
          name: meta.name || 'file',
          size: Number(meta.size || 0),
          mime: meta.mime || 'application/octet-stream',
          totalChunks: Number(meta.totalChunks || 1),
          route: peer.route === 'p2p' ? 'p2p' : 'relay',
          recvBytes: 0,
          expectedIdx: 0,
          parts: [],
          hasher: new Sha256(),
          status: 'pending',
          startedAt: Date.now(),
          cancelled: false,
          sha256: '',
          verified: false,
          blobUrl: ''
        };
        this.incoming.set(tx.txId, tx);
        if (this.opts.autoAcceptInSpace && this.roomType === 'space') {
          this.acceptTransfer(tx.txId);
        } else {
          this._emit('tx-offer', this._txSummary(tx));
        }
        return;
      }

      if (kind === 'ktp-accept') {
        const tx = this.outgoing.get(payload.txId);
        if (!tx || tx.status !== 'waiting') return;
        tx.status = 'transferring';
        tx.startedAt = Date.now();
        this._emit('tx-update', this._txSummary(tx));
        this._pumpOutgoing(peer, tx);
        return;
      }

      if (kind === 'ktp-reject') {
        const tx = this.outgoing.get(payload.txId);
        if (!tx) return;
        tx.status = 'rejected';
        this._emit('tx-update', this._txSummary(tx));
        this.outgoing.delete(tx.txId);
        return;
      }

      if (kind === 'ktp-ack') {
        const tx = this.outgoing.get(payload.txId);
        if (!tx) return;
        tx.acked = Math.max(tx.acked, Number(payload.nextIdx || 0));
        if (tx._ackWait) { const fn = tx._ackWait; tx._ackWait = null; fn(); }
        return;
      }

      if (kind === 'ktp-done') {
        const tx = this.incoming.get(payload.txId);
        if (!tx) return;
        tx.doneReceived = true;
        tx.senderSha256 = String(payload.sha256 || '');
        if (payload.totalChunks) tx.totalChunks = Number(payload.totalChunks);
        this._tryFinalizeIncoming(peer, tx);
        return;
      }

      if (kind === 'ktp-verified') {
        const tx = this.outgoing.get(payload.txId);
        if (!tx) return;
        tx.verified = !!payload.ok;
        tx.status = payload.ok ? 'done' : 'error';
        this._emit('tx-update', this._txSummary(tx));
        this._emit('tx-complete', this._txSummary(tx));
        this.outgoing.delete(tx.txId);
        return;
      }

      if (kind === 'ktp-cancel') {
        const inc = this.incoming.get(payload.txId);
        if (inc) {
          inc.cancelled = true;
          inc.status = 'cancelled';
          inc.parts = [];
          this._emit('tx-update', this._txSummary(inc));
          this.incoming.delete(payload.txId);
        }
        const out = this.outgoing.get(payload.txId);
        if (out) {
          out.cancelled = true;
          out.status = 'cancelled';
          if (out._ackWait) { const fn = out._ackWait; out._ackWait = null; fn(); }
          this._emit('tx-update', this._txSummary(out));
          this.outgoing.delete(payload.txId);
        }
      }
    }

    async _pumpOutgoing(peer, tx) {
      try {
        const hasher = new Sha256();
        const total = tx.totalChunks;
        for (let idx = 0; idx < total; idx++) {
          if (tx.cancelled) return;
          while (idx - tx.acked >= WINDOW_SIZE && !tx.cancelled) {
            await new Promise((resolve) => {
              tx._ackWait = resolve;
              setTimeout(() => { if (tx._ackWait === resolve) { tx._ackWait = null; resolve(); } }, 500);
            });
          }
          if (tx.cancelled) return;

          const start = idx * CHUNK_SIZE;
          const end = Math.min(tx.size, start + CHUNK_SIZE);
          const slice = end > start ? new Uint8Array(await tx.file.slice(start, end).arrayBuffer()) : new Uint8Array(0);
          hasher.update(slice);

          const flags = (idx === 0 ? FLAG_FIRST : 0) | (idx === total - 1 ? FLAG_LAST : 0);
          const frame = await encryptChunkFrame(peer.aesKey, tx.txId, idx, flags, slice);
          tx.route = await this._sendChunkBinary(peer, tx, frame);
          tx.sentBytes += slice.byteLength;
          if (idx === 0 || idx === total - 1 || (idx & 1) === 0) {
            this._emit('tx-update', this._txSummary(tx));
          }
        }
        tx.sha256 = hasher.digestHex();
        this._sendSignal(peer.id, 'ktp-done', { txId: tx.txId, sha256: tx.sha256, totalChunks: total });
      } catch (err) {
        tx.status = 'error';
        this._emit('tx-update', this._txSummary(tx));
        console.error('[kwikr] send failed:', err);
      }
    }

    _handleBinaryFrame(fromId, frameU8, route) {
      const peer = this.peers.get(fromId);
      if (!peer || !peer.aesKey) return;
      peer.decryptChain = (peer.decryptChain || Promise.resolve()).then(() =>
        this._processBinaryFrameOrdered(peer, frameU8, route)
      ).catch(() => {});
    }

    async _processBinaryFrameOrdered(peer, frameU8, route) {
      let decoded;
      try {
        decoded = await decryptChunkFrame(peer.aesKey, frameU8);
      } catch (e) {
        console.warn('[kwikr] chunk decrypt failed', e);
        return;
      }
      if (decoded.type !== FRAME_CHUNK) return;
      const tx = this.incoming.get(decoded.txId);
      if (!tx || tx.cancelled) return;

      tx.route = route;
      if (decoded.chunkIndex !== tx.expectedIdx) return;
      tx.parts.push(decoded.plain);
      tx.hasher.update(decoded.plain);
      tx.recvBytes += decoded.plain.byteLength;
      tx.expectedIdx++;

      if (tx.expectedIdx % ACK_EVERY === 0 || (decoded.flags & FLAG_LAST)) {
        this._sendSignal(peer.id, 'ktp-ack', { txId: tx.txId, nextIdx: tx.expectedIdx });
      }
      if ((decoded.flags & FLAG_LAST) || tx.expectedIdx === 1 || (tx.expectedIdx & 1) === 0) {
        this._emit('tx-update', this._txSummary(tx));
      }
      this._tryFinalizeIncoming(peer, tx);
    }

    _tryFinalizeIncoming(peer, tx) {
      if (!tx || !tx.doneReceived || tx.finalized || tx.cancelled) return;
      if (tx.expectedIdx < tx.totalChunks) return;
      tx.finalized = true;
      const localHash = tx.hasher.digestHex();
      tx.sha256 = localHash;
      tx.verified = !!tx.senderSha256 && tx.senderSha256 === localHash;
      if (tx.verified) {
        const blob = new Blob(tx.parts, { type: tx.mime });
        tx.blobUrl = URL.createObjectURL(blob);
        tx.status = 'done';
        this._sendSignal(peer.id, 'ktp-verified', { txId: tx.txId, ok: true, sha256: localHash });
        this._emit('tx-complete', this._txSummary(tx));
      } else {
        tx.status = 'error';
        this._sendSignal(peer.id, 'ktp-verified', { txId: tx.txId, ok: false, sha256: localHash });
      }
      tx.parts = [];
      this._emit('tx-update', this._txSummary(tx));
    }
  }

  const api = { KwikrClient, Sha256, CHUNK_SIZE, WINDOW_SIZE };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrProtocol = api;
})(typeof window !== 'undefined' ? window : globalThis);
