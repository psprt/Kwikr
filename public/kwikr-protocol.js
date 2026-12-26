/**
 * Kwikr — KTP/1 Hybrid Dual-Transport & E2EE Protocol Core
 *
 * Designed for proxy-heavy environments (proxy / VPN / TUN / Fake-IP):
 *  - Auto LAN discovery OR 6-digit Personal Space (proxy-IP independent)
 *  - Ephemeral ECDH P-256 + HKDF-SHA-256 + 4-char SAS verification code
 *  - Mandatory AES-256-GCM encryption for file chunks, video frames, metadata, and text
 *  - Happy-Eyeballs race: Direct WebRTC DataChannel (3.5s) + E2EE WSS Binary Relay
 *  - KTP/1 Media: Direct WebRTC MediaStream (4.5s) + E2EE FRAME_VIDEO Relay + Remote Pointer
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
  const FRAME_VIDEO = 0x02;
  const FRAME_AUDIO = 0x03;
  const FLAG_FIRST = 0x01;
  const FLAG_LAST = 0x02;
  const HEADER_LEN = 28;       // [magic(1), ver(1), type(1), flags(1), txId(8), chunkIdx(4), iv(12)]
  const CHUNK_SIZE = 48 * 1024;
  const WINDOW_SIZE = 16;
  const P2P_TIMEOUT_MS = 3500;
  const MEDIA_P2P_TIMEOUT_MS = 4500;
  const VOICE_P2P_TIMEOUT_MS = 4000;
  const MEDIA_RELAY_INTERVAL_MS = 100;
  const MEDIA_MAX_WIDTH = 1280;
  const SHARE_PRESETS = {
    hd: { maxWidth: 1920, idealFps: 30, relayMaxWidth: 1440, relayInterval: 100, quality: 0.78 },
    smooth: { maxWidth: 1280, idealFps: 30, relayMaxWidth: 1280, relayInterval: 100, quality: 0.68 },
    eco: { maxWidth: 960, idealFps: 15, relayMaxWidth: 854, relayInterval: 165, quality: 0.55 }
  };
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

  async function encryptKtpFrame(aesKey, frameType, txId, chunkIndex, flags, plainU8) {
    const iv = randomBytes(12);
    const header = new Uint8Array(HEADER_LEN);
    header[0] = KTP_MAGIC;
    header[1] = KTP_VERSION;
    header[2] = frameType;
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

  function encryptChunkFrame(aesKey, txId, chunkIndex, flags, plainU8) {
    return encryptKtpFrame(aesKey, FRAME_CHUNK, txId, chunkIndex, flags, plainU8);
  }

  function encryptMediaFrame(aesKey, sessionId, seq, mimeFlag, payloadU8) {
    return encryptKtpFrame(aesKey, FRAME_VIDEO, sessionId, seq, mimeFlag, payloadU8);
  }

  function encryptAudioFrame(aesKey, sessionId, seq, flags, payloadU8) {
    return encryptKtpFrame(aesKey, FRAME_AUDIO, sessionId, seq, flags, payloadU8);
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
        deviceId: '',
        name: 'Device',
        os: 'Web',
        browser: 'Browser',
        space: '',
        relayUrl: '',
        transportMode: 'auto', // 'auto' | 'relay' | 'p2p'
        autoAcceptInSpace: false
      }, opts || {});

      this._pongTimer = null;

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
      this.outgoing = new Map();          // txId -> state
      this.incoming = new Map();          // txId -> state
      this.resumableIncoming = new Map(); // fingerprint -> { parts, expectedIdx, recvBytes, totalChunks, mime, name, size }
      this.requestedDrivePaths = new Set(); // auto-accept drive fetches initiated by us
      this.sharedDrive = null;            // { rootName, entries, fileMap }
      this.peerDrives = new Map();        // peerId -> { active, rootName, fileCount, totalSize }
      this._driveListWaiters = new Map(); // reqId -> resolve
      this.outgoingShare = null;
      this.incomingShare = null;
      this.pendingMediaInvite = null;
      this.voiceSession = null;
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
          deviceId: this.opts.deviceId || '',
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
      clearTimeout(this._pongTimer);
      clearInterval(this.pingTimer);
      this._pongTimer = null;
      if (this.ws) {
        try { this.ws.close(); } catch (_) {}
        this.ws = null;
      }
      for (const peer of this.peers.values()) this._teardownPeer(peer);
      this.peers.clear();
      this.peerDrives.clear();
      this._cleanupOutgoingShare('disconnect', false);
      this._cleanupIncomingShare('disconnect', false);
      this._cleanupVoice('disconnect', false);
      this.connected = false;
      this._emit('peers-reset', {});
    }

    ensureAlive() {
      if (this.destroyed) return;
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
        this.reconnectAttempt = 0;
        this.connect();
        return;
      }
      clearTimeout(this._pongTimer);
      try {
        this.ws.send(JSON.stringify({ type: 'ping', t: performance.now() }));
      } catch (_) {
        this.connect();
        return;
      }
      this._pongTimer = setTimeout(() => {
        if (!this.destroyed) {
          this.reconnectAttempt = 0;
          this.connect();
        }
      }, 2500);
    }

    async _requireReadyPeer(peerId, waitMs = 2000) {
      const deadline = Date.now() + waitMs;
      let peer = this.peers.get(peerId);
      while (peer && !peer.aesKey && peer.pubKey && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 40));
        peer = this.peers.get(peerId);
      }
      if (!peer || !peer.aesKey) {
        const err = new Error('对方设备尚未连接就绪，请稍等片刻或确认对方仍在页面内');
        err.code = 'PEER_NOT_READY';
        throw err;
      }
      return peer;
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
        deviceId: p.deviceId || '',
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
      if (raw.deviceId && this.opts.deviceId && raw.deviceId === this.opts.deviceId) return;
      // Deduplicate any stale socket belonging to the same deviceId
      if (raw.deviceId) {
        for (const [oldId, oldPeer] of Array.from(this.peers.entries())) {
          if (oldId !== raw.id && oldPeer.deviceId === raw.deviceId) {
            this._teardownPeer(oldPeer);
            this.peers.delete(oldId);
            this._emit('peer-leave', { id: oldId });
          }
        }
      }
      const existing = this.peers.get(raw.id);
      if (existing) {
        existing.deviceId = raw.deviceId || existing.deviceId;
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
        deviceId: raw.deviceId || '',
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
        if (this.sharedDrive) this._announceDriveToPeer(peer);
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
      this.peerDrives.delete(peer.id);
      if (this.outgoingShare && this.outgoingShare.peerId === peer.id) {
        this._cleanupOutgoingShare('peer-leave', false);
      }
      if (this.incomingShare && this.incomingShare.peerId === peer.id) {
        this._cleanupIncomingShare('peer-leave', false);
      }
      if (this.voiceSession && this.voiceSession.peerId === peer.id) {
        this._cleanupVoice('peer-leave', false);
      }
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
        clearTimeout(this._pongTimer);
        this._pongTimer = null;
        this.rttMs = Math.max(1, Math.round(performance.now() - Number(msg.t || 0)));
        this._emit('rtt', { rttMs: this.rttMs });
        return;
      }
      if (msg.type === 'welcome') {
        this.selfId = msg.selfId;
        this.roomType = msg.roomType;
        this.roomHint = msg.roomHint;
        this.connected = true;
        for (const oldPeer of this.peers.values()) this._teardownPeer(oldPeer);
        this.peers.clear();
        this._emit('peers-reset', {});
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
    async sendText(peerId, text, extraMeta = {}) {
      const peer = await this._requireReadyPeer(peerId);
      const cipher = await encryptJson(peer.aesKey, Object.assign({ text: String(text), ts: Date.now() }, extraMeta));
      this._sendSignal(peerId, 'ktp-text', { cipher });
    }

    async sendHandoff(obj, targetPeerId = null) {
      const targets = targetPeerId
        ? [this.peers.get(targetPeerId)].filter(Boolean)
        : Array.from(this.peers.values());
      for (const peer of targets) {
        if (!peer.aesKey) continue;
        const cipher = await encryptJson(peer.aesKey, Object.assign({ ts: Date.now() }, obj));
        this._sendSignal(peer.id, 'ktp-handoff', { cipher });
      }
    }

    async sendTermBroadcast(obj, targetPeerId = null) {
      const targets = targetPeerId
        ? [this.peers.get(targetPeerId)].filter(Boolean)
        : Array.from(this.peers.values());
      for (const peer of targets) {
        if (!peer.aesKey) continue;
        const cipher = await encryptJson(peer.aesKey, obj);
        this._sendSignal(peer.id, 'ktp-term-bc', { cipher });
      }
    }

    /* Initiate encrypted file transfer with optional metadata flags */
    async sendFiles(peerId, files, extraMeta = {}) {
      const peer = await this._requireReadyPeer(peerId);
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
          name: extraMeta.overrideName || file.name,
          size: file.size,
          mime: file.type || extraMeta.mime || 'application/octet-stream',
          route: peer.route === 'p2p' ? 'p2p' : 'relay',
          totalChunks: Math.max(1, Math.ceil(file.size / CHUNK_SIZE)),
          acked: 0,
          sentBytes: 0,
          resumedFrom: 0,
          cancelled: false,
          status: 'waiting',
          startedAt: Date.now(),
          sha256: '',
          isClipboard: !!extraMeta.isClipboard,
          isFolder: !!extraMeta.isFolder,
          drivePath: extraMeta.drivePath || '',
          isPreview: !!extraMeta.isPreview
        };
        this.outgoing.set(txId, tx);
        const metaCipher = await encryptJson(peer.aesKey, {
          name: tx.name,
          size: tx.size,
          mime: tx.mime,
          totalChunks: tx.totalChunks,
          isClipboard: tx.isClipboard,
          isFolder: tx.isFolder,
          drivePath: tx.drivePath,
          isPreview: tx.isPreview,
          dropCode: extraMeta.dropCode || ''
        });
        this._sendSignal(peerId, 'ktp-offer', { txId, metaCipher });
        this._emit('tx-update', this._txSummary(tx));
        txIds.push(txId);
      }
      return txIds;
    }

    _txFingerprint(peerId, name, size, totalChunks) {
      return `${peerId}:${name}:${size}:${totalChunks}`;
    }

    acceptTransfer(txId) {
      const tx = this.incoming.get(txId);
      if (!tx) return;
      tx.status = 'transferring';
      tx.startedAt = Date.now();
      this._sendSignal(tx.peerId, 'ktp-accept', {
        txId,
        resumeFrom: tx.resumedFrom || 0
      });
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

    cancelTransfer(txId, opts = {}) {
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
        if (opts.keepResume && inc.expectedIdx > 0 && inc.expectedIdx < inc.totalChunks) {
          const fp = this._txFingerprint(inc.peerId, inc.name, inc.size, inc.totalChunks);
          this.resumableIncoming.set(fp, {
            parts: inc.parts.slice(0, inc.expectedIdx),
            expectedIdx: inc.expectedIdx,
            recvBytes: inc.recvBytes,
            totalChunks: inc.totalChunks,
            mime: inc.mime,
            name: inc.name,
            size: inc.size
          });
        }
        inc.cancelled = true;
        inc.status = 'cancelled';
        this._sendSignal(inc.peerId, 'ktp-cancel', { txId });
        this._emit('tx-update', this._txSummary(inc));
        this.incoming.delete(txId);
      }
    }

    pauseIncomingForTest(txId) {
      this.cancelTransfer(txId, { keepResume: true });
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
        mime: tx.mime || 'application/octet-stream',
        bytes,
        pct,
        speedBps: bytes / elapsed,
        route: tx.route,
        status: tx.status,
        sha256: tx.sha256 || '',
        verified: !!tx.verified,
        blobUrl: tx.blobUrl || '',
        resumedFrom: tx.resumedFrom || 0,
        isClipboard: !!tx.isClipboard,
        isFolder: !!tx.isFolder,
        drivePath: tx.drivePath || '',
        isPreview: !!tx.isPreview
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
            ts: obj.ts || Date.now(),
            isClipboard: !!obj.isClipboard,
            dropCode: obj.dropCode || ''
          });
        } catch (e) {
          console.warn('[kwikr] failed to decrypt text', e);
        }
        return;
      }

      if (kind === 'ktp-handoff') {
        try {
          const item = await decryptJson(peer.aesKey, payload.cipher);
          this._emit('handoff-recv', { peerId: peer.id, peerName: peer.name, sas: peer.sas, item });
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-term-bc') {
        try {
          const msg = await decryptJson(peer.aesKey, payload.cipher);
          this._emit('term-bc', { peerId: peer.id, peerName: peer.name, sas: peer.sas, msg });
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-drop-pull') {
        this._emit('drop-pull', { peerId: peer.id, peerName: peer.name });
        return;
      }

      /* KTP/1 Virtual Shared Folder (LAN Drive) */
      if (kind === 'ktp-drive-announce') {
        try {
          const info = await decryptJson(peer.aesKey, payload.cipher);
          if (info && info.active) {
            this.peerDrives.set(peer.id, {
              peerId: peer.id,
              peerName: peer.name,
              active: true,
              rootName: String(info.rootName || 'Shared'),
              fileCount: Number(info.fileCount || 0),
              totalSize: Number(info.totalSize || 0)
            });
          } else {
            this.peerDrives.delete(peer.id);
          }
          this._emit('drive-peers', this.getSharedDrives());
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-drive-list-req') {
        try {
          const req = await decryptJson(peer.aesKey, payload.cipher);
          const entries = this._listLocalDriveDir(req?.dirPath || '');
          const cipher = await encryptJson(peer.aesKey, {
            reqId: req.reqId,
            dirPath: req?.dirPath || '',
            rootName: this.sharedDrive?.rootName || '',
            entries
          });
          this._sendSignal(peer.id, 'ktp-drive-list-res', { cipher });
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-drive-list-res') {
        try {
          const res = await decryptJson(peer.aesKey, payload.cipher);
          const waiter = this._driveListWaiters.get(res?.reqId);
          if (waiter) {
            this._driveListWaiters.delete(res.reqId);
            waiter(res);
          }
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-drive-fetch-req') {
        try {
          const req = await decryptJson(peer.aesKey, payload.cipher);
          if (!this.sharedDrive || !req?.path) return;
          const file = await this._resolveLocalDriveFile(req.path);
          if (!file) return;
          await this.sendFiles(peer.id, [file], {
            drivePath: req.path,
            isPreview: !!req.preview,
            overrideName: file.name
          });
        } catch (err) {
          console.warn('[kwikr] drive fetch failed', err);
        }
        return;
      }

      /* KTP/1 Voice / Intercom signaling */
      if (kind === 'ktp-voice-invite') {
        try {
          const meta = await decryptJson(peer.aesKey, payload.cipher);
          if (!meta || !meta.sessionId) return;
          if (this.voiceSession) this._cleanupVoice('replaced', true);
          this.voiceSession = {
            sessionId: meta.sessionId,
            peerId: peer.id,
            peerName: peer.name,
            peerSas: peer.sas,
            direction: 'in',
            status: 'invited',
            route: 'probing',
            ptt: !!meta.ptt,
            muted: false,
            voicePc: null,
            localStream: null,
            remoteStream: null,
            fallbackTimer: null,
            relayRecorder: null,
            pendingIce: []
          };
          if (this.opts.autoAcceptInSpace && this.roomType === 'space') {
            this.acceptVoice(peer.id).catch(() => {});
          } else {
            this._emit('voice-invite', this._voiceSummary());
          }
        } catch (_) {}
        return;
      }
      if (kind === 'ktp-voice-accept') {
        if (!this.voiceSession || this.voiceSession.sessionId !== payload.sessionId) return;
        this.voiceSession.status = 'connecting';
        this._emit('voice-state', this._voiceSummary());
        await this._beginOutgoingVoice(peer, this.voiceSession);
        return;
      }
      if (kind === 'ktp-voice-reject') {
        if (!this.voiceSession || this.voiceSession.sessionId !== payload.sessionId) return;
        this._cleanupVoice('rejected', false);
        return;
      }
      if (kind === 'ktp-voice-stop') {
        if (!this.voiceSession || this.voiceSession.sessionId !== payload.sessionId) return;
        this._cleanupVoice(payload.reason || 'remote-stop', false);
        return;
      }
      if (kind === 'ktp-voice-sdp') {
        await this._handleVoiceSdp(peer, payload);
        return;
      }
      if (kind === 'ktp-voice-ice') {
        await this._handleVoiceIce(peer, payload);
        return;
      }

      if (kind === 'ktp-offer') {
        let meta;
        try { meta = await decryptJson(peer.aesKey, payload.metaCipher); } catch (_) { return; }
        const name = meta.name || 'file';
        const size = Number(meta.size || 0);
        const totalChunks = Number(meta.totalChunks || 1);
        const fp = this._txFingerprint(peer.id, name, size, totalChunks);
        const prev = this.resumableIncoming.get(fp);

        let parts = [];
        let expectedIdx = 0;
        let recvBytes = 0;
        const hasher = new Sha256();
        let resumedFrom = 0;
        if (prev && prev.expectedIdx > 0 && prev.expectedIdx < totalChunks) {
          parts = prev.parts.slice(0, prev.expectedIdx);
          expectedIdx = prev.expectedIdx;
          recvBytes = prev.recvBytes;
          resumedFrom = expectedIdx;
          for (const chunk of parts) hasher.update(chunk);
        }

        const driveKey = meta.drivePath ? `${peer.id}:${meta.drivePath}` : '';
        const autoDrive = !!(driveKey && this.requestedDrivePaths.has(driveKey));
        if (autoDrive) this.requestedDrivePaths.delete(driveKey);

        const tx = {
          txId: payload.txId,
          peerId: peer.id,
          peerName: peer.name,
          direction: 'in',
          name,
          size,
          mime: meta.mime || 'application/octet-stream',
          totalChunks,
          route: peer.route === 'p2p' ? 'p2p' : 'relay',
          recvBytes,
          expectedIdx,
          resumedFrom,
          parts,
          hasher,
          status: 'pending',
          startedAt: Date.now(),
          cancelled: false,
          sha256: '',
          verified: false,
          blobUrl: '',
          isClipboard: !!meta.isClipboard,
          isFolder: !!meta.isFolder,
          drivePath: meta.drivePath || '',
          isPreview: !!meta.isPreview,
          fingerprint: fp
        };
        this.incoming.set(tx.txId, tx);
        if (autoDrive || tx.isClipboard || (this.opts.autoAcceptInSpace && this.roomType === 'space') || this.opts.autoAcceptAll) {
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
        tx.resumedFrom = Math.max(0, Math.min(tx.totalChunks - 1, Number(payload.resumeFrom || 0)));
        tx.acked = tx.resumedFrom;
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
        return;
      }

      /* KTP/1 Media signaling */
      if (kind === 'ktp-media-invite') {
        let meta;
        try { meta = await decryptJson(peer.aesKey, payload.cipher); } catch (_) { return; }
        if (!meta || !meta.sessionId) return;
        if (this.incomingShare && this.incomingShare.sessionId !== meta.sessionId) {
          this._cleanupIncomingShare('replaced', true);
        }
        this.incomingShare = {
          sessionId: meta.sessionId,
          peerId: peer.id,
          peerName: peer.name,
          sas: peer.sas,
          source: meta.source === 'camera' ? 'camera' : 'screen',
          audio: !!meta.audio,
          status: 'invited',
          route: 'probing',
          mediaPc: null,
          stream: null,
          framesReceived: 0,
          width: 0,
          height: 0,
          fps: 0,
          _fpsCount: 0,
          lastFpsAt: Date.now(),
          pendingIce: []
        };
        this.pendingMediaInvite = this.incomingShare.sessionId;
        if (this.opts.autoAcceptInSpace && this.roomType === 'space') {
          this.acceptScreenShare(this.incomingShare.sessionId);
        } else {
          this._emit('media-invite', this._mediaInSummary());
        }
        return;
      }

      if (kind === 'ktp-media-accept') {
        const share = this.outgoingShare;
        if (!share || share.sessionId !== payload.sessionId || share.peerId !== peer.id) return;
        share.status = 'connecting';
        this._emit('media-out-state', this._mediaOutSummary());
        await this._beginOutgoingMedia(peer, share);
        return;
      }

      if (kind === 'ktp-media-reject') {
        const share = this.outgoingShare;
        if (!share || share.sessionId !== payload.sessionId) return;
        this._cleanupOutgoingShare('rejected', false);
        return;
      }

      if (kind === 'ktp-media-stop') {
        if (this.outgoingShare && this.outgoingShare.sessionId === payload.sessionId) {
          this._cleanupOutgoingShare(payload.reason || 'remote-stop', false);
        }
        if (this.incomingShare && this.incomingShare.sessionId === payload.sessionId) {
          this._cleanupIncomingShare(payload.reason || 'remote-stop', false);
        }
        return;
      }

      if (kind === 'ktp-media-mode') {
        const inc = this.incomingShare;
        if (!inc || inc.sessionId !== payload.sessionId) return;
        if (payload.route === 'relay' || payload.route === 'webrtc') {
          inc.route = payload.route;
          this._emit('media-in-state', this._mediaInSummary());
        }
        return;
      }

      if (kind === 'ktp-media-sdp') {
        await this._handleMediaSdp(peer, payload);
        return;
      }

      if (kind === 'ktp-media-ice') {
        await this._handleMediaIce(peer, payload);
        return;
      }

      if (kind === 'ktp-pointer') {
        try {
          const obj = await decryptJson(peer.aesKey, payload.cipher);
          if (obj && typeof obj.x === 'number' && typeof obj.y === 'number') {
            this._emit('media-pointer', {
              peerId: peer.id,
              peerName: peer.name,
              x: Math.max(0, Math.min(1, obj.x)),
              y: Math.max(0, Math.min(1, obj.y)),
              ts: obj.ts || Date.now()
            });
          }
        } catch (_) {}
      }
    }

    /* KTP/1 Media API & Hybrid Transport */
    _mediaOutSummary() {
      const s = this.outgoingShare;
      if (!s) return null;
      return {
        sessionId: s.sessionId,
        peerId: s.peerId,
        peerName: s.peerName,
        source: s.source,
        audio: !!s.audio,
        status: s.status,
        route: s.route,
        width: s.width || 0,
        height: s.height || 0,
        fps: s.fps || 0,
        framesSent: s.seq || 0
      };
    }

    _mediaInSummary() {
      const s = this.incomingShare;
      if (!s) return null;
      return {
        sessionId: s.sessionId,
        peerId: s.peerId,
        peerName: s.peerName,
        sas: s.sas || '----',
        source: s.source,
        audio: !!s.audio,
        status: s.status,
        route: s.route,
        width: s.width || 0,
        height: s.height || 0,
        fps: s.fps || 0,
        framesReceived: s.framesReceived || 0
      };
    }

    async startScreenShare(peerId, opts = {}) {
      const peer = await this._requireReadyPeer(peerId);
      const source = opts.source === 'camera' ? 'camera' : 'screen';
      const audio = !!opts.audio;
      const qualityKey = SHARE_PRESETS[opts.quality] ? opts.quality : 'smooth';
      const preset = SHARE_PRESETS[qualityKey];
      const facingMode = opts.facingMode || 'environment';

      let stream = opts.stream || null;
      if (!stream) {
        if (!navigator.mediaDevices) throw new Error('MediaDevices API unavailable');
        if (source === 'screen') {
          if (typeof navigator.mediaDevices.getDisplayMedia !== 'function') {
            throw new Error('getDisplayMedia is not supported on this browser');
          }
          stream = await navigator.mediaDevices.getDisplayMedia({
            video: { frameRate: { ideal: preset.idealFps, max: 60 }, width: { ideal: preset.maxWidth } },
            audio
          });
        } else {
          stream = await navigator.mediaDevices.getUserMedia({
            video: {
              facingMode: { ideal: facingMode },
              width: { ideal: preset.maxWidth },
              height: { ideal: Math.round(preset.maxWidth * 9 / 16) }
            },
            audio
          });
        }
      }

      if (this.outgoingShare) this._cleanupOutgoingShare('replaced', true);

      const sessionId = newTxId();
      const vTrack = stream.getVideoTracks()[0];
      const settings = vTrack && typeof vTrack.getSettings === 'function' ? vTrack.getSettings() : {};
      const share = {
        sessionId,
        peerId: peer.id,
        peerName: peer.name,
        source,
        audio,
        qualityKey,
        facingMode,
        stream,
        status: 'inviting',
        route: this.opts.transportMode === 'relay' ? 'relay' : 'probing',
        mediaPc: null,
        fallbackTimer: null,
        relayTimer: null,
        relayVideo: null,
        relayCanvas: null,
        relayCtx: null,
        relayBusy: false,
        relayActive: false,
        seq: 0,
        stopped: false,
        width: settings.width || 0,
        height: settings.height || 0,
        fps: 0,
        _fpsCount: 0,
        lastFpsAt: Date.now()
      };
      this.outgoingShare = share;

      if (vTrack) {
        vTrack.addEventListener('ended', () => {
          if (this.outgoingShare === share && !share.stopped) {
            this.stopScreenShare('track-ended');
          }
        });
      }

      const cipher = await encryptJson(peer.aesKey, { sessionId, source, audio, quality: qualityKey });
      this._sendSignal(peer.id, 'ktp-media-invite', { cipher });
      this._emit('media-out-state', this._mediaOutSummary());
      return this._mediaOutSummary();
    }

    setShareQuality(qualityKey) {
      const s = this.outgoingShare;
      if (!s || !SHARE_PRESETS[qualityKey]) return;
      s.qualityKey = qualityKey;
      if (s.relayActive) {
        this._stopMediaRelayPump(s);
        const peer = this.peers.get(s.peerId);
        if (peer) this._startMediaRelayPump(peer, s);
      }
      this._emit('media-out-state', this._mediaOutSummary());
    }

    async flipShareCamera() {
      const s = this.outgoingShare;
      if (!s || s.source !== 'camera' || !navigator.mediaDevices?.getUserMedia) return;
      const nextFacing = s.facingMode === 'environment' ? 'user' : 'environment';
      const preset = SHARE_PRESETS[s.qualityKey] || SHARE_PRESETS.smooth;
      const nextStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: nextFacing }, width: { ideal: preset.maxWidth } },
        audio: false
      });
      const newTrack = nextStream.getVideoTracks()[0];
      if (!newTrack) return;
      const oldTracks = s.stream ? s.stream.getVideoTracks() : [];
      if (s.mediaPc) {
        const sender = s.mediaPc.getSenders().find((sd) => sd.track && sd.track.kind === 'video');
        if (sender) await sender.replaceTrack(newTrack).catch(() => {});
      }
      for (const t of oldTracks) { try { t.stop(); } catch (_) {} }
      s.stream = nextStream;
      s.facingMode = nextFacing;
      if (s.relayVideo) s.relayVideo.srcObject = nextStream;
      this._emit('media-out-state', this._mediaOutSummary());
    }

    acceptScreenShare(sessionId) {
      const inc = this.incomingShare;
      if (!inc || (sessionId && inc.sessionId !== sessionId)) return;
      if (this.pendingMediaInvite === inc.sessionId) this.pendingMediaInvite = null;
      inc.status = 'connecting';
      this._sendSignal(inc.peerId, 'ktp-media-accept', { sessionId: inc.sessionId });
      this._emit('media-in-state', this._mediaInSummary());
    }

    rejectScreenShare(sessionId) {
      const inc = this.incomingShare;
      if (!inc || (sessionId && inc.sessionId !== sessionId)) return;
      if (this.pendingMediaInvite === inc.sessionId) this.pendingMediaInvite = null;
      this._sendSignal(inc.peerId, 'ktp-media-reject', { sessionId: inc.sessionId });
      this._cleanupIncomingShare('rejected', false);
    }

    stopScreenShare(reason = 'user') {
      if (this.outgoingShare) this._cleanupOutgoingShare(reason, true);
      if (this.incomingShare) this._cleanupIncomingShare(reason, true);
    }

    async sendPointer(peerId, x, y) {
      const peer = this.peers.get(peerId);
      if (!peer || !peer.aesKey) return;
      const cipher = await encryptJson(peer.aesKey, {
        x: Math.max(0, Math.min(1, Number(x) || 0)),
        y: Math.max(0, Math.min(1, Number(y) || 0)),
        ts: Date.now()
      });
      this._sendSignal(peerId, 'ktp-pointer', { cipher });
    }

    _cleanupOutgoingShare(reason, notify) {
      const s = this.outgoingShare;
      if (!s) return;
      s.stopped = true;
      this.outgoingShare = null;
      clearTimeout(s.fallbackTimer);
      s.fallbackTimer = null;
      this._stopMediaRelayPump(s);
      if (s.mediaPc) {
        try { s.mediaPc.close(); } catch (_) {}
        s.mediaPc = null;
      }
      if (s.stream) {
        for (const tr of s.stream.getTracks()) {
          try { tr.stop(); } catch (_) {}
        }
        s.stream = null;
      }
      if (notify) {
        this._sendSignal(s.peerId, 'ktp-media-stop', { sessionId: s.sessionId, reason });
      }
      this._emit('media-ended', { direction: 'out', sessionId: s.sessionId, peerId: s.peerId, reason });
    }

    _cleanupIncomingShare(reason, notify) {
      const s = this.incomingShare;
      if (!s) return;
      if (this.pendingMediaInvite === s.sessionId) this.pendingMediaInvite = null;
      this.incomingShare = null;
      if (s.mediaPc) {
        try { s.mediaPc.close(); } catch (_) {}
        s.mediaPc = null;
      }
      s.stream = null;
      if (notify) {
        this._sendSignal(s.peerId, 'ktp-media-stop', { sessionId: s.sessionId, reason });
      }
      this._emit('media-ended', { direction: 'in', sessionId: s.sessionId, peerId: s.peerId, reason });
    }

    async _beginOutgoingMedia(peer, share) {
      if (share.stopped) return;
      if (this.opts.transportMode === 'relay' || !this.diag.p2pSupported) {
        this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(peer, share);
        return;
      }

      let mediaPc;
      try {
        mediaPc = new RTCPeerConnection({
          iceServers: [
            { urls: 'stun:stun.cloudflare.com:3478' },
            { urls: 'stun:stun.l.google.com:19302' }
          ]
        });
      } catch (_) {
        this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(peer, share);
        return;
      }
      share.mediaPc = mediaPc;

      for (const track of share.stream.getTracks()) {
        mediaPc.addTrack(track, share.stream);
      }

      mediaPc.addEventListener('icecandidate', (ev) => {
        if (ev.candidate && !share.stopped) {
          this._sendSignal(peer.id, 'ktp-media-ice', {
            sessionId: share.sessionId,
            candidate: ev.candidate.toJSON()
          });
        }
      });

      mediaPc.addEventListener('iceconnectionstatechange', () => {
        if (share.stopped || share.mediaPc !== mediaPc) return;
        const st = mediaPc.iceConnectionState;
        if (st === 'connected' || st === 'completed') {
          clearTimeout(share.fallbackTimer);
          share.fallbackTimer = null;
          this._stopMediaRelayPump(share);
          share.route = 'webrtc';
          share.status = 'live';
          this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'webrtc' });
          this._emit('media-out-state', this._mediaOutSummary());
        } else if (st === 'failed' || st === 'disconnected') {
          this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
          this._startMediaRelayPump(peer, share);
        }
      });

      share.fallbackTimer = setTimeout(() => {
        if (share.stopped || share.route === 'webrtc') return;
        this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(peer, share);
      }, MEDIA_P2P_TIMEOUT_MS);

      try {
        const offer = await mediaPc.createOffer();
        if (share.stopped) return;
        await mediaPc.setLocalDescription(offer);
        this._sendSignal(peer.id, 'ktp-media-sdp', {
          sessionId: share.sessionId,
          sdp: mediaPc.localDescription.toJSON()
        });
      } catch (_) {
        this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(peer, share);
      }
    }

    async _handleMediaSdp(peer, payload) {
      if (!payload || !payload.sdp || !payload.sessionId) return;
      if (payload.sdp.type === 'answer') {
        const out = this.outgoingShare;
        if (!out || out.sessionId !== payload.sessionId || !out.mediaPc) return;
        try { await out.mediaPc.setRemoteDescription(new RTCSessionDescription(payload.sdp)); } catch (_) {}
        return;
      }

      if (payload.sdp.type === 'offer') {
        const inc = this.incomingShare;
        if (!inc || inc.sessionId !== payload.sessionId || inc.peerId !== peer.id) return;
        if (this.opts.transportMode === 'relay' || !this.diag.p2pSupported) return;

        let mediaPc = inc.mediaPc;
        if (!mediaPc) {
          try {
            mediaPc = new RTCPeerConnection({
              iceServers: [
                { urls: 'stun:stun.cloudflare.com:3478' },
                { urls: 'stun:stun.l.google.com:19302' }
              ]
            });
          } catch (_) { return; }
          inc.mediaPc = mediaPc;

          mediaPc.addEventListener('icecandidate', (ev) => {
            if (ev.candidate && this.incomingShare === inc) {
              this._sendSignal(peer.id, 'ktp-media-ice', {
                sessionId: inc.sessionId,
                candidate: ev.candidate.toJSON()
              });
            }
          });

          mediaPc.addEventListener('track', (ev) => {
            if (this.incomingShare !== inc) return;
            const stream = (ev.streams && ev.streams[0]) || new MediaStream([ev.track]);
            inc.stream = stream;
            inc.route = 'webrtc';
            inc.status = 'live';
            this._emit('media-in-stream', { ...this._mediaInSummary(), stream });
          });

          mediaPc.addEventListener('iceconnectionstatechange', () => {
            if (this.incomingShare !== inc) return;
            if (mediaPc.iceConnectionState === 'failed' || mediaPc.iceConnectionState === 'disconnected') {
              inc.route = 'relay';
              this._emit('media-in-state', this._mediaInSummary());
            }
          });
        }

        try {
          await mediaPc.setRemoteDescription(new RTCSessionDescription(payload.sdp));
          for (const c of inc.pendingIce || []) {
            try { await mediaPc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {}
          }
          inc.pendingIce = [];
          const ans = await mediaPc.createAnswer();
          await mediaPc.setLocalDescription(ans);
          this._sendSignal(peer.id, 'ktp-media-sdp', {
            sessionId: inc.sessionId,
            sdp: mediaPc.localDescription.toJSON()
          });
        } catch (_) {}
      }
    }

    async _handleMediaIce(peer, payload) {
      if (!payload || !payload.sessionId || !payload.candidate) return;
      const out = this.outgoingShare;
      if (out && out.sessionId === payload.sessionId && out.mediaPc) {
        try { await out.mediaPc.addIceCandidate(new RTCIceCandidate(payload.candidate)); } catch (_) {}
        return;
      }
      const inc = this.incomingShare;
      if (inc && inc.sessionId === payload.sessionId) {
        if (inc.mediaPc && inc.mediaPc.remoteDescription) {
          try { await inc.mediaPc.addIceCandidate(new RTCIceCandidate(payload.candidate)); } catch (_) {}
        } else {
          inc.pendingIce = inc.pendingIce || [];
          inc.pendingIce.push(payload.candidate);
        }
      }
    }

    _stopMediaRelayPump(share) {
      share.relayActive = false;
      if (share.relayTimer) {
        clearInterval(share.relayTimer);
        share.relayTimer = null;
      }
      if (share.relayVideo) {
        try { share.relayVideo.pause(); share.relayVideo.srcObject = null; } catch (_) {}
        share.relayVideo = null;
      }
      share.relayCanvas = null;
      share.relayCtx = null;
      share.relayBusy = false;
    }

    _startMediaRelayPump(peer, share) {
      if (share.stopped || share.relayActive) return;
      share.relayActive = true;
      share.route = 'relay';
      share.status = 'live';
      this._emit('media-out-state', this._mediaOutSummary());

      const video = document.createElement('video');
      video.muted = true;
      video.playsInline = true;
      video.autoplay = true;
      video.srcObject = share.stream;
      video.play().catch(() => {});

      const canvas = document.createElement('canvas');
      const ctx = canvas.getContext('2d', { alpha: false });
      share.relayVideo = video;
      share.relayCanvas = canvas;
      share.relayCtx = ctx;

      const canvasToBlob = (mime, quality) => new Promise((resolve) => {
        try {
          canvas.toBlob((blob) => resolve(blob), mime, quality);
        } catch (_) {
          resolve(null);
        }
      });

      const preset = SHARE_PRESETS[share.qualityKey] || SHARE_PRESETS.smooth;
      share.relayTimer = setInterval(async () => {
        if (share.stopped || !share.relayActive || share.relayBusy) return;
        if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
        if (this.ws.bufferedAmount > 512 * 1024) return;
        const vw = video.videoWidth;
        const vh = video.videoHeight;
        if (!vw || !vh || !peer.aesKey) return;

        share.relayBusy = true;
        try {
          const maxW = preset.relayMaxWidth || MEDIA_MAX_WIDTH;
          const scale = vw > maxW ? maxW / vw : 1;
          const tw = Math.max(2, Math.round(vw * scale));
          const th = Math.max(2, Math.round(vh * scale));
          if (canvas.width !== tw || canvas.height !== th) {
            canvas.width = tw;
            canvas.height = th;
          }
          ctx.drawImage(video, 0, 0, tw, th);

          let blob = await canvasToBlob('image/webp', preset.quality || 0.68);
          let isWebp = !!(blob && blob.type === 'image/webp');
          if (!blob || !blob.size) {
            blob = await canvasToBlob('image/jpeg', Math.min(0.85, (preset.quality || 0.68) + 0.04));
            isWebp = false;
          }
          if (!blob || !blob.size || share.stopped || !share.relayActive) return;

          const bytes = new Uint8Array(await blob.arrayBuffer());
          const seq = share.seq++;
          const frame = await encryptMediaFrame(peer.aesKey, share.sessionId, seq, isWebp ? 1 : 0, bytes);
          if (share.stopped || !share.relayActive || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
          this.ws.send(wrapRelayEnvelope(peer.id, frame));

          share.width = tw;
          share.height = th;
          share._fpsCount++;
          const now = Date.now();
          if (now - share.lastFpsAt >= 1000) {
            share.fps = Math.round((share._fpsCount * 1000) / (now - share.lastFpsAt));
            share._fpsCount = 0;
            share.lastFpsAt = now;
            this._emit('media-out-state', this._mediaOutSummary());
          }
        } catch (err) {
          console.warn('[kwikr] media relay frame error', err);
        } finally {
          share.relayBusy = false;
        }
      }, preset.relayInterval || MEDIA_RELAY_INTERVAL_MS);
    }

    /* KTP/1 Virtual Shared Folder (LAN Drive) */
    setSharedDrive(rootName, entries, fileMap) {
      if (!entries || !entries.length) {
        this.sharedDrive = null;
      } else {
        this.sharedDrive = { rootName: String(rootName || 'Shared'), entries, fileMap };
      }
      for (const peer of this.peers.values()) {
        if (peer.aesKey) this._announceDriveToPeer(peer);
      }
      this._emit('local-drive-change', this.sharedDrive ? {
        rootName: this.sharedDrive.rootName,
        fileCount: this.sharedDrive.entries.filter((e) => !e.isDir).length
      } : null);
    }

    async _announceDriveToPeer(peer) {
      if (!peer || !peer.aesKey) return;
      const payload = this.sharedDrive ? {
        active: true,
        rootName: this.sharedDrive.rootName,
        fileCount: this.sharedDrive.entries.filter((e) => !e.isDir).length,
        totalSize: this.sharedDrive.entries.reduce((acc, e) => acc + (e.isDir ? 0 : (e.size || 0)), 0)
      } : { active: false };
      const cipher = await encryptJson(peer.aesKey, payload);
      this._sendSignal(peer.id, 'ktp-drive-announce', { cipher });
    }

    getSharedDrives() {
      return Array.from(this.peerDrives.values());
    }

    _listLocalDriveDir(dirPath) {
      if (!this.sharedDrive) return [];
      const norm = String(dirPath || '').replace(/^\/+|\/+$/g, '');
      const prefix = norm ? norm + '/' : '';
      const dirs = new Set();
      const out = [];
      for (const e of this.sharedDrive.entries) {
        const ep = String(e.path || '').replace(/^\/+/, '');
        if (!ep.startsWith(prefix)) continue;
        const rest = ep.slice(prefix.length);
        if (!rest) continue;
        const slash = rest.indexOf('/');
        if (slash >= 0) {
          const dname = rest.slice(0, slash);
          if (!dirs.has(dname)) {
            dirs.add(dname);
            out.push({ name: dname, path: prefix + dname, isDir: true, size: 0, type: 'dir', mtime: 0 });
          }
        } else if (!e.isDir) {
          out.push({ name: rest, path: ep, isDir: false, size: e.size || 0, type: e.type || '', mtime: e.mtime || 0 });
        }
      }
      out.sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : (a.isDir ? -1 : 1)));
      return out;
    }

    async _resolveLocalDriveFile(relPath) {
      if (!this.sharedDrive) return null;
      const clean = String(relPath || '').replace(/^\/+/, '');
      const ref = this.sharedDrive.fileMap.get(clean);
      if (!ref) return null;
      if (typeof ref.getFile === 'function') return ref.getFile();
      if (ref instanceof File) return ref;
      return null;
    }

    async listRemoteDrive(peerId, dirPath = '') {
      const peer = await this._requireReadyPeer(peerId);
      const reqId = newTxId();
      const cipher = await encryptJson(peer.aesKey, { reqId, dirPath });
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this._driveListWaiters.delete(reqId);
          reject(new Error('Drive list timeout'));
        }, 7000);
        this._driveListWaiters.set(reqId, (res) => {
          clearTimeout(timer);
          resolve(res);
        });
        this._sendSignal(peerId, 'ktp-drive-list-req', { cipher });
      });
    }

    async fetchRemoteDriveFile(peerId, filePath, opts = {}) {
      const peer = await this._requireReadyPeer(peerId);
      const clean = String(filePath || '').replace(/^\/+/, '');
      this.requestedDrivePaths.add(`${peerId}:${clean}`);
      const cipher = await encryptJson(peer.aesKey, { path: clean, preview: !!opts.preview });
      this._sendSignal(peerId, 'ktp-drive-fetch-req', { cipher });
    }

    /* KTP/1 Encrypted Voice / Intercom */
    _voiceSummary() {
      const v = this.voiceSession;
      if (!v) return null;
      return {
        sessionId: v.sessionId,
        peerId: v.peerId,
        peerName: v.peerName,
        peerSas: v.peerSas || '----',
        direction: v.direction,
        status: v.status,
        route: v.route,
        ptt: !!v.ptt,
        muted: !!v.muted
      };
    }

    async startVoice(peerId, opts = {}) {
      const peer = await this._requireReadyPeer(peerId);
      let stream = opts.stream || null;
      if (!stream) {
        stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true }, video: false });
      }
      if (this.voiceSession) this._cleanupVoice('replaced', true);
      const sessionId = newTxId();
      const v = {
        sessionId,
        peerId: peer.id,
        peerName: peer.name,
        peerSas: peer.sas,
        direction: 'out',
        status: 'inviting',
        route: this.opts.transportMode === 'relay' ? 'relay' : 'probing',
        ptt: !!opts.ptt,
        muted: !!opts.ptt,
        voicePc: null,
        localStream: stream,
        remoteStream: null,
        fallbackTimer: null,
        relayRecorder: null,
        seq: 0,
        pendingIce: []
      };
      for (const tr of stream.getAudioTracks()) tr.enabled = !v.muted;
      this.voiceSession = v;
      const cipher = await encryptJson(peer.aesKey, { sessionId, ptt: v.ptt });
      this._sendSignal(peer.id, 'ktp-voice-invite', { cipher });
      this._emit('voice-state', this._voiceSummary());
      return this._voiceSummary();
    }

    async acceptVoice(peerId, opts = {}) {
      const v = this.voiceSession;
      if (!v || (peerId && v.peerId !== peerId)) return;
      let stream = opts.stream || null;
      if (!stream) {
        try {
          stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true }, video: false });
        } catch (_) {
          stream = null;
        }
      }
      v.localStream = stream;
      v.status = 'connecting';
      this._sendSignal(v.peerId, 'ktp-voice-accept', { sessionId: v.sessionId });
      this._emit('voice-state', this._voiceSummary());
    }

    rejectVoice() {
      const v = this.voiceSession;
      if (!v) return;
      this._sendSignal(v.peerId, 'ktp-voice-reject', { sessionId: v.sessionId });
      this._cleanupVoice('rejected', false);
    }

    stopVoice(reason = 'user') {
      if (this.voiceSession) this._cleanupVoice(reason, true);
    }

    setVoiceMuted(muted) {
      const v = this.voiceSession;
      if (!v) return;
      v.muted = !!muted;
      if (v.localStream) {
        for (const tr of v.localStream.getAudioTracks()) tr.enabled = !v.muted;
      }
      this._emit('voice-state', this._voiceSummary());
    }

    _cleanupVoice(reason, notify) {
      const v = this.voiceSession;
      if (!v) return;
      this.voiceSession = null;
      clearTimeout(v.fallbackTimer);
      if (v.relayRecorder) {
        try { v.relayRecorder.stop(); } catch (_) {}
        v.relayRecorder = null;
      }
      if (v.voicePc) {
        try { v.voicePc.close(); } catch (_) {}
        v.voicePc = null;
      }
      if (v.localStream) {
        for (const tr of v.localStream.getTracks()) { try { tr.stop(); } catch (_) {} }
      }
      if (notify) this._sendSignal(v.peerId, 'ktp-voice-stop', { sessionId: v.sessionId, reason });
      this._emit('voice-ended', { sessionId: v.sessionId, peerId: v.peerId, reason });
    }

    async _beginOutgoingVoice(peer, v) {
      if (this.voiceSession !== v) return;
      if (this.opts.transportMode === 'relay' || !this.diag.p2pSupported) {
        this._startVoiceRelayPump(peer, v);
        return;
      }
      let pc;
      try {
        pc = new RTCPeerConnection({
          iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }, { urls: 'stun:stun.l.google.com:19302' }]
        });
      } catch (_) {
        this._startVoiceRelayPump(peer, v);
        return;
      }
      v.voicePc = pc;
      if (v.localStream) {
        for (const tr of v.localStream.getTracks()) pc.addTrack(tr, v.localStream);
      }
      pc.addEventListener('icecandidate', (ev) => {
        if (ev.candidate && this.voiceSession === v) {
          this._sendSignal(peer.id, 'ktp-voice-ice', { sessionId: v.sessionId, candidate: ev.candidate.toJSON() });
        }
      });
      pc.addEventListener('track', (ev) => {
        if (this.voiceSession !== v) return;
        v.remoteStream = (ev.streams && ev.streams[0]) || new MediaStream([ev.track]);
        v.route = 'webrtc';
        v.status = 'live';
        this._emit('voice-stream', { ...this._voiceSummary(), stream: v.remoteStream });
      });
      pc.addEventListener('iceconnectionstatechange', () => {
        if (this.voiceSession !== v) return;
        if (pc.iceConnectionState === 'connected' || pc.iceConnectionState === 'completed') {
          clearTimeout(v.fallbackTimer);
          v.route = 'webrtc';
          v.status = 'live';
          this._emit('voice-state', this._voiceSummary());
        } else if (pc.iceConnectionState === 'failed') {
          this._startVoiceRelayPump(peer, v);
        }
      });
      v.fallbackTimer = setTimeout(() => {
        if (this.voiceSession === v && v.route !== 'webrtc') this._startVoiceRelayPump(peer, v);
      }, VOICE_P2P_TIMEOUT_MS);
      try {
        const offer = await pc.createOffer({ offerToReceiveAudio: true });
        await pc.setLocalDescription(offer);
        this._sendSignal(peer.id, 'ktp-voice-sdp', { sessionId: v.sessionId, sdp: pc.localDescription.toJSON() });
      } catch (_) {
        this._startVoiceRelayPump(peer, v);
      }
    }

    async _handleVoiceSdp(peer, payload) {
      const v = this.voiceSession;
      if (!v || v.sessionId !== payload?.sessionId || !payload.sdp) return;
      if (payload.sdp.type === 'answer' && v.voicePc) {
        try { await v.voicePc.setRemoteDescription(new RTCSessionDescription(payload.sdp)); } catch (_) {}
        return;
      }
      if (payload.sdp.type === 'offer') {
        if (!v.voicePc) {
          const pc = new RTCPeerConnection({
            iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }, { urls: 'stun:stun.l.google.com:19302' }]
          });
          v.voicePc = pc;
          if (v.localStream) {
            for (const tr of v.localStream.getTracks()) pc.addTrack(tr, v.localStream);
          }
          pc.addEventListener('icecandidate', (ev) => {
            if (ev.candidate && this.voiceSession === v) {
              this._sendSignal(peer.id, 'ktp-voice-ice', { sessionId: v.sessionId, candidate: ev.candidate.toJSON() });
            }
          });
          pc.addEventListener('track', (ev) => {
            if (this.voiceSession !== v) return;
            v.remoteStream = (ev.streams && ev.streams[0]) || new MediaStream([ev.track]);
            v.route = 'webrtc';
            v.status = 'live';
            this._emit('voice-stream', { ...this._voiceSummary(), stream: v.remoteStream });
          });
        }
        try {
          await v.voicePc.setRemoteDescription(new RTCSessionDescription(payload.sdp));
          for (const c of v.pendingIce || []) { try { await v.voicePc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {} }
          v.pendingIce = [];
          const ans = await v.voicePc.createAnswer();
          await v.voicePc.setLocalDescription(ans);
          this._sendSignal(peer.id, 'ktp-voice-sdp', { sessionId: v.sessionId, sdp: v.voicePc.localDescription.toJSON() });
        } catch (_) {}
      }
    }

    async _handleVoiceIce(peer, payload) {
      const v = this.voiceSession;
      if (!v || v.sessionId !== payload?.sessionId || !payload.candidate) return;
      if (v.voicePc && v.voicePc.remoteDescription) {
        try { await v.voicePc.addIceCandidate(new RTCIceCandidate(payload.candidate)); } catch (_) {}
      } else {
        v.pendingIce = v.pendingIce || [];
        v.pendingIce.push(payload.candidate);
      }
    }

    _startVoiceRelayPump(peer, v) {
      if (this.voiceSession !== v || v.relayRecorder) return;
      v.route = 'relay';
      v.status = 'live';
      this._emit('voice-state', this._voiceSummary());
      if (!v.localStream || typeof MediaRecorder !== 'function') return;
      try {
        const rec = new MediaRecorder(v.localStream, { audioBitsPerSecond: 24000 });
        v.relayRecorder = rec;
        rec.ondataavailable = async (ev) => {
          if (this.voiceSession !== v || !ev.data || !ev.data.size || v.muted) return;
          if (!this.ws || this.ws.readyState !== WebSocket.OPEN || !peer.aesKey) return;
          const bytes = new Uint8Array(await ev.data.arrayBuffer());
          const frame = await encryptAudioFrame(peer.aesKey, v.sessionId, (v.seq = (v.seq || 0) + 1), 0, bytes);
          this.ws.send(wrapRelayEnvelope(peer.id, frame));
        };
        rec.start(300);
      } catch (_) {}
    }

    async _pumpOutgoing(peer, tx) {
      try {
        const hasher = new Sha256();
        const total = tx.totalChunks;
        const startIdx = tx.resumedFrom || 0;
        for (let idx = 0; idx < total; idx++) {
          if (tx.cancelled) return;
          const start = idx * CHUNK_SIZE;
          const end = Math.min(tx.size, start + CHUNK_SIZE);
          const slice = end > start ? new Uint8Array(await tx.file.slice(start, end).arrayBuffer()) : new Uint8Array(0);
          hasher.update(slice);

          if (idx < startIdx) {
            tx.sentBytes += slice.byteLength;
            continue;
          }

          while (idx - tx.acked >= WINDOW_SIZE && !tx.cancelled) {
            await new Promise((resolve) => {
              tx._ackWait = resolve;
              setTimeout(() => { if (tx._ackWait === resolve) { tx._ackWait = null; resolve(); } }, 500);
            });
          }
          if (tx.cancelled) return;

          const flags = (idx === 0 ? FLAG_FIRST : 0) | (idx === total - 1 ? FLAG_LAST : 0);
          const frame = await encryptChunkFrame(peer.aesKey, tx.txId, idx, flags, slice);
          tx.route = await this._sendChunkBinary(peer, tx, frame);
          tx.sentBytes += slice.byteLength;
          if (idx === startIdx || idx === total - 1 || (idx & 1) === 0) {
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
      if (decoded.type === FRAME_VIDEO) {
        const inc = this.incomingShare;
        if (!inc || inc.sessionId !== decoded.txId || inc.peerId !== peer.id) return;
        if (inc.route !== 'webrtc') {
          inc.route = 'relay';
          inc.status = 'live';
          inc.framesReceived++;
          inc._fpsCount++;
          const now = Date.now();
          if (now - inc.lastFpsAt >= 1000) {
            inc.fps = Math.round((inc._fpsCount * 1000) / (now - inc.lastFpsAt));
            inc._fpsCount = 0;
            inc.lastFpsAt = now;
          }
          const mime = decoded.flags === 1 ? 'image/webp' : 'image/jpeg';
          const blob = new Blob([decoded.plain], { type: mime });
          this._emit('media-in-frame', {
            sessionId: inc.sessionId,
            blob,
            seq: decoded.chunkIndex,
            framesReceived: inc.framesReceived,
            fps: inc.fps,
            route: 'relay'
          });
        }
        return;
      }

      if (decoded.type === FRAME_AUDIO) {
        const v = this.voiceSession;
        if (v && v.sessionId === decoded.txId && v.peerId === peer.id) {
          this._emit('voice-audio-chunk', { sessionId: v.sessionId, bytes: decoded.plain, seq: decoded.chunkIndex });
        }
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
        if (tx.fingerprint) this.resumableIncoming.delete(tx.fingerprint);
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

  const api = { KwikrClient, Sha256, CHUNK_SIZE, WINDOW_SIZE, FRAME_CHUNK, FRAME_VIDEO, FRAME_AUDIO, SHARE_PRESETS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrProtocol = api;
})(typeof window !== 'undefined' ? window : globalThis);
