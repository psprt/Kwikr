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
  // 48KB payload + 44B KTP/1 header+GCM tag = 49196B (safely under Safari/iPadOS/Firefox 64KB SCTP maxMessageSize!)
  const CHUNK_SIZE = 48 * 1024;
  const WINDOW_SIZE = 48;
  const TX_BATCH = 4;
  const P2P_TIMEOUT_MS = 4000;
  const MEDIA_P2P_TIMEOUT_MS = 7000;
  const VOICE_P2P_TIMEOUT_MS = 4000;
  const MEDIA_RELAY_INTERVAL_MS = 100;
  const MEDIA_MAX_WIDTH = 1440;
  const HEARTBEAT_MS = 10000;
  const SESSION_GRACE_MS = 25000;
  const ICE_DISCONNECT_GRACE_MS = 2800;
  const ICE_RESTART_BACKOFFS = [2500, 7000, 16000];
  const AUDIO_SAMPLE_RATE = 16000;
  const AUDIO_FRAME_SAMPLES = 640; // 40ms @ 16kHz mono
  const DEFAULT_STUN_SERVERS = [
    { urls: 'stun:stun.cloudflare.com:3478' },
    { urls: 'stun:stun.miwifi.com:3478' },
    { urls: 'stun:stun.qq.com:3478' },
    { urls: 'stun:stun.l.google.com:19302' }
  ];
  const SHARE_PRESETS = {
    ultra:  { maxWidth: 0,    idealFps: 30, relayMaxWidth: 1920, relayInterval: 110, quality: 0.85, maxBitrate: 8000000 },
    hd:     { maxWidth: 1920, idealFps: 30, relayMaxWidth: 1440, relayInterval: 100, quality: 0.80, maxBitrate: 4500000 },
    smooth: { maxWidth: 1280, idealFps: 30, relayMaxWidth: 1280, relayInterval: 100, quality: 0.72, maxBitrate: 2200000 },
    eco:    { maxWidth: 960,  idealFps: 15, relayMaxWidth: 960,  relayInterval: 165, quality: 0.58, maxBitrate: 900000 }
  };
  const ACK_EVERY = 8;
  const DC_HIGH_WATER = 1536 * 1024;
  const DC_LOW_WATER = 384 * 1024;
  const WS_HIGH_WATER = 1536 * 1024;

  /* Background-immune timer via inline Blob Worker (avoids 1fps tab throttling) */
  let _bgWorker = null;
  let _bgTimerId = 1;
  const _bgCallbacks = new Map();
  function createBgInterval(fn, ms) {
    try {
      if (!_bgWorker && typeof Worker === 'function' && typeof Blob === 'function' && typeof URL !== 'undefined') {
        const src = 'const m=new Map();onmessage=e=>{const{cmd,id,ms}=e.data;if(cmd==="start"){clearInterval(m.get(id));m.set(id,setInterval(()=>postMessage(id),Math.max(16,ms||100)));}else if(cmd==="stop"){clearInterval(m.get(id));m.delete(id);}};';
        const url = URL.createObjectURL(new Blob([src], { type: 'application/javascript' }));
        _bgWorker = new Worker(url);
        _bgWorker.onmessage = (e) => {
          const cb = _bgCallbacks.get(e.data);
          if (cb) { try { cb(); } catch (_) {} }
        };
      }
      if (_bgWorker) {
        const id = _bgTimerId++;
        _bgCallbacks.set(id, fn);
        _bgWorker.postMessage({ cmd: 'start', id, ms });
        return { kind: 'worker', id };
      }
    } catch (_) {}
    return { kind: 'native', id: setInterval(fn, ms) };
  }
  function clearBgInterval(handle) {
    if (!handle) return;
    if (handle.kind === 'worker' && _bgWorker) {
      _bgCallbacks.delete(handle.id);
      try { _bgWorker.postMessage({ cmd: 'stop', id: handle.id }); } catch (_) {}
    } else if (handle.kind === 'native') {
      clearInterval(handle.id);
    }
  }

  function floatToInt16Resampled(input, inRate, outRate) {
    const ratio = inRate / outRate;
    const outLen = Math.max(1, Math.floor(input.length / ratio));
    const out = new Int16Array(outLen);
    for (let i = 0; i < outLen; i++) {
      const idx = i * ratio;
      const i0 = Math.floor(idx);
      const i1 = Math.min(input.length - 1, i0 + 1);
      const frac = idx - i0;
      const s = Math.max(-1, Math.min(1, input[i0] + (input[i1] - input[i0]) * frac));
      out[i] = s < 0 ? Math.round(s * 0x8000) : Math.round(s * 0x7fff);
    }
    return out;
  }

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
    // Write IV directly inside header[16..28] to avoid extra allocation & copy per frame
    const header = new Uint8Array(HEADER_LEN);
    header[0] = KTP_MAGIC;
    header[1] = KTP_VERSION;
    header[2] = frameType;
    header[3] = flags;
    header.set(txIdToBytes(txId), 4);
    new DataView(header.buffer).setUint32(12, chunkIndex, false);
    const iv = header.subarray(16, 28);
    crypto.getRandomValues(iv);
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
        autoAcceptInSpace: false,
        allowRemoteAvControl: false,
        iceServers: null
      }, opts || {});

      this._pongTimer = null;
      this._pongRetried = false;
      this._connectSeq = 0;
      this._lastRxAt = 0;
      this._pendingStops = [];
      this._nackSent = new Map();
      this._wakeLock = null;
      this._mediaWatchdog = null;

      this.listeners = new Map();
      this.ws = null;
      this.selfId = null;
      this.roomType = 'lan';
      this.roomHint = '';
      this.rttMs = null;
      this.connected = false;
      this.destroyed = false;
      this.replaced = false;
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

    _getRtcConfig() {
      const list = DEFAULT_STUN_SERVERS.slice();
      if (Array.isArray(this.opts.iceServers)) {
        for (const s of this.opts.iceServers) {
          if (s && s.urls) list.push(s);
        }
      }
      return {
        iceServers: list,
        iceCandidatePoolSize: this.peers.size >= 2 ? 1 : 2,
        bundlePolicy: 'max-bundle',
        rtcpMuxPolicy: 'require'
      };
    }

    async _syncWakeLock() {
      const active = !!(this.outgoingShare || this.incomingShare || this.voiceSession);
      try {
        if (active && !this._wakeLock && navigator.wakeLock && typeof navigator.wakeLock.request === 'function') {
          this._wakeLock = await navigator.wakeLock.request('screen');
          this._wakeLock.addEventListener('release', () => { this._wakeLock = null; });
        } else if (!active && this._wakeLock) {
          await this._wakeLock.release().catch(() => {});
          this._wakeLock = null;
        }
      } catch (_) {}
    }

    _scheduleSessionGrace(kind, session) {
      if (!session || session.graceTimer) return;
      session.status = 'reconnecting';
      if (kind === 'media-out') this._emit('media-out-state', this._mediaOutSummary());
      else if (kind === 'media-in') this._emit('media-in-state', this._mediaInSummary());
      else if (kind === 'voice') this._emit('voice-state', this._voiceSummary());

      session.graceTimer = setTimeout(() => {
        session.graceTimer = null;
        if (kind === 'media-out' && this.outgoingShare === session) {
          this._cleanupOutgoingShare('timeout', false);
        } else if (kind === 'media-in' && this.incomingShare === session) {
          this._cleanupIncomingShare('timeout', false);
        } else if (kind === 'voice' && this.voiceSession === session) {
          this._cleanupVoice('timeout', false);
        }
      }, SESSION_GRACE_MS);
    }

    _clearSessionGrace(session) {
      if (session && session.graceTimer) {
        clearTimeout(session.graceTimer);
        session.graceTimer = null;
      }
    }

    _hasActiveMediaSessions() {
      return !!(this.outgoingShare || this.incomingShare || this.voiceSession);
    }

    async connect() {
      this.destroyed = false;
      this.replaced = false;
      const seq = ++this._connectSeq;
      await this.initCrypto();
      if (this.destroyed || seq !== this._connectSeq) return;
      this._cleanupSocket(this._hasActiveMediaSessions());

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
        this._lastRxAt = Date.now();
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
        clearBgInterval(this.pingTimer);
        this.pingTimer = createBgInterval(() => {
          if (ws.readyState !== WebSocket.OPEN) return;
          // Actively detect silent proxy/TUN half-open drops
          if (this._lastRxAt && Date.now() - this._lastRxAt > 24000) {
            try { ws.close(); } catch (_) {}
            return;
          }
          try { ws.send(JSON.stringify({ type: 'ping', t: performance.now() })); } catch (_) {}
        }, HEARTBEAT_MS);
      });

      ws.addEventListener('message', async (e) => {
        if (this.ws !== ws) return;
        this._lastRxAt = Date.now();
        if (e.data instanceof ArrayBuffer) {
          const env = unwrapRelayEnvelope(e.data);
          if (env) this._handleBinaryFrame(env.fromId, env.inner, 'relay');
          return;
        }
        let msg;
        try { msg = JSON.parse(e.data); } catch (_) { return; }
        await this._handleJson(msg);
      });

      ws.addEventListener('close', (ev) => {
        if (this.ws !== ws) return;
        this.connected = false;
        this.diag.wsState = 'closed';
        clearBgInterval(this.pingTimer);
        this.pingTimer = null;
        if (!this.destroyed && this._hasActiveMediaSessions()) {
          if (this.outgoingShare) this._scheduleSessionGrace('media-out', this.outgoingShare);
          if (this.incomingShare) this._scheduleSessionGrace('media-in', this.incomingShare);
          if (this.voiceSession) this._scheduleSessionGrace('voice', this.voiceSession);
        }
        if (!this.destroyed) {
          if (ev && (ev.code === 4009 || ev.reason === 'replaced')) {
            // Stop duplicate reconnect loop — another tab on this same browser profile took over
            this.replaced = true;
            this._emit('status', { state: 'replaced' });
          } else if (!this.replaced) {
            this._emit('status', { state: 'disconnected' });
            this._scheduleReconnect();
          }
        } else {
          this._emit('status', { state: 'disconnected' });
        }
      });

      ws.addEventListener('error', () => {
        if (this.ws !== ws) return;
        this.diag.lastError = 'WebSocket error';
      });
    }

    _cleanupSocket(preserveSessions = false) {
      clearTimeout(this.reconnectTimer);
      clearTimeout(this._pongTimer);
      clearBgInterval(this.pingTimer);
      this.pingTimer = null;
      this._pongTimer = null;
      this._pongRetried = false;
      if (this.ws) {
        try { this.ws.close(); } catch (_) {}
        this.ws = null;
      }
      for (const peer of this.peers.values()) this._teardownPeer(peer, preserveSessions);
      this.peers.clear();
      this.peerDrives.clear();
      if (!preserveSessions) {
        this._cleanupOutgoingShare('disconnect', false);
        this._cleanupIncomingShare('disconnect', false);
        this._cleanupVoice('disconnect', false);
      } else {
        if (this.outgoingShare) this._scheduleSessionGrace('media-out', this.outgoingShare);
        if (this.incomingShare) this._scheduleSessionGrace('media-in', this.incomingShare);
        if (this.voiceSession) this._scheduleSessionGrace('voice', this.voiceSession);
      }
      this.connected = false;
      if (!preserveSessions && this.destroyed) {
        this._emit('peers-reset', {});
      }
    }

    _queueStop(peerDeviceId, kind, sessionId, reason) {
      if (!sessionId || !peerDeviceId) return;
      this._pendingStops.push({ peerDeviceId, kind, sessionId, reason: reason || 'user', ts: Date.now() });
      if (this._pendingStops.length > 24) this._pendingStops.shift();
    }

    _sendThrottledNack(peerId, kind, sessionId) {
      if (!peerId || !sessionId) return;
      const key = `${kind}:${sessionId}`;
      const now = Date.now();
      const prev = this._nackSent.get(key) || 0;
      if (now - prev < 1500) return;
      this._nackSent.set(key, now);
      if (this._nackSent.size > 64) {
        for (const [k, t] of this._nackSent.entries()) {
          if (now - t > 10000) this._nackSent.delete(k);
        }
      }
      this._sendSignal(peerId, kind, { sessionId, reason: 'not-found' });
    }

    ensureAlive() {
      if (this.destroyed || this.replaced) return;
      if (this.ws && this.ws.readyState === WebSocket.CONNECTING) return;
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
        this.reconnectAttempt = 0;
        this.connect();
        return;
      }
      if (this._lastRxAt && Date.now() - this._lastRxAt < 8000) return;
      clearTimeout(this._pongTimer);
      const sendProbe = () => {
        try {
          this.ws.send(JSON.stringify({ type: 'ping', t: performance.now() }));
        } catch (_) {
          this.connect();
          return false;
        }
        return true;
      };
      if (!sendProbe()) return;
      this._pongTimer = setTimeout(() => {
        if (this.destroyed) return;
        if (this._lastRxAt && Date.now() - this._lastRxAt < 9000) return;
        if (!this._pongRetried) {
          this._pongRetried = true;
          if (!sendProbe()) return;
          this._pongTimer = setTimeout(() => {
            if (!this.destroyed && !(this._lastRxAt && Date.now() - this._lastRxAt < 9000)) {
              this.reconnectAttempt = 0;
              this.connect();
            }
          }, 10000);
        } else {
          this._pongRetried = false;
          this.reconnectAttempt = 0;
          this.connect();
        }
      }, 10000);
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

    _scheduleReconnect(minDelayMs = 0) {
      clearTimeout(this.reconnectTimer);
      const jitter = Math.floor(Math.random() * 500);
      const delay = Math.min(8000, Math.max(minDelayMs, 1000 * Math.pow(1.5, this.reconnectAttempt++))) + jitter;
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
        try { this.ws.send(JSON.stringify({ type: 'signal', to, kind, payload })); } catch (_) {}
      }
    }

    _sendWsBinary(targetId, innerFrame) {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return false;
      try {
        this.ws.send(wrapRelayEnvelope(targetId, innerFrame));
        return true;
      } catch (_) {
        return false;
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

    _refreshDiagIceProbe() {
      if (!this.diag.p2pSupported) {
        this.diag.iceProbe = 'unavailable';
        return;
      }
      const total = this.peers.size;
      if (!total) {
        this.diag.iceProbe = 'idle';
        return;
      }
      let p2p = 0;
      let probing = 0;
      for (const p of this.peers.values()) {
        if (p.route === 'p2p') p2p++;
        else if (p.route === 'probing') probing++;
      }
      if (p2p > 0) {
        this.diag.iceProbe = p2p === total ? 'p2p-direct' : `p2p-direct (${p2p}/${total})`;
      } else if (probing > 0) {
        this.diag.iceProbe = 'probing';
      } else {
        this.diag.iceProbe = 'relay-fallback';
      }
    }

    _recordP2PFlap(peer) {
      const now = Date.now();
      const arr = Array.isArray(peer.p2pFlapTimes) ? peer.p2pFlapTimes : [];
      const kept = arr.filter((t) => now - t < 30000);
      kept.push(now);
      peer.p2pFlapTimes = kept;
      if (kept.length >= 2) {
        peer.p2pCooldownUntil = now + 60000;
      }
    }

    _scheduleP2PStart(peer) {
      if (this.opts.transportMode === 'relay' || !this.diag.p2pSupported || peer.pc) return;
      clearTimeout(peer.p2pStartTimer);
      const delay = this.peers.size > 1 ? Math.min(1800, (this.peers.size - 1) * 350) : 0;
      if (delay <= 0) {
        this._startP2P(peer);
        return;
      }
      peer.p2pStartTimer = setTimeout(() => {
        peer.p2pStartTimer = null;
        if (!this.destroyed && this.opts.transportMode !== 'relay' && this.peers.has(peer.id) && !peer.pc) {
          this._startP2P(peer);
        }
      }, delay);
    }

    async _registerPeer(raw) {
      if (!raw || !raw.id || raw.id === this.selfId) return;
      if (raw.deviceId && this.opts.deviceId && raw.deviceId === this.opts.deviceId) return;
      // Deduplicate any stale socket belonging to the same deviceId (even after rename)
      if (raw.deviceId) {
        for (const [oldId, oldPeer] of Array.from(this.peers.entries())) {
          if (oldId !== raw.id && oldPeer.deviceId === raw.deviceId) {
            this._teardownPeer(oldPeer, true);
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
        p2pDownTimer: null,
        p2pStartTimer: null,
        p2pRestartTimer: null,
        p2pRestartAttempt: 0,
        p2pFlapTimes: [],
        p2pCooldownUntil: 0,
        pendingIce: [],
        makingOffer: false,
        ignoreOffer: false
      };
      this.peers.set(peer.id, peer);
      await this._derivePeerKey(peer);
      this._emit('peer-join', this._peerPublic(peer));
      // Flush any stop signals queued while disconnected / reconnecting
      if (peer.deviceId && this._pendingStops && this._pendingStops.length) {
        const now = Date.now();
        const remain = [];
        for (const item of this._pendingStops) {
          if (now - item.ts > 60000) continue;
          if (item.peerDeviceId === peer.deviceId) {
            this._sendSignal(peer.id, item.kind, { sessionId: item.sessionId, reason: item.reason });
          } else {
            remain.push(item);
          }
        }
        this._pendingStops = remain;
      }

      if (this.opts.transportMode !== 'relay' && this.diag.p2pSupported) {
        this._scheduleP2PStart(peer);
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
        this._tryRebindSessions(peer);
      } catch (e) {
        console.warn('[kwikr] ECDH derive failed', e);
      }
    }

    _tryRebindSessions(peer) {
      if (!peer || !peer.aesKey) return;
      const match = (s) => s && (
        s.peerId === peer.id ||
        (peer.deviceId && s.peerDeviceId && s.peerDeviceId === peer.deviceId)
      );
      if (match(this.outgoingShare)) {
        const s = this.outgoingShare;
        const rebound = s.peerId !== peer.id || s.status === 'reconnecting';
        s.peerId = peer.id;
        s.peerName = peer.name;
        this._clearSessionGrace(s);
        if (rebound) {
          s.status = 'live';
          this._sendSignal(peer.id, 'ktp-media-resume', { sessionId: s.sessionId, route: s.route });
          if (s.route === 'relay') {
            this._stopMediaRelayPump(s);
            this._startMediaRelayPump(peer, s);
            if (s.audio) this._startScreenAudioRelay(peer, s);
          } else if (s.mediaPc && s.mediaPc.iceConnectionState === 'disconnected') {
            this._scheduleMediaIceRestart(peer, s, true);
          }
          this._emit('media-out-state', this._mediaOutSummary());
        }
      }
      if (match(this.incomingShare)) {
        const inc = this.incomingShare;
        const rebound = inc.peerId !== peer.id || inc.status === 'reconnecting';
        inc.peerId = peer.id;
        inc.peerName = peer.name;
        inc.sas = peer.sas;
        this._clearSessionGrace(inc);
        if (rebound) {
          inc.status = 'live';
          this._sendSignal(peer.id, 'ktp-media-resume', { sessionId: inc.sessionId, route: inc.route });
          this._emit('media-in-state', this._mediaInSummary());
        }
      }
      if (match(this.voiceSession)) {
        const v = this.voiceSession;
        const rebound = v.peerId !== peer.id || v.status === 'reconnecting';
        v.peerId = peer.id;
        v.peerName = peer.name;
        v.peerSas = peer.sas;
        this._clearSessionGrace(v);
        if (rebound) {
          v.status = 'live';
          this._sendSignal(peer.id, 'ktp-voice-resume', { sessionId: v.sessionId, route: v.route });
          if (v.route === 'relay') {
            this._stopVoiceRelayPump(v);
            this._startVoiceRelayPump(peer, v);
          } else if (v.voicePc && v.voicePc.iceConnectionState === 'disconnected' && v.direction === 'out') {
            this._scheduleVoiceIceRestart(peer, v, true);
          }
          this._emit('voice-state', this._voiceSummary());
        }
      }
    }

    _teardownP2P(peer) {
      clearTimeout(peer.p2pTimer);
      peer.p2pTimer = null;
      clearTimeout(peer.p2pDownTimer);
      peer.p2pDownTimer = null;
      clearTimeout(peer.p2pStartTimer);
      peer.p2pStartTimer = null;
      clearTimeout(peer.p2pRestartTimer);
      peer.p2pRestartTimer = null;
      peer.pendingIce = [];
      peer.makingOffer = false;
      peer.ignoreOffer = false;
      if (peer.mediaDc) {
        try { peer.mediaDc.close(); } catch (_) {}
        peer.mediaDc = null;
      }
      if (peer.dc) {
        try { peer.dc.close(); } catch (_) {}
        peer.dc = null;
      }
      if (peer.pc) {
        try { peer.pc.close(); } catch (_) {}
        peer.pc = null;
      }
    }

    _teardownPeer(peer, preserveSessions = false) {
      this._teardownP2P(peer);
      this.peerDrives.delete(peer.id);
      if (preserveSessions) {
        if (this.outgoingShare && this.outgoingShare.peerId === peer.id) {
          this._scheduleSessionGrace('media-out', this.outgoingShare);
        }
        if (this.incomingShare && this.incomingShare.peerId === peer.id) {
          this._scheduleSessionGrace('media-in', this.incomingShare);
        }
        if (this.voiceSession && this.voiceSession.peerId === peer.id) {
          this._scheduleSessionGrace('voice', this.voiceSession);
        }
      } else {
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
    }

    /* Happy-Eyeballs WebRTC P2P negotiation with strict 4.0s fallback timer */
    _startP2P(peer) {
      if (!this.diag.p2pSupported || peer.pc) return;
      peer.route = 'probing';
      peer.iceState = 'checking';
      this._refreshDiagIceProbe();

      let pc;
      try {
        pc = new RTCPeerConnection(this._getRtcConfig());
      } catch (_) {
        peer.route = 'relay';
        peer.iceState = 'failed';
        this._refreshDiagIceProbe();
        this._emit('peer-update', this._peerPublic(peer));
        return;
      }
      peer.pc = pc;

      peer.p2pTimer = setTimeout(() => {
        if (peer.route !== 'p2p') {
          peer.route = 'relay';
          this._refreshDiagIceProbe();
          this._emit('peer-update', this._peerPublic(peer));
        }
      }, P2P_TIMEOUT_MS);

      const bindDc = (dc) => {
        dc.binaryType = 'arraybuffer';
        try { dc.bufferedAmountLowThreshold = DC_LOW_WATER; } catch (_) {}
        if (dc.label === 'ktp-media') {
          peer.mediaDc = dc;
          dc.addEventListener('close', () => { if (peer.mediaDc === dc) peer.mediaDc = null; });
          dc.addEventListener('message', (ev) => {
            if (ev.data instanceof ArrayBuffer) {
              this._handleBinaryFrame(peer.id, new Uint8Array(ev.data), 'p2p');
            }
          });
          return;
        }
        peer.dc = dc;
        dc.addEventListener('open', async () => {
          clearTimeout(peer.p2pTimer);
          if (peer.p2pCooldownUntil && Date.now() < peer.p2pCooldownUntil) {
            return;
          }
          peer.route = 'p2p';
          peer.iceState = 'connected';
          this._refreshDiagIceProbe();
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
            this._refreshDiagIceProbe();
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
        if (peer.pc !== pc) return;
        const prevIce = peer.iceState;
        const prevRoute = peer.route;
        const st = pc.iceConnectionState;
        peer.iceState = st;
        if (st === 'connected' || st === 'completed') {
          clearTimeout(peer.p2pRestartTimer);
          peer.p2pRestartTimer = null;
          clearTimeout(peer.p2pDownTimer);
          peer.p2pDownTimer = null;
          peer.p2pRestartAttempt = 0;
          // Restore P2P badge if DataChannel survived a brief blip (skip during flap cooldown)
          if (peer.dc && peer.dc.readyState === 'open' && peer.route !== 'p2p' && !(peer.p2pCooldownUntil && Date.now() < peer.p2pCooldownUntil)) {
            clearTimeout(peer.p2pTimer);
            peer.route = 'p2p';
            this._refreshDiagIceProbe();
            pc.getStats().then((stats) => {
              for (const s of stats.values()) {
                if (s.type === 'candidate-pair' && s.state === 'succeeded') {
                  const local = stats.get(s.localCandidateId);
                  if (local && local.candidateType) peer.candidateType = local.candidateType;
                  break;
                }
              }
              this._emit('peer-update', this._peerPublic(peer));
            }).catch(() => {});
          }
        } else if (st === 'disconnected') {
          // 2.8s hysteresis before flipping peer.route from p2p -> relay on brief proxy/Wi-Fi jitter
          if (peer.route === 'p2p' && !peer.p2pDownTimer) {
            peer.p2pDownTimer = setTimeout(() => {
              peer.p2pDownTimer = null;
              if (peer.pc === pc && pc.iceConnectionState === 'disconnected' && peer.route !== 'relay') {
                peer.route = 'relay';
                this._recordP2PFlap(peer);
                this._refreshDiagIceProbe();
                this._emit('peer-update', this._peerPublic(peer));
              }
            }, ICE_DISCONNECT_GRACE_MS);
          }
        } else if (st === 'failed') {
          clearTimeout(peer.p2pDownTimer);
          peer.p2pDownTimer = null;
          if (peer.route !== 'relay') {
            peer.route = 'relay';
            this._recordP2PFlap(peer);
            this._refreshDiagIceProbe();
          }
          const inCooldown = !!(peer.p2pCooldownUntil && Date.now() < peer.p2pCooldownUntil);
          if (!inCooldown && this.opts.transportMode !== 'relay' && (peer.p2pRestartAttempt || 0) < 2) {
            peer.p2pRestartAttempt = (peer.p2pRestartAttempt || 0) + 1;
            clearTimeout(peer.p2pRestartTimer);
            peer.p2pRestartTimer = setTimeout(() => {
              peer.p2pRestartTimer = null;
              if (peer.pc !== pc || this.opts.transportMode === 'relay' || !this.peers.has(peer.id)) return;
              if (pc.iceConnectionState === 'connected' || pc.iceConnectionState === 'completed') return;
              try {
                if (typeof pc.restartIce === 'function') pc.restartIce();
                if (this.selfId && this.selfId < peer.id && pc.signalingState === 'stable') {
                  peer.makingOffer = true;
                  pc.createOffer({ iceRestart: true })
                    .then((offer) => pc.setLocalDescription(offer))
                    .then(() => this._sendSignal(peer.id, 'rtc-sdp', pc.localDescription.toJSON()))
                    .catch(() => {})
                    .finally(() => { peer.makingOffer = false; });
                }
              } catch (_) {}
            }, 1800 * peer.p2pRestartAttempt);
          }
        }
        if (peer.route !== prevRoute || peer.iceState !== prevIce) {
          this._emit('peer-update', this._peerPublic(peer));
        }
      });

      pc.addEventListener('datachannel', (ev) => bindDc(ev.channel));

      // Deterministic offerer to avoid glare: dual-channel KTP/1 (reliable ordered file + unreliable low-latency media)
      if (this.selfId && this.selfId < peer.id) {
        bindDc(pc.createDataChannel('ktp-1', { ordered: true }));
        try { bindDc(pc.createDataChannel('ktp-media', { ordered: false, maxRetransmits: 0 })); } catch (_) {}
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
        if (kind === 'rtc-sdp' && payload) {
          const polite = !!(this.selfId && this.selfId > peer.id);
          const readyForOffer = !peer.makingOffer && (pc.signalingState === 'stable');
          const offerCollision = payload.type === 'offer' && !readyForOffer;
          peer.ignoreOffer = !polite && offerCollision;
          if (peer.ignoreOffer) return;
          if (offerCollision) {
            try { await pc.setLocalDescription({ type: 'rollback' }); } catch (_) {}
          }
          await pc.setRemoteDescription(new RTCSessionDescription(payload));
          const queued = peer.pendingIce || [];
          peer.pendingIce = [];
          for (const c of queued) {
            try { await pc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {}
          }
          if (payload.type === 'offer') {
            const ans = await pc.createAnswer();
            await pc.setLocalDescription(ans);
            this._sendSignal(peer.id, 'rtc-sdp', pc.localDescription.toJSON());
          }
        } else if (kind === 'rtc-ice' && payload) {
          if (pc.remoteDescription && pc.remoteDescription.type) {
            try { await pc.addIceCandidate(new RTCIceCandidate(payload)); } catch (_) {}
          } else {
            peer.pendingIce = peer.pendingIce || [];
            if (peer.pendingIce.length < 64) peer.pendingIce.push(payload);
          }
        }
      } catch (_) {}
    }

    async _handleJson(msg) {
      if (!msg || typeof msg !== 'object') return;
      if (msg.type === 'pong') {
        clearTimeout(this._pongTimer);
        this._pongTimer = null;
        this._pongRetried = false;
        this.rttMs = Math.max(1, Math.round(performance.now() - Number(msg.t || 0)));
        this._emit('rtt', { rttMs: this.rttMs });
        return;
      }
      if (msg.type === 'welcome') {
        this.selfId = msg.selfId;
        this.roomType = msg.roomType;
        this.roomHint = msg.roomHint;
        this.connected = true;
        const keep = this._hasActiveMediaSessions();
        const incomingPeers = msg.peers || [];
        const incomingIds = new Set(incomingPeers.map((p) => p && p.id).filter(Boolean));
        // Reconcile smoothly instead of flashing empty peer grid on reconnect
        for (const [oldId, oldPeer] of Array.from(this.peers.entries())) {
          if (!incomingIds.has(oldId)) {
            this._teardownPeer(oldPeer, keep);
            this.peers.delete(oldId);
            this._emit('peer-leave', { id: oldId });
          }
        }
        this._emit('peers-sync', { ids: Array.from(incomingIds) });
        this._emit('status', {
          state: 'connected',
          selfId: this.selfId,
          roomType: this.roomType,
          roomHint: this.roomHint
        });
        for (const p of incomingPeers) await this._registerPeer(p);
        this._refreshDiagIceProbe();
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
          this._teardownPeer(peer, this._hasActiveMediaSessions());
          this.peers.delete(msg.id);
          this._refreshDiagIceProbe();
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

    _waitDcDrain(dc, tx) {
      return new Promise((resolve) => {
        if (!dc || dc.readyState !== 'open' || dc.bufferedAmount <= DC_LOW_WATER || tx.cancelled) {
          resolve();
          return;
        }
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(tm);
          try { dc.removeEventListener('bufferedamountlow', finish); } catch (_) {}
          resolve();
        };
        const tm = setTimeout(finish, 120);
        try { dc.addEventListener('bufferedamountlow', finish, { once: true }); } catch (_) { finish(); }
      });
    }

    _sendMediaBinary(peer, frameU8) {
      // KTP/1 Fast Lane: send real-time audio/video directly over P2P DataChannel when within SCTP maxMessageSize
      if (this.opts.transportMode !== 'relay') {
        const sctpMax = (peer.pc && peer.pc.sctp && peer.pc.sctp.maxMessageSize) ? peer.pc.sctp.maxMessageSize - 64 : 64000;
        if (frameU8.byteLength <= Math.max(16384, sctpMax)) {
          const mdc = peer.mediaDc && peer.mediaDc.readyState === 'open' ? peer.mediaDc : null;
          if (mdc && mdc.bufferedAmount < 512 * 1024) {
            try { mdc.send(frameU8); return true; } catch (_) {}
          }
          const dc = peer.dc && peer.dc.readyState === 'open' ? peer.dc : null;
          if (dc && dc.bufferedAmount < 384 * 1024) {
            try { dc.send(frameU8); return true; } catch (_) {}
          }
        }
      }
      return this._sendWsBinary(peer.id, frameU8);
    }

    async _sendChunkBinary(peer, tx, frameU8) {
      if (this.opts.transportMode !== 'relay' && peer.dc && peer.dc.readyState === 'open') {
        while (peer.dc.bufferedAmount > DC_HIGH_WATER && !tx.cancelled) {
          await this._waitDcDrain(peer.dc, tx);
        }
        try {
          peer.dc.send(frameU8);
          return 'p2p';
        } catch (_) {}
      }
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        while (this.ws.bufferedAmount > WS_HIGH_WATER && !tx.cancelled) {
          await new Promise((r) => setTimeout(r, 10));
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
      if (!payload) return;

      // Always honor plaintext stop/reject even if ECDH aesKey isn't ready yet
      if (kind === 'ktp-voice-stop') {
        if (this.voiceSession && this.voiceSession.sessionId === payload.sessionId) {
          this._cleanupVoice(payload.reason || 'remote-stop', false);
        }
        return;
      }
      if (kind === 'ktp-voice-reject') {
        if (this.voiceSession && this.voiceSession.sessionId === payload.sessionId) {
          this._cleanupVoice(payload.reason || 'rejected', false);
        }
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
      if (kind === 'ktp-media-reject') {
        const share = this.outgoingShare;
        if (share && share.sessionId === payload.sessionId) {
          this._cleanupOutgoingShare(payload.reason || 'rejected', false);
        }
        return;
      }

      if (!peer.aesKey) return;

      if (kind === 'ktp-text') {
        try {
          const obj = await decryptJson(peer.aesKey, payload.cipher);
          this._emit('text-msg', {
            peerId: peer.id,
            peerName: peer.name,
            sas: peer.sas,
            text: obj.text,
            replyTo: obj.replyTo && typeof obj.replyTo === 'object' ? obj.replyTo : null,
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
          if (this.voiceSession && this.voiceSession.sessionId !== meta.sessionId) {
            this._sendSignal(peer.id, 'ktp-voice-reject', { sessionId: meta.sessionId, reason: 'busy' });
            this._emit('voice-busy-declined', { peerId: peer.id, peerName: peer.name });
            return;
          }
          this.voiceSession = {
            sessionId: meta.sessionId,
            peerId: peer.id,
            peerDeviceId: peer.deviceId || '',
            peerName: peer.name,
            peerSas: peer.sas,
            direction: 'in',
            status: 'invited',
            route: 'probing',
            ptt: !!meta.ptt,
            muted: false,
            videoEnabled: false,
            remoteVideoEnabled: !!meta.video,
            remoteMuted: !!meta.ptt,
            remoteAllowControl: !!meta.allowRemoteControl,
            allowRemoteControl: !!this.opts.allowRemoteAvControl,
            facingMode: 'user',
            voicePc: null,
            localStream: null,
            rawVideoStream: null,
            localVideoTrack: null,
            videoSender: null,
            remoteStream: null,
            remoteVideoStream: null,
            fallbackTimer: null,
            disconnectTimer: null,
            iceRestartTimer: null,
            iceRestartAttempt: 0,
            graceTimer: null,
            relayCtx: null,
            relaySource: null,
            relayProc: null,
            relayGain: null,
            videoRelayTimer: null,
            videoRelayVideo: null,
            videoRelayCanvas: null,
            videoRelayCtx: null,
            videoRelayBusy: false,
            videoSeq: 0,
            makingOffer: false,
            ignoreOffer: false,
            seq: 0,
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
        const v = this.voiceSession;
        const peerMatch = v && (v.peerId === peer.id || (peer.deviceId && v.peerDeviceId === peer.deviceId));
        if (!v || v.sessionId !== payload.sessionId || !peerMatch) return;
        v.peerId = peer.id;
        v.peerName = peer.name;
        v.peerSas = peer.sas;
        if (typeof payload.video === 'boolean') v.remoteVideoEnabled = payload.video;
        if (typeof payload.allowRemoteControl === 'boolean') v.remoteAllowControl = payload.allowRemoteControl;
        this._clearSessionGrace(v);
        v.status = 'connecting';
        this._emit('voice-state', this._voiceSummary());
        await this._beginOutgoingVoice(peer, v);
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
      if (kind === 'ktp-voice-mode') {
        const v = this.voiceSession;
        if (!v || v.sessionId !== payload?.sessionId) {
          this._sendThrottledNack(peer.id, 'ktp-voice-stop', payload?.sessionId);
          return;
        }
        if (payload.route === 'relay') {
          v.route = 'relay';
          v.status = 'live';
          this._startVoiceRelayPump(peer, v);
          if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
          this._emit('voice-state', this._voiceSummary());
        } else if (payload.route === 'webrtc') {
          v.route = 'webrtc';
          v.status = 'live';
          this._stopVoiceRelayPump(v);
          this._stopVoiceVideoRelayPump(v);
          this._emit('voice-state', this._voiceSummary());
        }
        return;
      }
      if (kind === 'ktp-voice-av-state') {
        const v = this.voiceSession;
        if (!payload?.cipher) return;
        try {
          const st = await decryptJson(peer.aesKey, payload.cipher);
          if (!v || !st || st.sessionId !== v.sessionId) {
            if (st?.sessionId) this._sendThrottledNack(peer.id, 'ktp-voice-stop', st.sessionId);
            return;
          }
          if (typeof st.muted === 'boolean') v.remoteMuted = st.muted;
          if (typeof st.videoEnabled === 'boolean') v.remoteVideoEnabled = st.videoEnabled;
          if (typeof st.allowRemoteControl === 'boolean') v.remoteAllowControl = st.allowRemoteControl;
          this._emit('voice-state', this._voiceSummary());
        } catch (_) {}
        return;
      }
      if (kind === 'ktp-voice-control') {
        const v = this.voiceSession;
        if (!v || !payload?.cipher) return;
        try {
          const req = await decryptJson(peer.aesKey, payload.cipher);
          if (!req || req.sessionId !== v.sessionId || !req.action) return;
          const action = req.action;
          if (action === 'mute') {
            this.setVoiceMuted(true);
            this._emit('voice-control-applied', { action, peerName: peer.name });
          } else if (action === 'cam-off') {
            await this.setVoiceVideo(false);
            this._emit('voice-control-applied', { action, peerName: peer.name });
          } else if (action === 'unmute' || action === 'cam-on') {
            if (this.opts.allowRemoteAvControl) {
              if (action === 'unmute') this.setVoiceMuted(false);
              else await this.setVoiceVideo(true).catch(() => {});
              this._emit('voice-control-applied', { action, peerName: peer.name });
            } else {
              this._emit('voice-control-request', { sessionId: v.sessionId, action, peerName: peer.name });
            }
          }
        } catch (_) {}
        return;
      }
      if (kind === 'ktp-voice-resume') {
        const v = this.voiceSession;
        if (!v || v.sessionId !== payload?.sessionId) {
          this._sendThrottledNack(peer.id, 'ktp-voice-stop', payload?.sessionId);
          return;
        }
        v.peerId = peer.id;
        v.peerDeviceId = peer.deviceId || v.peerDeviceId;
        this._clearSessionGrace(v);
        v.status = 'live';
        if (payload.route === 'relay' || v.route === 'relay') {
          v.route = 'relay';
          this._startVoiceRelayPump(peer, v);
        }
        this._emit('voice-state', this._voiceSummary());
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
          this._sendSignal(peer.id, 'ktp-media-reject', { sessionId: meta.sessionId, reason: 'busy' });
          this._emit('media-busy-declined', { peerId: peer.id, peerName: peer.name });
          return;
        }
        this.incomingShare = {
          sessionId: meta.sessionId,
          peerId: peer.id,
          peerDeviceId: peer.deviceId || '',
          peerName: peer.name,
          sas: peer.sas,
          source: meta.source === 'camera' ? 'camera' : 'screen',
          mode: meta.mode === 'assist' ? 'assist' : 'cast',
          audio: !!meta.audio,
          qualityKey: SHARE_PRESETS[meta.quality] ? meta.quality : 'hd',
          status: 'invited',
          route: 'probing',
          stalled: false,
          mediaPc: null,
          stream: null,
          framesReceived: 0,
          width: 0,
          height: 0,
          fps: 0,
          _fpsCount: 0,
          lastFpsAt: Date.now(),
          lastFrameAt: 0,
          _webrtcStartedAt: 0,
          _lastStatsFrames: 0,
          _lastStatsBytes: 0,
          _lastStatsAt: 0,
          _statsBusy: false,
          graceTimer: null,
          disconnectTimer: null,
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
        const peerMatch = share && (share.peerId === peer.id || (peer.deviceId && share.peerDeviceId === peer.deviceId));
        if (!share || share.sessionId !== payload.sessionId || !peerMatch) return;
        share.peerId = peer.id;
        share.peerName = peer.name;
        this._clearSessionGrace(share);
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
        if (!inc || inc.sessionId !== payload.sessionId) {
          this._sendThrottledNack(peer.id, 'ktp-media-stop', payload?.sessionId);
          return;
        }
        if (payload.route === 'relay' || payload.route === 'webrtc') {
          const prevRoute = inc.route;
          inc.route = payload.route;
          inc.status = 'live';
          inc.stalled = false;
          if (payload.route === 'webrtc') {
            const now = Date.now();
            inc.lastFrameAt = now;
            inc._webrtcStartedAt = now;
            this._startMediaWatchdog(inc);
            if (inc.stream && prevRoute !== 'webrtc') {
              this._emit('media-in-stream', { ...this._mediaInSummary(), stream: inc.stream });
              return;
            }
          }
          this._emit('media-in-state', this._mediaInSummary());
        }
        return;
      }

      if (kind === 'ktp-media-resume') {
        const out = this.outgoingShare;
        const inc = this.incomingShare;
        const matchedOut = out && out.sessionId === payload.sessionId;
        const matchedIn = inc && inc.sessionId === payload.sessionId;
        if (!matchedOut && !matchedIn) {
          this._sendThrottledNack(peer.id, 'ktp-media-stop', payload?.sessionId);
          return;
        }
        if (matchedOut) {
          out.peerId = peer.id;
          out.peerDeviceId = peer.deviceId || out.peerDeviceId;
          this._clearSessionGrace(out);
          out.status = 'live';
          out._forceKeyframe = true;
          if (out.route === 'relay' || payload.route === 'relay') {
            this._startMediaRelayPump(peer, out);
            if (out.audio) this._startScreenAudioRelay(peer, out);
          }
          this._emit('media-out-state', this._mediaOutSummary());
        }
        if (matchedIn) {
          inc.peerId = peer.id;
          inc.peerDeviceId = peer.deviceId || inc.peerDeviceId;
          this._clearSessionGrace(inc);
          inc.status = 'live';
          inc.stalled = false;
          this._emit('media-in-state', this._mediaInSummary());
        }
        return;
      }

      if (kind === 'ktp-media-keyframe') {
        const out = this.outgoingShare;
        if (!out || out.sessionId !== payload.sessionId) {
          this._sendThrottledNack(peer.id, 'ktp-media-stop', payload?.sessionId);
          return;
        }
        out._forceKeyframe = true;
        if (payload.preferRelay && out.route !== 'relay') {
          this._stopOutMediaStats(out);
          this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: out.sessionId, route: 'relay' });
          this._startMediaRelayPump(peer, out);
          if (out.audio) this._startScreenAudioRelay(peer, out);
          if (out.mediaPc && (out.mediaPc.iceConnectionState === 'disconnected' || out.mediaPc.iceConnectionState === 'failed')) {
            this._scheduleMediaIceRestart(peer, out);
          }
        }
        return;
      }

      if (kind === 'ktp-media-quality') {
        if (!payload || !SHARE_PRESETS[payload.quality]) return;
        if (payload.applied) {
          const inc = this.incomingShare;
          if (inc && inc.sessionId === payload.sessionId) {
            inc.qualityKey = payload.quality;
            this._emit('media-in-state', this._mediaInSummary());
          }
        } else {
          const out = this.outgoingShare;
          if (out && out.sessionId === payload.sessionId) {
            this.setShareQuality(payload.quality);
          }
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
              phase: (obj.phase === 'down' || obj.phase === 'up') ? obj.phase : 'move',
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
        mode: s.mode || 'cast',
        audio: !!s.audio,
        quality: s.qualityKey || 'hd',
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
        mode: s.mode || 'cast',
        audio: !!s.audio,
        quality: s.qualityKey || 'hd',
        status: s.status,
        route: s.route,
        stalled: !!s.stalled,
        width: s.width || 0,
        height: s.height || 0,
        fps: s.fps || 0,
        framesReceived: s.framesReceived || 0
      };
    }

    forceMediaRoute(kind, route) {
      const target = route === 'relay' ? 'relay' : 'webrtc';
      if (kind === 'screen' && this.outgoingShare) {
        const s = this.outgoingShare;
        const peer = this.peers.get(s.peerId);
        if (!peer) return;
        if (target === 'relay') {
          s.route = 'relay';
          this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: s.sessionId, route: 'relay' });
          this._startMediaRelayPump(peer, s);
          if (s.audio) this._startScreenAudioRelay(peer, s);
          this._emit('media-out-state', this._mediaOutSummary());
        } else {
          s.iceRestartAttempt = 0;
          this._scheduleMediaIceRestart(peer, s, true);
        }
      } else if (kind === 'voice' && this.voiceSession) {
        const v = this.voiceSession;
        const peer = this.peers.get(v.peerId);
        if (!peer) return;
        if (target === 'relay') {
          v.route = 'relay';
          this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
          this._startVoiceRelayPump(peer, v);
          this._emit('voice-state', this._voiceSummary());
        } else if (v.direction === 'out') {
          v.iceRestartAttempt = 0;
          this._scheduleVoiceIceRestart(peer, v, true);
        }
      }
    }

    async startScreenShare(peerId, opts = {}) {
      const peer = await this._requireReadyPeer(peerId);
      const source = opts.source === 'camera' ? 'camera' : 'screen';
      const mode = opts.mode === 'assist' ? 'assist' : 'cast';
      const audio = !!opts.audio;
      const qualityKey = SHARE_PRESETS[opts.quality] ? opts.quality : 'hd';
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
            video: { frameRate: { ideal: preset.idealFps, max: 60 } },
            audio
          });
        } else {
          const camW = preset.maxWidth || 1920;
          const isPortrait = typeof window !== 'undefined' && window.innerHeight > window.innerWidth;
          stream = await navigator.mediaDevices.getUserMedia({
            video: {
              facingMode: { ideal: facingMode },
              width: { ideal: isPortrait ? Math.round(camW * 9 / 16) : camW },
              height: { ideal: isPortrait ? camW : Math.round(camW * 9 / 16) },
              frameRate: { ideal: preset.idealFps }
            },
            audio
          });
        }
      }

      if (this.outgoingShare) this._cleanupOutgoingShare('replaced', true);

      const sessionId = newTxId();
      const vTrack = stream.getVideoTracks()[0];
      try {
        if (vTrack && 'contentHint' in vTrack) {
          vTrack.contentHint = source === 'screen' ? 'detail' : 'motion';
        }
      } catch (_) {}
      const settings = vTrack && typeof vTrack.getSettings === 'function' ? vTrack.getSettings() : {};
      const share = {
        sessionId,
        peerId: peer.id,
        peerDeviceId: peer.deviceId || '',
        peerName: peer.name,
        source,
        mode,
        audio,
        qualityKey,
        facingMode,
        stream,
        status: 'inviting',
        route: this.opts.transportMode === 'relay' ? 'relay' : 'probing',
        mediaPc: null,
        fallbackTimer: null,
        disconnectTimer: null,
        iceRestartTimer: null,
        iceRestartAttempt: 0,
        statsTimer: null,
        _statsBusy: false,
        _lastOutFrames: 0,
        _lastOutStatsAt: 0,
        graceTimer: null,
        relayTimer: null,
        relayVideo: null,
        relayCanvas: null,
        relayCtx: null,
        relaySigCanvas: null,
        relaySigCtx: null,
        lastSig: null,
        lastSentAt: 0,
        _forceKeyframe: true,
        relayBusy: false,
        relayActive: false,
        screenAudioCtx: null,
        screenAudioSource: null,
        screenAudioProc: null,
        screenAudioGain: null,
        audioSeq: 0,
        seq: 0,
        stopped: false,
        width: settings.width || 0,
        height: settings.height || 0,
        fps: 0,
        _fpsCount: 0,
        lastFpsAt: Date.now(),
        pendingIce: []
      };
      this.outgoingShare = share;
      this._syncWakeLock();

      if (vTrack) {
        vTrack.addEventListener('ended', () => {
          if (this.outgoingShare === share && !share.stopped) {
            this.stopScreenShare('track-ended');
          }
        });
      }

      const cipher = await encryptJson(peer.aesKey, { sessionId, source, mode, audio, quality: qualityKey });
      this._sendSignal(peer.id, 'ktp-media-invite', { cipher });
      this._emit('media-out-state', this._mediaOutSummary());
      return this._mediaOutSummary();
    }

    _applyShareWebRtcQuality(share) {
      if (!share || !share.stream) return;
      const preset = SHARE_PRESETS[share.qualityKey] || SHARE_PRESETS.hd;
      const vTrack = share.stream.getVideoTracks()[0];
      try {
        if (vTrack && 'contentHint' in vTrack) {
          vTrack.contentHint = share.source === 'screen' ? 'detail' : 'motion';
        }
      } catch (_) {}
      if (share.source === 'camera' && vTrack && typeof vTrack.applyConstraints === 'function') {
        const camW = preset.maxWidth || 1920;
        vTrack.applyConstraints({
          width: { ideal: camW },
          height: { ideal: Math.round(camW * 9 / 16) },
          frameRate: { ideal: preset.idealFps }
        }).catch(() => {});
      }
      if (!share.mediaPc || typeof share.mediaPc.getSenders !== 'function') return;
      const sender = share.mediaPc.getSenders().find((sd) => sd.track && sd.track.kind === 'video');
      if (!sender || typeof sender.getParameters !== 'function' || typeof sender.setParameters !== 'function') return;
      const settings = vTrack && typeof vTrack.getSettings === 'function' ? vTrack.getSettings() : {};
      const nativeW = settings.width || share.width || 1920;
      const scaleDown = (preset.maxWidth > 0 && nativeW > preset.maxWidth)
        ? Math.max(1, nativeW / preset.maxWidth)
        : 1;
      try {
        const p = sender.getParameters();
        p.degradationPreference = share.source === 'screen' ? 'maintain-resolution' : 'balanced';
        p.encodings = (p.encodings && p.encodings.length) ? p.encodings : [{}];
        p.encodings[0].maxBitrate = preset.maxBitrate;
        p.encodings[0].scaleResolutionDownBy = scaleDown;
        p.encodings[0].maxFramerate = preset.idealFps;
        sender.setParameters(p).catch(() => {
          try {
            const p2 = sender.getParameters();
            p2.encodings = (p2.encodings && p2.encodings.length) ? p2.encodings : [{}];
            p2.encodings[0].maxBitrate = preset.maxBitrate;
            p2.encodings[0].scaleResolutionDownBy = scaleDown;
            sender.setParameters(p2).catch(() => {});
          } catch (_) {}
        });
      } catch (_) {}
    }

    _stopOutMediaStats(share) {
      if (share && share.statsTimer) {
        clearBgInterval(share.statsTimer);
        share.statsTimer = null;
      }
    }

    _startOutMediaStats(share) {
      this._stopOutMediaStats(share);
      share.statsTimer = createBgInterval(async () => {
        if (share.stopped || this.outgoingShare !== share || share.route !== 'webrtc' || !share.mediaPc || share._statsBusy) return;
        if (typeof share.mediaPc.getStats !== 'function') return;
        share._statsBusy = true;
        try {
          const stats = await share.mediaPc.getStats();
          let updated = false;
          const now = Date.now();
          stats.forEach((r) => {
            if (r.type === 'outbound-rtp' && (r.kind === 'video' || r.mediaType === 'video')) {
              const frames = Number(r.framesSent || r.framesEncoded || 0);
              const dt = share._lastOutStatsAt ? Math.max(0.2, (now - share._lastOutStatsAt) / 1000) : 0;
              const fps = Number.isFinite(r.framesPerSecond)
                ? r.framesPerSecond
                : (dt > 0 ? Math.max(0, (frames - (share._lastOutFrames || 0)) / dt) : share.fps);
              if (r.frameWidth) share.width = r.frameWidth;
              if (r.frameHeight) share.height = r.frameHeight;
              share.fps = Math.round(fps || 0);
              share._lastOutFrames = frames;
              share._lastOutStatsAt = now;
              updated = true;
            }
          });
          if (updated) this._emit('media-out-state', this._mediaOutSummary());
        } catch (_) {}
        finally {
          share._statsBusy = false;
        }
      }, 2000);
    }

    setShareQuality(qualityKey) {
      const s = this.outgoingShare;
      if (!s || !SHARE_PRESETS[qualityKey]) return;
      s.qualityKey = qualityKey;
      this._applyShareWebRtcQuality(s);
      if (s.relayActive) {
        this._stopMediaRelayPump(s);
        const peer = this.peers.get(s.peerId);
        if (peer) this._startMediaRelayPump(peer, s);
      }
      this._sendSignal(s.peerId, 'ktp-media-quality', { sessionId: s.sessionId, quality: qualityKey, applied: true });
      this._emit('media-out-state', this._mediaOutSummary());
    }

    requestShareQuality(qualityKey) {
      const inc = this.incomingShare;
      if (!inc || !SHARE_PRESETS[qualityKey]) return;
      inc.qualityKey = qualityKey;
      this._emit('media-in-state', this._mediaInSummary());
      this._sendSignal(inc.peerId, 'ktp-media-quality', { sessionId: inc.sessionId, quality: qualityKey, applied: false });
    }

    notifyWebRtcVideoFrame(width, height) {
      const inc = this.incomingShare;
      if (!inc || inc.route !== 'webrtc') return;
      inc.lastFrameAt = Date.now();
      let changed = false;
      if (width > 0 && height > 0 && (inc.width !== width || inc.height !== height)) {
        inc.width = width;
        inc.height = height;
        changed = true;
      }
      if (inc.stalled) {
        inc.stalled = false;
        changed = true;
      }
      if (changed) this._emit('media-in-state', this._mediaInSummary());
    }

    async flipShareCamera() {
      const s = this.outgoingShare;
      if (!s || s.source !== 'camera' || !navigator.mediaDevices?.getUserMedia) return;
      const nextFacing = s.facingMode === 'environment' ? 'user' : 'environment';
      const preset = SHARE_PRESETS[s.qualityKey] || SHARE_PRESETS.hd;
      const camW = preset.maxWidth || 1920;
      const nextStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: nextFacing }, width: { ideal: camW }, height: { ideal: Math.round(camW * 9 / 16) } },
        audio: false
      });
      const newTrack = nextStream.getVideoTracks()[0];
      if (!newTrack) return;
      try { if ('contentHint' in newTrack) newTrack.contentHint = 'motion'; } catch (_) {}
      const oldTracks = s.stream ? s.stream.getVideoTracks() : [];
      if (s.mediaPc) {
        const sender = s.mediaPc.getSenders().find((sd) => sd.track && sd.track.kind === 'video');
        if (sender) await sender.replaceTrack(newTrack).catch(() => {});
      }
      for (const t of oldTracks) { try { t.stop(); } catch (_) {} }
      s.stream = nextStream;
      s.facingMode = nextFacing;
      this._applyShareWebRtcQuality(s);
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

    async sendPointer(peerId, x, y, phase = 'move') {
      const peer = this.peers.get(peerId);
      if (!peer || !peer.aesKey) return;
      const cipher = await encryptJson(peer.aesKey, {
        x: Math.max(0, Math.min(1, Number(x) || 0)),
        y: Math.max(0, Math.min(1, Number(y) || 0)),
        phase: (phase === 'down' || phase === 'up') ? phase : 'move',
        ts: Date.now()
      });
      this._sendSignal(peerId, 'ktp-pointer', { cipher });
    }

    _cleanupOutgoingShare(reason, notify) {
      const s = this.outgoingShare;
      if (!s) return;
      s.stopped = true;
      this.outgoingShare = null;
      this._clearSessionGrace(s);
      clearTimeout(s.fallbackTimer); s.fallbackTimer = null;
      clearTimeout(s.disconnectTimer); s.disconnectTimer = null;
      clearTimeout(s.iceRestartTimer); s.iceRestartTimer = null;
      this._stopOutMediaStats(s);
      this._stopMediaRelayPump(s);
      this._stopScreenAudioRelay(s);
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
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
          this._sendSignal(s.peerId, 'ktp-media-stop', { sessionId: s.sessionId, reason });
        } else {
          this._queueStop(s.peerDeviceId, 'ktp-media-stop', s.sessionId, reason);
        }
      }
      this._syncWakeLock();
      this._emit('media-ended', { direction: 'out', sessionId: s.sessionId, peerId: s.peerId, reason });
    }

    _cleanupIncomingShare(reason, notify) {
      const s = this.incomingShare;
      if (!s) return;
      if (this.pendingMediaInvite === s.sessionId) this.pendingMediaInvite = null;
      this.incomingShare = null;
      this._clearSessionGrace(s);
      clearTimeout(s.disconnectTimer); s.disconnectTimer = null;
      clearBgInterval(this._mediaWatchdog); this._mediaWatchdog = null;
      if (s.mediaPc) {
        try { s.mediaPc.close(); } catch (_) {}
        s.mediaPc = null;
      }
      s.stream = null;
      if (notify) {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
          this._sendSignal(s.peerId, 'ktp-media-stop', { sessionId: s.sessionId, reason });
        } else {
          this._queueStop(s.peerDeviceId, 'ktp-media-stop', s.sessionId, reason);
        }
      }
      this._syncWakeLock();
      this._emit('media-ended', { direction: 'in', sessionId: s.sessionId, peerId: s.peerId, reason });
    }

    _startMediaWatchdog(inc) {
      clearBgInterval(this._mediaWatchdog);
      this._mediaWatchdog = createBgInterval(async () => {
        if (this.incomingShare !== inc || inc.status !== 'live') return;
        const now = Date.now();
        if (inc.route === 'webrtc' && inc.mediaPc) {
          if (typeof inc.mediaPc.getStats === 'function' && !inc._statsBusy) {
            inc._statsBusy = true;
            try {
              const stats = await inc.mediaPc.getStats();
              stats.forEach((r) => {
                if (r.type === 'inbound-rtp' && (r.kind === 'video' || r.mediaType === 'video')) {
                  const frames = Number(r.framesDecoded || r.framesReceived || 0);
                  const bytes = Number(r.bytesReceived || 0);
                  const dt = inc._lastStatsAt ? Math.max(0.2, (now - inc._lastStatsAt) / 1000) : 0;
                  if (frames > (inc._lastStatsFrames || 0) || bytes > (inc._lastStatsBytes || 0)) {
                    const deltaFps = dt > 0 ? Math.max(0, (frames - (inc._lastStatsFrames || 0)) / dt) : inc.fps;
                    const fps = Number.isFinite(r.framesPerSecond) ? r.framesPerSecond : deltaFps;
                    inc.lastFrameAt = Date.now();
                    inc.width = r.frameWidth || inc.width;
                    inc.height = r.frameHeight || inc.height;
                    inc.fps = Math.round(fps || 0);
                    inc._lastStatsFrames = frames;
                    inc._lastStatsBytes = bytes;
                    inc._lastStatsAt = now;
                    inc.stalled = false;
                    this._emit('media-in-state', this._mediaInSummary());
                  }
                }
              });
            } catch (_) {}
            finally {
              inc._statsBusy = false;
            }
          }
          if (this.incomingShare !== inc || inc.status !== 'live' || inc.route !== 'webrtc') return;
          const iceSt = inc.mediaPc.iceConnectionState;
          const elapsedSinceStart = Date.now() - (inc._webrtcStartedAt || inc.lastFrameAt || Date.now());
          const elapsedSinceFrame = Date.now() - (inc.lastFrameAt || 0);
          if (elapsedSinceFrame >= 18000 && elapsedSinceStart >= 18000) {
            this._cleanupIncomingShare('timeout', true);
            return;
          }
          if (elapsedSinceStart < 8000 || elapsedSinceFrame < 8000) {
            if (inc.stalled) { inc.stalled = false; this._emit('media-in-state', this._mediaInSummary()); }
            return;
          }
          if (iceSt === 'new' || iceSt === 'checking') return;
          if (!inc.stalled) {
            inc.stalled = true;
            this._emit('media-in-state', this._mediaInSummary());
          }
          this._sendSignal(inc.peerId, 'ktp-media-keyframe', {
            sessionId: inc.sessionId,
            preferRelay: true
          });
          return;
        }
        if (inc.lastFrameAt && now - inc.lastFrameAt >= 18000) {
          this._cleanupIncomingShare('timeout', true);
          return;
        }
        if (!inc.lastFrameAt || now - inc.lastFrameAt < 4000) {
          if (inc.stalled) { inc.stalled = false; this._emit('media-in-state', this._mediaInSummary()); }
          return;
        }
        if (!inc.stalled) {
          inc.stalled = true;
          this._emit('media-in-state', this._mediaInSummary());
        }
        this._sendSignal(inc.peerId, 'ktp-media-keyframe', {
          sessionId: inc.sessionId,
          preferRelay: false
        });
      }, 2000);
    }

    _scheduleMediaIceRestart(peer, share, immediate = false) {
      if (share.stopped || this.outgoingShare !== share || !share.mediaPc) return;
      if (this.opts.transportMode === 'relay') return;
      if (share.iceRestartAttempt >= ICE_RESTART_BACKOFFS.length) return;
      clearTimeout(share.iceRestartTimer);
      const delay = immediate ? 0 : ICE_RESTART_BACKOFFS[share.iceRestartAttempt];
      share.iceRestartAttempt++;
      share.iceRestartTimer = setTimeout(async () => {
        if (share.stopped || this.outgoingShare !== share || !share.mediaPc) return;
        if (share.mediaPc.iceConnectionState === 'connected' || share.mediaPc.iceConnectionState === 'completed') return;
        try {
          const offer = await share.mediaPc.createOffer({ iceRestart: true });
          if (share.stopped || !share.mediaPc) return;
          await share.mediaPc.setLocalDescription(offer);
          this._sendSignal(share.peerId, 'ktp-media-sdp', {
            sessionId: share.sessionId,
            sdp: share.mediaPc.localDescription.toJSON()
          });
        } catch (_) {}
      }, delay);
    }

    async _beginOutgoingMedia(peer, share) {
      if (share.stopped) return;
      if (this.opts.transportMode === 'relay' || !this.diag.p2pSupported) {
        this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(peer, share);
        if (share.audio) this._startScreenAudioRelay(peer, share);
        return;
      }

      let mediaPc;
      try {
        mediaPc = new RTCPeerConnection(this._getRtcConfig());
      } catch (_) {
        this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(peer, share);
        if (share.audio) this._startScreenAudioRelay(peer, share);
        return;
      }
      share.mediaPc = mediaPc;

      for (const track of share.stream.getTracks()) {
        mediaPc.addTrack(track, share.stream);
      }
      this._applyShareWebRtcQuality(share);

      mediaPc.addEventListener('icecandidate', (ev) => {
        if (ev.candidate && !share.stopped) {
          this._sendSignal(share.peerId, 'ktp-media-ice', {
            sessionId: share.sessionId,
            candidate: ev.candidate.toJSON()
          });
        }
      });

      const handleMediaConnChange = () => {
        if (share.stopped || share.mediaPc !== mediaPc) return;
        const st = mediaPc.iceConnectionState;
        const cs = mediaPc.connectionState;
        if (st === 'connected' || st === 'completed' || cs === 'connected') {
          clearTimeout(share.fallbackTimer); share.fallbackTimer = null;
          clearTimeout(share.disconnectTimer); share.disconnectTimer = null;
          clearTimeout(share.iceRestartTimer); share.iceRestartTimer = null;
          share.iceRestartAttempt = 0;
          this._stopMediaRelayPump(share);
          this._stopScreenAudioRelay(share);
          share.route = 'webrtc';
          share.status = 'live';
          this._applyShareWebRtcQuality(share);
          this._startOutMediaStats(share);
          this._sendSignal(share.peerId, 'ktp-media-mode', { sessionId: share.sessionId, route: 'webrtc' });
          this._emit('media-out-state', this._mediaOutSummary());
        } else if (st === 'failed' || cs === 'failed') {
          clearTimeout(share.disconnectTimer); share.disconnectTimer = null;
          this._stopOutMediaStats(share);
          const activePeer = this.peers.get(share.peerId) || peer;
          this._sendSignal(share.peerId, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
          this._startMediaRelayPump(activePeer, share);
          if (share.audio) this._startScreenAudioRelay(activePeer, share);
          this._scheduleMediaIceRestart(activePeer, share);
        } else if (st === 'disconnected') {
          if (!share.disconnectTimer) {
            share.disconnectTimer = setTimeout(() => {
              share.disconnectTimer = null;
              if (share.stopped || share.mediaPc !== mediaPc) return;
              if (mediaPc.iceConnectionState === 'disconnected' || mediaPc.iceConnectionState === 'failed') {
                this._stopOutMediaStats(share);
                const activePeer = this.peers.get(share.peerId) || peer;
                this._sendSignal(share.peerId, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
                this._startMediaRelayPump(activePeer, share);
                if (share.audio) this._startScreenAudioRelay(activePeer, share);
                this._scheduleMediaIceRestart(activePeer, share);
              }
            }, ICE_DISCONNECT_GRACE_MS);
          }
        }
      };
      mediaPc.addEventListener('iceconnectionstatechange', handleMediaConnChange);
      mediaPc.addEventListener('connectionstatechange', handleMediaConnChange);

      share.fallbackTimer = setTimeout(() => {
        if (share.stopped || share.route === 'webrtc') return;
        const activePeer = this.peers.get(share.peerId) || peer;
        this._sendSignal(share.peerId, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(activePeer, share);
        if (share.audio) this._startScreenAudioRelay(activePeer, share);
      }, MEDIA_P2P_TIMEOUT_MS);

      try {
        const offer = await mediaPc.createOffer();
        if (share.stopped) return;
        await mediaPc.setLocalDescription(offer);
        this._sendSignal(share.peerId, 'ktp-media-sdp', {
          sessionId: share.sessionId,
          sdp: mediaPc.localDescription.toJSON()
        });
      } catch (_) {
        this._sendSignal(share.peerId, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(peer, share);
        if (share.audio) this._startScreenAudioRelay(peer, share);
      }
    }

    async _handleMediaSdp(peer, payload) {
      if (!payload || !payload.sdp || !payload.sessionId) return;
      if (payload.sdp.type === 'answer') {
        const out = this.outgoingShare;
        if (!out || out.sessionId !== payload.sessionId || !out.mediaPc) return;
        try {
          await out.mediaPc.setRemoteDescription(new RTCSessionDescription(payload.sdp));
          for (const c of out.pendingIce || []) {
            try { await out.mediaPc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {}
          }
          out.pendingIce = [];
        } catch (_) {}
        return;
      }

      if (payload.sdp.type === 'offer') {
        const inc = this.incomingShare;
        if (!inc || inc.sessionId !== payload.sessionId || inc.peerId !== peer.id) return;
        if (this.opts.transportMode === 'relay' || !this.diag.p2pSupported) return;

        let mediaPc = inc.mediaPc;
        if (!mediaPc) {
          try {
            mediaPc = new RTCPeerConnection(this._getRtcConfig());
          } catch (_) { return; }
          inc.mediaPc = mediaPc;

          mediaPc.addEventListener('icecandidate', (ev) => {
            if (ev.candidate && this.incomingShare === inc) {
              this._sendSignal(inc.peerId, 'ktp-media-ice', {
                sessionId: inc.sessionId,
                candidate: ev.candidate.toJSON()
              });
            }
          });

          mediaPc.addEventListener('track', (ev) => {
            if (this.incomingShare !== inc) return;
            const stream = (ev.streams && ev.streams[0]) || new MediaStream([ev.track]);
            const now = Date.now();
            inc.stream = stream;
            inc.route = 'webrtc';
            inc.status = 'live';
            inc.stalled = false;
            inc.lastFrameAt = now;
            inc._webrtcStartedAt = now;
            inc._lastStatsFrames = 0;
            inc._lastStatsBytes = 0;
            inc._lastStatsAt = now;
            this._startMediaWatchdog(inc);
            this._syncWakeLock();
            this._emit('media-in-stream', { ...this._mediaInSummary(), stream });
            if (ev.track && ev.track.kind === 'video') {
              ev.track.addEventListener('ended', () => {
                setTimeout(() => {
                  if (this.incomingShare === inc && inc.route === 'webrtc' && ev.track.readyState === 'ended') {
                    this._cleanupIncomingShare('track-ended', true);
                  }
                }, 2800);
              });
            }
          });

          const onInConn = () => {
            if (this.incomingShare !== inc || inc.mediaPc !== mediaPc) return;
            const st = mediaPc.iceConnectionState;
            const cs = mediaPc.connectionState;
            if (cs === 'closed' || st === 'closed') {
              this._cleanupIncomingShare('remote-closed', false);
              return;
            }
            if (st === 'connected' || st === 'completed') {
              clearTimeout(inc.disconnectTimer); inc.disconnectTimer = null;
              const prevRoute = inc.route;
              const now = Date.now();
              inc.route = 'webrtc';
              inc.status = 'live';
              inc.stalled = false;
              inc.lastFrameAt = now;
              inc._webrtcStartedAt = now;
              this._startMediaWatchdog(inc);
              if (inc.stream && prevRoute !== 'webrtc') {
                this._emit('media-in-stream', { ...this._mediaInSummary(), stream: inc.stream });
              } else {
                this._emit('media-in-state', this._mediaInSummary());
              }
            } else if (st === 'failed') {
              inc.route = 'relay';
              this._sendSignal(inc.peerId, 'ktp-media-keyframe', { sessionId: inc.sessionId, preferRelay: true });
              this._emit('media-in-state', this._mediaInSummary());
            } else if (st === 'disconnected' && !inc.disconnectTimer) {
              inc.disconnectTimer = setTimeout(() => {
                inc.disconnectTimer = null;
                if (this.incomingShare === inc && mediaPc.iceConnectionState === 'disconnected') {
                  inc.route = 'relay';
                  this._sendSignal(inc.peerId, 'ktp-media-keyframe', { sessionId: inc.sessionId, preferRelay: true });
                  this._emit('media-in-state', this._mediaInSummary());
                }
              }, ICE_DISCONNECT_GRACE_MS);
            }
          };
          mediaPc.addEventListener('iceconnectionstatechange', onInConn);
          mediaPc.addEventListener('connectionstatechange', onInConn);
        }

        try {
          await mediaPc.setRemoteDescription(new RTCSessionDescription(payload.sdp));
          for (const c of inc.pendingIce || []) {
            try { await mediaPc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {}
          }
          inc.pendingIce = [];
          const ans = await mediaPc.createAnswer();
          await mediaPc.setLocalDescription(ans);
          this._sendSignal(inc.peerId, 'ktp-media-sdp', {
            sessionId: inc.sessionId,
            sdp: mediaPc.localDescription.toJSON()
          });
        } catch (_) {}
      }
    }

    async _handleMediaIce(peer, payload) {
      if (!payload || !payload.sessionId || !payload.candidate) return;
      const out = this.outgoingShare;
      if (out && out.sessionId === payload.sessionId) {
        if (out.mediaPc && out.mediaPc.remoteDescription) {
          try { await out.mediaPc.addIceCandidate(new RTCIceCandidate(payload.candidate)); } catch (_) {}
        } else {
          out.pendingIce = out.pendingIce || [];
          out.pendingIce.push(payload.candidate);
        }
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
        clearBgInterval(share.relayTimer);
        share.relayTimer = null;
      }
      if (share.relayVideo) {
        try { share.relayVideo.pause(); share.relayVideo.srcObject = null; } catch (_) {}
        share.relayVideo = null;
      }
      share.relayCanvas = null;
      share.relayCtx = null;
      share.relaySigCanvas = null;
      share.relaySigCtx = null;
      share.lastSig = null;
      share.relayBusy = false;
    }

    _stopScreenAudioRelay(share) {
      if (share.screenAudioProc) { try { share.screenAudioProc.disconnect(); } catch (_) {} share.screenAudioProc = null; }
      if (share.screenAudioSource) { try { share.screenAudioSource.disconnect(); } catch (_) {} share.screenAudioSource = null; }
      if (share.screenAudioGain) { try { share.screenAudioGain.disconnect(); } catch (_) {} share.screenAudioGain = null; }
      if (share.screenAudioCtx) { try { share.screenAudioCtx.close(); } catch (_) {} share.screenAudioCtx = null; }
    }

    _startScreenAudioRelay(peer, share) {
      if (share.stopped || share.screenAudioCtx || !share.stream) return;
      const aTracks = share.stream.getAudioTracks();
      if (!aTracks.length) return;
      const AC = typeof AudioContext !== 'undefined' ? AudioContext : (typeof webkitAudioContext !== 'undefined' ? webkitAudioContext : null);
      if (!AC) return;
      try {
        const ctx = new AC();
        const aStream = new MediaStream(aTracks);
        const src = ctx.createMediaStreamSource(aStream);
        const proc = ctx.createScriptProcessor(2048, 1, 1);
        const gain = ctx.createGain();
        gain.gain.value = 0;
        let carry = new Int16Array(0);
        proc.onaudioprocess = (ev) => {
          if (share.stopped || !share.relayActive) return;
          const activePeer = this.peers.get(share.peerId);
          if (!activePeer || !activePeer.aesKey || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
          if (this.ws.bufferedAmount > 512 * 1024) return;
          const chunk = floatToInt16Resampled(ev.inputBuffer.getChannelData(0), ctx.sampleRate, AUDIO_SAMPLE_RATE);
          const merged = new Int16Array(carry.length + chunk.length);
          merged.set(carry, 0);
          merged.set(chunk, carry.length);
          let off = 0;
          while (off + AUDIO_FRAME_SAMPLES <= merged.length) {
            const slice = merged.subarray(off, off + AUDIO_FRAME_SAMPLES);
            const raw = new Uint8Array(slice.buffer.slice(slice.byteOffset, slice.byteOffset + slice.byteLength));
            const seq = share.audioSeq = (share.audioSeq || 0) + 1;
            encryptAudioFrame(activePeer.aesKey, share.sessionId, seq, 0x81, raw).then((frame) => {
              if (!share.stopped) this._sendMediaBinary(activePeer, frame);
            }).catch(() => {});
            off += AUDIO_FRAME_SAMPLES;
          }
          carry = merged.subarray(off).slice();
        };
        src.connect(proc);
        proc.connect(gain);
        gain.connect(ctx.destination);
        share.screenAudioCtx = ctx;
        share.screenAudioSource = src;
        share.screenAudioProc = proc;
        share.screenAudioGain = gain;
      } catch (_) {}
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
      const sigCanvas = document.createElement('canvas');
      sigCanvas.width = 8;
      sigCanvas.height = 8;
      const sigCtx = sigCanvas.getContext('2d', { willReadFrequently: true, alpha: false });
      share.relayVideo = video;
      share.relayCanvas = canvas;
      share.relayCtx = ctx;
      share.relaySigCanvas = sigCanvas;
      share.relaySigCtx = sigCtx;
      share.lastSig = null;
      share.lastSentAt = 0;

      const canvasToBlob = (mime, quality) => new Promise((resolve) => {
        try {
          canvas.toBlob((blob) => resolve(blob), mime, quality);
        } catch (_) {
          resolve(null);
        }
      });

      const preset = SHARE_PRESETS[share.qualityKey] || SHARE_PRESETS.smooth;
      const baseInterval = preset.relayInterval || MEDIA_RELAY_INTERVAL_MS;
      share.relayTimer = createBgInterval(async () => {
        if (share.stopped || !share.relayActive || share.relayBusy) return;
        const activePeer = this.peers.get(share.peerId);
        if (!activePeer || !activePeer.aesKey) return;
        if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;

        const buf = this.ws.bufferedAmount || 0;
        const now = Date.now();
        // Voice-over-video QoS backoff (stricter when a call is running concurrently)
        const concurrent = !!this.voiceSession;
        const dropBuf = concurrent ? 140 * 1024 : 384 * 1024;
        const softBuf = concurrent ? 96 * 1024 : 220 * 1024;
        if (buf > dropBuf) return;
        const rtt = this.rttMs || 0;
        const effBase = concurrent ? Math.max(160, baseInterval) : baseInterval;
        const effInterval = buf > softBuf || rtt > 260 ? effBase * 2 : effBase;
        if (now - share.lastSentAt < effInterval - 12 && !share._forceKeyframe) return;

        const vw = video.videoWidth;
        const vh = video.videoHeight;
        if (!vw || !vh) return;

        share.relayBusy = true;
        try {
          // Fast 64-pixel static-frame deduplication (sends periodic keyframe every 1500ms)
          let changed = !!share._forceKeyframe;
          if (!changed && sigCtx) {
            sigCtx.drawImage(video, 0, 0, 8, 8);
            const data = sigCtx.getImageData(0, 0, 8, 8).data;
            if (!share.lastSig || share.lastSig.length !== data.length) {
              changed = true;
              share.lastSig = new Uint8Array(data);
            } else {
              let diff = 0;
              for (let i = 0; i < data.length; i += 4) {
                diff += Math.abs(data[i] - share.lastSig[i]) + Math.abs(data[i + 1] - share.lastSig[i + 1]) + Math.abs(data[i + 2] - share.lastSig[i + 2]);
              }
              if (diff > 90) {
                changed = true;
                share.lastSig.set(data);
              }
            }
          }
          if (!changed && now - share.lastSentAt < 1500) return;
          share._forceKeyframe = false;

          const capW = concurrent ? Math.min(960, preset.relayMaxWidth || 960) : (preset.relayMaxWidth || MEDIA_MAX_WIDTH);
          const maxW = buf > softBuf ? Math.min(854, capW) : capW;
          const scale = vw > maxW ? maxW / vw : 1;
          const tw = Math.max(2, Math.round(vw * scale));
          const th = Math.max(2, Math.round(vh * scale));
          if (canvas.width !== tw || canvas.height !== th) {
            canvas.width = tw;
            canvas.height = th;
          }
          ctx.drawImage(video, 0, 0, tw, th);

          const dynQ = (buf > 220 * 1024 || rtt > 260)
            ? Math.max(0.46, (preset.quality || 0.72) - 0.18)
            : (buf > softBuf ? Math.max(0.54, (preset.quality || 0.72) - 0.08) : (preset.quality || 0.72));
          let blob = await canvasToBlob('image/webp', dynQ);
          let isWebp = !!(blob && blob.type === 'image/webp');
          if (!blob || !blob.size) {
            blob = await canvasToBlob('image/jpeg', Math.min(0.85, dynQ + 0.04));
            isWebp = false;
          }
          if (!blob || !blob.size || share.stopped || !share.relayActive) return;

          const bytes = new Uint8Array(await blob.arrayBuffer());
          const seq = share.seq++;
          const frame = await encryptMediaFrame(activePeer.aesKey, share.sessionId, seq, isWebp ? 1 : 0, bytes);
          if (share.stopped || !share.relayActive) return;
          if (!this._sendMediaBinary(activePeer, frame)) return;

          share.lastSentAt = now;
          share.width = tw;
          share.height = th;
          share._fpsCount++;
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
      }, baseInterval);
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

    /* KTP/1 Encrypted Voice / Video Intercom */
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
        muted: !!v.muted,
        videoEnabled: !!v.videoEnabled,
        remoteVideoEnabled: !!v.remoteVideoEnabled,
        remoteMuted: !!v.remoteMuted,
        remoteAllowControl: !!v.remoteAllowControl,
        allowRemoteControl: !!v.allowRemoteControl,
        facingMode: v.facingMode || 'user'
      };
    }

    async _sendVoiceAvState(v) {
      if (!v || this.voiceSession !== v) return;
      const peer = this.peers.get(v.peerId);
      if (!peer || !peer.aesKey) return;
      try {
        const cipher = await encryptJson(peer.aesKey, {
          sessionId: v.sessionId,
          muted: !!v.muted,
          videoEnabled: !!v.videoEnabled,
          allowRemoteControl: !!v.allowRemoteControl
        });
        this._sendSignal(peer.id, 'ktp-voice-av-state', { cipher });
      } catch (_) {}
    }

    setAllowRemoteAvControl(allow) {
      this.opts.allowRemoteAvControl = !!allow;
      const v = this.voiceSession;
      if (v) {
        v.allowRemoteControl = !!allow;
        this._sendVoiceAvState(v);
        this._emit('voice-state', this._voiceSummary());
      }
    }

    async sendVoiceControl(action) {
      const v = this.voiceSession;
      if (!v || !['mute', 'unmute', 'cam-off', 'cam-on'].includes(action)) return;
      const peer = this.peers.get(v.peerId);
      if (!peer || !peer.aesKey) return;
      const cipher = await encryptJson(peer.aesKey, { sessionId: v.sessionId, action });
      this._sendSignal(peer.id, 'ktp-voice-control', { cipher });
    }

    async startVoice(peerId, opts = {}) {
      const peer = await this._requireReadyPeer(peerId);
      let stream = opts.stream || null;
      if (!stream) {
        const raw = await navigator.mediaDevices.getUserMedia({
          audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
          video: false
        });
        stream = raw;
      }
      if (opts.audioTrack && stream) {
        stream = new MediaStream([opts.audioTrack]);
      }
      const facingMode = opts.facingMode || 'user';
      let rawVideoStream = opts.rawVideoStream || null;
      let localVideoTrack = opts.videoTrack || null;
      let videoEnabled = !!opts.video;
      if (videoEnabled && !localVideoTrack && navigator.mediaDevices?.getUserMedia) {
        try {
          rawVideoStream = await navigator.mediaDevices.getUserMedia({
            video: { facingMode: { ideal: facingMode }, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24 } },
            audio: false
          });
          localVideoTrack = rawVideoStream.getVideoTracks()[0] || null;
          videoEnabled = !!localVideoTrack;
        } catch (_) {
          videoEnabled = false;
        }
      }
      if (this.voiceSession) this._cleanupVoice('replaced', true);
      const sessionId = newTxId();
      const v = {
        sessionId,
        peerId: peer.id,
        peerDeviceId: peer.deviceId || '',
        peerName: peer.name,
        peerSas: peer.sas,
        direction: 'out',
        status: 'inviting',
        route: this.opts.transportMode === 'relay' ? 'relay' : 'probing',
        ptt: !!opts.ptt,
        muted: !!opts.ptt,
        videoEnabled,
        remoteVideoEnabled: false,
        remoteMuted: false,
        remoteAllowControl: false,
        allowRemoteControl: !!this.opts.allowRemoteAvControl,
        facingMode,
        voicePc: null,
        localStream: stream,
        rawVideoStream,
        localVideoTrack,
        videoSender: null,
        remoteStream: null,
        remoteVideoStream: null,
        fallbackTimer: null,
        disconnectTimer: null,
        iceRestartTimer: null,
        iceRestartAttempt: 0,
        graceTimer: null,
        relayCtx: null,
        relaySource: null,
        relayProc: null,
        relayGain: null,
        videoRelayTimer: null,
        videoRelayVideo: null,
        videoRelayCanvas: null,
        videoRelayCtx: null,
        videoRelayBusy: false,
        videoSeq: 0,
        makingOffer: false,
        ignoreOffer: false,
        seq: 0,
        pendingIce: []
      };
      for (const tr of stream.getAudioTracks()) tr.enabled = !v.muted;
      this.voiceSession = v;
      this._syncWakeLock();
      const cipher = await encryptJson(peer.aesKey, {
        sessionId,
        ptt: v.ptt,
        video: v.videoEnabled,
        allowRemoteControl: v.allowRemoteControl
      });
      this._sendSignal(peer.id, 'ktp-voice-invite', { cipher });
      this._emit('voice-state', this._voiceSummary());
      if (v.videoEnabled && v.localVideoTrack) {
        this._emit('voice-local-video', { stream: new MediaStream([v.localVideoTrack]) });
      }
      return this._voiceSummary();
    }

    async acceptVoice(peerId, opts = {}) {
      const v = this.voiceSession;
      if (!v || (peerId && v.peerId !== peerId)) return;
      let stream = opts.stream || null;
      if (!stream) {
        try {
          stream = await navigator.mediaDevices.getUserMedia({
            audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
            video: false
          });
        } catch (_) {
          stream = null;
        }
      }
      if (opts.audioTrack) stream = new MediaStream([opts.audioTrack]);
      v.localStream = stream;
      if (opts.facingMode) v.facingMode = opts.facingMode;
      v.allowRemoteControl = !!this.opts.allowRemoteAvControl;
      if (opts.video) {
        let localVideoTrack = opts.videoTrack || null;
        let rawVideoStream = opts.rawVideoStream || null;
        if (!localVideoTrack && navigator.mediaDevices?.getUserMedia) {
          try {
            rawVideoStream = await navigator.mediaDevices.getUserMedia({
              video: { facingMode: { ideal: v.facingMode || 'user' }, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24 } },
              audio: false
            });
            localVideoTrack = rawVideoStream.getVideoTracks()[0] || null;
          } catch (_) {}
        }
        v.rawVideoStream = rawVideoStream;
        v.localVideoTrack = localVideoTrack;
        v.videoEnabled = !!localVideoTrack;
      }
      v.status = 'connecting';
      this._sendSignal(v.peerId, 'ktp-voice-accept', {
        sessionId: v.sessionId,
        video: !!v.videoEnabled,
        allowRemoteControl: !!v.allowRemoteControl
      });
      this._emit('voice-state', this._voiceSummary());
      if (v.videoEnabled && v.localVideoTrack) {
        this._emit('voice-local-video', { stream: new MediaStream([v.localVideoTrack]) });
      }
    }

    async setVoiceVideo(enabled, opts = {}) {
      const v = this.voiceSession;
      if (!v) return;
      const want = !!enabled;
      if (!want) {
        v.videoEnabled = false;
        this._stopVoiceVideoRelayPump(v);
        if (v.videoSender) {
          try { await v.videoSender.replaceTrack(null); } catch (_) {}
        }
        if (v.rawVideoStream) {
          for (const tr of v.rawVideoStream.getTracks()) { try { tr.stop(); } catch (_) {} }
          v.rawVideoStream = null;
        }
        if (v.localVideoTrack && opts.stopTrack !== false) {
          try { v.localVideoTrack.stop(); } catch (_) {}
        }
        v.localVideoTrack = null;
        this._emit('voice-local-video', { stream: null });
        this._sendVoiceAvState(v);
        this._emit('voice-state', this._voiceSummary());
        return;
      }
      let nextTrack = opts.videoTrack || null;
      let rawStream = opts.rawVideoStream || null;
      if (!nextTrack && navigator.mediaDevices?.getUserMedia) {
        rawStream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: v.facingMode || 'user' }, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24 } },
          audio: false
        });
        nextTrack = rawStream.getVideoTracks()[0] || null;
      }
      if (!nextTrack) return;
      if (rawStream) v.rawVideoStream = rawStream;
      v.localVideoTrack = nextTrack;
      v.videoEnabled = true;
      if (v.voicePc) {
        if (v.videoSender) {
          try { await v.videoSender.replaceTrack(nextTrack); } catch (_) {}
        } else {
          const vs = v.voicePc.getSenders().find((sd) => sd.track && sd.track.kind === 'video');
          if (vs) {
            v.videoSender = vs;
            try { await vs.replaceTrack(nextTrack); } catch (_) {}
          } else {
            try {
              v.videoSender = v.voicePc.addTrack(nextTrack, new MediaStream([nextTrack]));
              this._tuneVoiceVideoSender(v.videoSender);
              await this._renegotiateVoice(v);
            } catch (_) {}
          }
        }
      }
      if (v.route === 'relay') {
        const peer = this.peers.get(v.peerId);
        if (peer) this._startVoiceVideoRelayPump(peer, v);
      }
      this._emit('voice-local-video', { stream: new MediaStream([nextTrack]) });
      this._sendVoiceAvState(v);
      this._emit('voice-state', this._voiceSummary());
    }

    _tuneVoiceVideoSender(sender) {
      if (!sender || typeof sender.getParameters !== 'function' || typeof sender.setParameters !== 'function') return;
      try {
        const p = sender.getParameters();
        p.encodings = (p.encodings && p.encodings.length) ? p.encodings : [{}];
        p.encodings[0].maxBitrate = this.outgoingShare ? 900000 : 1500000;
        p.encodings[0].maxFramerate = this.outgoingShare ? 18 : 24;
        sender.setParameters(p).catch(() => {});
      } catch (_) {}
    }

    async replaceVoiceAudioTrack(newTrack) {
      const v = this.voiceSession;
      if (!v || !newTrack) return;
      v.localStream = new MediaStream([newTrack]);
      if (v.voicePc) {
        const sender = v.voicePc.getSenders().find((sd) => sd.track && sd.track.kind === 'audio');
        if (sender) {
          try { await sender.replaceTrack(newTrack); } catch (_) {}
        }
      }
      if (v.relayCtx) {
        this._stopVoiceRelayPump(v);
        const peer = this.peers.get(v.peerId);
        if (peer) this._startVoiceRelayPump(peer, v);
      }
    }

    async replaceVoiceVideoTrack(newTrack, keepRaw = true) {
      const v = this.voiceSession;
      if (!v || !newTrack) return;
      const oldTrack = v.localVideoTrack;
      v.localVideoTrack = newTrack;
      if (!keepRaw && oldTrack && oldTrack !== newTrack) {
        try { oldTrack.stop(); } catch (_) {}
      }
      if (v.voicePc && v.videoSender) {
        try { await v.videoSender.replaceTrack(newTrack); } catch (_) {}
      }
      if (v.videoRelayVideo) {
        v.videoRelayVideo.srcObject = new MediaStream([newTrack]);
        v.videoRelayVideo.play().catch(() => {});
      }
      this._emit('voice-local-video', { stream: new MediaStream([newTrack]) });
    }

    async flipVoiceCamera() {
      const v = this.voiceSession;
      if (!v || !v.videoEnabled || !navigator.mediaDevices?.getUserMedia) return;
      const nextFacing = v.facingMode === 'environment' ? 'user' : 'environment';
      const rawStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: nextFacing }, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24 } },
        audio: false
      });
      const newTrack = rawStream.getVideoTracks()[0];
      if (!newTrack) return;
      if (v.rawVideoStream) {
        for (const tr of v.rawVideoStream.getTracks()) { try { tr.stop(); } catch (_) {} }
      }
      v.rawVideoStream = rawStream;
      v.facingMode = nextFacing;
      await this.replaceVoiceVideoTrack(newTrack, true);
      this._emit('voice-camera-flipped', { rawStream, facingMode: nextFacing });
      this._emit('voice-state', this._voiceSummary());
    }

    async _renegotiateVoice(v) {
      if (!v || this.voiceSession !== v || !v.voicePc || this.opts.transportMode === 'relay') return;
      if (v.voicePc.signalingState !== 'stable') return;
      try {
        v.makingOffer = true;
        const offer = await v.voicePc.createOffer({ offerToReceiveAudio: true, offerToReceiveVideo: true });
        if (this.voiceSession !== v || !v.voicePc) return;
        await v.voicePc.setLocalDescription(offer);
        this._sendSignal(v.peerId, 'ktp-voice-sdp', { sessionId: v.sessionId, sdp: v.voicePc.localDescription.toJSON() });
      } catch (_) {}
      finally {
        v.makingOffer = false;
      }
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
      this._sendVoiceAvState(v);
      this._emit('voice-state', this._voiceSummary());
    }

    _cleanupVoice(reason, notify) {
      const v = this.voiceSession;
      if (!v) return;
      this.voiceSession = null;
      this._clearSessionGrace(v);
      clearTimeout(v.fallbackTimer); v.fallbackTimer = null;
      clearTimeout(v.disconnectTimer); v.disconnectTimer = null;
      clearTimeout(v.iceRestartTimer); v.iceRestartTimer = null;
      this._stopVoiceRelayPump(v);
      this._stopVoiceVideoRelayPump(v);
      if (v.voicePc) {
        try { v.voicePc.close(); } catch (_) {}
        v.voicePc = null;
      }
      if (v.localStream) {
        for (const tr of v.localStream.getTracks()) { try { tr.stop(); } catch (_) {} }
      }
      if (v.rawVideoStream) {
        for (const tr of v.rawVideoStream.getTracks()) { try { tr.stop(); } catch (_) {} }
      }
      if (v.localVideoTrack) {
        try { v.localVideoTrack.stop(); } catch (_) {}
      }
      if (notify) {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
          this._sendSignal(v.peerId, 'ktp-voice-stop', { sessionId: v.sessionId, reason });
        } else {
          this._queueStop(v.peerDeviceId, 'ktp-voice-stop', v.sessionId, reason);
        }
      }
      this._syncWakeLock();
      this._emit('voice-ended', { sessionId: v.sessionId, peerId: v.peerId, reason });
    }

    _scheduleVoiceIceRestart(peer, v, immediate = false) {
      if (this.voiceSession !== v || !v.voicePc) return;
      if (this.opts.transportMode === 'relay') return;
      if (v.iceRestartAttempt >= ICE_RESTART_BACKOFFS.length) return;
      clearTimeout(v.iceRestartTimer);
      const delay = immediate ? 0 : ICE_RESTART_BACKOFFS[v.iceRestartAttempt];
      v.iceRestartAttempt++;
      v.iceRestartTimer = setTimeout(async () => {
        if (this.voiceSession !== v || !v.voicePc) return;
        if (v.voicePc.iceConnectionState === 'connected' || v.voicePc.iceConnectionState === 'completed') return;
        try {
          const offer = await v.voicePc.createOffer({ iceRestart: true, offerToReceiveAudio: true });
          if (this.voiceSession !== v || !v.voicePc) return;
          await v.voicePc.setLocalDescription(offer);
          this._sendSignal(v.peerId, 'ktp-voice-sdp', { sessionId: v.sessionId, sdp: v.voicePc.localDescription.toJSON() });
        } catch (_) {}
      }, delay);
    }

    async _beginOutgoingVoice(peer, v) {
      if (this.voiceSession !== v) return;
      if (this.opts.transportMode === 'relay' || !this.diag.p2pSupported) {
        this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
        this._startVoiceRelayPump(peer, v);
        if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
        return;
      }
      let pc;
      try {
        pc = new RTCPeerConnection(this._getRtcConfig());
      } catch (_) {
        this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
        this._startVoiceRelayPump(peer, v);
        if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
        return;
      }
      v.voicePc = pc;
      if (v.localStream) {
        for (const tr of v.localStream.getTracks()) {
          const sd = pc.addTrack(tr, v.localStream);
          if (typeof sd.getParameters === 'function' && typeof sd.setParameters === 'function') {
            try {
              const p = sd.getParameters();
              p.encodings = (p.encodings && p.encodings.length) ? p.encodings : [{}];
              p.encodings[0].maxBitrate = 48000;
              sd.setParameters(p).catch(() => {});
            } catch (_) {}
          }
        }
      }
      if (v.videoEnabled && v.localVideoTrack) {
        v.videoSender = pc.addTrack(v.localVideoTrack, new MediaStream([v.localVideoTrack]));
        this._tuneVoiceVideoSender(v.videoSender);
      }
      pc.addEventListener('icecandidate', (ev) => {
        if (ev.candidate && this.voiceSession === v) {
          this._sendSignal(v.peerId, 'ktp-voice-ice', { sessionId: v.sessionId, candidate: ev.candidate.toJSON() });
        }
      });
      pc.addEventListener('track', (ev) => {
        if (this.voiceSession !== v) return;
        const st = (ev.streams && ev.streams[0]) || new MediaStream([ev.track]);
        if (ev.track.kind === 'video') {
          v.remoteVideoStream = st;
          v.remoteVideoEnabled = true;
          v.route = 'webrtc';
          v.status = 'live';
          this._stopVoiceVideoRelayPump(v);
          this._emit('voice-video-stream', { ...this._voiceSummary(), stream: st });
          this._emit('voice-state', this._voiceSummary());
        } else {
          v.remoteStream = st;
          v.route = 'webrtc';
          v.status = 'live';
          this._stopVoiceRelayPump(v);
          this._emit('voice-stream', { ...this._voiceSummary(), stream: st });
        }
      });
      const onVoiceConn = () => {
        if (this.voiceSession !== v || v.voicePc !== pc) return;
        const st = pc.iceConnectionState;
        const cs = pc.connectionState;
        if (st === 'connected' || st === 'completed' || cs === 'connected') {
          clearTimeout(v.fallbackTimer); v.fallbackTimer = null;
          clearTimeout(v.disconnectTimer); v.disconnectTimer = null;
          clearTimeout(v.iceRestartTimer); v.iceRestartTimer = null;
          v.iceRestartAttempt = 0;
          this._stopVoiceRelayPump(v);
          this._stopVoiceVideoRelayPump(v);
          v.route = 'webrtc';
          v.status = 'live';
          this._sendSignal(v.peerId, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'webrtc' });
          this._sendVoiceAvState(v);
          this._emit('voice-state', this._voiceSummary());
        } else if (st === 'failed' || cs === 'failed') {
          clearTimeout(v.disconnectTimer); v.disconnectTimer = null;
          const activePeer = this.peers.get(v.peerId) || peer;
          this._sendSignal(v.peerId, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
          this._startVoiceRelayPump(activePeer, v);
          if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
          this._scheduleVoiceIceRestart(activePeer, v);
        } else if (st === 'disconnected' && !v.disconnectTimer) {
          v.disconnectTimer = setTimeout(() => {
            v.disconnectTimer = null;
            if (this.voiceSession !== v || v.voicePc !== pc) return;
            if (pc.iceConnectionState === 'disconnected' || pc.iceConnectionState === 'failed') {
              const activePeer = this.peers.get(v.peerId) || peer;
              this._sendSignal(v.peerId, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
              this._startVoiceRelayPump(activePeer, v);
              if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
              this._scheduleVoiceIceRestart(activePeer, v);
            }
          }, ICE_DISCONNECT_GRACE_MS);
        }
      };
      pc.addEventListener('iceconnectionstatechange', onVoiceConn);
      pc.addEventListener('connectionstatechange', onVoiceConn);
      v.fallbackTimer = setTimeout(() => {
        if (this.voiceSession === v && v.route !== 'webrtc') {
          const activePeer = this.peers.get(v.peerId) || peer;
          this._sendSignal(v.peerId, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
          this._startVoiceRelayPump(activePeer, v);
          if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
        }
      }, VOICE_P2P_TIMEOUT_MS);
      try {
        v.makingOffer = true;
        const offer = await pc.createOffer({ offerToReceiveAudio: true, offerToReceiveVideo: true });
        await pc.setLocalDescription(offer);
        this._sendSignal(v.peerId, 'ktp-voice-sdp', { sessionId: v.sessionId, sdp: pc.localDescription.toJSON() });
      } catch (_) {
        this._sendSignal(v.peerId, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
        this._startVoiceRelayPump(peer, v);
        if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
      } finally {
        v.makingOffer = false;
      }
    }

    async _handleVoiceSdp(peer, payload) {
      const v = this.voiceSession;
      if (!v || v.sessionId !== payload?.sessionId || !payload.sdp) return;
      if (payload.sdp.type === 'answer' && v.voicePc) {
        try {
          await v.voicePc.setRemoteDescription(new RTCSessionDescription(payload.sdp));
          for (const c of v.pendingIce || []) { try { await v.voicePc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {} }
          v.pendingIce = [];
        } catch (_) {}
        return;
      }
      if (payload.sdp.type === 'offer') {
        if (!v.voicePc) {
          const pc = new RTCPeerConnection(this._getRtcConfig());
          v.voicePc = pc;
          if (v.localStream) {
            for (const tr of v.localStream.getTracks()) pc.addTrack(tr, v.localStream);
          }
          if (v.videoEnabled && v.localVideoTrack) {
            v.videoSender = pc.addTrack(v.localVideoTrack, new MediaStream([v.localVideoTrack]));
            this._tuneVoiceVideoSender(v.videoSender);
          }
          pc.addEventListener('icecandidate', (ev) => {
            if (ev.candidate && this.voiceSession === v) {
              this._sendSignal(v.peerId, 'ktp-voice-ice', { sessionId: v.sessionId, candidate: ev.candidate.toJSON() });
            }
          });
          pc.addEventListener('track', (ev) => {
            if (this.voiceSession !== v) return;
            const st = (ev.streams && ev.streams[0]) || new MediaStream([ev.track]);
            if (ev.track.kind === 'video') {
              v.remoteVideoStream = st;
              v.remoteVideoEnabled = true;
              v.route = 'webrtc';
              v.status = 'live';
              this._stopVoiceVideoRelayPump(v);
              this._emit('voice-video-stream', { ...this._voiceSummary(), stream: st });
              this._emit('voice-state', this._voiceSummary());
            } else {
              v.remoteStream = st;
              v.route = 'webrtc';
              v.status = 'live';
              this._stopVoiceRelayPump(v);
              this._emit('voice-stream', { ...this._voiceSummary(), stream: st });
            }
          });
          const onInVoiceConn = () => {
            if (this.voiceSession !== v || v.voicePc !== pc) return;
            const st = pc.iceConnectionState;
            if (st === 'connected' || st === 'completed') {
              clearTimeout(v.disconnectTimer); v.disconnectTimer = null;
              this._stopVoiceRelayPump(v);
              this._stopVoiceVideoRelayPump(v);
              v.route = 'webrtc';
              v.status = 'live';
              this._sendVoiceAvState(v);
              this._emit('voice-state', this._voiceSummary());
            } else if (st === 'failed') {
              const activePeer = this.peers.get(v.peerId) || peer;
              this._sendSignal(v.peerId, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
              this._startVoiceRelayPump(activePeer, v);
              if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
            } else if (st === 'disconnected' && !v.disconnectTimer) {
              v.disconnectTimer = setTimeout(() => {
                v.disconnectTimer = null;
                if (this.voiceSession === v && pc.iceConnectionState === 'disconnected') {
                  const activePeer = this.peers.get(v.peerId) || peer;
                  this._sendSignal(v.peerId, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
                  this._startVoiceRelayPump(activePeer, v);
                  if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
                }
              }, ICE_DISCONNECT_GRACE_MS);
            }
          };
          pc.addEventListener('iceconnectionstatechange', onInVoiceConn);
          pc.addEventListener('connectionstatechange', onInVoiceConn);
        }
        try {
          const polite = !!(this.selfId && this.selfId > peer.id);
          const readyForOffer = !v.makingOffer && (v.voicePc.signalingState === 'stable');
          const collision = !readyForOffer;
          v.ignoreOffer = !polite && collision;
          if (v.ignoreOffer) return;
          if (collision) {
            try { await v.voicePc.setLocalDescription({ type: 'rollback' }); } catch (_) {}
          }
          await v.voicePc.setRemoteDescription(new RTCSessionDescription(payload.sdp));
          for (const c of v.pendingIce || []) { try { await v.voicePc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {} }
          v.pendingIce = [];
          const ans = await v.voicePc.createAnswer();
          await v.voicePc.setLocalDescription(ans);
          this._sendSignal(v.peerId, 'ktp-voice-sdp', { sessionId: v.sessionId, sdp: v.voicePc.localDescription.toJSON() });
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

    _stopVoiceRelayPump(v) {
      if (!v) return;
      if (v.relayProc) { try { v.relayProc.disconnect(); } catch (_) {} v.relayProc = null; }
      if (v.relaySource) { try { v.relaySource.disconnect(); } catch (_) {} v.relaySource = null; }
      if (v.relayGain) { try { v.relayGain.disconnect(); } catch (_) {} v.relayGain = null; }
      if (v.relayCtx) { try { v.relayCtx.close(); } catch (_) {} v.relayCtx = null; }
    }

    _stopVoiceVideoRelayPump(v) {
      if (!v) return;
      if (v.videoRelayTimer) { clearBgInterval(v.videoRelayTimer); v.videoRelayTimer = null; }
      if (v.videoRelayVideo) {
        try { v.videoRelayVideo.pause(); v.videoRelayVideo.srcObject = null; } catch (_) {}
        v.videoRelayVideo = null;
      }
      v.videoRelayCanvas = null;
      v.videoRelayCtx = null;
      v.videoRelayBusy = false;
    }

    _startVoiceVideoRelayPump(peer, v) {
      if (this.voiceSession !== v || v.videoRelayTimer || !v.localVideoTrack || !v.videoEnabled) return;
      const video = document.createElement('video');
      video.muted = true;
      video.playsInline = true;
      video.autoplay = true;
      video.srcObject = new MediaStream([v.localVideoTrack]);
      video.play().catch(() => {});
      const canvas = document.createElement('canvas');
      const ctx = canvas.getContext('2d', { alpha: false });
      v.videoRelayVideo = video;
      v.videoRelayCanvas = canvas;
      v.videoRelayCtx = ctx;
      const toBlob = (mime, q) => new Promise((res) => {
        try { canvas.toBlob((b) => res(b), mime, q); } catch (_) { res(null); }
      });
      v.videoRelayTimer = createBgInterval(async () => {
        if (this.voiceSession !== v || !v.videoEnabled || v.videoRelayBusy) return;
        const activePeer = this.peers.get(v.peerId);
        if (!activePeer || !activePeer.aesKey || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
        // Strict voice-over-video QoS: skip video frames when socket buffer climbs
        const concurrent = !!(this.outgoingShare || this.incomingShare);
        if ((this.ws.bufferedAmount || 0) > (concurrent ? 96 * 1024 : 160 * 1024)) return;
        const vw = video.videoWidth;
        const vh = video.videoHeight;
        if (!vw || !vh) return;
        v.videoRelayBusy = true;
        try {
          const maxW = concurrent ? 480 : 640;
          const scale = vw > maxW ? maxW / vw : 1;
          const tw = Math.max(2, Math.round(vw * scale));
          const th = Math.max(2, Math.round(vh * scale));
          if (canvas.width !== tw || canvas.height !== th) { canvas.width = tw; canvas.height = th; }
          ctx.drawImage(video, 0, 0, tw, th);
          let blob = await toBlob('image/webp', concurrent ? 0.56 : 0.65);
          let isWebp = !!(blob && blob.type === 'image/webp');
          if (!blob || !blob.size) {
            blob = await toBlob('image/jpeg', concurrent ? 0.60 : 0.68);
            isWebp = false;
          }
          if (!blob || !blob.size || this.voiceSession !== v) return;
          const bytes = new Uint8Array(await blob.arrayBuffer());
          const seq = v.videoSeq = (v.videoSeq || 0) + 1;
          const frame = await encryptMediaFrame(activePeer.aesKey, v.sessionId, seq, isWebp ? 1 : 0, bytes);
          if (this.voiceSession === v) this._sendMediaBinary(activePeer, frame);
        } catch (_) {}
        finally {
          v.videoRelayBusy = false;
        }
      }, this.outgoingShare ? 150 : 100);
    }

    _startVoiceRelayPump(peer, v) {
      if (this.voiceSession !== v || v.relayCtx) return;
      v.route = 'relay';
      v.status = 'live';
      this._emit('voice-state', this._voiceSummary());
      if (!v.localStream || !v.localStream.getAudioTracks().length) return;
      const AC = typeof AudioContext !== 'undefined' ? AudioContext : (typeof webkitAudioContext !== 'undefined' ? webkitAudioContext : null);
      if (!AC) return;
      try {
        const ctx = new AC();
        if (ctx.state === 'suspended') ctx.resume().catch(() => {});
        const src = ctx.createMediaStreamSource(v.localStream);
        const proc = ctx.createScriptProcessor(2048, 1, 1);
        const gain = ctx.createGain();
        gain.gain.value = 0; // silent local sink so no mic loopback
        let carry = new Int16Array(0);
        proc.onaudioprocess = (ev) => {
          if (this.voiceSession !== v || v.muted) return;
          const activePeer = this.peers.get(v.peerId);
          if (!activePeer || !activePeer.aesKey || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
          if (this.ws.bufferedAmount > 512 * 1024) return;
          const chunk = floatToInt16Resampled(ev.inputBuffer.getChannelData(0), ctx.sampleRate, AUDIO_SAMPLE_RATE);
          const merged = new Int16Array(carry.length + chunk.length);
          merged.set(carry, 0);
          merged.set(chunk, carry.length);
          let off = 0;
          while (off + AUDIO_FRAME_SAMPLES <= merged.length) {
            const slice = merged.subarray(off, off + AUDIO_FRAME_SAMPLES);
            const raw = new Uint8Array(slice.buffer.slice(slice.byteOffset, slice.byteOffset + slice.byteLength));
            const seq = v.seq = (v.seq || 0) + 1;
            encryptAudioFrame(activePeer.aesKey, v.sessionId, seq, 0x01, raw).then((frame) => {
              if (this.voiceSession === v) this._sendMediaBinary(activePeer, frame);
            }).catch(() => {});
            off += AUDIO_FRAME_SAMPLES;
          }
          carry = merged.subarray(off).slice();
        };
        src.connect(proc);
        proc.connect(gain);
        gain.connect(ctx.destination);
        v.relayCtx = ctx;
        v.relaySource = src;
        v.relayProc = proc;
        v.relayGain = gain;
      } catch (_) {}
    }

    async _pumpOutgoing(peer, tx) {
      try {
        const hasher = new Sha256();
        const total = tx.totalChunks;
        const startIdx = tx.resumedFrom || 0;
        let lastUiAt = 0;
        const readChunk = (i) => {
          if (i >= total) return null;
          const start = i * CHUNK_SIZE;
          const end = Math.min(tx.size, start + CHUNK_SIZE);
          return end > start
            ? tx.file.slice(start, end).arrayBuffer().then((b) => new Uint8Array(b))
            : Promise.resolve(new Uint8Array(0));
        };
        // Pipelined parallel AES-GCM batch encryption (TX_BATCH=4) + sequential SHA-256 & ordered send
        const prepQueue = [];
        let prepCursor = 0;
        const fillBatch = () => {
          while (prepCursor < total && prepQueue.length < TX_BATCH) {
            const ci = prepCursor++;
            const flags = (ci === 0 ? FLAG_FIRST : 0) | (ci === total - 1 ? FLAG_LAST : 0);
            const p = readChunk(ci).then(async (slice) => {
              if (ci < startIdx) return { ci, slice, frame: null };
              const frame = await encryptChunkFrame(peer.aesKey, tx.txId, ci, flags, slice);
              return { ci, slice, frame };
            });
            prepQueue.push(p);
          }
        };
        fillBatch();
        for (let idx = 0; idx < total; idx++) {
          if (tx.cancelled) return;
          fillBatch();
          const { slice, frame } = await prepQueue.shift();
          fillBatch();
          hasher.update(slice);

          if (idx < startIdx) {
            tx.sentBytes += slice.byteLength;
            continue;
          }

          while (idx - tx.acked >= WINDOW_SIZE && !tx.cancelled) {
            await new Promise((resolve) => {
              tx._ackWait = resolve;
              setTimeout(() => { if (tx._ackWait === resolve) { tx._ackWait = null; resolve(); } }, 280);
            });
          }
          if (tx.cancelled) return;

          tx.route = await this._sendChunkBinary(peer, tx, frame);
          tx.sentBytes += slice.byteLength;
          const now = performance.now();
          if (idx === startIdx || idx === total - 1 || now - lastUiAt >= 65) {
            lastUiAt = now;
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
      const fType = (frameU8 && frameU8.byteLength >= HEADER_LEN && frameU8[0] === KTP_MAGIC) ? frameU8[2] : 0;
      // Independent lanes: real-time audio & video NEVER block behind file transfers
      if (fType === FRAME_AUDIO || fType === FRAME_VIDEO) {
        this._processBinaryFrameOrdered(peer, frameU8, route).catch(() => {});
        return;
      }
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
        const v = this.voiceSession;
        if (v && v.sessionId === decoded.txId && v.peerId === peer.id && v.route !== 'webrtc') {
          const mime = decoded.flags === 1 ? 'image/webp' : 'image/jpeg';
          const blob = new Blob([decoded.plain], { type: mime });
          this._emit('voice-video-frame', { sessionId: v.sessionId, blob, seq: decoded.chunkIndex });
          return;
        }
        const inc = this.incomingShare;
        if (!inc || inc.sessionId !== decoded.txId || inc.peerId !== peer.id) {
          this._sendThrottledNack(peer.id, 'ktp-media-stop', decoded.txId);
          return;
        }
        if (inc.route !== 'webrtc') {
          if (typeof inc.lastVideoSeq === 'number' && decoded.chunkIndex < inc.lastVideoSeq) return;
          inc.lastVideoSeq = decoded.chunkIndex;
          inc.route = 'relay';
          inc.status = 'live';
          inc.stalled = false;
          inc.lastFrameAt = Date.now();
          if (!this._mediaWatchdog) this._startMediaWatchdog(inc);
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
        const isScreenAudio = (decoded.flags & 0x80) !== 0;
        const v = this.voiceSession;
        const inc = this.incomingShare;
        if (isScreenAudio && inc && inc.sessionId === decoded.txId && inc.peerId === peer.id) {
          this._emit('media-audio-chunk', { sessionId: inc.sessionId, bytes: decoded.plain, seq: decoded.chunkIndex, sampleRate: AUDIO_SAMPLE_RATE });
        } else if (v && v.sessionId === decoded.txId && v.peerId === peer.id) {
          this._emit('voice-audio-chunk', { sessionId: v.sessionId, bytes: decoded.plain, seq: decoded.chunkIndex, sampleRate: AUDIO_SAMPLE_RATE });
        } else {
          this._sendThrottledNack(peer.id, isScreenAudio ? 'ktp-media-stop' : 'ktp-voice-stop', decoded.txId);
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
