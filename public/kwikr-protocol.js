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
  const FRAME_POINTER = 0x04;
  const FRAME_CTRL = 0x05;
  const FLAG_FIRST = 0x01;
  const FLAG_LAST = 0x02;
  const HEADER_LEN = 28;       // [magic(1), ver(1), type(1), flags(1), txId(8), chunkIdx(4), iv(12)]
  // Dynamic chunk negotiation: 48KB safe under Safari/iPadOS/Firefox 64KB SCTP; 128KB fast over WSS or large-SCTP Chromium
  const SAFE_CHUNK_SIZE = 48 * 1024;
  const FAST_CHUNK_SIZE = 128 * 1024;
  const CHUNK_SIZE = SAFE_CHUNK_SIZE;
  const MIN_WINDOW = 16;
  const MAX_WINDOW = 96;
  const WINDOW_SIZE = 48;
  const TX_BATCH = 6;
  const RX_PARALLEL_MAX = 6;
  const P2P_TIMEOUT_MS = 4000;
  const MEDIA_P2P_TIMEOUT_MS = 3200;
  const VOICE_P2P_TIMEOUT_MS = 1500;
  const MEDIA_RELAY_INTERVAL_MS = 100;
  const MEDIA_MAX_WIDTH = 1440;
  const HEARTBEAT_MS = 20000;
  const HB_PONG_TIMEOUT_MS = 12000;
  const PEER_LEAVE_GRACE_MS = 3500;
  const IDLE_DC_CLOSE_MS = 90000;
  const SESSION_GRACE_MS = 25000;
  const ICE_DISCONNECT_GRACE_MS = 5500;
  const ICE_RESTART_BACKOFFS = [2500, 7000, 16000];
  const AUDIO_SAMPLE_RATE = 16000;
  const AUDIO_FRAME_SAMPLES = 640; // 40ms @ 16kHz mono
  const DEFAULT_STUN_SERVERS = [
    { urls: 'stun:stun.cloudflare.com:3478' },
    { urls: 'stun:stun.miwifi.com:3478' }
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

  const IS_IOS_OR_SAFARI = typeof navigator !== 'undefined' && (
    /iPad|iPhone|iPod/.test(navigator.userAgent || '') ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1) ||
    (/Safari/i.test(navigator.userAgent || '') && !/Chrome|Chromium|Edg|OPR|CriOS|FxiOS/i.test(navigator.userAgent || ''))
  );

  function readBlobAsArrayBuffer(blob) {
    if (blob && typeof blob.arrayBuffer === 'function') {
      return blob.arrayBuffer().catch(() => new Promise((resolve, reject) => {
        const fr = new FileReader();
        fr.onload = () => resolve(fr.result);
        fr.onerror = () => reject(fr.error || new Error('FileReader failed'));
        fr.readAsArrayBuffer(blob);
      }));
    }
    return new Promise((resolve, reject) => {
      const fr = new FileReader();
      fr.onload = () => resolve(fr.result);
      fr.onerror = () => reject(fr.error || new Error('FileReader failed'));
      fr.readAsArrayBuffer(blob);
    });
  }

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

  let _webpEncodeSupported = null;
  function canEncodeWebp() {
    if (_webpEncodeSupported !== null) return _webpEncodeSupported;
    try {
      if (typeof document === 'undefined' || !document.createElement) {
        _webpEncodeSupported = false;
        return false;
      }
      const c = document.createElement('canvas');
      c.width = 2;
      c.height = 2;
      _webpEncodeSupported = typeof c.toDataURL === 'function' && c.toDataURL('image/webp').startsWith('data:image/webp');
    } catch (_) {
      _webpEncodeSupported = false;
    }
    return _webpEncodeSupported;
  }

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

  // NIST SP 800-38D deterministic 96-bit counter nonce: 32-bit random salt || 64-bit monotonic counter
  const IV_SALT_BYTES = new Uint8Array(4);
  crypto.getRandomValues(IV_SALT_BYTES);
  let _ivHi = 0;
  let _ivLo = 0;
  function writeCounterIv(header, offset) {
    _ivLo = (_ivLo + 1) >>> 0;
    if (_ivLo === 0) _ivHi = (_ivHi + 1) >>> 0;
    header.set(IV_SALT_BYTES, offset);
    const dv = new DataView(header.buffer, header.byteOffset, header.byteLength);
    dv.setUint32(offset + 4, _ivHi, false);
    dv.setUint32(offset + 8, _ivLo, false);
  }

  function encodePointerBatch(points) {
    const list = Array.isArray(points) ? points.slice(0, 12) : [];
    const buf = new Uint8Array(1 + list.length * 5);
    buf[0] = list.length;
    const dv = new DataView(buf.buffer);
    let off = 1;
    for (let i = 0; i < list.length; i++) {
      const p = list[i] || {};
      const ph = p.phase === 'down' ? 1 : (p.phase === 'up' ? 2 : 0);
      const x = Math.max(0, Math.min(1, Number(p.x) || 0));
      const y = Math.max(0, Math.min(1, Number(p.y) || 0));
      buf[off] = ph;
      dv.setUint16(off + 1, Math.round(x * 65535), false);
      dv.setUint16(off + 3, Math.round(y * 65535), false);
      off += 5;
    }
    return buf;
  }

  function decodePointerBatch(u8) {
    if (!u8 || u8.byteLength < 1) return [];
    const count = Math.min(u8[0], Math.floor((u8.byteLength - 1) / 5));
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const out = [];
    let off = 1;
    for (let i = 0; i < count; i++) {
      const ph = u8[off];
      out.push({
        phase: ph === 1 ? 'down' : (ph === 2 ? 'up' : 'move'),
        x: dv.getUint16(off + 1, false) / 65535,
        y: dv.getUint16(off + 3, false) / 65535
      });
      off += 5;
    }
    return out;
  }

  async function encryptKtpFrame(aesKey, frameType, txId, chunkIndex, flags, plainU8) {
    // Counter nonce written directly into header[16..28] — zero per-frame RNG syscall
    const header = new Uint8Array(HEADER_LEN);
    header[0] = KTP_MAGIC;
    header[1] = KTP_VERSION;
    header[2] = frameType;
    header[3] = flags;
    header.set(txIdToBytes(txId), 4);
    new DataView(header.buffer).setUint32(12, chunkIndex, false);
    writeCounterIv(header, 16);
    const iv = header.subarray(16, 28);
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

  function encryptPointerFrame(aesKey, sessionId, seq, payloadU8) {
    return encryptKtpFrame(aesKey, FRAME_POINTER, sessionId, seq, 0, payloadU8);
  }

  function encryptCtrlFrame(aesKey, txId, seq, payloadU8) {
    return encryptKtpFrame(aesKey, FRAME_CTRL, txId, seq, 0, payloadU8);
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
        allowDriveWrite: false,
        iceServers: null
      }, opts || {});

      this._pongTimer = null;
      this._hbPongTimer = null;
      this._pongRetried = false;
      this._connectSeq = 0;
      this._lastRxAt = 0;
      this._pendingStops = [];
      this._nackSent = new Map();
      this._wakeLock = null;
      this._mediaWatchdog = null;
      this._viewerInPip = false;
      this._orientCleanup = null;
      this._voiceOrientCleanup = null;
      this._ptrSeq = 0;
      this._ctrlSeq = 0;
      this._autoAcceptShareFrom = null;
      this._sharedAudioCtx = null;
      this.pendingTakeover = null;
      this.roomPresenter = null;
      this.roomCalls = new Map(); // callId -> { sessionId, hostId, hostName, count, hasVideo, memberIds, ts }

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
      this.sharedDrive = null;            // { rootName, entries, fileMap, rootHandle, writable }
      this.peerDrives = new Map();        // peerId -> { active, rootName, fileCount, totalSize, writable, allowDirectWrite }
      this._driveListWaiters = new Map(); // reqId -> resolve
      this._driveWriteWaiters = new Map(); // reqId -> resolve
      this._pendingDriveWriteReqs = new Map(); // reqId -> { peerId, op, dirPath, name, size, timer }
      this._approvedDriveUploads = new Map(); // token -> { token, peerId, dirPath, name, size, expiresAt }
      this._driveUploadDoneWaiters = new Map(); // token -> resolve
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

    unlockAudio() {
      const AC = typeof AudioContext !== 'undefined' ? AudioContext : (typeof webkitAudioContext !== 'undefined' ? webkitAudioContext : null);
      if (!AC) return null;
      if (!this._sharedAudioCtx || this._sharedAudioCtx.state === 'closed') {
        try {
          this._sharedAudioCtx = new AC();
        } catch (_) {
          return null;
        }
      }
      if (this._sharedAudioCtx && this._sharedAudioCtx.state === 'suspended') {
        try { this._sharedAudioCtx.resume().catch(() => {}); } catch (_) {}
      }
      return this._sharedAudioCtx;
    }

    _mountHiddenRelayVideo(stream) {
      if (typeof document === 'undefined' || !document.createElement) return null;
      const video = document.createElement('video');
      video.muted = true;
      video.playsInline = true;
      try {
        video.setAttribute('playsinline', '');
        video.setAttribute('webkit-playsinline', '');
      } catch (_) {}
      video.autoplay = true;
      if (video.style) {
        video.style.cssText = 'position:fixed;left:-9999px;top:-9999px;width:2px;height:2px;opacity:0.001;pointer-events:none;z-index:-1;';
      }
      video.srcObject = stream;
      if (document.body && typeof document.body.appendChild === 'function') {
        try { document.body.appendChild(video); } catch (_) {}
      }
      try { const pr = video.play(); if (pr && typeof pr.catch === 'function') pr.catch(() => {}); } catch (_) {}
      return video;
    }

    _unmountHiddenRelayVideo(video) {
      if (!video) return;
      try { video.pause(); } catch (_) {}
      try { video.srcObject = null; } catch (_) {}
      if (video.parentNode && typeof video.parentNode.removeChild === 'function') {
        try { video.parentNode.removeChild(video); } catch (_) {}
      }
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
        // Send an immediate initial ping so Diagnostics RTT populates right after connect.
        try { ws.send(JSON.stringify({ type: 'ping', t: performance.now() })); } catch (_) {}
        this.pingTimer = createBgInterval(() => {
          if (ws.readyState !== WebSocket.OPEN) return;
          // Sleep-safe ping -> pong deadline heartbeat (no wall-clock drift kill after mobile sleep!)
          try { ws.send(JSON.stringify({ type: 'ping', t: performance.now() })); } catch (_) { return; }
          if (!this._hbPongTimer) {
            this._hbPongTimer = setTimeout(() => {
              this._hbPongTimer = null;
              if (this.ws === ws) {
                try { ws.close(); } catch (_) {}
              }
            }, HB_PONG_TIMEOUT_MS);
          }
        }, HEARTBEAT_MS);
      });

      ws.addEventListener('message', async (e) => {
        if (this.ws !== ws) return;
        this._lastRxAt = Date.now();
        if (this._hbPongTimer) {
          clearTimeout(this._hbPongTimer);
          this._hbPongTimer = null;
        }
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
      clearTimeout(this._hbPongTimer);
      clearBgInterval(this.pingTimer);
      this.pingTimer = null;
      this._pongTimer = null;
      this._hbPongTimer = null;
      this._pongRetried = false;
      if (this.ws) {
        try { this.ws.close(); } catch (_) {}
        this.ws = null;
      }
      for (const peer of this.peers.values()) this._teardownPeer(peer, preserveSessions);
      this.peers.clear();
      this.peerDrives.clear();
      this.roomCalls.clear();
      if (!preserveSessions) {
        this.roomPresenter = null;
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

    ensureAlive(force = false) {
      if (this.destroyed || this.replaced) return;
      if (this.ws && this.ws.readyState === WebSocket.CONNECTING) return;
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
        this.reconnectAttempt = 0;
        this.connect();
        return;
      }
      if (!force && this._lastRxAt && Date.now() - this._lastRxAt < 8000) return;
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
        } else {
          const hasActiveTx = this._peerHasActiveTx(peer.id);
          if (hasActiveTx && peer.route !== 'p2p' && (!peer.pc || peer.iceState === 'failed')) {
            this._startP2P(peer);
          } else if (!hasActiveTx && peer.route !== 'p2p' && !peer.pc) {
            peer.route = 'ready';
            this._emit('peer-update', this._peerPublic(peer));
          }
        }
      }
    }

    _peerHasActiveTx(peerId) {
      for (const tx of this.outgoing.values()) {
        if (tx.peerId === peerId && !tx.cancelled) return true;
      }
      for (const tx of this.incoming.values()) {
        if (tx.peerId === peerId && !tx.cancelled) return true;
      }
      return false;
    }

    _ensureDataP2P(peer) {
      if (!peer || this.opts.transportMode === 'relay' || !this.diag.p2pSupported) return;
      if (peer.pc || (peer.p2pCooldownUntil && Date.now() < peer.p2pCooldownUntil)) return;
      clearTimeout(peer.idleP2PTimer);
      peer.idleP2PTimer = null;
      this._startP2P(peer);
    }

    _scheduleIdleP2PClose(peer) {
      if (!peer || !peer.pc) return;
      clearTimeout(peer.idleP2PTimer);
      peer.idleP2PTimer = setTimeout(() => {
        peer.idleP2PTimer = null;
        if (this.peers.get(peer.id) !== peer || this._peerHasActiveTx(peer.id)) return;
        this._teardownP2P(peer);
        peer.route = this.opts.transportMode === 'relay' ? 'relay' : 'ready';
        peer.iceState = 'idle';
        this._refreshDiagIceProbe();
        this._emit('peer-update', this._peerPublic(peer));
      }, IDLE_DC_CLOSE_MS);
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
      const kept = arr.filter((t) => now - t < 90000);
      kept.push(now);
      peer.p2pFlapTimes = kept;
      // 1st flap -> 45s cooldown; 2nd flap within 90s -> 5 min cooldown locked peacefully on relay
      peer.p2pCooldownUntil = now + (kept.length >= 2 ? 300000 : 45000);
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

    async _registerPeer(raw, replacedId = '') {
      if (!raw || !raw.id || raw.id === this.selfId) return;
      if (raw.deviceId && this.opts.deviceId && raw.deviceId === this.opts.deviceId) return;
      // Seamless in-place migration when same device reconnects (ZERO vanish/reappear flicker!)
      let migratedFromId = '';
      let migratedPeer = null;
      for (const [oldId, oldPeer] of Array.from(this.peers.entries())) {
        if (oldId === raw.id) continue;
        const matchReplaced = !!(replacedId && oldId === replacedId);
        const matchDevice = !!(raw.deviceId && oldPeer.deviceId && oldPeer.deviceId === raw.deviceId);
        if (matchReplaced || matchDevice) {
          clearTimeout(oldPeer.leaveGraceTimer);
          oldPeer.leaveGraceTimer = null;
          clearTimeout(oldPeer.idleP2PTimer);
          oldPeer.idleP2PTimer = null;
          this._teardownP2P(oldPeer);
          this.peers.delete(oldId);
          if (!migratedPeer) {
            migratedFromId = oldId;
            migratedPeer = oldPeer;
          } else {
            this._teardownPeer(oldPeer, true);
            this._emit('peer-leave', { id: oldId });
          }
        }
      }
      if (migratedPeer) {
        migratedPeer.id = raw.id;
        migratedPeer.deviceId = raw.deviceId || migratedPeer.deviceId;
        migratedPeer.name = raw.name || migratedPeer.name;
        migratedPeer.os = raw.os || migratedPeer.os;
        migratedPeer.browser = raw.browser || migratedPeer.browser;
        migratedPeer.pubKey = raw.pubKey || migratedPeer.pubKey;
        migratedPeer.aesKey = null;
        migratedPeer.route = this.opts.transportMode === 'relay' ? 'relay' : 'ready';
        migratedPeer.iceState = 'idle';
        this.peers.set(raw.id, migratedPeer);
        await this._derivePeerKey(migratedPeer);
        if (this.peers.get(raw.id) !== migratedPeer) return;
        this._emit('peer-rebound', { oldId: migratedFromId, peer: this._peerPublic(migratedPeer) });
        this._emit('peer-update', this._peerPublic(migratedPeer));
        return;
      }
      const existing = this.peers.get(raw.id);
      if (existing) {
        clearTimeout(existing.leaveGraceTimer);
        existing.leaveGraceTimer = null;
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
        route: this.opts.transportMode === 'relay' ? 'relay' : 'ready',
        iceState: 'idle',
        candidateType: 'none',
        pc: null,
        dc: null,
        p2pTimer: null,
        p2pDownTimer: null,
        p2pStartTimer: null,
        p2pRestartTimer: null,
        idleP2PTimer: null,
        leaveGraceTimer: null,
        p2pRestartAttempt: 0,
        p2pFlapTimes: [],
        p2pCooldownUntil: 0,
        pendingIce: [],
        makingOffer: false,
        ignoreOffer: false
      };
      this.peers.set(peer.id, peer);
      await this._derivePeerKey(peer);
      // Async guard: if peer was torn down or replaced during await deriveSession, abort cleanly!
      if (this.peers.get(peer.id) !== peer) return;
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
      // PairDrop-style Lazy WebRTC: DataChannel PCs are created strictly on-demand inside sendFiles()!
    }

    async _derivePeerKey(peer) {
      if (!peer.pubKey || !this.ecdhKeys) return;
      try {
        const { aesKey, sas } = await deriveSession(this.ecdhKeys.privateKey, peer.pubKey);
        // Async guard: prevent stale replaced peer from emitting phantom peer-update or rebinding sessions
        if (this.peers.get(peer.id) !== peer) return;
        peer.aesKey = aesKey;
        peer.sas = sas;
        this._emit('peer-update', this._peerPublic(peer));
        if (this.sharedDrive) this._announceDriveToPeer(peer);
        this._tryRebindSessions(peer);
        // Announce active room screen share & group call to newly ready peers (late joiners)
        if (this.outgoingShare && !this.outgoingShare.stopped && this.outgoingShare.scope === 'room') {
          this._announceShareToPeer(peer, true);
        }
        if (this.voiceSession && this.voiceSession.status !== 'invited') {
          this._announceCallToPeer(peer, true);
        }
      } catch (e) {
        console.warn('[kwikr] ECDH derive failed', e);
      }
    }

    _tryRebindSessions(peer) {
      if (!peer || !peer.aesKey) return;
      if (this.outgoingShare) {
        const s = this.outgoingShare;
        const vc = this._findShareViewer(s, peer);
        if (vc) {
          this._syncSharePrimary(s);
          this._clearSessionGrace(s);
          s.status = 'live';
          this._sendSignal(peer.id, 'ktp-media-resume', { sessionId: s.sessionId, route: vc.route });
          if (vc.route === 'relay') {
            this._stopMediaRelayPump(s);
            this._startMediaRelayPump(peer, s);
            if (s.audio) this._startScreenAudioRelay(peer, s);
          } else if (vc.mediaPc && vc.mediaPc.iceConnectionState === 'disconnected') {
            this._scheduleMediaIceRestart(peer, s, true, vc);
          }
          this._emit('media-out-state', this._mediaOutSummary());
        }
      }
      if (this.incomingShare && (
        this.incomingShare.peerId === peer.id ||
        (peer.deviceId && this.incomingShare.peerDeviceId && this.incomingShare.peerDeviceId === peer.deviceId)
      )) {
        const inc = this.incomingShare;
        const rebound = inc.peerId !== peer.id || inc.status === 'reconnecting';
        inc.peerId = peer.id;
        inc.peerDeviceId = peer.deviceId || inc.peerDeviceId;
        inc.peerName = peer.name;
        inc.sas = peer.sas;
        this._clearSessionGrace(inc);
        if (rebound) {
          inc.status = 'live';
          this._sendSignal(peer.id, 'ktp-media-resume', { sessionId: inc.sessionId, route: inc.route });
          this._emit('media-in-state', this._mediaInSummary());
        }
      }
      if (this.voiceSession) {
        const v = this.voiceSession;
        const cp = this._findCallParticipant(v, peer);
        if (cp) {
          this._syncVoicePrimary(v);
          this._clearSessionGrace(v);
          v.status = 'live';
          this._sendSignal(peer.id, 'ktp-voice-resume', { sessionId: v.sessionId, route: cp.route });
          if (cp.route === 'relay') {
            this._stopVoiceRelayPump(v);
            this._startVoiceRelayPump(peer, v);
            if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
          } else if (cp.voicePc && cp.voicePc.iceConnectionState === 'disconnected' && cp.direction === 'out') {
            this._scheduleVoiceIceRestart(peer, v, true, cp);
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
      clearTimeout(peer.idleP2PTimer);
      peer.idleP2PTimer = null;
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
      if (peer.p2pPingTimer) {
        clearInterval(peer.p2pPingTimer);
        peer.p2pPingTimer = null;
      }
    }

    _startP2PPing(peer) {
      if (!peer || peer.p2pPingTimer) return;
      const sendPing = async () => {
        if (this.destroyed || !peer.aesKey || peer.route !== 'p2p') return;
        const buf = new Uint8Array(9);
        buf[0] = 0x01; // ping
        new DataView(buf.buffer).setFloat64(1, performance.now(), false);
        try {
          const frame = await encryptCtrlFrame(peer.aesKey, '0000000000000000', this._ctrlSeq = (this._ctrlSeq + 1) >>> 0, buf);
          this._sendFastBinary(peer, frame);
        } catch (_) {}
      };
      sendPing();
      peer.p2pPingTimer = setInterval(sendPing, 6000);
    }

    _teardownPeer(peer, preserveSessions = false) {
      clearTimeout(peer.leaveGraceTimer);
      peer.leaveGraceTimer = null;
      this._teardownP2P(peer);
      this.peerDrives.delete(peer.id);
      if (this.roomPresenter && this.roomPresenter.peerId === peer.id && !preserveSessions) {
        this.roomPresenter = null;
        this._emit('room-presenter', null);
      }
      let callsChanged = false;
      for (const [cid, info] of Array.from(this.roomCalls.entries())) {
        if (info.hostId === peer.id || (Array.isArray(info.memberIds) && info.memberIds.includes(peer.id))) {
          if (Array.isArray(info.memberIds)) {
            info.memberIds = info.memberIds.filter((id) => id !== peer.id);
            info.count = Math.max(info.memberIds.length, 0);
          }
          if (info.count <= 0 || info.hostId === peer.id) {
            this.roomCalls.delete(cid);
          }
          callsChanged = true;
        }
      }
      if (callsChanged) this._emit('room-calls', Array.from(this.roomCalls.values()));
      if (preserveSessions) {
        if (this.outgoingShare && this.outgoingShare.viewers && this.outgoingShare.viewers.has(peer.id)) {
          this._scheduleSessionGrace('media-out', this.outgoingShare);
        } else if (this.outgoingShare && this.outgoingShare.peerId === peer.id) {
          this._scheduleSessionGrace('media-out', this.outgoingShare);
        }
        if (this.incomingShare && this.incomingShare.peerId === peer.id) {
          this._scheduleSessionGrace('media-in', this.incomingShare);
        }
        if (this.voiceSession && this.voiceSession.participants && this.voiceSession.participants.has(peer.id)) {
          this._scheduleCallPeerGrace(this.voiceSession, peer.id);
        }
      } else {
        if (this.outgoingShare && this.outgoingShare.viewers && this.outgoingShare.viewers.has(peer.id)) {
          this._removeShareViewer(this.outgoingShare, peer.id, 'peer-leave', false);
        } else if (this.outgoingShare && this.outgoingShare.peerId === peer.id) {
          this._cleanupOutgoingShare('peer-leave', false);
        }
        if (this.incomingShare && this.incomingShare.peerId === peer.id) {
          this._cleanupIncomingShare('peer-leave', false);
        }
        if (this.voiceSession && this.voiceSession.participants && this.voiceSession.participants.has(peer.id)) {
          this._removeCallParticipant(peer.id, 'peer-leave', false);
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
          this._startP2PPing(peer);
          if (!this._peerHasActiveTx(peer.id)) this._scheduleIdleP2PClose(peer);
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
        const sentAt = Number(msg.t);
        if (Number.isFinite(sentAt) && sentAt > 0) {
          this.rttMs = Math.max(1, Math.round(performance.now() - sentAt));
          this._emit('rtt', { rttMs: this.rttMs });
        }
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
        await this._registerPeer(msg.peer, msg.replacedId || '');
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
        if (!peer || peer.leaveGraceTimer) return;
        // Immediately place any active call/share into reconnect grace while keeping the device card steady
        if (this._hasActiveMediaSessions()) {
          if (this.outgoingShare && ((this.outgoingShare.viewers && this.outgoingShare.viewers.has(peer.id)) || this.outgoingShare.peerId === peer.id)) {
            this._scheduleSessionGrace('media-out', this.outgoingShare);
          }
          if (this.incomingShare && this.incomingShare.peerId === peer.id) {
            this._scheduleSessionGrace('media-in', this.incomingShare);
          }
          if (this.voiceSession && this.voiceSession.participants && this.voiceSession.participants.has(peer.id)) {
            this._scheduleCallPeerGrace(this.voiceSession, peer.id);
          }
        }
        peer.leaveGraceTimer = setTimeout(() => {
          peer.leaveGraceTimer = null;
          const cur = this.peers.get(msg.id);
          if (cur !== peer) return;
          this._teardownPeer(peer, this._hasActiveMediaSessions());
          this.peers.delete(msg.id);
          this._refreshDiagIceProbe();
          this._emit('peer-leave', { id: msg.id });
        }, PEER_LEAVE_GRACE_MS);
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

    _negotiateChunkSize(peer) {
      if (!peer) return SAFE_CHUNK_SIZE;
      if (IS_IOS_OR_SAFARI) return SAFE_CHUNK_SIZE;
      if (this.opts.transportMode === 'relay') return FAST_CHUNK_SIZE;
      const sctpMax = peer.pc && peer.pc.sctp && peer.pc.sctp.maxMessageSize ? peer.pc.sctp.maxMessageSize : 0;
      if (peer.route === 'p2p' && sctpMax >= 200 * 1024) return FAST_CHUNK_SIZE;
      return SAFE_CHUNK_SIZE;
    }

    _sendFastBinary(peer, frameU8) {
      // Tier 0 Priority QoS: audio, laser pointer batches, and direct RTT probes NEVER wait behind bulk transfers
      if (this.opts.transportMode !== 'relay') {
        const sctpMax = (peer.pc && peer.pc.sctp && peer.pc.sctp.maxMessageSize) ? peer.pc.sctp.maxMessageSize - 64 : 64000;
        if (frameU8.byteLength <= Math.max(16384, sctpMax)) {
          const mdc = peer.mediaDc && peer.mediaDc.readyState === 'open' ? peer.mediaDc : null;
          if (mdc) {
            try { mdc.send(frameU8); return true; } catch (_) {}
          }
          const dc = peer.dc && peer.dc.readyState === 'open' ? peer.dc : null;
          if (dc && dc.bufferedAmount < 512 * 1024) {
            try { dc.send(frameU8); return true; } catch (_) {}
          }
        }
      }
      return this._sendWsBinary(peer.id, frameU8);
    }

    _sendMediaBinary(peer, frameU8) {
      // Tier 1 QoS: real-time video over P2P unreliable DataChannel when within SCTP maxMessageSize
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
      // Tier 2 QoS: yield bandwidth cleanly whenever a call or screen share is active
      const realtimeActive = !!(this.voiceSession || this.outgoingShare || this.incomingShare);
      const dcLimit = realtimeActive ? 512 * 1024 : DC_HIGH_WATER;
      const wsLimit = realtimeActive ? 256 * 1024 : WS_HIGH_WATER;
      if (this.opts.transportMode !== 'relay' && peer.dc && peer.dc.readyState === 'open') {
        const sctpMax = (peer.pc && peer.pc.sctp && peer.pc.sctp.maxMessageSize) ? peer.pc.sctp.maxMessageSize - 64 : 64000;
        if (frameU8.byteLength <= Math.max(16384, sctpMax)) {
          while (peer.dc.bufferedAmount > dcLimit && !tx.cancelled) {
            await this._waitDcDrain(peer.dc, tx);
          }
          try {
            peer.dc.send(frameU8);
            return 'p2p';
          } catch (_) {}
        }
      }
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        while (this.ws.bufferedAmount > wsLimit && !tx.cancelled) {
          await new Promise((r) => setTimeout(r, realtimeActive ? 20 : 10));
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
        const chunkSize = this._negotiateChunkSize(peer);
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
          chunkSize,
          cwnd: 32,
          totalChunks: Math.max(1, Math.ceil(file.size / chunkSize)),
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
          isPreview: !!extraMeta.isPreview,
          driveWriteToken: extraMeta.driveWriteToken || '',
          driveWriteDir: extraMeta.driveWriteDir || ''
        };
        this.outgoing.set(txId, tx);
        const metaCipher = await encryptJson(peer.aesKey, {
          name: tx.name,
          size: tx.size,
          mime: tx.mime,
          chunkSize: tx.chunkSize,
          totalChunks: tx.totalChunks,
          isClipboard: tx.isClipboard,
          isFolder: tx.isFolder,
          drivePath: tx.drivePath,
          isPreview: tx.isPreview,
          driveWriteToken: tx.driveWriteToken,
          driveWriteDir: tx.driveWriteDir,
          dropCode: extraMeta.dropCode || ''
        });
        this._sendSignal(peerId, 'ktp-offer', { txId, metaCipher });
        this._ensureDataP2P(peer);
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
        isPreview: !!tx.isPreview,
        isDriveWrite: !!tx.isDriveWrite
      };
    }

    async _handleKtpSignal(peer, kind, payload) {
      if (!payload) return;

      // Always honor plaintext stop/reject even if ECDH aesKey isn't ready yet
      if (kind === 'ktp-voice-stop') {
        if (this.voiceSession && this.voiceSession.sessionId === payload.sessionId) {
          this._removeCallParticipant(peer.id, payload.reason || 'remote-stop', false);
        }
        return;
      }
      if (kind === 'ktp-voice-reject') {
        if (this.voiceSession && this.voiceSession.sessionId === payload.sessionId) {
          this._removeCallParticipant(peer.id, payload.reason || 'rejected', false);
        }
        return;
      }
      if (kind === 'ktp-media-stop') {
        if (this.outgoingShare && this.outgoingShare.sessionId === payload.sessionId) {
          if (this.outgoingShare.viewers && this.outgoingShare.viewers.has(peer.id)) {
            this._removeShareViewer(this.outgoingShare, peer.id, payload.reason || 'remote-stop', false);
          } else {
            this._cleanupOutgoingShare(payload.reason || 'remote-stop', false);
          }
        }
        if (this.incomingShare && this.incomingShare.sessionId === payload.sessionId) {
          if (payload.reason === 'handover' && payload.nextPresenterId) {
            this._autoAcceptShareFrom = { peerId: payload.nextPresenterId, until: Date.now() + 12000 };
            this._cleanupIncomingShare('handover', false, {
              nextPresenterId: payload.nextPresenterId,
              nextPresenterName: payload.nextPresenterName || ''
            });
          } else {
            this._cleanupIncomingShare(payload.reason || 'remote-stop', false);
          }
        }
        return;
      }
      if (kind === 'ktp-media-reject') {
        const share = this.outgoingShare;
        if (share && share.sessionId === payload.sessionId) {
          if (share.viewers && share.viewers.has(peer.id)) {
            this._removeShareViewer(share, peer.id, payload.reason || 'rejected', false);
          } else {
            this._cleanupOutgoingShare(payload.reason || 'rejected', false);
          }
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
            dropCode: obj.dropCode || '',
            burnSec: Number(obj.burnSec) || 0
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
              totalSize: Number(info.totalSize || 0),
              writable: !!info.writable,
              allowDirectWrite: !!info.allowDirectWrite
            });
          } else {
            this.peerDrives.delete(peer.id);
          }
          this._emit('drive-peers', this.getSharedDrives());
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-drive-mkdir-req') {
        try {
          const req = await decryptJson(peer.aesKey, payload.cipher);
          if (!req || !req.reqId) return;
          const reply = async (body) => {
            const cipher = await encryptJson(peer.aesKey, Object.assign({ reqId: req.reqId }, body));
            this._sendSignal(peer.id, 'ktp-drive-write-res', { cipher });
          };
          if (!this.sharedDrive || !this.sharedDrive.writable || !this.sharedDrive.rootHandle) {
            await reply({ ok: false, reason: 'readonly' });
            return;
          }
          const safeDir = this._sanitizeDriveRelPath(req.dirPath || '');
          const safeName = this._sanitizeDriveSegment(req.name || '');
          if (safeDir === null || !safeName) {
            await reply({ ok: false, reason: 'invalid-path' });
            return;
          }
          if (this.opts.allowDriveWrite) {
            try {
              const relPath = await this._executeLocalDriveMkdir(safeDir, safeName);
              await reply({ ok: true, path: relPath });
            } catch (err) {
              await reply({ ok: false, reason: err?.message || 'write-error' });
            }
          } else {
            const timer = setTimeout(() => {
              const pending = this._pendingDriveWriteReqs.get(req.reqId);
              if (pending) {
                this._pendingDriveWriteReqs.delete(req.reqId);
                reply({ ok: false, reason: 'timeout' }).catch(() => {});
              }
            }, 30000);
            this._pendingDriveWriteReqs.set(req.reqId, {
              reqId: req.reqId,
              peerId: peer.id,
              op: 'mkdir',
              dirPath: safeDir,
              name: safeName,
              size: 0,
              timer
            });
            this._emit('drive-write-request', {
              reqId: req.reqId,
              op: 'mkdir',
              peerId: peer.id,
              peerName: peer.name,
              dirPath: safeDir,
              name: safeName,
              size: 0
            });
          }
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-drive-upload-req') {
        try {
          const req = await decryptJson(peer.aesKey, payload.cipher);
          if (!req || !req.reqId) return;
          const reply = async (body) => {
            const cipher = await encryptJson(peer.aesKey, Object.assign({ reqId: req.reqId }, body));
            this._sendSignal(peer.id, 'ktp-drive-write-res', { cipher });
          };
          if (!this.sharedDrive || !this.sharedDrive.writable || !this.sharedDrive.rootHandle) {
            await reply({ ok: false, reason: 'readonly' });
            return;
          }
          const safeDir = this._sanitizeDriveRelPath(req.dirPath || '');
          const safeName = this._sanitizeDriveSegment(req.name || '');
          if (safeDir === null || !safeName) {
            await reply({ ok: false, reason: 'invalid-path' });
            return;
          }
          if (this.opts.allowDriveWrite) {
            const token = newTxId();
            this._approvedDriveUploads.set(token, {
              token,
              peerId: peer.id,
              dirPath: safeDir,
              name: safeName,
              size: Number(req.size || 0),
              expiresAt: Date.now() + 5 * 60 * 1000
            });
            await reply({ ok: true, uploadToken: token });
          } else {
            const timer = setTimeout(() => {
              const pending = this._pendingDriveWriteReqs.get(req.reqId);
              if (pending) {
                this._pendingDriveWriteReqs.delete(req.reqId);
                reply({ ok: false, reason: 'timeout' }).catch(() => {});
              }
            }, 30000);
            this._pendingDriveWriteReqs.set(req.reqId, {
              reqId: req.reqId,
              peerId: peer.id,
              op: 'upload',
              dirPath: safeDir,
              name: safeName,
              size: Number(req.size || 0),
              timer
            });
            this._emit('drive-write-request', {
              reqId: req.reqId,
              op: 'upload',
              peerId: peer.id,
              peerName: peer.name,
              dirPath: safeDir,
              name: safeName,
              size: Number(req.size || 0)
            });
          }
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-drive-write-res') {
        try {
          const res = await decryptJson(peer.aesKey, payload.cipher);
          const waiter = this._driveWriteWaiters.get(res?.reqId);
          if (waiter) {
            this._driveWriteWaiters.delete(res.reqId);
            waiter(res);
          }
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-drive-write-done') {
        try {
          const res = await decryptJson(peer.aesKey, payload.cipher);
          const waiter = this._driveUploadDoneWaiters.get(res?.token);
          if (waiter) {
            this._driveUploadDoneWaiters.delete(res.token);
            waiter(res);
          }
          this._emit('drive-write-done', res);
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

      /* KTP/1 Voice / Video Multi-Party Call Mesh signaling */
      if (kind === 'ktp-call-announce') {
        try {
          const info = await decryptJson(peer.aesKey, payload.cipher);
          if (!info || !info.sessionId) return;
          if (info.active) {
            this.roomCalls.set(info.sessionId, {
              sessionId: info.sessionId,
              hostId: info.hostId || peer.id,
              hostName: info.hostName || peer.name,
              count: Number(info.count || 1),
              hasVideo: !!info.hasVideo,
              memberIds: Array.isArray(info.memberIds) ? info.memberIds : [peer.id],
              ts: Date.now()
            });
          } else {
            this.roomCalls.delete(info.sessionId);
          }
          this._emit('room-calls', Array.from(this.roomCalls.values()));
        } catch (_) {}
        return;
      }
      if (kind === 'ktp-call-join') {
        try {
          const req = await decryptJson(peer.aesKey, payload.cipher);
          const v = this.voiceSession;
          if (!v || !req || req.sessionId !== v.sessionId) return;
          const cp = this._ensureCallParticipant(v, peer, 'in');
          cp.remoteVideoEnabled = !!req.video;
          cp.remoteAllowControl = !!req.allowRemoteControl;
          cp.status = 'connecting';
          this._syncVoicePrimary(v);
          this._broadcastCallAnnounce(v, true);
          this._sendVoiceAvState(v, peer.id);
          this._emit('voice-peer-joined', { sessionId: v.sessionId, peerId: peer.id, peerName: peer.name });
          this._emit('voice-state', this._voiceSummary());
          if (this.selfId && this.selfId < peer.id) {
            await this._beginCallPeerLeg(peer, v, cp);
          } else if (this.opts.transportMode === 'relay' || !this.diag.p2pSupported) {
            cp.route = 'relay';
            cp.status = 'live';
            this._startVoiceRelayPump(peer, v);
            if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
            this._emit('voice-state', this._voiceSummary());
          }
        } catch (_) {}
        return;
      }
      if (kind === 'ktp-voice-invite') {
        try {
          const meta = await decryptJson(peer.aesKey, payload.cipher);
          if (!meta || !meta.sessionId) return;
          if (this.voiceSession && this.voiceSession.sessionId !== meta.sessionId) {
            this._sendSignal(peer.id, 'ktp-voice-reject', { sessionId: meta.sessionId, reason: 'busy' });
            this._emit('voice-busy-declined', { peerId: peer.id, peerName: peer.name });
            return;
          }
          if (this.voiceSession && this.voiceSession.sessionId === meta.sessionId) {
            const cp = this._ensureCallParticipant(this.voiceSession, peer, 'in');
            cp.remoteVideoEnabled = !!meta.video;
            cp.remoteMuted = !!meta.ptt;
            cp.remoteAllowControl = !!meta.allowRemoteControl;
            this._syncVoicePrimary(this.voiceSession);
            this._emit('voice-state', this._voiceSummary());
            return;
          }
          const v = this._createVoiceSessionObj(meta.sessionId, {
            hostId: meta.hostId || peer.id,
            ptt: !!meta.ptt,
            muted: false,
            videoEnabled: false,
            status: 'invited',
            direction: 'in',
            isGroup: !!meta.isGroup,
            memberIds: Array.isArray(meta.memberIds) ? meta.memberIds : [peer.id]
          });
          const cp = this._ensureCallParticipant(v, peer, 'in');
          cp.remoteVideoEnabled = !!meta.video;
          cp.remoteMuted = !!meta.ptt;
          cp.remoteAllowControl = !!meta.allowRemoteControl;
          cp.status = 'invited';
          this.voiceSession = v;
          this._syncVoicePrimary(v);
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
        if (!v || v.sessionId !== payload.sessionId) return;
        const cp = this._ensureCallParticipant(v, peer, 'out');
        cp.peerId = peer.id;
        cp.peerName = peer.name;
        cp.peerSas = peer.sas;
        if (typeof payload.video === 'boolean') cp.remoteVideoEnabled = payload.video;
        if (typeof payload.allowRemoteControl === 'boolean') cp.remoteAllowControl = payload.allowRemoteControl;
        this._clearSessionGrace(v);
        v.status = 'connecting';
        cp.status = 'connecting';
        this._syncVoicePrimary(v);
        this._broadcastCallAnnounce(v, true);
        this._emit('voice-peer-joined', { sessionId: v.sessionId, peerId: peer.id, peerName: peer.name });
        this._emit('voice-state', this._voiceSummary());
        await this._beginCallPeerLeg(peer, v, cp);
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
        const cp = this._findCallParticipant(v, peer);
        if (!cp) {
          // Do NOT NACK with ktp-voice-stop when sessionId matches — ktp-call-join may still be decrypting!
          return;
        }
        clearTimeout(cp._acceptRetryTimer); cp._acceptRetryTimer = null;
        clearTimeout(cp._acceptFallbackTimer); cp._acceptFallbackTimer = null;
        if (payload.route === 'relay') {
          cp.route = 'relay';
          cp.status = 'live';
          v.status = 'live';
          this._startVoiceRelayPump(peer, v);
          if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
          this._syncVoicePrimary(v);
          this._emit('voice-state', this._voiceSummary());
        } else if (payload.route === 'webrtc') {
          cp.route = 'webrtc';
          cp.status = 'live';
          v.status = 'live';
          this._syncVoicePrimary(v);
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
          const cp = this._findCallParticipant(v, peer);
          if (!cp) {
            // Do NOT NACK with ktp-voice-stop when sessionId matches — ktp-call-join may still be decrypting!
            return;
          }
          if (typeof st.muted === 'boolean') cp.remoteMuted = st.muted;
          if (typeof st.videoEnabled === 'boolean') {
            cp.remoteVideoEnabled = st.videoEnabled;
            if (!st.videoEnabled) cp.remoteOrient = null;
          }
          if (st.orient && typeof st.orient === 'object') cp.remoteOrient = st.orient;
          if (typeof st.allowRemoteControl === 'boolean') cp.remoteAllowControl = st.allowRemoteControl;
          // Self-healing full mesh: auto-connect to any active call member missing from our participant map
          if (Array.isArray(st.memberIds) && v.status !== 'invited') {
            for (const mid of st.memberIds) {
              if (!mid || mid === this.selfId || v.participants.has(mid)) continue;
              if (v._leftIds && v._leftIds.has(mid) && Date.now() < v._leftIds.get(mid)) continue;
              const mPeer = this.peers.get(mid);
              if (!mPeer || !mPeer.aesKey) continue;
              const mcp = this._ensureCallParticipant(v, mPeer, 'out');
              mcp.status = 'connecting';
              const jCipher = await encryptJson(mPeer.aesKey, {
                sessionId: v.sessionId,
                video: !!v.videoEnabled,
                allowRemoteControl: !!v.allowRemoteControl
              });
              this._sendSignal(mPeer.id, 'ktp-call-join', { cipher: jCipher });
              if (this.selfId && this.selfId < mPeer.id) {
                this._beginCallPeerLeg(mPeer, v, mcp);
              } else {
                this._scheduleCallMeshRetry(v, mcp, mPeer.id, true);
              }
            }
          }
          this._syncVoicePrimary(v);
          this._emit('voice-state', this._voiceSummary());
        } catch (_) {}
        return;
      }
      if (kind === 'ktp-voice-orient') {
        const v = this.voiceSession;
        if (!v || !payload || payload.sessionId !== v.sessionId || !payload.orient) return;
        const cp = this._findCallParticipant(v, peer);
        if (!cp) return;
        cp.remoteOrient = payload.orient;
        this._syncVoicePrimary(v);
        this._emit('voice-orient', { sessionId: v.sessionId, peerId: peer.id, orient: cp.remoteOrient });
        this._emit('voice-state', this._voiceSummary());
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
        const cp = this._findCallParticipant(v, peer);
        if (!cp) {
          // Session matches; participant join may still be in flight
          return;
        }
        cp.peerId = peer.id;
        cp.peerDeviceId = peer.deviceId || cp.peerDeviceId;
        this._clearSessionGrace(v);
        v.status = 'live';
        cp.status = 'live';
        if (payload.route === 'relay' || cp.route === 'relay') {
          cp.route = 'relay';
          this._startVoiceRelayPump(peer, v);
        }
        this._syncVoicePrimary(v);
        this._emit('voice-state', this._voiceSummary());
        return;
      }

      if (kind === 'ktp-offer') {
        let meta;
        try { meta = await decryptJson(peer.aesKey, payload.metaCipher); } catch (_) { return; }
        const name = meta.name || 'file';
        const size = Number(meta.size || 0);
        const totalChunks = Number(meta.totalChunks || 1);
        const chunkSize = Number(meta.chunkSize || SAFE_CHUNK_SIZE);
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

        let driveWrite = null;
        if (meta.driveWriteToken) {
          const approved = this._approvedDriveUploads.get(meta.driveWriteToken);
          if (approved && approved.peerId === peer.id && Date.now() < approved.expiresAt) {
            this._approvedDriveUploads.delete(meta.driveWriteToken);
            driveWrite = approved;
          } else {
            this._sendSignal(peer.id, 'ktp-reject', { txId: payload.txId, reason: 'unauthorized-write' });
            return;
          }
        }

        const tx = {
          txId: payload.txId,
          peerId: peer.id,
          peerName: peer.name,
          direction: 'in',
          name,
          size,
          mime: meta.mime || 'application/octet-stream',
          chunkSize,
          totalChunks,
          route: peer.route === 'p2p' ? 'p2p' : 'relay',
          recvBytes,
          expectedIdx,
          resumedFrom,
          parts,
          reorderBuf: new Map(),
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
          driveWrite,
          isDriveWrite: !!driveWrite,
          fingerprint: fp
        };
        this.incoming.set(tx.txId, tx);
        if (driveWrite || autoDrive || tx.isClipboard || (this.opts.autoAcceptInSpace && this.roomType === 'space') || this.opts.autoAcceptAll) {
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
        this._scheduleIdleP2PClose(peer);
        return;
      }

      if (kind === 'ktp-ack') {
        const tx = this.outgoing.get(payload.txId);
        if (!tx) return;
        const prevAck = tx.acked;
        tx.acked = Math.max(tx.acked, Number(payload.nextIdx || 0));
        // AIMD congestion window adaptation
        if (tx.acked > prevAck) {
          const effRtt = peer.p2pRttMs || this.rttMs || 40;
          const sockBuf = peer.route === 'p2p'
            ? (peer.dc ? peer.dc.bufferedAmount : 0)
            : (this.ws ? this.ws.bufferedAmount : 0);
          if (effRtt > 220 || sockBuf > 1024 * 1024) {
            tx.cwnd = Math.max(MIN_WINDOW, Math.floor((tx.cwnd || 32) * 0.65));
          } else if (effRtt < 95 && sockBuf < 512 * 1024) {
            tx.cwnd = Math.min(MAX_WINDOW, (tx.cwnd || 32) + 4);
          }
        }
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
        this._scheduleIdleP2PClose(peer);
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
        this._scheduleIdleP2PClose(peer);
        return;
      }

      /* KTP/1 Media signaling (multi-viewer + auto-orient + takeover) */
      if (kind === 'ktp-media-announce') {
        try {
          const info = await decryptJson(peer.aesKey, payload.cipher);
          if (!info || !info.sessionId) return;
          if (info.active) {
            this.roomPresenter = {
              peerId: peer.id,
              deviceId: peer.deviceId || '',
              peerName: info.peerName || peer.name,
              sessionId: info.sessionId,
              source: info.source === 'camera' ? 'camera' : 'screen',
              mode: info.mode === 'assist' ? 'assist' : 'cast'
            };
          } else if (this.roomPresenter && (this.roomPresenter.sessionId === info.sessionId || this.roomPresenter.peerId === peer.id)) {
            this.roomPresenter = null;
          }
          this._emit('room-presenter', this.roomPresenter);
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-media-watch-req') {
        const share = this.outgoingShare;
        if (!share || share.stopped || share.sessionId !== payload?.sessionId) return;
        const vc = this._ensureShareViewer(share, peer);
        vc.status = 'connecting';
        const cipher = await encryptJson(peer.aesKey, {
          sessionId: share.sessionId,
          source: share.source,
          mode: share.mode,
          audio: share.audio,
          quality: share.qualityKey,
          orient: share.orient || this._getLocalOrientation(share.stream),
          takeover: true
        });
        this._sendSignal(peer.id, 'ktp-media-invite', { cipher });
        this._emit('media-out-state', this._mediaOutSummary());
        return;
      }

      if (kind === 'ktp-media-orient') {
        const inc = this.incomingShare;
        if (!inc || inc.sessionId !== payload?.sessionId || !payload.orient) return;
        inc.orient = payload.orient;
        this._emit('media-orient', { sessionId: inc.sessionId, orient: inc.orient });
        this._emit('media-in-state', this._mediaInSummary());
        return;
      }

      if (kind === 'ktp-media-takeover-req') {
        const share = this.outgoingShare;
        if (!share || share.stopped || !payload?.cipher) return;
        try {
          const req = await decryptJson(peer.aesKey, payload.cipher);
          if (!req || !req.reqId || req.sessionId !== share.sessionId) return;
          this._emit('media-takeover-request', {
            reqId: req.reqId,
            sessionId: share.sessionId,
            peerId: peer.id,
            peerName: peer.name,
            source: req.source === 'camera' ? 'camera' : 'screen',
            mode: req.mode === 'assist' ? 'assist' : 'cast'
          });
        } catch (_) {}
        return;
      }

      if (kind === 'ktp-media-takeover-res') {
        const pending = this.pendingTakeover;
        if (!pending || !payload?.reqId || pending.reqId !== payload.reqId) return;
        clearTimeout(pending.timer);
        this.pendingTakeover = null;
        if (!payload.accepted) {
          if (pending.stream) {
            for (const tr of pending.stream.getTracks()) { try { tr.stop(); } catch (_) {} }
          }
          this._emit('media-takeover-denied', { peerId: peer.id, peerName: peer.name });
          return;
        }
        // Takeover approved! Stop watching A silently, then immediately share our captured stream to A + all viewers
        if (this.incomingShare) this._cleanupIncomingShare('handover-start', false);
        const preferred = Array.from(new Set([peer.id, ...(Array.isArray(payload.viewerPeerIds) ? payload.viewerPeerIds : [])]))
          .filter((id) => id && id !== this.selfId);
        this.startScreenShare('all', {
          stream: pending.stream,
          source: pending.source,
          mode: pending.mode,
          audio: pending.audio,
          quality: pending.quality,
          facingMode: pending.facingMode,
          takeover: true,
          preferredPeerIds: preferred
        }).catch(() => {});
        return;
      }

      if (kind === 'ktp-media-invite') {
        let meta;
        try { meta = await decryptJson(peer.aesKey, payload.cipher); } catch (_) { return; }
        if (!meta || !meta.sessionId) return;
        const autoFromHandover = !!(
          meta.takeover ||
          (this._autoAcceptShareFrom && this._autoAcceptShareFrom.peerId === peer.id && Date.now() < this._autoAcceptShareFrom.until)
        );
        if (this.incomingShare && this.incomingShare.sessionId !== meta.sessionId) {
          if (autoFromHandover) {
            this._cleanupIncomingShare('handover-replace', false);
          } else {
            this._sendSignal(peer.id, 'ktp-media-reject', { sessionId: meta.sessionId, reason: 'busy' });
            this._emit('media-busy-declined', { peerId: peer.id, peerName: peer.name });
            return;
          }
        }
        if (autoFromHandover) this._autoAcceptShareFrom = null;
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
          orient: meta.orient || null,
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
        if (autoFromHandover || (this.opts.autoAcceptInSpace && this.roomType === 'space')) {
          this.acceptScreenShare(this.incomingShare.sessionId);
        } else {
          this._emit('media-invite', this._mediaInSummary());
        }
        return;
      }

      if (kind === 'ktp-media-accept') {
        const share = this.outgoingShare;
        if (!share || share.sessionId !== payload.sessionId) return;
        const vc = this._ensureShareViewer(share, peer);
        vc.peerId = peer.id;
        vc.peerName = peer.name;
        this._clearSessionGrace(share);
        vc.status = 'connecting';
        share.status = 'connecting';
        this._syncSharePrimary(share);
        this._emit('media-out-state', this._mediaOutSummary());
        await this._beginOutgoingMediaForViewer(peer, share, vc);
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
        clearTimeout(inc._acceptRetryTimer); inc._acceptRetryTimer = null;
        clearTimeout(inc._acceptFallbackTimer); inc._acceptFallbackTimer = null;
        if (payload.route === 'relay' || payload.route === 'webrtc') {
          // Never let a delayed relay fallback signal clobber an already-connected WebRTC viewer!
          if (
            payload.route === 'relay' &&
            inc.mediaPc &&
            inc.stream &&
            (inc.mediaPc.iceConnectionState === 'connected' || inc.mediaPc.iceConnectionState === 'completed' || inc.mediaPc.connectionState === 'connected')
          ) {
            inc.route = 'webrtc';
            inc.status = 'live';
            inc.stalled = false;
            this._emit('media-in-state', this._mediaInSummary());
            return;
          }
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
        if (payload.preferRelay) {
          const vc = out.viewers && out.viewers.get(peer.id);
          if (vc && vc.route !== 'relay') {
            vc.route = 'relay';
            this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: out.sessionId, route: 'relay' });
            this._startMediaRelayPump(peer, out);
            if (out.audio) this._startScreenAudioRelay(peer, out);
            if (vc.mediaPc && (vc.mediaPc.iceConnectionState === 'disconnected' || vc.mediaPc.iceConnectionState === 'failed')) {
              this._scheduleMediaIceRestart(peer, out, false, vc);
            }
            this._syncSharePrimary(out);
            this._emit('media-out-state', this._mediaOutSummary());
          } else if (out.route !== 'relay') {
            this._stopOutMediaStats(out);
            this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: out.sessionId, route: 'relay' });
            this._startMediaRelayPump(peer, out);
            if (out.audio) this._startScreenAudioRelay(peer, out);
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

    /* KTP/1 Media API & Hybrid Transport (Multi-Viewer + Auto-Orient + Takeover) */
    setViewerInPip(active) {
      this._viewerInPip = !!active;
    }

    _getLocalOrientation(stream) {
      let angle = 0;
      try {
        if (typeof screen !== 'undefined' && screen.orientation && typeof screen.orientation.angle === 'number') {
          angle = screen.orientation.angle;
        } else if (typeof window !== 'undefined' && typeof window.orientation === 'number') {
          angle = window.orientation;
        }
      } catch (_) {}
      angle = ((angle % 360) + 360) % 360;
      const vTrack = stream && stream.getVideoTracks ? stream.getVideoTracks()[0] : null;
      const st = vTrack && typeof vTrack.getSettings === 'function' ? vTrack.getSettings() : {};
      return {
        angle,
        viewportLandscape: typeof window !== 'undefined' ? window.innerWidth > window.innerHeight : true,
        os: this.opts.os || 'Web',
        trackW: st.width || 0,
        trackH: st.height || 0
      };
    }

    _detachOrientationWatcher() {
      if (this._orientCleanup) {
        try { this._orientCleanup(); } catch (_) {}
        this._orientCleanup = null;
      }
    }

    _attachOrientationWatcher(share) {
      this._detachOrientationWatcher();
      if (typeof window === 'undefined') return;
      let timer = 0;
      const pushOrient = () => {
        if (!this.outgoingShare || this.outgoingShare !== share || share.stopped) return;
        const next = this._getLocalOrientation(share.stream);
        const prev = share.orient;
        if (prev && prev.angle === next.angle && prev.viewportLandscape === next.viewportLandscape && prev.trackW === next.trackW && prev.trackH === next.trackH) {
          return;
        }
        share.orient = next;
        for (const vid of share.viewers ? share.viewers.keys() : [share.peerId]) {
          this._sendSignal(vid, 'ktp-media-orient', { sessionId: share.sessionId, orient: next });
        }
      };
      const schedule = () => {
        clearTimeout(timer);
        timer = setTimeout(pushOrient, 180);
      };
      try { window.addEventListener('orientationchange', schedule); } catch (_) {}
      try { window.addEventListener('resize', schedule); } catch (_) {}
      try {
        if (typeof screen !== 'undefined' && screen.orientation && typeof screen.orientation.addEventListener === 'function') {
          screen.orientation.addEventListener('change', schedule);
        }
      } catch (_) {}
      this._orientCleanup = () => {
        clearTimeout(timer);
        try { window.removeEventListener('orientationchange', schedule); } catch (_) {}
        try { window.removeEventListener('resize', schedule); } catch (_) {}
        try {
          if (typeof screen !== 'undefined' && screen.orientation && typeof screen.orientation.removeEventListener === 'function') {
            screen.orientation.removeEventListener('change', schedule);
          }
        } catch (_) {}
      };
    }

    _getVoiceLocalOrientation(v) {
      let angle = 0;
      let hasAngle = false;
      try {
        if (typeof screen !== 'undefined' && screen.orientation && typeof screen.orientation.angle === 'number') {
          angle = screen.orientation.angle;
          hasAngle = true;
        } else if (typeof window !== 'undefined' && typeof window.orientation === 'number') {
          angle = window.orientation;
          hasAngle = true;
        }
      } catch (_) {}
      angle = ((angle % 360) + 360) % 360;
      const os = this.opts.os || 'Web';
      const isMobile = (os === 'iOS' || os === 'iPadOS' || os === 'Android');
      let viewportLandscape = true;
      if (isMobile) {
        viewportLandscape = hasAngle
          ? (angle === 90 || angle === 270)
          : (typeof window !== 'undefined' ? window.innerWidth > window.innerHeight : false);
      } else {
        viewportLandscape = (angle === 90 || angle === 270)
          ? (typeof window !== 'undefined' ? window.innerWidth > window.innerHeight : false)
          : ((typeof screen !== 'undefined' && screen.width && screen.height) ? (screen.width >= screen.height) : true);
      }
      const vTrack = v && v.localVideoTrack ? v.localVideoTrack : null;
      const st = vTrack && typeof vTrack.getSettings === 'function' ? vTrack.getSettings() : {};
      return {
        angle,
        viewportLandscape,
        os,
        trackW: st.width || 0,
        trackH: st.height || 0,
        facingMode: (v && v.facingMode) || 'user'
      };
    }

    _detachVoiceOrientationWatcher() {
      if (this._voiceOrientCleanup) {
        try { this._voiceOrientCleanup(); } catch (_) {}
        this._voiceOrientCleanup = null;
      }
    }

    _attachVoiceOrientationWatcher(v) {
      this._detachVoiceOrientationWatcher();
      if (typeof window === 'undefined' || !v) return;
      let timer = 0;
      const pushOrient = () => {
        if (!this.voiceSession || this.voiceSession !== v || !v.videoEnabled) return;
        const next = this._getVoiceLocalOrientation(v);
        const prev = v.orient;
        if (prev && prev.angle === next.angle && prev.viewportLandscape === next.viewportLandscape && prev.trackW === next.trackW && prev.trackH === next.trackH) {
          return;
        }
        v.orient = next;
        const pids = v.participants ? Array.from(v.participants.keys()) : [v.peerId];
        for (const pid of pids) {
          if (pid) this._sendSignal(pid, 'ktp-voice-orient', { sessionId: v.sessionId, orient: next });
        }
      };
      const schedule = () => {
        clearTimeout(timer);
        timer = setTimeout(pushOrient, 180);
      };
      try { window.addEventListener('orientationchange', schedule); } catch (_) {}
      try { window.addEventListener('resize', schedule); } catch (_) {}
      try {
        if (typeof screen !== 'undefined' && screen.orientation && typeof screen.orientation.addEventListener === 'function') {
          screen.orientation.addEventListener('change', schedule);
        }
      } catch (_) {}
      this._voiceOrientCleanup = () => {
        clearTimeout(timer);
        try { window.removeEventListener('orientationchange', schedule); } catch (_) {}
        try { window.removeEventListener('resize', schedule); } catch (_) {}
        try {
          if (typeof screen !== 'undefined' && screen.orientation && typeof screen.orientation.removeEventListener === 'function') {
            screen.orientation.removeEventListener('change', schedule);
          }
        } catch (_) {}
      };
    }

    _findShareViewer(share, peer) {
      if (!share || !share.viewers || !peer) return null;
      let vc = share.viewers.get(peer.id);
      if (vc) {
        vc.peerName = peer.name || vc.peerName;
        vc.peerDeviceId = peer.deviceId || vc.peerDeviceId;
        return vc;
      }
      if (peer.deviceId) {
        for (const [oldId, existing] of Array.from(share.viewers.entries())) {
          if (existing.peerDeviceId && existing.peerDeviceId === peer.deviceId) {
            share.viewers.delete(oldId);
            existing.peerId = peer.id;
            existing.peerName = peer.name || existing.peerName;
            share.viewers.set(peer.id, existing);
            return existing;
          }
        }
      }
      return null;
    }

    _ensureShareViewer(share, peer) {
      if (!share.viewers) share.viewers = new Map();
      const found = this._findShareViewer(share, peer);
      if (found) return found;
      const vc = {
        peerId: peer.id,
        peerDeviceId: peer.deviceId || '',
        peerName: peer.name || 'Device',
        route: this.opts.transportMode === 'relay' ? 'relay' : 'probing',
        status: 'inviting',
        mediaPc: null,
        fallbackTimer: null,
        disconnectTimer: null,
        iceRestartTimer: null,
        iceRestartAttempt: 0,
        pendingIce: [],
        abrFactor: 1.0,
        _lastPktLost: 0,
        _lastPktSent: 0
      };
      share.viewers.set(peer.id, vc);
      return vc;
    }

    _syncSharePrimary(share) {
      if (!share || !share.viewers) return;
      const first = share.viewers.values().next().value;
      if (first) {
        share.peerId = first.peerId;
        share.peerDeviceId = first.peerDeviceId;
        share.peerName = share.viewers.size > 1 ? `${first.peerName} +${share.viewers.size - 1}` : first.peerName;
        const anyWebrtc = Array.from(share.viewers.values()).some((v) => v.route === 'webrtc');
        const anyRelay = Array.from(share.viewers.values()).some((v) => v.route === 'relay');
        share.route = anyWebrtc ? 'webrtc' : (anyRelay ? 'relay' : 'probing');
        const anyLive = Array.from(share.viewers.values()).some((v) => v.status === 'live');
        if (anyLive) share.status = 'live';
        share.mediaPc = first.mediaPc || null;
      }
    }

    async _announceShareToPeer(peer, active) {
      if (!peer || !peer.aesKey) return;
      const s = this.outgoingShare;
      try {
        const cipher = await encryptJson(peer.aesKey, active && s ? {
          active: true,
          sessionId: s.sessionId,
          source: s.source,
          mode: s.mode,
          peerName: this.opts.name || 'Device'
        } : {
          active: false,
          sessionId: s ? s.sessionId : ''
        });
        this._sendSignal(peer.id, 'ktp-media-announce', { cipher });
      } catch (_) {}
    }

    _broadcastShareAnnounce(share, active) {
      for (const peer of this.peers.values()) {
        if (peer.aesKey) this._announceShareToPeer(peer, active);
      }
    }

    _removeShareViewer(share, peerId, reason, notify) {
      if (!share || !share.viewers) return;
      const vc = share.viewers.get(peerId);
      if (!vc) return;
      share.viewers.delete(peerId);
      clearTimeout(vc.fallbackTimer); vc.fallbackTimer = null;
      clearTimeout(vc.disconnectTimer); vc.disconnectTimer = null;
      clearTimeout(vc.iceRestartTimer); vc.iceRestartTimer = null;
      if (vc.mediaPc) { try { vc.mediaPc.close(); } catch (_) {} vc.mediaPc = null; }
      if (notify && this.ws && this.ws.readyState === WebSocket.OPEN) {
        this._sendSignal(peerId, 'ktp-media-stop', { sessionId: share.sessionId, reason });
      }
      if (share.viewers.size === 0 && share.scope !== 'room') {
        this._cleanupOutgoingShare(reason || 'viewer-left', false);
      } else {
        this._syncSharePrimary(share);
        const anyRelay = Array.from(share.viewers.values()).some((v) => v.route === 'relay');
        if (!anyRelay) {
          this._stopMediaRelayPump(share);
          this._stopScreenAudioRelay(share);
        }
        this._emit('media-out-state', this._mediaOutSummary());
      }
    }

    async watchRoomShare() {
      const rp = this.roomPresenter;
      if (!rp || !rp.peerId || !rp.sessionId) return;
      const peer = await this._requireReadyPeer(rp.peerId);
      this._autoAcceptShareFrom = { peerId: peer.id, until: Date.now() + 10000 };
      this._sendSignal(peer.id, 'ktp-media-watch-req', { sessionId: rp.sessionId });
    }

    async requestScreenTakeover(opts = {}) {
      const rp = this.roomPresenter;
      const targetId = (this.incomingShare && this.incomingShare.peerId) || (rp && rp.peerId);
      const targetSessionId = (this.incomingShare && this.incomingShare.sessionId) || (rp && rp.sessionId);
      if (!targetId || !targetSessionId) throw new Error('No active screen share to take over');
      const peer = await this._requireReadyPeer(targetId);
      if (!opts.stream) throw new Error('Screen stream must be captured before takeover request');
      if (this.pendingTakeover) {
        clearTimeout(this.pendingTakeover.timer);
        if (this.pendingTakeover.stream) {
          for (const tr of this.pendingTakeover.stream.getTracks()) { try { tr.stop(); } catch (_) {} }
        }
      }
      const reqId = newTxId();
      const timer = setTimeout(() => {
        if (this.pendingTakeover && this.pendingTakeover.reqId === reqId) {
          const st = this.pendingTakeover.stream;
          this.pendingTakeover = null;
          if (st) { for (const tr of st.getTracks()) { try { tr.stop(); } catch (_) {} } }
          this._emit('media-takeover-denied', { peerId: targetId, reason: 'timeout' });
        }
      }, 20000);
      this.pendingTakeover = {
        reqId,
        targetId,
        stream: opts.stream,
        source: opts.source === 'camera' ? 'camera' : 'screen',
        mode: opts.mode === 'assist' ? 'assist' : 'cast',
        audio: !!opts.audio,
        quality: opts.quality || 'hd',
        facingMode: opts.facingMode || 'environment',
        timer
      };
      const cipher = await encryptJson(peer.aesKey, {
        reqId,
        sessionId: targetSessionId,
        source: this.pendingTakeover.source,
        mode: this.pendingTakeover.mode,
        quality: this.pendingTakeover.quality
      });
      this._sendSignal(peer.id, 'ktp-media-takeover-req', { cipher });
      return { reqId };
    }

    respondScreenTakeover(reqId, accepted, requesterPeerId = '') {
      const share = this.outgoingShare;
      if (!share || !reqId) return;
      const viewerIds = share.viewers ? Array.from(share.viewers.keys()) : [share.peerId];
      const targetId = requesterPeerId || (share.viewers ? Array.from(share.viewers.keys())[0] : share.peerId);
      if (!accepted) {
        this._sendSignal(targetId, 'ktp-media-takeover-res', { reqId, accepted: false });
        return;
      }
      const reqPeer = this.peers.get(targetId);
      const nextName = reqPeer ? reqPeer.name : '';
      const otherViewers = viewerIds.filter((id) => id && id !== targetId);
      this._sendSignal(targetId, 'ktp-media-takeover-res', { reqId, accepted: true, viewerPeerIds: otherViewers });
      for (const vid of otherViewers) {
        this._sendSignal(vid, 'ktp-media-stop', {
          sessionId: share.sessionId,
          reason: 'handover',
          nextPresenterId: targetId,
          nextPresenterName: nextName
        });
      }
      this._autoAcceptShareFrom = { peerId: targetId, until: Date.now() + 12000 };
      this._cleanupOutgoingShare('handover', false);
    }

    _mediaOutSummary() {
      const s = this.outgoingShare;
      if (!s) return null;
      return {
        sessionId: s.sessionId,
        peerId: s.peerId,
        peerName: s.peerName,
        scope: s.scope || 'single',
        viewerCount: s.viewers ? s.viewers.size : 1,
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
        orient: s.orient || null,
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

    async startScreenShare(targetPeerId, opts = {}) {
      const isRoom = targetPeerId === 'all' || Array.isArray(opts.preferredPeerIds);
      let targets = [];
      if (Array.isArray(opts.preferredPeerIds) && opts.preferredPeerIds.length) {
        targets = opts.preferredPeerIds.map((id) => this.peers.get(id)).filter((p) => p && p.aesKey);
      } else if (targetPeerId === 'all') {
        targets = Array.from(this.peers.values()).filter((p) => p && p.aesKey);
      } else {
        const peer = await this._requireReadyPeer(targetPeerId);
        targets = [peer];
      }
      if (!targets.length) throw new Error('No ready devices available');
      const primaryPeer = targets[0];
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
          const displayOpts = {
            video: { frameRate: { ideal: preset.idealFps, max: 60 } },
            audio
          };
          if (mode === 'assist') displayOpts.selfBrowserSurface = 'exclude';
          try {
            stream = await navigator.mediaDevices.getDisplayMedia(displayOpts);
          } catch (dmErr) {
            if (dmErr && dmErr.name === 'NotAllowedError') throw dmErr;
            if (mode === 'assist') {
              delete displayOpts.selfBrowserSurface;
              stream = await navigator.mediaDevices.getDisplayMedia(displayOpts);
            } else {
              throw dmErr;
            }
          }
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
      const orient = this._getLocalOrientation(stream);
      const share = {
        sessionId,
        peerId: primaryPeer.id,
        peerDeviceId: primaryPeer.deviceId || '',
        peerName: targets.length > 1 ? `${primaryPeer.name} +${targets.length - 1}` : primaryPeer.name,
        scope: isRoom || targets.length > 1 ? 'room' : 'single',
        viewers: new Map(),
        source,
        mode,
        audio,
        qualityKey,
        facingMode,
        orient,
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
        abrFactor: 1.0,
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
      this._attachOrientationWatcher(share);

      if (vTrack) {
        vTrack.addEventListener('ended', () => {
          if (this.outgoingShare === share && !share.stopped) {
            this.stopScreenShare('track-ended');
          }
        });
      }

      for (const p of targets) {
        this._ensureShareViewer(share, p);
        const cipher = await encryptJson(p.aesKey, {
          sessionId,
          source,
          mode,
          audio,
          quality: qualityKey,
          orient,
          takeover: !!opts.takeover
        });
        this._sendSignal(p.id, 'ktp-media-invite', { cipher });
      }
      this._syncSharePrimary(share);
      this._broadcastShareAnnounce(share, true);
      this._emit('media-out-state', this._mediaOutSummary());
      return this._mediaOutSummary();
    }

    _applyShareWebRtcQuality(share, viewerConn = null) {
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
      const pcList = viewerConn
        ? (viewerConn.mediaPc ? [{ pc: viewerConn.mediaPc, factor: viewerConn.abrFactor || 1 }] : [])
        : (share.viewers && share.viewers.size
          ? Array.from(share.viewers.values()).filter((v) => v.mediaPc).map((v) => ({ pc: v.mediaPc, factor: v.abrFactor || 1 }))
          : (share.mediaPc ? [{ pc: share.mediaPc, factor: share.abrFactor || 1 }] : []));
      const settings = vTrack && typeof vTrack.getSettings === 'function' ? vTrack.getSettings() : {};
      const nativeW = settings.width || share.width || 1920;
      const scaleDown = (preset.maxWidth > 0 && nativeW > preset.maxWidth)
        ? Math.max(1, nativeW / preset.maxWidth)
        : 1;
      const callConcurrentFactor = this.voiceSession ? 0.65 : 1.0;
      for (const item of pcList) {
        if (typeof item.pc.getSenders !== 'function') continue;
        const sender = item.pc.getSenders().find((sd) => sd.track && sd.track.kind === 'video');
        if (!sender || typeof sender.getParameters !== 'function' || typeof sender.setParameters !== 'function') continue;
        const effBitrate = Math.max(350000, Math.round(preset.maxBitrate * item.factor * callConcurrentFactor));
        try {
          const p = sender.getParameters();
          p.degradationPreference = share.source === 'screen' ? 'maintain-resolution' : 'balanced';
          p.encodings = (p.encodings && p.encodings.length) ? p.encodings : [{}];
          p.encodings[0].maxBitrate = effBitrate;
          p.encodings[0].scaleResolutionDownBy = scaleDown;
          p.encodings[0].maxFramerate = preset.idealFps;
          sender.setParameters(p).catch(() => {
            try {
              const p2 = sender.getParameters();
              p2.encodings = (p2.encodings && p2.encodings.length) ? p2.encodings : [{}];
              p2.encodings[0].maxBitrate = effBitrate;
              p2.encodings[0].scaleResolutionDownBy = scaleDown;
              sender.setParameters(p2).catch(() => {});
            } catch (_) {}
          });
        } catch (_) {}
      }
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
        if (share.stopped || this.outgoingShare !== share || share._statsBusy) return;
        const activeViewers = share.viewers && share.viewers.size
          ? Array.from(share.viewers.values()).filter((v) => v.route === 'webrtc' && v.mediaPc && typeof v.mediaPc.getStats === 'function')
          : (share.route === 'webrtc' && share.mediaPc && typeof share.mediaPc.getStats === 'function' ? [{ mediaPc: share.mediaPc, abrFactor: share.abrFactor || 1 }] : []);
        if (!activeViewers.length) return;
        share._statsBusy = true;
        try {
          let updated = false;
          const now = Date.now();
          for (const vc of activeViewers) {
            const stats = await vc.mediaPc.getStats();
            let lost = 0;
            let sent = 0;
            let rttSec = 0;
            stats.forEach((r) => {
              if (r.type === 'outbound-rtp' && (r.kind === 'video' || r.mediaType === 'video')) {
                const frames = Number(r.framesSent || r.framesEncoded || 0);
                sent = Number(r.packetsSent || 0);
                const dt = share._lastOutStatsAt ? Math.max(0.2, (now - share._lastOutStatsAt) / 1000) : 0;
                const fps = Number.isFinite(r.framesPerSecond)
                  ? r.framesPerSecond
                  : (dt > 0 ? Math.max(0, (frames - (share._lastOutFrames || 0)) / dt) : share.fps);
                if (r.frameWidth) share.width = r.frameWidth;
                if (r.frameHeight) share.height = r.frameHeight;
                if (vc === activeViewers[0]) {
                  share.fps = Math.round(fps || 0);
                  share._lastOutFrames = frames;
                  share._lastOutStatsAt = now;
                }
                updated = true;
              } else if (r.type === 'remote-inbound-rtp' && (r.kind === 'video' || r.mediaType === 'video')) {
                lost = Number(r.packetsLost || 0);
                rttSec = Number(r.roundTripTime || 0);
              }
            });
            // WebRTC stats-driven ABR: smoothly adjust bitrate factor 0.45..1.0 on loss/high RTT
            const dLost = Math.max(0, lost - (vc._lastPktLost || 0));
            const dSent = Math.max(0, sent - (vc._lastPktSent || 0));
            vc._lastPktLost = lost;
            vc._lastPktSent = sent;
            const lossRate = dSent > 10 ? dLost / dSent : 0;
            const prevF = vc.abrFactor || 1.0;
            let nextF = prevF;
            if (lossRate > 0.04 || rttSec > 0.35) nextF = Math.max(0.45, +(prevF * 0.8).toFixed(2));
            else if (lossRate < 0.01 && rttSec < 0.14 && prevF < 1.0) nextF = Math.min(1.0, +(prevF + 0.1).toFixed(2));
            if (nextF !== prevF) {
              vc.abrFactor = nextF;
              this._applyShareWebRtcQuality(share, vc.peerId ? vc : null);
            }
          }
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
      clearTimeout(inc._acceptRetryTimer);
      clearTimeout(inc._acceptFallbackTimer);
      this._sendSignal(inc.peerId, 'ktp-media-accept', { sessionId: inc.sessionId });
      inc._acceptRetryTimer = setTimeout(() => {
        inc._acceptRetryTimer = null;
        if (this.incomingShare !== inc || inc.status !== 'connecting' || inc.mediaPc || inc.framesReceived > 0) return;
        this._sendSignal(inc.peerId, 'ktp-media-accept', { sessionId: inc.sessionId });
        inc._acceptFallbackTimer = setTimeout(() => {
          inc._acceptFallbackTimer = null;
          if (this.incomingShare !== inc || inc.mediaPc || inc.framesReceived > 0) return;
          this._sendSignal(inc.peerId, 'ktp-media-keyframe', { sessionId: inc.sessionId, preferRelay: true });
        }, 1800);
      }, 2200);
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

    async sendPointerBatch(peerId, points) {
      const peer = this.peers.get(peerId);
      if (!peer || !peer.aesKey || !Array.isArray(points) || !points.length) return;
      const packed = encodePointerBatch(points);
      const seq = this._ptrSeq = (this._ptrSeq + 1) >>> 0;
      const sid = (this.incomingShare && this.incomingShare.peerId === peerId) ? this.incomingShare.sessionId : '0000000000000000';
      try {
        const frame = await encryptPointerFrame(peer.aesKey, sid, seq, packed);
        this._sendFastBinary(peer, frame);
      } catch (_) {}
    }

    async sendPointer(peerId, x, y, phase = 'move') {
      return this.sendPointerBatch(peerId, [{ x, y, phase }]);
    }

    _cleanupOutgoingShare(reason, notify) {
      const s = this.outgoingShare;
      if (!s) return;
      s.stopped = true;
      this.outgoingShare = null;
      this._detachOrientationWatcher();
      this._clearSessionGrace(s);
      clearTimeout(s.fallbackTimer); s.fallbackTimer = null;
      clearTimeout(s.disconnectTimer); s.disconnectTimer = null;
      clearTimeout(s.iceRestartTimer); s.iceRestartTimer = null;
      this._stopOutMediaStats(s);
      this._stopMediaRelayPump(s);
      this._stopScreenAudioRelay(s);
      const viewerIds = s.viewers ? Array.from(s.viewers.keys()) : [s.peerId];
      if (s.viewers) {
        for (const vc of s.viewers.values()) {
          clearTimeout(vc.fallbackTimer);
          clearTimeout(vc.disconnectTimer);
          clearTimeout(vc.iceRestartTimer);
          if (vc.mediaPc) { try { vc.mediaPc.close(); } catch (_) {} vc.mediaPc = null; }
        }
        s.viewers.clear();
      }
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
        for (const vid of viewerIds) {
          if (!vid) continue;
          if (this.ws && this.ws.readyState === WebSocket.OPEN) {
            this._sendSignal(vid, 'ktp-media-stop', { sessionId: s.sessionId, reason });
          } else {
            this._queueStop(s.peerDeviceId, 'ktp-media-stop', s.sessionId, reason);
          }
        }
      }
      this._broadcastShareAnnounce(s, false);
      this._syncWakeLock();
      this._emit('media-ended', { direction: 'out', sessionId: s.sessionId, peerId: s.peerId, reason });
    }

    _cleanupIncomingShare(reason, notify, extra = {}) {
      const s = this.incomingShare;
      if (!s) return;
      if (this.pendingMediaInvite === s.sessionId) this.pendingMediaInvite = null;
      this.incomingShare = null;
      this._viewerInPip = false;
      this._clearSessionGrace(s);
      clearTimeout(s._acceptRetryTimer); s._acceptRetryTimer = null;
      clearTimeout(s._acceptFallbackTimer); s._acceptFallbackTimer = null;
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
      this._emit('media-ended', { direction: 'in', sessionId: s.sessionId, peerId: s.peerId, reason, ...extra });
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
          // CRITICAL for iOS/iPadOS/Android native PiP: never switch WebRTC -> Relay or timeout while PiP is active
          if (this._viewerInPip) {
            if (iceSt === 'closed' || iceSt === 'failed') {
              this._cleanupIncomingShare('pip-connection-lost', true);
            }
            return;
          }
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

    _scheduleMediaIceRestart(peer, share, immediate = false, viewerConn = null) {
      const target = viewerConn || share;
      const peerId = viewerConn ? viewerConn.peerId : share.peerId;
      if (share.stopped || this.outgoingShare !== share || !target.mediaPc) return;
      if (this.opts.transportMode === 'relay') return;
      if ((target.iceRestartAttempt || 0) >= ICE_RESTART_BACKOFFS.length) return;
      clearTimeout(target.iceRestartTimer);
      const delay = immediate ? 0 : ICE_RESTART_BACKOFFS[target.iceRestartAttempt || 0];
      target.iceRestartAttempt = (target.iceRestartAttempt || 0) + 1;
      target.iceRestartTimer = setTimeout(async () => {
        if (share.stopped || this.outgoingShare !== share || !target.mediaPc) return;
        if (target.mediaPc.iceConnectionState === 'connected' || target.mediaPc.iceConnectionState === 'completed') return;
        try {
          const offer = await target.mediaPc.createOffer({ iceRestart: true });
          if (share.stopped || !target.mediaPc) return;
          await target.mediaPc.setLocalDescription(offer);
          this._sendSignal(peerId, 'ktp-media-sdp', {
            sessionId: share.sessionId,
            sdp: target.mediaPc.localDescription.toJSON()
          });
        } catch (_) {}
      }, delay);
    }

    async _beginOutgoingMedia(peer, share) {
      const vc = this._ensureShareViewer(share, peer);
      return this._beginOutgoingMediaForViewer(peer, share, vc);
    }

    async _beginOutgoingMediaForViewer(peer, share, vc) {
      if (share.stopped) return;
      if (vc.mediaPc) {
        const curIce = vc.mediaPc.iceConnectionState;
        if (curIce === 'connected' || curIce === 'completed') {
          this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'webrtc' });
          return;
        }
        clearTimeout(vc.fallbackTimer); vc.fallbackTimer = null;
        clearTimeout(vc.disconnectTimer); vc.disconnectTimer = null;
        clearTimeout(vc.iceRestartTimer); vc.iceRestartTimer = null;
        try { vc.mediaPc.close(); } catch (_) {}
        vc.mediaPc = null;
      }
      if (this.opts.transportMode === 'relay' || !this.diag.p2pSupported) {
        vc.route = 'relay';
        vc.status = 'live';
        this._syncSharePrimary(share);
        this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(peer, share);
        if (share.audio) this._startScreenAudioRelay(peer, share);
        this._emit('media-out-state', this._mediaOutSummary());
        return;
      }

      const fastRelay = (peer.route === 'relay') || (peer.p2pCooldownUntil && peer.p2pCooldownUntil > Date.now());
      if (fastRelay) {
        vc.route = 'relay';
        vc.status = 'live';
        this._syncSharePrimary(share);
        this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(peer, share);
        if (share.audio) this._startScreenAudioRelay(peer, share);
        this._emit('media-out-state', this._mediaOutSummary());
      }

      let mediaPc;
      try {
        mediaPc = new RTCPeerConnection(this._getRtcConfig());
      } catch (_) {
        if (!fastRelay) {
          vc.route = 'relay';
          vc.status = 'live';
          this._syncSharePrimary(share);
          this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
          this._startMediaRelayPump(peer, share);
          if (share.audio) this._startScreenAudioRelay(peer, share);
          this._emit('media-out-state', this._mediaOutSummary());
        }
        return;
      }
      vc.mediaPc = mediaPc;
      this._syncSharePrimary(share);

      for (const track of share.stream.getTracks()) {
        mediaPc.addTrack(track, share.stream);
      }
      this._applyShareWebRtcQuality(share, vc);

      mediaPc.addEventListener('icecandidate', (ev) => {
        if (ev.candidate && !share.stopped) {
          this._sendSignal(peer.id, 'ktp-media-ice', {
            sessionId: share.sessionId,
            candidate: ev.candidate.toJSON()
          });
        }
      });

      const handleMediaConnChange = () => {
        if (share.stopped || vc.mediaPc !== mediaPc) return;
        const st = mediaPc.iceConnectionState;
        const cs = mediaPc.connectionState;
        if (st === 'connected' || st === 'completed' || cs === 'connected') {
          clearTimeout(vc.fallbackTimer); vc.fallbackTimer = null;
          clearTimeout(vc.disconnectTimer); vc.disconnectTimer = null;
          clearTimeout(vc.iceRestartTimer); vc.iceRestartTimer = null;
          vc.iceRestartAttempt = 0;
          vc.route = 'webrtc';
          vc.status = 'live';
          this._syncSharePrimary(share);
          const anyRelay = Array.from(share.viewers.values()).some((v) => v.route === 'relay');
          if (!anyRelay) {
            this._stopMediaRelayPump(share);
            this._stopScreenAudioRelay(share);
          }
          this._applyShareWebRtcQuality(share, vc);
          this._startOutMediaStats(share);
          this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'webrtc' });
          this._emit('media-out-state', this._mediaOutSummary());
        } else if (st === 'failed' || cs === 'failed') {
          clearTimeout(vc.disconnectTimer); vc.disconnectTimer = null;
          vc.route = 'relay';
          vc.status = 'live';
          this._syncSharePrimary(share);
          const activePeer = this.peers.get(peer.id) || peer;
          this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
          this._startMediaRelayPump(activePeer, share);
          if (share.audio) this._startScreenAudioRelay(activePeer, share);
          this._scheduleMediaIceRestart(activePeer, share, false, vc);
          this._emit('media-out-state', this._mediaOutSummary());
        } else if (st === 'disconnected') {
          if (!vc.disconnectTimer) {
            vc.disconnectTimer = setTimeout(() => {
              vc.disconnectTimer = null;
              if (share.stopped || vc.mediaPc !== mediaPc) return;
              if (mediaPc.iceConnectionState === 'disconnected' || mediaPc.iceConnectionState === 'failed') {
                vc.route = 'relay';
                vc.status = 'live';
                this._syncSharePrimary(share);
                const activePeer = this.peers.get(peer.id) || peer;
                this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
                this._startMediaRelayPump(activePeer, share);
                if (share.audio) this._startScreenAudioRelay(activePeer, share);
                this._scheduleMediaIceRestart(activePeer, share, false, vc);
                this._emit('media-out-state', this._mediaOutSummary());
              }
            }, ICE_DISCONNECT_GRACE_MS);
          }
        }
      };
      mediaPc.addEventListener('iceconnectionstatechange', handleMediaConnChange);
      mediaPc.addEventListener('connectionstatechange', handleMediaConnChange);

      if (!fastRelay) {
        const timeoutMs = this.opts.transportMode === 'p2p' ? 5500 : MEDIA_P2P_TIMEOUT_MS;
        vc.fallbackTimer = setTimeout(() => {
          vc.fallbackTimer = null;
          if (share.stopped || vc.route === 'webrtc') return;
          vc.route = 'relay';
          vc.status = 'live';
          this._syncSharePrimary(share);
          const activePeer = this.peers.get(peer.id) || peer;
          this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
          this._startMediaRelayPump(activePeer, share);
          if (share.audio) this._startScreenAudioRelay(activePeer, share);
          if (vc.mediaPc && vc.mediaPc.iceConnectionState !== 'connected' && vc.mediaPc.iceConnectionState !== 'completed') {
            this._scheduleMediaIceRestart(activePeer, share, false, vc);
          }
          this._emit('media-out-state', this._mediaOutSummary());
        }, timeoutMs);
      }

      try {
        const offer = await mediaPc.createOffer();
        if (share.stopped) return;
        await mediaPc.setLocalDescription(offer);
        this._sendSignal(peer.id, 'ktp-media-sdp', {
          sessionId: share.sessionId,
          sdp: mediaPc.localDescription.toJSON()
        });
      } catch (_) {
        vc.route = 'relay';
        vc.status = 'live';
        this._syncSharePrimary(share);
        this._sendSignal(peer.id, 'ktp-media-mode', { sessionId: share.sessionId, route: 'relay' });
        this._startMediaRelayPump(peer, share);
        if (share.audio) this._startScreenAudioRelay(peer, share);
        this._emit('media-out-state', this._mediaOutSummary());
      }
    }

    async _handleMediaSdp(peer, payload) {
      if (!payload || !payload.sdp || !payload.sessionId) return;
      if (payload.sdp.type === 'answer') {
        const out = this.outgoingShare;
        if (!out || out.sessionId !== payload.sessionId) return;
        const target = (out.viewers && out.viewers.get(peer.id)) || out;
        if (!target || !target.mediaPc) return;
        try {
          await target.mediaPc.setRemoteDescription(new RTCSessionDescription(payload.sdp));
          for (const c of target.pendingIce || []) {
            try { await target.mediaPc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {}
          }
          target.pendingIce = [];
        } catch (_) {}
        return;
      }

      if (payload.sdp.type === 'offer') {
        const inc = this.incomingShare;
        if (!inc || inc.sessionId !== payload.sessionId || inc.peerId !== peer.id) return;
        clearTimeout(inc._acceptRetryTimer); inc._acceptRetryTimer = null;
        clearTimeout(inc._acceptFallbackTimer); inc._acceptFallbackTimer = null;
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
            if (st === 'connected' || st === 'completed' || cs === 'connected') {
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
            } else if (st === 'failed' || cs === 'failed') {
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
        const target = (out.viewers && out.viewers.get(peer.id)) || out;
        if (target.mediaPc && target.mediaPc.remoteDescription) {
          try { await target.mediaPc.addIceCandidate(new RTCIceCandidate(payload.candidate)); } catch (_) {}
        } else {
          target.pendingIce = target.pendingIce || [];
          target.pendingIce.push(payload.candidate);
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
        this._unmountHiddenRelayVideo(share.relayVideo);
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
      if (share.screenAudioCtx) {
        if (share.screenAudioCtx !== this._sharedAudioCtx) {
          try { share.screenAudioCtx.close(); } catch (_) {}
        }
        share.screenAudioCtx = null;
      }
    }

    _startScreenAudioRelay(peer, share) {
      if (share.stopped || share.screenAudioCtx || !share.stream) return;
      const aTracks = share.stream.getAudioTracks();
      if (!aTracks.length) return;
      const ctx = this.unlockAudio();
      if (!ctx) return;
      try {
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
            const relayViewers = share.viewers && share.viewers.size
              ? Array.from(share.viewers.values()).filter((v) => v.route === 'relay').map((v) => this.peers.get(v.peerId)).filter((p) => p && p.aesKey)
              : [activePeer];
            for (const vp of relayViewers) {
              encryptAudioFrame(vp.aesKey, share.sessionId, seq, 0x81, raw).then((frame) => {
                if (!share.stopped) this._sendFastBinary(vp, frame);
              }).catch(() => {});
            }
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

      const video = this._mountHiddenRelayVideo(share.stream);
      if (!video) { share.relayActive = false; return; }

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
      const useWebp = canEncodeWebp();
      const pumpTick = async () => {
        if (share.stopped || !share.relayActive || share.relayBusy) return;
        const activePeer = this.peers.get(share.peerId);
        if (!activePeer || !activePeer.aesKey) return;
        if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;

        const buf = this.ws.bufferedAmount || 0;
        const now = Date.now();
        const isBootstrap = (share.seq || 0) < 2;
        // Voice-over-video QoS backoff (stricter when a call is running concurrently)
        const concurrent = !!this.voiceSession;
        const dropBuf = concurrent ? 140 * 1024 : 384 * 1024;
        const softBuf = concurrent ? 96 * 1024 : 220 * 1024;
        if (!isBootstrap && buf > dropBuf) return;
        const rtt = this.rttMs || 0;
        const effBase = concurrent ? Math.max(160, baseInterval) : baseInterval;
        const effInterval = buf > softBuf || rtt > 260 ? effBase * 2 : effBase;
        if (!isBootstrap && now - share.lastSentAt < effInterval - 12 && !share._forceKeyframe) return;

        const vw = video.videoWidth;
        const vh = video.videoHeight;
        if (!vw || !vh) {
          if (video.paused) { try { video.play().catch(() => {}); } catch (_) {} }
          return;
        }

        share.relayBusy = true;
        try {
          // Fast 64-pixel static-frame deduplication (sends periodic keyframe every 1500ms)
          let changed = isBootstrap || !!share._forceKeyframe;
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
          const maxW = isBootstrap ? Math.min(854, capW) : (buf > softBuf ? Math.min(854, capW) : capW);
          const scale = vw > maxW ? maxW / vw : 1;
          const tw = Math.max(2, Math.round(vw * scale));
          const th = Math.max(2, Math.round(vh * scale));
          if (canvas.width !== tw || canvas.height !== th) {
            canvas.width = tw;
            canvas.height = th;
          }
          ctx.drawImage(video, 0, 0, tw, th);

          let blob = null;
          let isWebp = false;
          if (isBootstrap) {
            blob = await canvasToBlob('image/jpeg', 0.56);
            isWebp = false;
          } else {
            const dynQ = (buf > 220 * 1024 || rtt > 260)
              ? Math.max(0.46, (preset.quality || 0.72) - 0.18)
              : (buf > softBuf ? Math.max(0.54, (preset.quality || 0.72) - 0.08) : (preset.quality || 0.72));
            if (useWebp) {
              blob = await canvasToBlob('image/webp', dynQ);
              isWebp = !!(blob && blob.type === 'image/webp');
            }
            if (!blob || !blob.size) {
              blob = await canvasToBlob('image/jpeg', Math.min(0.85, dynQ + 0.04));
              isWebp = false;
            }
          }
          if (!blob || !blob.size || share.stopped || !share.relayActive) return;

          const bytes = new Uint8Array(await blob.arrayBuffer());
          const seq = share.seq++;
          const relayViewers = share.viewers && share.viewers.size
            ? Array.from(share.viewers.values()).filter((v) => v.route === 'relay').map((v) => this.peers.get(v.peerId)).filter((p) => p && p.aesKey)
            : [activePeer];
          if (!relayViewers.length) return;
          for (const vp of relayViewers) {
            const frame = await encryptMediaFrame(vp.aesKey, share.sessionId, seq, isWebp ? 1 : 0, bytes);
            if (share.stopped || !share.relayActive) return;
            this._sendMediaBinary(vp, frame);
          }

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
      };
      if (video.readyState >= 2) pumpTick();
      if (typeof video.addEventListener === 'function') {
        video.addEventListener('loadeddata', () => { pumpTick(); }, { once: true });
        video.addEventListener('playing', () => { pumpTick(); }, { once: true });
      }
      share.relayTimer = createBgInterval(pumpTick, baseInterval);
    }

    /* KTP/1 Virtual Shared Folder (LAN Drive) + Controlled Write */
    _sanitizeDriveRelPath(p) {
      if (p === undefined || p === null) return '';
      const s = String(p).replace(/\\/g, '/').trim();
      if (!s) return '';
      if (s.includes('\0') || s.includes(':')) return null;
      const parts = s.split('/').filter((seg) => seg.length > 0);
      for (const seg of parts) {
        if (seg === '.' || seg === '..' || seg.includes('\0')) return null;
      }
      return parts.join('/');
    }

    _sanitizeDriveSegment(name) {
      const s = String(name || '').trim();
      if (!s || s === '.' || s === '..') return null;
      if (/[\/\\\0:]/.test(s)) return null;
      return s;
    }

    setAllowDriveWrite(val) {
      this.opts.allowDriveWrite = !!val;
      if (this.sharedDrive) {
        for (const peer of this.peers.values()) {
          if (peer.aesKey) this._announceDriveToPeer(peer);
        }
        this._emit('local-drive-change', {
          rootName: this.sharedDrive.rootName,
          fileCount: this.sharedDrive.entries.filter((e) => !e.isDir).length,
          writable: !!this.sharedDrive.writable,
          allowDirectWrite: !!this.opts.allowDriveWrite
        });
      }
    }

    setSharedDrive(rootName, entries, fileMap, opts = {}) {
      if (!entries || !entries.length) {
        if (!opts.rootHandle) {
          this.sharedDrive = null;
        } else {
          this.sharedDrive = {
            rootName: String(rootName || 'Shared'),
            entries: [],
            fileMap: fileMap || new Map(),
            rootHandle: opts.rootHandle,
            writable: !!(opts.writable && opts.rootHandle)
          };
        }
      } else {
        this.sharedDrive = {
          rootName: String(rootName || 'Shared'),
          entries,
          fileMap,
          rootHandle: opts.rootHandle || null,
          writable: !!(opts.writable && opts.rootHandle)
        };
      }
      for (const peer of this.peers.values()) {
        if (peer.aesKey) this._announceDriveToPeer(peer);
      }
      this._emit('local-drive-change', this.sharedDrive ? {
        rootName: this.sharedDrive.rootName,
        fileCount: this.sharedDrive.entries.filter((e) => !e.isDir).length,
        writable: !!this.sharedDrive.writable,
        allowDirectWrite: !!this.opts.allowDriveWrite
      } : null);
    }

    async _announceDriveToPeer(peer) {
      if (!peer || !peer.aesKey) return;
      const payload = this.sharedDrive ? {
        active: true,
        rootName: this.sharedDrive.rootName,
        fileCount: this.sharedDrive.entries.filter((e) => !e.isDir).length,
        totalSize: this.sharedDrive.entries.reduce((acc, e) => acc + (e.isDir ? 0 : (e.size || 0)), 0),
        writable: !!this.sharedDrive.writable,
        allowDirectWrite: !!this.opts.allowDriveWrite
      } : { active: false };
      const cipher = await encryptJson(peer.aesKey, payload);
      this._sendSignal(peer.id, 'ktp-drive-announce', { cipher });
    }

    async _resolveLocalDirHandle(dirPath, create = false) {
      if (!this.sharedDrive || !this.sharedDrive.rootHandle) throw new Error('readonly');
      const safe = this._sanitizeDriveRelPath(dirPath);
      if (safe === null) throw new Error('invalid-path');
      let cur = this.sharedDrive.rootHandle;
      if (!safe) return cur;
      for (const seg of safe.split('/')) {
        cur = await cur.getDirectoryHandle(seg, { create });
      }
      return cur;
    }

    _registerLocalDriveEntry(relPath, entry, handleOrFile) {
      if (!this.sharedDrive) return;
      const clean = String(relPath || '').replace(/^\/+/, '');
      const idx = this.sharedDrive.entries.findIndex((e) => e.path === clean);
      if (idx >= 0) this.sharedDrive.entries[idx] = entry;
      else this.sharedDrive.entries.push(entry);
      if (!entry.isDir && handleOrFile) {
        this.sharedDrive.fileMap.set(clean, handleOrFile);
      }
      for (const peer of this.peers.values()) {
        if (peer.aesKey) this._announceDriveToPeer(peer);
      }
      this._emit('local-drive-change', {
        rootName: this.sharedDrive.rootName,
        fileCount: this.sharedDrive.entries.filter((e) => !e.isDir).length,
        writable: !!this.sharedDrive.writable,
        allowDirectWrite: !!this.opts.allowDriveWrite
      });
    }

    async _executeLocalDriveMkdir(safeDir, safeName) {
      const parent = await this._resolveLocalDirHandle(safeDir, true);
      await parent.getDirectoryHandle(safeName, { create: true });
      const relPath = safeDir ? `${safeDir}/${safeName}` : safeName;
      this._registerLocalDriveEntry(relPath, {
        path: relPath,
        name: safeName,
        isDir: true,
        size: 0,
        type: 'dir',
        mtime: Date.now()
      }, null);
      return relPath;
    }

    async respondDriveWriteRequest(reqId, decision = 'deny') {
      const req = this._pendingDriveWriteReqs.get(reqId);
      if (!req) return;
      this._pendingDriveWriteReqs.delete(reqId);
      clearTimeout(req.timer);
      const peer = this.peers.get(req.peerId);
      if (decision === 'always') {
        this.setAllowDriveWrite(true);
        this._emit('drive-write-policy-changed', true);
      }
      if (!peer || !peer.aesKey) return;
      const reply = async (body) => {
        const cipher = await encryptJson(peer.aesKey, Object.assign({ reqId }, body));
        this._sendSignal(peer.id, 'ktp-drive-write-res', { cipher });
      };
      if (decision === 'deny') {
        await reply({ ok: false, reason: 'denied' });
        return;
      }
      if (!this.sharedDrive || !this.sharedDrive.writable || !this.sharedDrive.rootHandle) {
        await reply({ ok: false, reason: 'readonly' });
        return;
      }
      if (req.op === 'mkdir') {
        try {
          const relPath = await this._executeLocalDriveMkdir(req.dirPath, req.name);
          await reply({ ok: true, path: relPath });
        } catch (err) {
          await reply({ ok: false, reason: err?.message || 'write-error' });
        }
      } else if (req.op === 'upload') {
        const token = newTxId();
        this._approvedDriveUploads.set(token, {
          token,
          peerId: req.peerId,
          dirPath: req.dirPath,
          name: req.name,
          size: req.size,
          expiresAt: Date.now() + 5 * 60 * 1000
        });
        await reply({ ok: true, uploadToken: token });
      }
    }

    async createRemoteDriveDir(peerId, dirPath, name) {
      const safeDir = this._sanitizeDriveRelPath(dirPath || '');
      const safeName = this._sanitizeDriveSegment(name || '');
      if (safeDir === null || !safeName) throw new Error('Invalid folder name');
      const peer = await this._requireReadyPeer(peerId);
      const reqId = newTxId();
      const cipher = await encryptJson(peer.aesKey, { reqId, dirPath: safeDir, name: safeName });
      const res = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this._driveWriteWaiters.delete(reqId);
          reject(new Error('timeout'));
        }, 35000);
        this._driveWriteWaiters.set(reqId, (r) => {
          clearTimeout(timer);
          resolve(r);
        });
        this._sendSignal(peerId, 'ktp-drive-mkdir-req', { cipher });
      });
      if (!res || !res.ok) throw new Error(res?.reason || 'denied');
      return res;
    }

    async uploadToRemoteDrive(peerId, dirPath, file) {
      if (!file) throw new Error('No file selected');
      const safeDir = this._sanitizeDriveRelPath(dirPath || '');
      const safeName = this._sanitizeDriveSegment(file.name || '');
      if (safeDir === null || !safeName) throw new Error('Invalid file name');
      const peer = await this._requireReadyPeer(peerId);
      const reqId = newTxId();
      const cipher = await encryptJson(peer.aesKey, {
        reqId,
        dirPath: safeDir,
        name: safeName,
        size: file.size || 0,
        mime: file.type || 'application/octet-stream'
      });
      const res = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this._driveWriteWaiters.delete(reqId);
          reject(new Error('timeout'));
        }, 35000);
        this._driveWriteWaiters.set(reqId, (r) => {
          clearTimeout(timer);
          resolve(r);
        });
        this._sendSignal(peerId, 'ktp-drive-upload-req', { cipher });
      });
      if (!res || !res.ok || !res.uploadToken) throw new Error(res?.reason || 'denied');
      const token = res.uploadToken;
      const donePromise = new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this._driveUploadDoneWaiters.delete(token);
          reject(new Error('write-timeout'));
        }, 120000);
        this._driveUploadDoneWaiters.set(token, (doneRes) => {
          clearTimeout(timer);
          if (doneRes && doneRes.ok) resolve(doneRes);
          else reject(new Error(doneRes?.reason || 'write-error'));
        });
      });
      await this.sendFiles(peerId, [file], {
        driveWriteToken: token,
        driveWriteDir: safeDir,
        overrideName: safeName
      });
      return donePromise;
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
        } else if (e.isDir) {
          if (!dirs.has(rest)) {
            dirs.add(rest);
            out.push({ name: rest, path: ep, isDir: true, size: 0, type: 'dir', mtime: e.mtime || 0 });
          }
        } else {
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

    /* KTP/1 Encrypted Multi-Party Voice / Video Call Mesh */
    _createVoiceSessionObj(sessionId, opts = {}) {
      return {
        sessionId,
        hostId: opts.hostId || this.selfId || '',
        peerId: '',
        peerDeviceId: '',
        peerName: '',
        peerSas: '----',
        direction: opts.direction || 'out',
        status: opts.status || 'inviting',
        route: this.opts.transportMode === 'relay' ? 'relay' : 'probing',
        ptt: !!opts.ptt,
        muted: !!opts.muted,
        videoEnabled: !!opts.videoEnabled,
        remoteVideoEnabled: false,
        remoteMuted: false,
        remoteAllowControl: false,
        allowRemoteControl: !!this.opts.allowRemoteAvControl,
        facingMode: opts.facingMode || 'user',
        isGroup: !!opts.isGroup,
        memberIds: Array.isArray(opts.memberIds) ? opts.memberIds.slice() : [],
        participants: new Map(), // peerId -> CallPeer
        voicePc: null,
        localStream: opts.localStream || null,
        rawVideoStream: opts.rawVideoStream || null,
        localVideoTrack: opts.localVideoTrack || null,
        videoSender: null,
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
        seq: 0
      };
    }

    _scheduleCallPeerGrace(v, peerId) {
      if (!v || !v.participants) return;
      const cp = v.participants.get(peerId);
      if (!cp || cp.graceTimer) return;
      cp.status = 'reconnecting';
      cp.graceTimer = setTimeout(() => {
        cp.graceTimer = null;
        if (this.voiceSession === v && v.participants.get(peerId) === cp) {
          this._removeCallParticipant(peerId, 'timeout', false);
        }
      }, SESSION_GRACE_MS);
      this._emit('voice-state', this._voiceSummary());
    }

    _findCallParticipant(v, peer) {
      if (!v || !v.participants || !peer) return null;
      const direct = v.participants.get(peer.id);
      if (direct) {
        direct.peerName = peer.name || direct.peerName;
        direct.peerDeviceId = peer.deviceId || direct.peerDeviceId;
        direct.peerSas = peer.sas || direct.peerSas;
        if (direct.graceTimer) { clearTimeout(direct.graceTimer); direct.graceTimer = null; }
        return direct;
      }
      if (peer.deviceId) {
        for (const [oldId, existing] of Array.from(v.participants.entries())) {
          if (existing.peerDeviceId && existing.peerDeviceId === peer.deviceId) {
            v.participants.delete(oldId);
            if (existing.graceTimer) { clearTimeout(existing.graceTimer); existing.graceTimer = null; }
            existing.peerId = peer.id;
            existing.peerName = peer.name || existing.peerName;
            existing.peerSas = peer.sas || existing.peerSas;
            v.participants.set(peer.id, existing);
            this._emit('voice-peer-rebound', {
              sessionId: v.sessionId,
              oldPeerId: oldId,
              peerId: peer.id,
              peerName: existing.peerName,
              peerDeviceId: existing.peerDeviceId
            });
            return existing;
          }
        }
      }
      return null;
    }

    _ensureCallParticipant(v, peer, direction = 'out') {
      if (!v.participants) v.participants = new Map();
      const found = this._findCallParticipant(v, peer);
      if (found) return found;
      const cp = {
        peerId: peer.id,
        peerDeviceId: peer.deviceId || '',
        peerName: peer.name || 'Device',
        peerSas: peer.sas || '----',
        direction,
        status: 'inviting',
        route: this.opts.transportMode === 'relay' ? 'relay' : 'probing',
        remoteMuted: false,
        remoteVideoEnabled: false,
        remoteAllowControl: false,
        voicePc: null,
        audioSender: null,
        videoSender: null,
        remoteStream: null,
        remoteVideoStream: null,
        fallbackTimer: null,
        disconnectTimer: null,
        iceRestartTimer: null,
        graceTimer: null,
        iceRestartAttempt: 0,
        makingOffer: false,
        ignoreOffer: false,
        pendingIce: []
      };
      v.participants.set(peer.id, cp);
      v.isGroup = v.participants.size >= 2;
      return cp;
    }

    _syncVoicePrimary(v) {
      if (!v || !v.participants) return;
      const first = v.participants.values().next().value;
      if (first) {
        v.peerId = first.peerId;
        v.peerDeviceId = first.peerDeviceId;
        v.peerName = v.participants.size > 1
          ? `${first.peerName} +${v.participants.size - 1}`
          : first.peerName;
        v.peerSas = first.peerSas || '----';
        v.remoteMuted = !!first.remoteMuted;
        v.remoteVideoEnabled = !!first.remoteVideoEnabled;
        v.remoteOrient = first.remoteOrient || null;
        v.remoteAllowControl = !!first.remoteAllowControl;
        const anyWebrtc = Array.from(v.participants.values()).some((cp) => cp.route === 'webrtc');
        const anyRelay = Array.from(v.participants.values()).some((cp) => cp.route === 'relay');
        v.anyRemoteVideo = Array.from(v.participants.values()).some((cp) => !!cp.remoteVideoEnabled);
        v.route = anyWebrtc ? 'webrtc' : (anyRelay ? 'relay' : 'probing');
        const anyLive = Array.from(v.participants.values()).some((cp) => cp.status === 'live');
        if (anyLive && v.status !== 'reconnecting') v.status = 'live';
        v.voicePc = first.voicePc || null;
        v.videoSender = first.videoSender || null;
      }
      v.isGroup = v.participants.size >= 2;
    }

    _voiceSummary() {
      const v = this.voiceSession;
      if (!v) return null;
      const participants = v.participants
        ? Array.from(v.participants.values()).map((cp) => ({
            peerId: cp.peerId,
            peerDeviceId: cp.peerDeviceId || '',
            peerName: cp.peerName,
            peerSas: cp.peerSas || '----',
            route: cp.route,
            status: cp.status,
            remoteMuted: !!cp.remoteMuted,
            remoteVideoEnabled: !!cp.remoteVideoEnabled,
            remoteOrient: cp.remoteOrient || null,
            remoteAllowControl: !!cp.remoteAllowControl
          }))
        : [];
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
        remoteOrient: v.remoteOrient || null,
        anyRemoteVideo: !!v.anyRemoteVideo,
        remoteMuted: !!v.remoteMuted,
        remoteAllowControl: !!v.remoteAllowControl,
        allowRemoteControl: !!v.allowRemoteControl,
        facingMode: v.facingMode || 'user',
        isGroup: participants.length >= 2,
        participantCount: participants.length + 1,
        participants
      };
    }

    async _announceCallToPeer(peer, active) {
      if (!peer || !peer.aesKey) return;
      const v = this.voiceSession;
      try {
        const memberIds = v && v.participants ? [this.selfId, ...Array.from(v.participants.keys())].filter(Boolean) : [];
        const hasVideo = !!(v && (v.videoEnabled || (v.participants && Array.from(v.participants.values()).some((cp) => cp.remoteVideoEnabled))));
        const cipher = await encryptJson(peer.aesKey, active && v ? {
          sessionId: v.sessionId,
          active: true,
          hostId: v.hostId || this.selfId || '',
          hostName: this.opts.name || 'Device',
          count: v.participants ? v.participants.size + 1 : 1,
          hasVideo,
          memberIds
        } : {
          sessionId: v ? v.sessionId : '',
          active: false
        });
        this._sendSignal(peer.id, 'ktp-call-announce', { cipher });
      } catch (_) {}
    }

    _broadcastCallAnnounce(v, active) {
      for (const peer of this.peers.values()) {
        if (peer.aesKey) this._announceCallToPeer(peer, active);
      }
    }

    async _sendVoiceAvState(v, targetPeerId = null) {
      if (!v || this.voiceSession !== v) return;
      const memberIds = [this.selfId, ...(v.participants ? Array.from(v.participants.keys()) : [])].filter(Boolean);
      const ids = targetPeerId
        ? [targetPeerId]
        : (v.participants ? Array.from(v.participants.keys()) : [v.peerId]);
      for (const pid of ids) {
        const peer = this.peers.get(pid);
        if (!peer || !peer.aesKey) continue;
        try {
          const cipher = await encryptJson(peer.aesKey, {
            sessionId: v.sessionId,
            muted: !!v.muted,
            videoEnabled: !!v.videoEnabled,
            orient: v.videoEnabled ? (v.orient || this._getVoiceLocalOrientation(v)) : null,
            allowRemoteControl: !!v.allowRemoteControl,
            memberIds
          });
          this._sendSignal(peer.id, 'ktp-voice-av-state', { cipher });
        } catch (_) {}
      }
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

    async sendVoiceControl(action, targetPeerId = null) {
      const v = this.voiceSession;
      if (!v || !['mute', 'unmute', 'cam-off', 'cam-on'].includes(action)) return;
      const pid = targetPeerId || v.peerId;
      const peer = this.peers.get(pid);
      if (!peer || !peer.aesKey) return;
      const cipher = await encryptJson(peer.aesKey, { sessionId: v.sessionId, action });
      this._sendSignal(peer.id, 'ktp-voice-control', { cipher });
    }

    async inviteToCall(peerId) {
      const v = this.voiceSession;
      if (!v) return this.startVoice(peerId);
      const peer = await this._requireReadyPeer(peerId);
      if (v.participants.has(peer.id)) return this._voiceSummary();
      const cp = this._ensureCallParticipant(v, peer, 'out');
      cp.status = 'inviting';
      v.isGroup = v.participants.size >= 2;
      this._syncVoicePrimary(v);
      const memberIds = [this.selfId, ...Array.from(v.participants.keys())].filter(Boolean);
      const cipher = await encryptJson(peer.aesKey, {
        sessionId: v.sessionId,
        hostId: v.hostId || this.selfId || '',
        ptt: v.ptt,
        video: v.videoEnabled,
        allowRemoteControl: v.allowRemoteControl,
        isGroup: true,
        memberIds
      });
      this._sendSignal(peer.id, 'ktp-voice-invite', { cipher });
      this._broadcastCallAnnounce(v, true);
      this._emit('voice-state', this._voiceSummary());
      return this._voiceSummary();
    }

    async joinRoomCall(callId, opts = {}) {
      const info = this.roomCalls.get(callId);
      if (!info) throw new Error('Active room call not found');
      if (this.voiceSession && this.voiceSession.sessionId === callId) return this._voiceSummary();
      if (this.voiceSession) this._cleanupVoice('switch-call', true);
      let stream = opts.stream || null;
      if (!stream) {
        try {
          stream = await navigator.mediaDevices.getUserMedia({
            audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
            video: false
          });
        } catch (_) { stream = null; }
      }
      if (opts.audioTrack) stream = new MediaStream([opts.audioTrack]);
      const v = this._createVoiceSessionObj(callId, {
        hostId: info.hostId || '',
        direction: 'in',
        status: 'connecting',
        isGroup: true,
        localStream: stream,
        rawVideoStream: opts.rawVideoStream || null,
        localVideoTrack: opts.videoTrack || null,
        videoEnabled: !!(opts.video && opts.videoTrack)
      });
      this.voiceSession = v;
      this._syncWakeLock();
      const targetIds = Array.from(new Set([...(info.memberIds || []), info.hostId]))
        .filter((id) => id && id !== this.selfId && this.peers.has(id));
      for (const pid of targetIds) {
        const peer = this.peers.get(pid);
        if (!peer || !peer.aesKey) continue;
        const cp = this._ensureCallParticipant(v, peer, 'out');
        cp.status = 'connecting';
        const cipher = await encryptJson(peer.aesKey, {
          sessionId: callId,
          video: !!v.videoEnabled,
          allowRemoteControl: !!v.allowRemoteControl
        });
        this._sendSignal(peer.id, 'ktp-call-join', { cipher });
        if (this.selfId && this.selfId < peer.id) {
          await this._beginCallPeerLeg(peer, v, cp);
        } else {
          this._scheduleCallMeshRetry(v, cp, peer.id, true);
        }
      }
      this._syncVoicePrimary(v);
      this._broadcastCallAnnounce(v, true);
      this._emit('voice-state', this._voiceSummary());
      if (v.videoEnabled && v.localVideoTrack) {
        this._emit('voice-local-video', { stream: new MediaStream([v.localVideoTrack]) });
      }
      return this._voiceSummary();
    }

    async startVoice(peerId, opts = {}) {
      if (this.voiceSession && !opts.replace) {
        return this.inviteToCall(peerId);
      }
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
      const v = this._createVoiceSessionObj(sessionId, {
        hostId: this.selfId || '',
        direction: 'out',
        status: 'inviting',
        ptt: !!opts.ptt,
        muted: !!opts.ptt,
        videoEnabled,
        facingMode,
        localStream: stream,
        rawVideoStream,
        localVideoTrack
      });
      const cp = this._ensureCallParticipant(v, peer, 'out');
      cp.status = 'inviting';
      if (stream) {
        for (const tr of stream.getAudioTracks()) tr.enabled = !v.muted;
      }
      this.voiceSession = v;
      this._syncVoicePrimary(v);
      this._syncWakeLock();
      const cipher = await encryptJson(peer.aesKey, {
        sessionId,
        hostId: v.hostId,
        ptt: v.ptt,
        video: v.videoEnabled,
        allowRemoteControl: v.allowRemoteControl,
        isGroup: false,
        memberIds: [this.selfId, peer.id].filter(Boolean)
      });
      this._sendSignal(peer.id, 'ktp-voice-invite', { cipher });
      this._broadcastCallAnnounce(v, true);
      this._emit('voice-state', this._voiceSummary());
      if (v.videoEnabled && v.localVideoTrack) {
        this._emit('voice-local-video', { stream: new MediaStream([v.localVideoTrack]) });
      }
      return this._voiceSummary();
    }

    async acceptVoice(peerId, opts = {}) {
      const v = this.voiceSession;
      if (!v) return;
      const targetId = peerId || v.peerId;
      const cp = v.participants.get(targetId);
      if (!cp) return;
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
      cp.status = 'connecting';
      clearTimeout(cp._acceptRetryTimer);
      clearTimeout(cp._acceptFallbackTimer);
      this._syncVoicePrimary(v);
      this._sendSignal(targetId, 'ktp-voice-accept', {
        sessionId: v.sessionId,
        video: !!v.videoEnabled,
        allowRemoteControl: !!v.allowRemoteControl
      });
      cp._acceptRetryTimer = setTimeout(() => {
        cp._acceptRetryTimer = null;
        if (this.voiceSession !== v || cp.status !== 'connecting' || cp.voicePc) return;
        this._sendSignal(targetId, 'ktp-voice-accept', {
          sessionId: v.sessionId,
          video: !!v.videoEnabled,
          allowRemoteControl: !!v.allowRemoteControl
        });
        cp._acceptFallbackTimer = setTimeout(() => {
          cp._acceptFallbackTimer = null;
          if (this.voiceSession !== v || cp.voicePc || cp.route === 'webrtc') return;
          const activePeer = this.peers.get(targetId);
          if (!activePeer) return;
          cp.route = 'relay';
          cp.status = 'live';
          this._syncVoicePrimary(v);
          this._sendSignal(targetId, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
          this._startVoiceRelayPump(activePeer, v);
          if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
          this._emit('voice-state', this._voiceSummary());
        }, 1600);
      }, 2000);
      // For group call invites, also mesh directly with any other existing members
      for (const mid of v.memberIds || []) {
        if (!mid || mid === this.selfId || mid === targetId || !this.peers.has(mid)) continue;
        const mPeer = this.peers.get(mid);
        if (!mPeer || !mPeer.aesKey) continue;
        const mcp = this._ensureCallParticipant(v, mPeer, 'out');
        mcp.status = 'connecting';
        const cipher = await encryptJson(mPeer.aesKey, {
          sessionId: v.sessionId,
          video: !!v.videoEnabled,
          allowRemoteControl: !!v.allowRemoteControl
        });
        this._sendSignal(mPeer.id, 'ktp-call-join', { cipher });
        if (this.selfId && this.selfId < mPeer.id) {
          await this._beginCallPeerLeg(mPeer, v, mcp);
        } else {
          this._scheduleCallMeshRetry(v, mcp, mPeer.id, true);
        }
      }
      this._syncVoicePrimary(v);
      this._broadcastCallAnnounce(v, true);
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
        v.orient = null;
        this._detachVoiceOrientationWatcher();
        this._stopVoiceVideoRelayPump(v);
        for (const cp of v.participants.values()) {
          if (cp.videoSender) {
            try { await cp.videoSender.replaceTrack(null); } catch (_) {}
          }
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
        this._broadcastCallAnnounce(v, true);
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
      v.orient = this._getVoiceLocalOrientation(v);
      this._attachVoiceOrientationWatcher(v);
      const totalCount = v.participants.size + 1;
      for (const cp of v.participants.values()) {
        if (cp.voicePc) {
          let sender = cp.videoSender;
          let matchedTransceiver = null;
          if (!sender && typeof cp.voicePc.getTransceivers === 'function') {
            matchedTransceiver = cp.voicePc.getTransceivers().find((tr) =>
              (tr.receiver && tr.receiver.track && tr.receiver.track.kind === 'video') ||
              (tr.sender && tr.sender.track && tr.sender.track.kind === 'video')
            ) || null;
            if (matchedTransceiver) sender = matchedTransceiver.sender;
          }
          if (!sender && typeof cp.voicePc.getSenders === 'function') {
            sender = cp.voicePc.getSenders().find((sd) => sd.track && sd.track.kind === 'video') || null;
          }
          if (sender) {
            cp.videoSender = sender;
            if (matchedTransceiver && matchedTransceiver.direction !== 'sendrecv') {
              try { matchedTransceiver.direction = 'sendrecv'; } catch (_) {}
            }
            try { await sender.replaceTrack(nextTrack); } catch (_) {}
            this._tuneVoiceVideoSender(cp.videoSender, totalCount);
          } else {
            try {
              if (typeof cp.voicePc.addTransceiver === 'function') {
                const vt = cp.voicePc.addTransceiver(nextTrack, { direction: 'sendrecv', streams: [new MediaStream([nextTrack])] });
                cp.videoSender = vt.sender;
              } else {
                cp.videoSender = cp.voicePc.addTrack(nextTrack, new MediaStream([nextTrack]));
              }
              this._tuneVoiceVideoSender(cp.videoSender, totalCount);
              await this._renegotiateCallPeer(v, cp);
            } catch (_) {}
          }
        }
        if (cp.route === 'relay') {
          const peer = this.peers.get(cp.peerId);
          if (peer) this._startVoiceVideoRelayPump(peer, v);
        }
      }
      this._emit('voice-local-video', { stream: new MediaStream([nextTrack]) });
      this._sendVoiceAvState(v);
      this._broadcastCallAnnounce(v, true);
      this._emit('voice-state', this._voiceSummary());
    }

    _tuneVoiceVideoSender(sender, participantCount = 2) {
      if (!sender || typeof sender.getParameters !== 'function' || typeof sender.setParameters !== 'function') return;
      try {
        const p = sender.getParameters();
        p.encodings = (p.encodings && p.encodings.length) ? p.encodings : [{}];
        let br = participantCount >= 4 ? 520000 : (participantCount === 3 ? 800000 : 1500000);
        if (this.outgoingShare) br = Math.round(br * 0.6);
        p.encodings[0].maxBitrate = br;
        p.encodings[0].maxFramerate = participantCount >= 4 ? 18 : 24;
        sender.setParameters(p).catch(() => {});
      } catch (_) {}
    }

    async replaceVoiceAudioTrack(newTrack) {
      const v = this.voiceSession;
      if (!v || !newTrack) return;
      v.localStream = new MediaStream([newTrack]);
      for (const cp of v.participants.values()) {
        if (cp.voicePc) {
          const sender = cp.voicePc.getSenders().find((sd) => sd.track && sd.track.kind === 'audio');
          if (sender) { try { await sender.replaceTrack(newTrack); } catch (_) {} }
        }
      }
      if (v.relayCtx) {
        this._stopVoiceRelayPump(v);
        const firstPeer = this.peers.get(v.peerId);
        if (firstPeer) this._startVoiceRelayPump(firstPeer, v);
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
      for (const cp of v.participants.values()) {
        if (cp.voicePc && cp.videoSender) {
          try { await cp.videoSender.replaceTrack(newTrack); } catch (_) {}
        }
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

    async _renegotiateCallPeer(v, cp) {
      if (!v || this.voiceSession !== v || !cp || !cp.voicePc || this.opts.transportMode === 'relay') return;
      if (cp.voicePc.signalingState !== 'stable') {
        cp._pendingRenegotiate = true;
        return;
      }
      cp._pendingRenegotiate = false;
      try {
        cp.makingOffer = true;
        const offer = await cp.voicePc.createOffer({ offerToReceiveAudio: true, offerToReceiveVideo: true });
        if (this.voiceSession !== v || !cp.voicePc) return;
        await cp.voicePc.setLocalDescription(offer);
        this._sendSignal(cp.peerId, 'ktp-voice-sdp', { sessionId: v.sessionId, sdp: cp.voicePc.localDescription.toJSON() });
      } catch (_) {}
      finally {
        cp.makingOffer = false;
      }
    }

    _scheduleCallMeshRetry(v, cp, targetId, isJoin = false) {
      clearTimeout(cp._acceptRetryTimer);
      clearTimeout(cp._acceptFallbackTimer);
      cp._acceptRetryTimer = setTimeout(async () => {
        cp._acceptRetryTimer = null;
        if (this.voiceSession !== v || cp.voicePc || cp.route === 'webrtc') return;
        const mPeer = this.peers.get(targetId);
        if (!mPeer || !mPeer.aesKey) return;
        if (isJoin) {
          try {
            const cipher = await encryptJson(mPeer.aesKey, {
              sessionId: v.sessionId,
              video: !!v.videoEnabled,
              allowRemoteControl: !!v.allowRemoteControl
            });
            this._sendSignal(mPeer.id, 'ktp-call-join', { cipher });
          } catch (_) {}
        }
        cp._acceptFallbackTimer = setTimeout(() => {
          cp._acceptFallbackTimer = null;
          if (this.voiceSession !== v || cp.voicePc || cp.route === 'webrtc') return;
          const activePeer = this.peers.get(targetId);
          if (!activePeer) return;
          cp.route = 'relay';
          cp.status = 'live';
          this._syncVoicePrimary(v);
          this._sendSignal(targetId, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
          this._startVoiceRelayPump(activePeer, v);
          if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
          this._emit('voice-state', this._voiceSummary());
        }, 1600);
      }, 2200);
    }

    _attachCallMediaTracks(pc, v, cp) {
      if (v.localStream && v.localStream.getAudioTracks().length) {
        for (const tr of v.localStream.getAudioTracks()) {
          cp.audioSender = pc.addTrack(tr, v.localStream);
        }
      } else if (typeof pc.addTransceiver === 'function') {
        try {
          const at = pc.addTransceiver('audio', { direction: 'sendrecv' });
          cp.audioSender = at.sender;
        } catch (_) {}
      }
      if (typeof pc.addTransceiver === 'function') {
        try {
          const vt = (v.videoEnabled && v.localVideoTrack)
            ? pc.addTransceiver(v.localVideoTrack, { direction: 'sendrecv', streams: [new MediaStream([v.localVideoTrack])] })
            : pc.addTransceiver('video', { direction: 'sendrecv' });
          cp.videoSender = vt.sender;
          this._tuneVoiceVideoSender(cp.videoSender, v.participants.size + 1);
          return;
        } catch (_) {}
      }
      if (v.videoEnabled && v.localVideoTrack) {
        cp.videoSender = pc.addTrack(v.localVideoTrack, new MediaStream([v.localVideoTrack]));
        this._tuneVoiceVideoSender(cp.videoSender, v.participants.size + 1);
      }
    }

    rejectVoice(peerId = null) {
      const v = this.voiceSession;
      if (!v) return;
      const pid = peerId || v.peerId;
      this._sendSignal(pid, 'ktp-voice-reject', { sessionId: v.sessionId });
      this._removeCallParticipant(pid, 'rejected', false);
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

    _removeCallParticipant(peerId, reason, notify) {
      const v = this.voiceSession;
      if (!v || !v.participants) return;
      const cp = v.participants.get(peerId);
      if (!cp) return;
      v.participants.delete(peerId);
      if (!v._leftIds) v._leftIds = new Map();
      v._leftIds.set(peerId, Date.now() + 12000);
      clearTimeout(cp._acceptRetryTimer); cp._acceptRetryTimer = null;
      clearTimeout(cp._acceptFallbackTimer); cp._acceptFallbackTimer = null;
      clearTimeout(cp.fallbackTimer); cp.fallbackTimer = null;
      clearTimeout(cp.disconnectTimer); cp.disconnectTimer = null;
      clearTimeout(cp.iceRestartTimer); cp.iceRestartTimer = null;
      clearTimeout(cp.graceTimer); cp.graceTimer = null;
      if (cp.voicePc) { try { cp.voicePc.close(); } catch (_) {} cp.voicePc = null; }
      if (notify && this.ws && this.ws.readyState === WebSocket.OPEN) {
        this._sendSignal(peerId, 'ktp-voice-stop', { sessionId: v.sessionId, reason });
      }
      this._emit('voice-peer-left', { sessionId: v.sessionId, peerId, peerName: cp.peerName, reason });
      if (v.participants.size === 0) {
        this._cleanupVoice(reason || 'all-left', false);
        return;
      }
      // Stop relay pumps only if NO remaining participant needs relay
      const anyRelay = Array.from(v.participants.values()).some((p) => p.route === 'relay');
      if (!anyRelay) {
        this._stopVoiceRelayPump(v);
        this._stopVoiceVideoRelayPump(v);
      }
      this._syncVoicePrimary(v);
      this._broadcastCallAnnounce(v, true);
      this._emit('voice-state', this._voiceSummary());
    }

    _cleanupVoice(reason, notify) {
      const v = this.voiceSession;
      if (!v) return;
      this.voiceSession = null;
      this._clearSessionGrace(v);
      this._detachVoiceOrientationWatcher();
      this._stopVoiceRelayPump(v);
      this._stopVoiceVideoRelayPump(v);
      const pids = v.participants ? Array.from(v.participants.keys()) : [v.peerId];
      if (v.participants) {
        for (const cp of v.participants.values()) {
          clearTimeout(cp._acceptRetryTimer);
          clearTimeout(cp._acceptFallbackTimer);
          clearTimeout(cp.fallbackTimer);
          clearTimeout(cp.disconnectTimer);
          clearTimeout(cp.iceRestartTimer);
          clearTimeout(cp.graceTimer);
          if (cp.voicePc) { try { cp.voicePc.close(); } catch (_) {} cp.voicePc = null; }
        }
        v.participants.clear();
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
        for (const pid of pids) {
          if (!pid) continue;
          if (this.ws && this.ws.readyState === WebSocket.OPEN) {
            this._sendSignal(pid, 'ktp-voice-stop', { sessionId: v.sessionId, reason });
          } else {
            this._queueStop(v.peerDeviceId, 'ktp-voice-stop', v.sessionId, reason);
          }
        }
      }
      this._broadcastCallAnnounce(v, false);
      this.roomCalls.delete(v.sessionId);
      this._emit('room-calls', Array.from(this.roomCalls.values()));
      this._syncWakeLock();
      this._emit('voice-ended', { sessionId: v.sessionId, peerId: v.peerId, reason });
    }

    _scheduleVoiceIceRestart(peer, v, immediate = false, cp = null) {
      const target = cp || (v.participants && v.participants.get(peer.id));
      if (this.voiceSession !== v || !target || !target.voicePc) return;
      if (this.opts.transportMode === 'relay') return;
      if ((target.iceRestartAttempt || 0) >= ICE_RESTART_BACKOFFS.length) return;
      clearTimeout(target.iceRestartTimer);
      const delay = immediate ? 0 : ICE_RESTART_BACKOFFS[target.iceRestartAttempt || 0];
      target.iceRestartAttempt = (target.iceRestartAttempt || 0) + 1;
      target.iceRestartTimer = setTimeout(async () => {
        if (this.voiceSession !== v || !target.voicePc) return;
        if (target.voicePc.iceConnectionState === 'connected' || target.voicePc.iceConnectionState === 'completed') return;
        try {
          const offer = await target.voicePc.createOffer({ iceRestart: true, offerToReceiveAudio: true });
          if (this.voiceSession !== v || !target.voicePc) return;
          await target.voicePc.setLocalDescription(offer);
          this._sendSignal(target.peerId, 'ktp-voice-sdp', { sessionId: v.sessionId, sdp: target.voicePc.localDescription.toJSON() });
        } catch (_) {}
      }, delay);
    }

    async _beginOutgoingVoice(peer, v) {
      const cp = this._ensureCallParticipant(v, peer, 'out');
      return this._beginCallPeerLeg(peer, v, cp);
    }

    async _beginCallPeerLeg(peer, v, cp) {
      if (this.voiceSession !== v || !cp) return;
      if (cp.voicePc) {
        const curIce = cp.voicePc.iceConnectionState;
        if (curIce === 'connected' || curIce === 'completed') {
          this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'webrtc' });
          return;
        }
        clearTimeout(cp.fallbackTimer); cp.fallbackTimer = null;
        clearTimeout(cp.disconnectTimer); cp.disconnectTimer = null;
        clearTimeout(cp.iceRestartTimer); cp.iceRestartTimer = null;
        try { cp.voicePc.close(); } catch (_) {}
        cp.voicePc = null;
      }
      if (this.opts.transportMode === 'relay' || !this.diag.p2pSupported) {
        cp.route = 'relay';
        cp.status = 'live';
        this._syncVoicePrimary(v);
        this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
        this._startVoiceRelayPump(peer, v);
        if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
        this._emit('voice-state', this._voiceSummary());
        return;
      }
      const fastRelay = (peer.route === 'relay') || (peer.p2pCooldownUntil && peer.p2pCooldownUntil > Date.now());
      if (fastRelay) {
        cp.route = 'relay';
        cp.status = 'live';
        this._syncVoicePrimary(v);
        this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
        this._startVoiceRelayPump(peer, v);
        if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
        this._emit('voice-state', this._voiceSummary());
      }
      let pc;
      try {
        pc = new RTCPeerConnection(this._getRtcConfig());
      } catch (_) {
        if (!fastRelay) {
          cp.route = 'relay';
          cp.status = 'live';
          this._syncVoicePrimary(v);
          this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
          this._startVoiceRelayPump(peer, v);
          if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
          this._emit('voice-state', this._voiceSummary());
        }
        return;
      }
      cp.voicePc = pc;
      this._attachCallMediaTracks(pc, v, cp);
      pc.addEventListener('signalingstatechange', () => {
        if (this.voiceSession === v && cp.voicePc === pc && pc.signalingState === 'stable' && cp._pendingRenegotiate) {
          this._renegotiateCallPeer(v, cp);
        }
      });
      pc.addEventListener('icecandidate', (ev) => {
        if (ev.candidate && this.voiceSession === v) {
          this._sendSignal(peer.id, 'ktp-voice-ice', { sessionId: v.sessionId, candidate: ev.candidate.toJSON() });
        }
      });
      pc.addEventListener('track', (ev) => {
        if (this.voiceSession !== v) return;
        const st = (ev.streams && ev.streams[0]) || new MediaStream([ev.track]);
        if (ev.track.kind === 'video') {
          cp.remoteVideoStream = st;
          if (!ev.track.muted) cp.remoteVideoEnabled = true;
          cp.route = 'webrtc';
          cp.status = 'live';
          this._syncVoicePrimary(v);
          if (cp.remoteVideoEnabled) {
            this._emit('voice-video-stream', { ...this._voiceSummary(), peerId: peer.id, peerName: peer.name, stream: st });
          }
          this._emit('voice-state', this._voiceSummary());
          ev.track.addEventListener('unmute', () => {
            if (this.voiceSession !== v || !v.participants.has(peer.id)) return;
            cp.remoteVideoStream = st;
            cp.remoteVideoEnabled = true;
            this._syncVoicePrimary(v);
            this._emit('voice-video-stream', { ...this._voiceSummary(), peerId: peer.id, peerName: peer.name, stream: st });
            this._emit('voice-state', this._voiceSummary());
          });
        } else {
          cp.remoteStream = st;
          cp.route = 'webrtc';
          cp.status = 'live';
          this._syncVoicePrimary(v);
          this._emit('voice-stream', { ...this._voiceSummary(), peerId: peer.id, peerName: peer.name, stream: st });
        }
      });
      const onVoiceConn = () => {
        if (this.voiceSession !== v || cp.voicePc !== pc) return;
        const st = pc.iceConnectionState;
        const cs = pc.connectionState;
        if (st === 'connected' || st === 'completed' || cs === 'connected') {
          clearTimeout(cp.fallbackTimer); cp.fallbackTimer = null;
          clearTimeout(cp.disconnectTimer); cp.disconnectTimer = null;
          clearTimeout(cp.iceRestartTimer); cp.iceRestartTimer = null;
          cp.iceRestartAttempt = 0;
          cp.route = 'webrtc';
          cp.status = 'live';
          this._syncVoicePrimary(v);
          const anyRelay = Array.from(v.participants.values()).some((p) => p.route === 'relay');
          if (!anyRelay) {
            this._stopVoiceRelayPump(v);
            this._stopVoiceVideoRelayPump(v);
          }
          this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'webrtc' });
          this._sendVoiceAvState(v, peer.id);
          this._emit('voice-state', this._voiceSummary());
        } else if (st === 'failed' || cs === 'failed') {
          clearTimeout(cp.disconnectTimer); cp.disconnectTimer = null;
          cp.route = 'relay';
          cp.status = 'live';
          this._syncVoicePrimary(v);
          const activePeer = this.peers.get(peer.id) || peer;
          this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
          this._startVoiceRelayPump(activePeer, v);
          if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
          this._scheduleVoiceIceRestart(activePeer, v, false, cp);
          this._emit('voice-state', this._voiceSummary());
        } else if (st === 'disconnected' && !cp.disconnectTimer) {
          cp.disconnectTimer = setTimeout(() => {
            cp.disconnectTimer = null;
            if (this.voiceSession !== v || cp.voicePc !== pc) return;
            if (pc.iceConnectionState === 'disconnected' || pc.iceConnectionState === 'failed') {
              cp.route = 'relay';
              cp.status = 'live';
              this._syncVoicePrimary(v);
              const activePeer = this.peers.get(peer.id) || peer;
              this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
              this._startVoiceRelayPump(activePeer, v);
              if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
              this._scheduleVoiceIceRestart(activePeer, v, false, cp);
              this._emit('voice-state', this._voiceSummary());
            }
          }, ICE_DISCONNECT_GRACE_MS);
        }
      };
      pc.addEventListener('iceconnectionstatechange', onVoiceConn);
      pc.addEventListener('connectionstatechange', onVoiceConn);
      if (!fastRelay) {
        cp.fallbackTimer = setTimeout(() => {
          cp.fallbackTimer = null;
          if (this.voiceSession === v && cp.route !== 'webrtc') {
            cp.route = 'relay';
            cp.status = 'live';
            this._syncVoicePrimary(v);
            const activePeer = this.peers.get(peer.id) || peer;
            this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
            this._startVoiceRelayPump(activePeer, v);
            if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
            this._emit('voice-state', this._voiceSummary());
          }
        }, VOICE_P2P_TIMEOUT_MS);
      }
      try {
        cp.makingOffer = true;
        const offer = await pc.createOffer({ offerToReceiveAudio: true, offerToReceiveVideo: true });
        await pc.setLocalDescription(offer);
        this._sendSignal(peer.id, 'ktp-voice-sdp', { sessionId: v.sessionId, sdp: pc.localDescription.toJSON() });
      } catch (_) {
        cp.route = 'relay';
        cp.status = 'live';
        this._syncVoicePrimary(v);
        this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
        this._startVoiceRelayPump(peer, v);
        if (v.videoEnabled) this._startVoiceVideoRelayPump(peer, v);
        this._emit('voice-state', this._voiceSummary());
      } finally {
        cp.makingOffer = false;
      }
    }

    async _handleVoiceSdp(peer, payload) {
      const v = this.voiceSession;
      if (!v || v.sessionId !== payload?.sessionId || !payload.sdp) return;
      const cp = this._findCallParticipant(v, peer);
      if (!cp) return;
      if (payload.sdp.type === 'answer' && cp.voicePc) {
        try {
          await cp.voicePc.setRemoteDescription(new RTCSessionDescription(payload.sdp));
          for (const c of cp.pendingIce || []) { try { await cp.voicePc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {} }
          cp.pendingIce = [];
        } catch (_) {}
        return;
      }
      if (payload.sdp.type === 'offer') {
        clearTimeout(cp._acceptRetryTimer); cp._acceptRetryTimer = null;
        clearTimeout(cp._acceptFallbackTimer); cp._acceptFallbackTimer = null;
        if (!cp.voicePc) {
          const pc = new RTCPeerConnection(this._getRtcConfig());
          cp.voicePc = pc;
          if (v.localStream) {
            for (const tr of v.localStream.getAudioTracks()) cp.audioSender = pc.addTrack(tr, v.localStream);
          }
          pc.addEventListener('signalingstatechange', () => {
            if (this.voiceSession === v && cp.voicePc === pc && pc.signalingState === 'stable' && cp._pendingRenegotiate) {
              this._renegotiateCallPeer(v, cp);
            }
          });
          pc.addEventListener('icecandidate', (ev) => {
            if (ev.candidate && this.voiceSession === v) {
              this._sendSignal(peer.id, 'ktp-voice-ice', { sessionId: v.sessionId, candidate: ev.candidate.toJSON() });
            }
          });
          pc.addEventListener('track', (ev) => {
            if (this.voiceSession !== v) return;
            const st = (ev.streams && ev.streams[0]) || new MediaStream([ev.track]);
            if (ev.track.kind === 'video') {
              cp.remoteVideoStream = st;
              if (!ev.track.muted) cp.remoteVideoEnabled = true;
              cp.route = 'webrtc';
              cp.status = 'live';
              this._syncVoicePrimary(v);
              if (cp.remoteVideoEnabled) {
                this._emit('voice-video-stream', { ...this._voiceSummary(), peerId: peer.id, peerName: peer.name, stream: st });
              }
              this._emit('voice-state', this._voiceSummary());
              ev.track.addEventListener('unmute', () => {
                if (this.voiceSession !== v || !v.participants.has(peer.id)) return;
                cp.remoteVideoStream = st;
                cp.remoteVideoEnabled = true;
                this._syncVoicePrimary(v);
                this._emit('voice-video-stream', { ...this._voiceSummary(), peerId: peer.id, peerName: peer.name, stream: st });
                this._emit('voice-state', this._voiceSummary());
              });
            } else {
              cp.remoteStream = st;
              cp.route = 'webrtc';
              cp.status = 'live';
              this._syncVoicePrimary(v);
              this._emit('voice-stream', { ...this._voiceSummary(), peerId: peer.id, peerName: peer.name, stream: st });
            }
          });
          const onInVoiceConn = () => {
            if (this.voiceSession !== v || cp.voicePc !== pc) return;
            const st = pc.iceConnectionState;
            const cs = pc.connectionState;
            if (st === 'connected' || st === 'completed' || cs === 'connected') {
              clearTimeout(cp.disconnectTimer); cp.disconnectTimer = null;
              cp.route = 'webrtc';
              cp.status = 'live';
              this._syncVoicePrimary(v);
              const anyRelay = Array.from(v.participants.values()).some((p) => p.route === 'relay');
              if (!anyRelay) {
                this._stopVoiceRelayPump(v);
                this._stopVoiceVideoRelayPump(v);
              }
              this._sendVoiceAvState(v, peer.id);
              this._emit('voice-state', this._voiceSummary());
            } else if (st === 'failed' || cs === 'failed') {
              cp.route = 'relay';
              cp.status = 'live';
              this._syncVoicePrimary(v);
              const activePeer = this.peers.get(peer.id) || peer;
              this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
              this._startVoiceRelayPump(activePeer, v);
              if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
              this._emit('voice-state', this._voiceSummary());
            } else if (st === 'disconnected' && !cp.disconnectTimer) {
              cp.disconnectTimer = setTimeout(() => {
                cp.disconnectTimer = null;
                if (this.voiceSession === v && pc.iceConnectionState === 'disconnected') {
                  cp.route = 'relay';
                  cp.status = 'live';
                  this._syncVoicePrimary(v);
                  const activePeer = this.peers.get(peer.id) || peer;
                  this._sendSignal(peer.id, 'ktp-voice-mode', { sessionId: v.sessionId, route: 'relay' });
                  this._startVoiceRelayPump(activePeer, v);
                  if (v.videoEnabled) this._startVoiceVideoRelayPump(activePeer, v);
                  this._emit('voice-state', this._voiceSummary());
                }
              }, ICE_DISCONNECT_GRACE_MS);
            }
          };
          pc.addEventListener('iceconnectionstatechange', onInVoiceConn);
          pc.addEventListener('connectionstatechange', onInVoiceConn);
        }
        try {
          const polite = !!(this.selfId && this.selfId > peer.id);
          const readyForOffer = !cp.makingOffer && (cp.voicePc.signalingState === 'stable');
          const collision = !readyForOffer;
          cp.ignoreOffer = !polite && collision;
          if (cp.ignoreOffer) return;
          if (collision) {
            try { await cp.voicePc.setLocalDescription({ type: 'rollback' }); } catch (_) {}
          }
          await cp.voicePc.setRemoteDescription(new RTCSessionDescription(payload.sdp));
          for (const c of cp.pendingIce || []) { try { await cp.voicePc.addIceCandidate(new RTCIceCandidate(c)); } catch (_) {} }
          cp.pendingIce = [];
          // Reuse negotiated video transceiver as sendrecv so both sides can toggle camera at 0ms
          if (typeof cp.voicePc.getTransceivers === 'function') {
            const vt = cp.voicePc.getTransceivers().find((tr) =>
              (tr.receiver && tr.receiver.track && tr.receiver.track.kind === 'video') ||
              (tr.sender && tr.sender.track && tr.sender.track.kind === 'video')
            );
            if (vt) {
              try { vt.direction = 'sendrecv'; } catch (_) {}
              cp.videoSender = vt.sender;
              if (v.videoEnabled && v.localVideoTrack) {
                try { await cp.videoSender.replaceTrack(v.localVideoTrack); } catch (_) {}
              }
              this._tuneVoiceVideoSender(cp.videoSender, v.participants.size + 1);
            } else if (v.videoEnabled && v.localVideoTrack) {
              cp.videoSender = cp.voicePc.addTrack(v.localVideoTrack, new MediaStream([v.localVideoTrack]));
              this._tuneVoiceVideoSender(cp.videoSender, v.participants.size + 1);
            }
          } else if (v.videoEnabled && v.localVideoTrack && !cp.videoSender) {
            cp.videoSender = cp.voicePc.addTrack(v.localVideoTrack, new MediaStream([v.localVideoTrack]));
            this._tuneVoiceVideoSender(cp.videoSender, v.participants.size + 1);
          }
          const ans = await cp.voicePc.createAnswer();
          await cp.voicePc.setLocalDescription(ans);
          this._sendSignal(peer.id, 'ktp-voice-sdp', { sessionId: v.sessionId, sdp: cp.voicePc.localDescription.toJSON() });
        } catch (_) {}
      }
    }

    async _handleVoiceIce(peer, payload) {
      const v = this.voiceSession;
      if (!v || v.sessionId !== payload?.sessionId || !payload.candidate) return;
      const cp = this._findCallParticipant(v, peer);
      if (!cp) return;
      if (cp.voicePc && cp.voicePc.remoteDescription) {
        try { await cp.voicePc.addIceCandidate(new RTCIceCandidate(payload.candidate)); } catch (_) {}
      } else {
        cp.pendingIce = cp.pendingIce || [];
        cp.pendingIce.push(payload.candidate);
      }
    }

    _stopVoiceRelayPump(v) {
      if (!v) return;
      if (v.relayProc) { try { v.relayProc.disconnect(); } catch (_) {} v.relayProc = null; }
      if (v.relaySource) { try { v.relaySource.disconnect(); } catch (_) {} v.relaySource = null; }
      if (v.relayGain) { try { v.relayGain.disconnect(); } catch (_) {} v.relayGain = null; }
      if (v.relayCtx) {
        if (v.relayCtx !== this._sharedAudioCtx) {
          try { v.relayCtx.close(); } catch (_) {}
        }
        v.relayCtx = null;
      }
    }

    _stopVoiceVideoRelayPump(v) {
      if (!v) return;
      if (v.videoRelayTimer) { clearBgInterval(v.videoRelayTimer); v.videoRelayTimer = null; }
      if (v.videoRelayVideo) {
        this._unmountHiddenRelayVideo(v.videoRelayVideo);
        v.videoRelayVideo = null;
      }
      v.videoRelayCanvas = null;
      v.videoRelayCtx = null;
      v.videoRelayBusy = false;
    }

    _startVoiceVideoRelayPump(peer, v) {
      if (this.voiceSession !== v || v.videoRelayTimer || !v.localVideoTrack || !v.videoEnabled) return;
      const video = this._mountHiddenRelayVideo(new MediaStream([v.localVideoTrack]));
      if (!video) return;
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
        const relayPeers = Array.from(v.participants.values())
          .filter((cp) => cp.route === 'relay')
          .map((cp) => this.peers.get(cp.peerId))
          .filter((p) => p && p.aesKey);
        if (!relayPeers.length || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
        const concurrent = !!(this.outgoingShare || this.incomingShare) || v.participants.size >= 2;
        if ((this.ws.bufferedAmount || 0) > (concurrent ? 96 * 1024 : 160 * 1024)) return;
        const vw = video.videoWidth;
        const vh = video.videoHeight;
        if (!vw || !vh) {
          if (video.paused) { try { video.play().catch(() => {}); } catch (_) {} }
          return;
        }
        v.videoRelayBusy = true;
        try {
          const maxW = v.participants.size >= 3 ? 360 : (concurrent ? 480 : 640);
          const scale = vw > maxW ? maxW / vw : 1;
          const tw = Math.max(2, Math.round(vw * scale));
          const th = Math.max(2, Math.round(vh * scale));
          if (canvas.width !== tw || canvas.height !== th) { canvas.width = tw; canvas.height = th; }
          ctx.drawImage(video, 0, 0, tw, th);
          let blob = await toBlob('image/webp', concurrent ? 0.54 : 0.65);
          let isWebp = !!(blob && blob.type === 'image/webp');
          if (!blob || !blob.size) {
            blob = await toBlob('image/jpeg', concurrent ? 0.58 : 0.68);
            isWebp = false;
          }
          if (!blob || !blob.size || this.voiceSession !== v) return;
          const bytes = new Uint8Array(await blob.arrayBuffer());
          const seq = v.videoSeq = (v.videoSeq || 0) + 1;
          for (const rp of relayPeers) {
            const frame = await encryptMediaFrame(rp.aesKey, v.sessionId, seq, isWebp ? 1 : 0, bytes);
            if (this.voiceSession === v) this._sendMediaBinary(rp, frame);
          }
        } catch (_) {}
        finally {
          v.videoRelayBusy = false;
        }
      }, this.outgoingShare || v.participants.size >= 2 ? 150 : 100);
    }

    _startVoiceRelayPump(peer, v) {
      if (this.voiceSession !== v || v.relayCtx) return;
      if (!v.localStream || !v.localStream.getAudioTracks().length) return;
      const ctx = this.unlockAudio();
      if (!ctx) return;
      try {
        if (ctx.state === 'suspended') ctx.resume().catch(() => {});
        const src = ctx.createMediaStreamSource(v.localStream);
        const proc = ctx.createScriptProcessor(2048, 1, 1);
        const gain = ctx.createGain();
        gain.gain.value = 0; // silent local sink so no mic loopback
        let carry = new Int16Array(0);
        proc.onaudioprocess = (ev) => {
          if (this.voiceSession !== v || v.muted) return;
          const relayPeers = Array.from(v.participants.values())
            .filter((cp) => cp.route === 'relay')
            .map((cp) => this.peers.get(cp.peerId))
            .filter((p) => p && p.aesKey);
          if (!relayPeers.length || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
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
            for (const rp of relayPeers) {
              encryptAudioFrame(rp.aesKey, v.sessionId, seq, 0x01, raw).then((frame) => {
                if (this.voiceSession === v) this._sendFastBinary(rp, frame);
              }).catch(() => {});
            }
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
        const chunkSize = tx.chunkSize || SAFE_CHUNK_SIZE;
        const startIdx = tx.resumedFrom || 0;
        let lastUiAt = 0;
        const readChunk = (i) => {
          if (i >= total) return null;
          const start = i * chunkSize;
          const end = Math.min(tx.size, start + chunkSize);
          return end > start
            ? readBlobAsArrayBuffer(tx.file.slice(start, end)).then((b) => new Uint8Array(b))
            : Promise.resolve(new Uint8Array(0));
        };
        // Pipelined parallel AES-GCM batch encryption (TX_BATCH=6) + sequential SHA-256 & ordered send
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

          while (idx - tx.acked >= (tx.cwnd || WINDOW_SIZE) && !tx.cancelled) {
            await new Promise((resolve) => {
              tx._ackWait = resolve;
              setTimeout(() => { if (tx._ackWait === resolve) { tx._ackWait = null; resolve(); } }, 240);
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
      // Tier 0/1 Independent lanes: audio, video, laser pointer, and RTT probes NEVER block behind file transfers
      if (fType === FRAME_AUDIO || fType === FRAME_VIDEO || fType === FRAME_POINTER || fType === FRAME_CTRL) {
        this._processBinaryFrameOrdered(peer, frameU8, route).catch(() => {});
        return;
      }
      // Tier 2: 6-way parallel AES-GCM RX decryption + reorder buffer inside _processBinaryFrameOrdered
      peer.rxInFlight = peer.rxInFlight || 0;
      peer.rxQueue = peer.rxQueue || [];
      const pumpRx = () => {
        while (peer.rxInFlight < RX_PARALLEL_MAX && peer.rxQueue.length > 0) {
          const item = peer.rxQueue.shift();
          peer.rxInFlight++;
          this._processBinaryFrameOrdered(peer, item.frameU8, item.route)
            .catch(() => {})
            .finally(() => {
              peer.rxInFlight--;
              pumpRx();
            });
        }
      };
      peer.rxQueue.push({ frameU8, route });
      pumpRx();
    }

    async _processBinaryFrameOrdered(peer, frameU8, route) {
      let decoded;
      try {
        decoded = await decryptChunkFrame(peer.aesKey, frameU8);
      } catch (e) {
        console.warn('[kwikr] chunk decrypt failed', e);
        return;
      }
      if (decoded.type === FRAME_CTRL) {
        const p = decoded.plain;
        if (p && p.byteLength >= 9) {
          const kind = p[0];
          const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
          const ts = dv.getFloat64(1, false);
          if (kind === 0x01) {
            const pong = new Uint8Array(9);
            pong[0] = 0x02;
            new DataView(pong.buffer).setFloat64(1, ts, false);
            encryptCtrlFrame(peer.aesKey, '0000000000000000', this._ctrlSeq = (this._ctrlSeq + 1) >>> 0, pong)
              .then((f) => this._sendFastBinary(peer, f))
              .catch(() => {});
          } else if (kind === 0x02) {
            peer.p2pRttMs = Math.max(1, Math.round(performance.now() - ts));
          }
        }
        return;
      }

      if (decoded.type === FRAME_POINTER) {
        const pts = decodePointerBatch(decoded.plain);
        if (!pts.length) return;
        const ts = Date.now();
        const mapped = pts.map((pt) => ({
          peerId: peer.id,
          peerName: peer.name,
          x: pt.x,
          y: pt.y,
          phase: pt.phase,
          ts
        }));
        this._emit('media-pointer-batch', { peerId: peer.id, peerName: peer.name, points: mapped });
        for (const item of mapped) this._emit('media-pointer', item);
        return;
      }

      if (decoded.type === FRAME_VIDEO) {
        const v = this.voiceSession;
        if (v && v.sessionId === decoded.txId && v.participants && v.participants.has(peer.id)) {
          const cp = v.participants.get(peer.id);
          if (cp.route !== 'webrtc') {
            if (!cp.remoteVideoEnabled) {
              cp.remoteVideoEnabled = true;
              this._syncVoicePrimary(v);
              this._emit('voice-state', this._voiceSummary());
            }
            const mime = decoded.flags === 1 ? 'image/webp' : 'image/jpeg';
            const blob = new Blob([decoded.plain], { type: mime });
            this._emit('voice-video-frame', { sessionId: v.sessionId, peerId: peer.id, peerName: peer.name, blob, seq: decoded.chunkIndex });
          }
          return;
        }
        const inc = this.incomingShare;
        if (!inc || inc.sessionId !== decoded.txId || inc.peerId !== peer.id) {
          this._sendThrottledNack(peer.id, 'ktp-media-stop', decoded.txId);
          return;
        }
        if (inc.route !== 'webrtc') {
          if (typeof inc.lastVideoSeq === 'number' && decoded.chunkIndex < inc.lastVideoSeq) return;
          clearTimeout(inc._acceptRetryTimer); inc._acceptRetryTimer = null;
          clearTimeout(inc._acceptFallbackTimer); inc._acceptFallbackTimer = null;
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
        } else if (v && v.sessionId === decoded.txId && v.participants && v.participants.has(peer.id)) {
          this._emit('voice-audio-chunk', { sessionId: v.sessionId, peerId: peer.id, peerName: peer.name, bytes: decoded.plain, seq: decoded.chunkIndex, sampleRate: AUDIO_SAMPLE_RATE });
        } else {
          this._sendThrottledNack(peer.id, isScreenAudio ? 'ktp-media-stop' : 'ktp-voice-stop', decoded.txId);
        }
        return;
      }

      if (decoded.type !== FRAME_CHUNK) return;
      const tx = this.incoming.get(decoded.txId);
      if (!tx || tx.cancelled) return;

      tx.route = route;
      if (decoded.chunkIndex < tx.expectedIdx) return;
      if (!tx.reorderBuf) tx.reorderBuf = new Map();
      tx.reorderBuf.set(decoded.chunkIndex, decoded.plain);

      let drainedAny = false;
      let sawLast = false;
      while (tx.reorderBuf.has(tx.expectedIdx)) {
        const part = tx.reorderBuf.get(tx.expectedIdx);
        tx.reorderBuf.delete(tx.expectedIdx);
        tx.parts.push(part);
        tx.hasher.update(part);
        tx.recvBytes += part.byteLength;
        tx.expectedIdx++;
        drainedAny = true;
        if (tx.expectedIdx >= tx.totalChunks) sawLast = true;
      }
      if (!drainedAny) return;

      if (sawLast || tx.expectedIdx % ACK_EVERY === 0 || (decoded.flags & FLAG_LAST)) {
        this._sendSignal(peer.id, 'ktp-ack', { txId: tx.txId, nextIdx: tx.expectedIdx });
      }
      if (sawLast || tx.expectedIdx === 1 || (tx.expectedIdx & 1) === 0) {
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
        tx.status = 'done';
        this._sendSignal(peer.id, 'ktp-verified', { txId: tx.txId, ok: true, sha256: localHash });
        if (tx.driveWrite) {
          tx.isDriveWrite = true;
          const dw = tx.driveWrite;
          (async () => {
            try {
              const dirHandle = await this._resolveLocalDirHandle(dw.dirPath, true);
              const safeName = this._sanitizeDriveSegment(dw.name || tx.name);
              if (!safeName) throw new Error('invalid-name');
              const fh = await dirHandle.getFileHandle(safeName, { create: true });
              const writable = await fh.createWritable();
              await writable.write(blob);
              await writable.close();
              const relPath = dw.dirPath ? `${dw.dirPath}/${safeName}` : safeName;
              this._registerLocalDriveEntry(relPath, {
                path: relPath,
                name: safeName,
                isDir: false,
                size: blob.size,
                type: tx.mime,
                mtime: Date.now()
              }, fh);
              if (peer.aesKey) {
                const cipher = await encryptJson(peer.aesKey, { token: dw.token, ok: true, path: relPath });
                this._sendSignal(peer.id, 'ktp-drive-write-done', { cipher });
              }
              this._emit('drive-file-written', { peerName: peer.name, path: relPath, name: safeName, size: blob.size });
            } catch (err) {
              if (peer.aesKey) {
                const cipher = await encryptJson(peer.aesKey, { token: dw.token, ok: false, reason: err?.message || 'write-error' });
                this._sendSignal(peer.id, 'ktp-drive-write-done', { cipher });
              }
            }
          })();
          this._emit('tx-complete', this._txSummary(tx));
        } else {
          tx.blobUrl = URL.createObjectURL(blob);
          this._emit('tx-complete', this._txSummary(tx));
        }
      } else {
        tx.status = 'error';
        this._sendSignal(peer.id, 'ktp-verified', { txId: tx.txId, ok: false, sha256: localHash });
      }
      tx.parts = [];
      this._emit('tx-update', this._txSummary(tx));
      this._scheduleIdleP2PClose(peer);
    }
  }

  const api = {
    KwikrClient,
    Sha256,
    CHUNK_SIZE,
    SAFE_CHUNK_SIZE,
    FAST_CHUNK_SIZE,
    WINDOW_SIZE,
    FRAME_CHUNK,
    FRAME_VIDEO,
    FRAME_AUDIO,
    FRAME_POINTER,
    FRAME_CTRL,
    SHARE_PRESETS,
    encodePointerBatch,
    decodePointerBatch,
    encryptKtpFrame,
    decryptChunkFrame
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrProtocol = api;
})(typeof window !== 'undefined' ? window : globalThis);
