/**
 * Kwikr — Pure WebCrypto SSH2 (RFC 4251-4254, RFC 5656) + SFTP v3 Client
 * Runs 100% client-side in the browser over binary WebSocket (`/tcp`).
 * Supported algorithms:
 *  - KEX: `ecdh-sha2-nistp256` (native WebCrypto ECDH P-256 + SHA-256)
 *  - Cipher: `aes256-gcm@openssh.com` (preferred AEAD), `aes128-ctr`, `aes256-ctr`
 *  - MAC (for CTR): `hmac-sha2-256`
 *  - Auth: `password`, `keyboard-interactive`, `publickey` (ECDSA P-256 / RSA / Ed25519 PKCS#8 PEM)
 *  - Channels: Interactive PTY shell (`xterm-256color`) + concurrent SFTP v3 file manager
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  /* SSH Message Numbers */
  const MSG_DISCONNECT = 1;
  const MSG_IGNORE = 2;
  const MSG_SERVICE_REQUEST = 5;
  const MSG_SERVICE_ACCEPT = 6;
  const MSG_KEXINIT = 20;
  const MSG_NEWKEYS = 21;
  const MSG_KEX_ECDH_INIT = 30;
  const MSG_KEX_ECDH_REPLY = 31;
  const MSG_USERAUTH_REQUEST = 50;
  const MSG_USERAUTH_FAILURE = 51;
  const MSG_USERAUTH_SUCCESS = 52;
  const MSG_USERAUTH_BANNER = 53;
  const MSG_USERAUTH_INFO_REQUEST = 60;
  const MSG_USERAUTH_INFO_RESPONSE = 61;
  const MSG_GLOBAL_REQUEST = 80;
  const MSG_REQUEST_FAILURE = 82;
  const MSG_CHANNEL_OPEN = 90;
  const MSG_CHANNEL_OPEN_CONFIRMATION = 91;
  const MSG_CHANNEL_OPEN_FAILURE = 92;
  const MSG_CHANNEL_WINDOW_ADJUST = 93;
  const MSG_CHANNEL_DATA = 94;
  const MSG_CHANNEL_EXTENDED_DATA = 95;
  const MSG_CHANNEL_EOF = 96;
  const MSG_CHANNEL_CLOSE = 97;
  const MSG_CHANNEL_REQUEST = 98;
  const MSG_CHANNEL_SUCCESS = 99;
  const MSG_CHANNEL_FAILURE = 100;

  /* SFTP v3 Message Numbers */
  const SSH_FXP_INIT = 1;
  const SSH_FXP_VERSION = 2;
  const SSH_FXP_OPEN = 3;
  const SSH_FXP_CLOSE = 4;
  const SSH_FXP_READ = 5;
  const SSH_FXP_WRITE = 6;
  const SSH_FXP_OPENDIR = 11;
  const SSH_FXP_READDIR = 12;
  const SSH_FXP_REMOVE = 13;
  const SSH_FXP_MKDIR = 14;
  const SSH_FXP_RMDIR = 15;
  const SSH_FXP_REALPATH = 16;
  const SSH_FXP_STATUS = 101;
  const SSH_FXP_HANDLE = 102;
  const SSH_FXP_DATA = 103;
  const SSH_FXP_NAME = 104;
  const SSH_FX_OK = 0;
  const SSH_FX_EOF = 1;

  function concat(...arrs) {
    let total = 0;
    for (const a of arrs) total += a.byteLength;
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrs) { out.set(a, off); off += a.byteLength; }
    return out;
  }
  function u32be(n) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n >>> 0, false);
    return b;
  }
  function u64be(big) {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt(big), false);
    return b;
  }
  function sshString(data) {
    const b = typeof data === 'string' ? enc.encode(data) : data;
    return concat(u32be(b.byteLength), b);
  }
  function sshMpint(raw) {
    let start = 0;
    while (start < raw.byteLength && raw[start] === 0) start++;
    if (start === raw.byteLength) return u32be(0);
    const trimmed = raw.subarray(start);
    if (trimmed[0] & 0x80) return concat(u32be(trimmed.byteLength + 1), new Uint8Array([0]), trimmed);
    return concat(u32be(trimmed.byteLength), trimmed);
  }
  function randBytes(n) {
    const u = new Uint8Array(n);
    crypto.getRandomValues(u);
    return u;
  }
  function b64FromBytes(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return btoa(s).replace(/=+$/, '');
  }
  function bytesFromB64(b64) {
    const clean = String(b64 || '').replace(/\s+/g, '');
    const s = atob(clean);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }
  function b64UrlToBytes(b64u) {
    let s = String(b64u || '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return bytesFromB64(s);
  }

  /* Import PKCS#8 PEM or unencrypted OpenSSH private key (Ed25519 / ECDSA P-256 / RSA-SHA-256) */
  function buildEd25519Pkcs8FromSeed(seed32) {
    // Minimal RFC 8410 Ed25519 PrivateKeyInfo DER prefix (16 bytes) + 32-byte seed
    const prefix = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
    return concat(prefix, seed32.subarray(0, 32));
  }

  async function importPrivateKey(pemText) {
    const txt = String(pemText || '').trim();
    if (!txt) throw new Error('Empty private key');

    if (txt.includes('BEGIN OPENSSH PRIVATE KEY')) {
      const b64 = txt.replace(/-----BEGIN OPENSSH PRIVATE KEY-----|-----END OPENSSH PRIVATE KEY-----/g, '');
      const raw = bytesFromB64(b64);
      const magic = dec.decode(raw.subarray(0, 15));
      if (magic !== 'openssh-key-v1\0') throw new Error('Unsupported OpenSSH key format');
      const r = new Reader(raw.subarray(15));
      const cipher = r.str();
      r.str(); r.str();
      if (cipher !== 'none') throw new Error('Encrypted OpenSSH keys not supported; export PKCS#8 or unencrypted key');
      const nKeys = r.u32();
      if (nKeys < 1) throw new Error('No key found in OpenSSH file');
      const pubBlob = r.strBytes();
      const privAll = r.strBytes();
      const pr = new Reader(privAll);
      pr.u32(); pr.u32(); // checkint1, checkint2
      const keyType = pr.str();
      if (keyType === 'ssh-ed25519') {
        pr.strBytes(); // pub32
        const priv64 = pr.strBytes();
        const der = buildEd25519Pkcs8FromSeed(priv64.subarray(0, 32));
        const key = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
        return { algo: 'ssh-ed25519', key, pubBlob, kind: 'ed25519' };
      }
      throw new Error('OpenSSH key type not yet supported: ' + keyType + ' (use PKCS#8 PEM)');
    }

    const m = txt.match(/-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----/);
    if (!m) throw new Error('Unsupported key format (expected PKCS#8 or OpenSSH PEM)');
    const der = bytesFromB64(m[1]);

    // Try Ed25519 first, then ECDSA P-256, then RSA-SHA2-256
    try {
      const key = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
      const jwk = await crypto.subtle.exportKey('jwk', key);
      const pub32 = b64UrlToBytes(jwk.x);
      const pubBlob = concat(sshString('ssh-ed25519'), sshString(pub32));
      return { algo: 'ssh-ed25519', key, pubBlob, kind: 'ed25519' };
    } catch (_) {}

    try {
      const key = await crypto.subtle.importKey('pkcs8', der, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
      const jwk = await crypto.subtle.exportKey('jwk', key);
      const q = concat(new Uint8Array([0x04]), b64UrlToBytes(jwk.x), b64UrlToBytes(jwk.y));
      const pubBlob = concat(sshString('ecdsa-sha2-nistp256'), sshString('nistp256'), sshString(q));
      return { algo: 'ecdsa-sha2-nistp256', key, pubBlob, kind: 'ecdsa' };
    } catch (_) {}

    try {
      const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['sign']);
      const jwk = await crypto.subtle.exportKey('jwk', key);
      const pubBlob = concat(sshString('ssh-rsa'), sshMpint(b64UrlToBytes(jwk.e)), sshMpint(b64UrlToBytes(jwk.n)));
      return { algo: 'rsa-sha2-256', key, pubBlob, kind: 'rsa' };
    } catch (_) {}

    throw new Error('Could not import PKCS#8 private key in this browser');
  }

  async function signSshPublicKey(imported, dataToSign) {
    if (imported.kind === 'ed25519') {
      const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, imported.key, dataToSign));
      return concat(sshString('ssh-ed25519'), sshString(sig));
    }
    if (imported.kind === 'ecdsa') {
      const sig64 = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, imported.key, dataToSign));
      const inner = concat(sshMpint(sig64.subarray(0, 32)), sshMpint(sig64.subarray(32, 64)));
      return concat(sshString('ecdsa-sha2-nistp256'), sshString(inner));
    }
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, imported.key, dataToSign));
    return concat(sshString('rsa-sha2-256'), sshString(sig));
  }
  function equalBytes(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }
  function incCounterBE(iv, startIdx = 0) {
    for (let i = iv.length - 1; i >= startIdx; i--) {
      iv[i] = (iv[i] + 1) & 0xff;
      if (iv[i] !== 0) break;
    }
  }

  class Reader {
    constructor(u8) { this.u8 = u8; this.dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength); this.off = 0; }
    u8val() { return this.u8[this.off++]; }
    bool() { return this.u8val() !== 0; }
    u32() { const v = this.dv.getUint32(this.off, false); this.off += 4; return v; }
    u64() { const v = this.dv.getBigUint64(this.off, false); this.off += 8; return v; }
    bytes(len) { const s = this.u8.subarray(this.off, this.off + len); this.off += len; return s; }
    strBytes() { return this.bytes(this.u32()); }
    str() { return dec.decode(this.strBytes()); }
  }

  async function sha256(data) {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', data));
  }
  async function deriveKeyBytes(K_mpint, H, letter, sessionId, needed) {
    const code = letter.charCodeAt(0);
    let out = await sha256(concat(K_mpint, H, new Uint8Array([code]), sessionId));
    while (out.byteLength < needed) {
      out = concat(out, await sha256(concat(K_mpint, H, out)));
    }
    return out.subarray(0, needed);
  }

  function pickAlgo(clientList, serverList) {
    const srv = new Set(serverList.split(',').filter(Boolean));
    for (const c of clientList.split(',')) {
      if (srv.has(c)) return c;
    }
    return '';
  }

  const CLIENT_VERSION = 'SSH-2.0-Kwikr_2.0';
  const KEX_ALGOS = 'ecdh-sha2-nistp256';
  const HOST_KEY_ALGOS = 'ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-rsa';
  const CIPHER_ALGOS = 'aes256-gcm@openssh.com,aes256-ctr,aes128-ctr';
  const MAC_ALGOS = 'hmac-sha2-256';

  /* ---------------- SFTP v3 Sub-Client ---------------- */
  class KwikrSftp {
    constructor(ssh, chId) {
      this.ssh = ssh;
      this.chId = chId;
      this.buf = new Uint8Array(0);
      this.nextId = 1;
      this.waiters = new Map();
    }

    onData(chunk) {
      this.buf = this.buf.byteLength ? concat(this.buf, chunk) : chunk;
      while (this.buf.byteLength >= 5) {
        const len = new DataView(this.buf.buffer, this.buf.byteOffset, 4).getUint32(0, false);
        if (this.buf.byteLength < 4 + len) return;
        const body = this.buf.subarray(4, 4 + len);
        this.buf = this.buf.subarray(4 + len);
        const type = body[0];
        if (type === SSH_FXP_VERSION) {
          const w = this.waiters.get('init');
          if (w) { this.waiters.delete('init'); w.res(body); }
        } else {
          const id = new DataView(body.buffer, body.byteOffset + 1, 4).getUint32(0, false);
          const w = this.waiters.get(id);
          if (w) { this.waiters.delete(id); w.res(body); }
        }
      }
    }

    _sendPacket(payload) {
      return this.ssh._sendChannelData(this.chId, concat(u32be(payload.byteLength), payload));
    }

    async init() {
      const p = new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error('SFTP init timeout')), 8000);
        this.waiters.set('init', { res: (v) => { clearTimeout(t); res(v); }, rej });
      });
      await this._sendPacket(concat(new Uint8Array([SSH_FXP_INIT]), u32be(3)));
      return p;
    }

    async _req(type, body) {
      const id = this.nextId++;
      const p = new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error('SFTP timeout')), 15000);
        this.waiters.set(id, { res: (v) => { clearTimeout(t); res(v); }, rej });
      });
      await this._sendPacket(concat(new Uint8Array([type]), u32be(id), body));
      return p;
    }

    async realpath(p = '.') {
      const res = await this._req(SSH_FXP_REALPATH, sshString(p));
      const r = new Reader(res);
      const t = r.u8val(); r.u32();
      if (t !== SSH_FXP_NAME) throw new Error('SFTP realpath failed');
      r.u32();
      return r.str();
    }

    async listDir(dirPath) {
      const openRes = await this._req(SSH_FXP_OPENDIR, sshString(dirPath));
      const or = new Reader(openRes);
      const ot = or.u8val(); or.u32();
      if (ot !== SSH_FXP_HANDLE) throw new Error('SFTP opendir failed: ' + dirPath);
      const handle = or.strBytes();
      const entries = [];
      try {
        while (true) {
          const rdRes = await this._req(SSH_FXP_READDIR, sshString(handle));
          const rr = new Reader(rdRes);
          const rt = rr.u8val(); rr.u32();
          if (rt === SSH_FXP_STATUS) {
            const code = rr.u32();
            if (code === SSH_FX_EOF) break;
            throw new Error('SFTP readdir error ' + code);
          }
          if (rt !== SSH_FXP_NAME) break;
          const count = rr.u32();
          for (let i = 0; i < count; i++) {
            const name = rr.str();
            const longname = rr.str();
            const flags = rr.u32();
            let size = 0, perms = 0, mtime = 0;
            if (flags & 0x01) size = Number(rr.u64());
            if (flags & 0x02) { rr.u32(); rr.u32(); }
            if (flags & 0x04) perms = rr.u32();
            if (flags & 0x08) { rr.u32(); mtime = rr.u32() * 1000; }
            if (flags & 0x80000000) {
              const ec = rr.u32();
              for (let e = 0; e < ec; e++) { rr.strBytes(); rr.strBytes(); }
            }
            if (name === '.' || name === '..') continue;
            const isDir = longname.startsWith('d') || ((perms & 0xf000) === 0x4000);
            entries.push({
              name,
              path: (dirPath === '/' ? '' : dirPath.replace(/\/+$/, '')) + '/' + name,
              isDir,
              size,
              mtime
            });
          }
        }
      } finally {
        await this._req(SSH_FXP_CLOSE, sshString(handle)).catch(() => {});
      }
      entries.sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : (a.isDir ? -1 : 1)));
      return entries;
    }

    async readFile(filePath) {
      const openRes = await this._req(SSH_FXP_OPEN, concat(sshString(filePath), u32be(0x01), u32be(0)));
      const or = new Reader(openRes);
      const ot = or.u8val(); or.u32();
      if (ot !== SSH_FXP_HANDLE) throw new Error('SFTP open read failed');
      const handle = or.strBytes();
      const parts = [];
      let offset = 0n;
      try {
        while (true) {
          const rd = await this._req(SSH_FXP_READ, concat(sshString(handle), u64be(offset), u32be(32768)));
          const rr = new Reader(rd);
          const rt = rr.u8val(); rr.u32();
          if (rt === SSH_FXP_STATUS) break;
          if (rt !== SSH_FXP_DATA) break;
          const data = rr.strBytes();
          if (!data.byteLength) break;
          parts.push(data);
          offset += BigInt(data.byteLength);
        }
      } finally {
        await this._req(SSH_FXP_CLOSE, sshString(handle)).catch(() => {});
      }
      return new Blob(parts, { type: 'application/octet-stream' });
    }

    async writeFile(filePath, fileOrBlob) {
      const data = new Uint8Array(await fileOrBlob.arrayBuffer());
      const openRes = await this._req(SSH_FXP_OPEN, concat(sshString(filePath), u32be(0x02 | 0x08 | 0x10), u32be(0)));
      const or = new Reader(openRes);
      const ot = or.u8val(); or.u32();
      if (ot !== SSH_FXP_HANDLE) throw new Error('SFTP open write failed');
      const handle = or.strBytes();
      try {
        for (let off = 0; off < data.byteLength; off += 32768) {
          const slice = data.subarray(off, Math.min(data.byteLength, off + 32768));
          const wr = await this._req(SSH_FXP_WRITE, concat(sshString(handle), u64be(BigInt(off)), sshString(slice)));
          const r = new Reader(wr); r.u8val(); r.u32();
          const code = r.u32();
          if (code !== SSH_FX_OK) throw new Error('SFTP write failed: ' + code);
        }
      } finally {
        await this._req(SSH_FXP_CLOSE, sshString(handle)).catch(() => {});
      }
    }

    async mkdir(dirPath) {
      const res = await this._req(SSH_FXP_MKDIR, concat(sshString(dirPath), u32be(0)));
      const r = new Reader(res); r.u8val(); r.u32();
      const code = r.u32();
      if (code !== SSH_FX_OK) throw new Error('SFTP mkdir failed: ' + code);
    }

    async remove(filePath, isDir) {
      const res = await this._req(isDir ? SSH_FXP_RMDIR : SSH_FXP_REMOVE, sshString(filePath));
      const r = new Reader(res); r.u8val(); r.u32();
      const code = r.u32();
      if (code !== SSH_FX_OK) throw new Error('SFTP remove failed: ' + code);
    }
  }

  /* ---------------- Main SSH2 Client ---------------- */
  class KwikrSshClient {
    constructor(opts = {}) {
      this.onData = opts.onData || (() => {});
      this.onState = opts.onState || (() => {});
      this.onFingerprint = opts.onFingerprint || (() => {});
      this.ws = null;
      this.rawBuf = new Uint8Array(0);
      this.serverVersion = '';
      this.gotVersion = false;
      this.inSeq = 0;
      this.outSeq = 0;
      this.encMode = null; // null | 'gcm' | 'ctr'
      this.decMode = null;
      this.sessionId = null;
      this.ecdhKeys = null;
      this.clientKexInit = null;
      this.channels = new Map();
      this.nextLocalCh = 0;
      this.shellCh = null;
      this.sftp = null;
      this.chain = Promise.resolve();
      this.authState = 'idle';
      this.closed = false;
    }

    async connect({ wsUrl, host, port = 22, username = 'root', password = '', privateKey = '', authType = 'password', cols = 80, rows = 24 }) {
      this.disconnect();
      this.closed = false;
      this.gotVersion = false;
      this.rawBuf = new Uint8Array(0);
      this.inSeq = 0; this.outSeq = 0;
      this.encMode = null; this.decMode = null;
      this.sessionId = null; this.shellCh = null; this.sftp = null;
      this.authState = 'idle';
      this.channels.clear();
      this.creds = { username, password, privateKey, authType, cols, rows };

      let target = (wsUrl || '').trim();
      const usingDefaultGateway = !target;
      const isLocalOrigin = typeof location !== 'undefined' && /^(localhost|127\.0\.0\.1|\[::1\])$/i.test(location.hostname || '');
      if (!target) {
        if (!isLocalOrigin && isPrivateLanHost(host)) {
          const msg = `LAN host (${host}:${port}) cannot be reached through the public edge gateway. Run kwikr-companion.py locally and use ws://127.0.0.1:5908/tcp?host=${host}&port=${port}`;
          this.onState({ status: 'error', code: 'LAN_BLOCKED', host, port, msg });
          return;
        }
        const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
        target = `${proto}//${location.host}/tcp?host=${encodeURIComponent(host)}&port=${encodeURIComponent(port)}`;
      }
      this.onState({ status: 'connecting', msg: `Connecting ${username}@${host}:${port}…` });
      let gotError = false;
      const ws = new WebSocket(target);
      ws.binaryType = 'arraybuffer';
      this.ws = ws;

      ws.addEventListener('open', () => {
        ws.send(enc.encode(CLIENT_VERSION + '\r\n'));
      });
      ws.addEventListener('message', (ev) => {
        if (!(ev.data instanceof ArrayBuffer)) return;
        const chunk = new Uint8Array(ev.data);
        this.rawBuf = this.rawBuf.byteLength ? concat(this.rawBuf, chunk) : chunk;
        this.chain = this.chain.then(() => this._pump()).catch((err) => {
          if (!this.closed) this.onState({ status: 'error', msg: String(err?.message || err) });
        });
      });
      ws.addEventListener('close', (ev) => {
        if (!this.closed && !gotError) {
          this.onState({ status: 'disconnected', msg: ev && ev.reason ? `Closed: ${ev.reason}` : 'Connection closed' });
        }
      });
      ws.addEventListener('error', async () => {
        gotError = true;
        let detail = 'WebSocket gateway error';
        if (usingDefaultGateway && typeof fetch === 'function') {
          try {
            const httpUrl = target.replace(/^wss:/i, 'https:').replace(/^ws:/i, 'http:');
            const res = await fetch(httpUrl, { cache: 'no-store' });
            const txt = await res.text();
            if (res.status === 403) {
              try { detail = JSON.parse(txt).error || detail; } catch (_) { detail = txt || detail; }
              this.onState({ status: 'error', code: 'LAN_BLOCKED', host, port, msg: detail });
              return;
            }
            if (!res.ok && txt) {
              try { detail = JSON.parse(txt).error || `Gateway HTTP ${res.status}`; } catch (_) { detail = `Gateway HTTP ${res.status}`; }
            }
          } catch (_) {}
        }
        if (!this.closed) this.onState({ status: 'error', msg: detail });
      });
    }

    disconnect() {
      this.closed = true;
      if (this.ws) { try { this.ws.close(); } catch (_) {} this.ws = null; }
      this.shellCh = null;
      this.sftp = null;
    }

    async _pump() {
      if (!this.gotVersion) {
        // Parse lines until SSH-2.0-...
        while (true) {
          const idx = this.rawBuf.indexOf(10); // \n
          if (idx < 0) return;
          const line = dec.decode(this.rawBuf.subarray(0, idx)).replace(/\r$/, '');
          this.rawBuf = this.rawBuf.subarray(idx + 1);
          if (line.startsWith('SSH-')) {
            this.serverVersion = line;
            this.gotVersion = true;
            await this._sendKexInit();
            break;
          }
        }
      }

      while (!this.closed) {
        if (!this.decMode) {
          if (this.rawBuf.byteLength < 5) return;
          const pktLen = new DataView(this.rawBuf.buffer, this.rawBuf.byteOffset, 4).getUint32(0, false);
          if (pktLen > 256 * 1024) throw new Error('SSH packet too large');
          if (this.rawBuf.byteLength < 4 + pktLen) return;
          const padLen = this.rawBuf[4];
          const payload = this.rawBuf.slice(5, 4 + pktLen - padLen);
          this.rawBuf = this.rawBuf.subarray(4 + pktLen);
          this.inSeq++;
          await this._handlePacket(payload);
        } else if (this.decMode === 'gcm') {
          if (this.rawBuf.byteLength < 4) return;
          const aad = this.rawBuf.slice(0, 4);
          const pktLen = new DataView(aad.buffer, 0, 4).getUint32(0, false);
          if (pktLen > 512 * 1024) throw new Error('SSH GCM packet too large');
          if (this.rawBuf.byteLength < 4 + pktLen + 16) return;
          const ctWithTag = this.rawBuf.slice(4, 4 + pktLen + 16);
          this.rawBuf = this.rawBuf.subarray(4 + pktLen + 16);
          const plain = new Uint8Array(await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: this.decIv.slice(), additionalData: aad, tagLength: 128 },
            this.decKey,
            ctWithTag
          ));
          incCounterBE(this.decIv, 4);
          this.inSeq++;
          const padLen = plain[0];
          const payload = plain.subarray(1, plain.byteLength - padLen);
          await this._handlePacket(payload);
        } else if (this.decMode === 'ctr') {
          const macLen = 32;
          if (this.rawBuf.byteLength < 16) return;
          // Peek first 16-byte block without advancing counter
          const firstBlk = new Uint8Array(await crypto.subtle.encrypt(
            { name: 'AES-CTR', counter: this.decIv.slice(), length: 128 },
            this.decKey,
            this.rawBuf.subarray(0, 16)
          ));
          const pktLen = new DataView(firstBlk.buffer, 0, 4).getUint32(0, false);
          const totalEnc = 4 + pktLen;
          if (pktLen > 512 * 1024) throw new Error('SSH CTR packet too large');
          if (this.rawBuf.byteLength < totalEnc + macLen) return;
          const encBytes = this.rawBuf.slice(0, totalEnc);
          const rxMac = this.rawBuf.slice(totalEnc, totalEnc + macLen);
          this.rawBuf = this.rawBuf.subarray(totalEnc + macLen);
          const plain = new Uint8Array(await crypto.subtle.decrypt(
            { name: 'AES-CTR', counter: this.decIv.slice(), length: 128 },
            this.decKey,
            encBytes
          ));
          const blocks = Math.ceil(totalEnc / 16);
          for (let i = 0; i < blocks; i++) incCounterBE(this.decIv, 0);
          const macInput = concat(u32be(this.inSeq), plain);
          const expMac = new Uint8Array(await crypto.subtle.sign('HMAC', this.decMacKey, macInput));
          if (!equalBytes(rxMac, expMac)) throw new Error('SSH HMAC verification failed');
          this.inSeq++;
          const padLen = plain[4];
          const payload = plain.subarray(5, 4 + pktLen - padLen);
          await this._handlePacket(payload);
        }
      }
    }

    async _sendPacket(payload) {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      if (!this.encMode) {
        const blockSize = 8;
        let padLen = blockSize - ((payload.byteLength + 5) % blockSize);
        if (padLen < 4) padLen += blockSize;
        const pktLen = payload.byteLength + padLen + 1;
        const pkt = concat(u32be(pktLen), new Uint8Array([padLen]), payload, randBytes(padLen));
        this.outSeq++;
        this.ws.send(pkt);
      } else if (this.encMode === 'gcm') {
        const blockSize = 16;
        let padLen = blockSize - ((payload.byteLength + 1) % blockSize);
        if (padLen < 4) padLen += blockSize;
        const pktLen = payload.byteLength + padLen + 1;
        const aad = u32be(pktLen);
        const plain = concat(new Uint8Array([padLen]), payload, randBytes(padLen));
        const ctWithTag = new Uint8Array(await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: this.encIv.slice(), additionalData: aad, tagLength: 128 },
          this.encKey,
          plain
        ));
        incCounterBE(this.encIv, 4);
        this.outSeq++;
        this.ws.send(concat(aad, ctWithTag));
      } else if (this.encMode === 'ctr') {
        const blockSize = 16;
        let padLen = blockSize - ((payload.byteLength + 5) % blockSize);
        if (padLen < 4) padLen += blockSize;
        const pktLen = payload.byteLength + padLen + 1;
        const plain = concat(u32be(pktLen), new Uint8Array([padLen]), payload, randBytes(padLen));
        const mac = new Uint8Array(await crypto.subtle.sign('HMAC', this.encMacKey, concat(u32be(this.outSeq), plain)));
        const encBytes = new Uint8Array(await crypto.subtle.encrypt(
          { name: 'AES-CTR', counter: this.encIv.slice(), length: 128 },
          this.encKey,
          plain
        ));
        const blocks = Math.ceil(plain.byteLength / 16);
        for (let i = 0; i < blocks; i++) incCounterBE(this.encIv, 0);
        this.outSeq++;
        this.ws.send(concat(encBytes, mac));
      }
    }

    async _sendKexInit() {
      const payload = concat(
        new Uint8Array([MSG_KEXINIT]),
        randBytes(16),
        sshString(KEX_ALGOS),
        sshString(HOST_KEY_ALGOS),
        sshString(CIPHER_ALGOS),
        sshString(CIPHER_ALGOS),
        sshString(MAC_ALGOS),
        sshString(MAC_ALGOS),
        sshString('none'),
        sshString('none'),
        sshString(''),
        sshString(''),
        new Uint8Array([0]),
        u32be(0)
      );
      this.clientKexInit = payload;
      await this._sendPacket(payload);
    }

    async _handlePacket(payload) {
      if (!payload.byteLength) return;
      const type = payload[0];
      const r = new Reader(payload.subarray(1));

      if (type === MSG_IGNORE) return;
      if (type === MSG_DISCONNECT) {
        r.u32();
        throw new Error('Server disconnected: ' + r.str());
      }
      if (type === MSG_KEXINIT) {
        this.serverKexInit = payload;
        r.bytes(16);
        const kex = pickAlgo(KEX_ALGOS, r.str());
        this.negHostKey = pickAlgo(HOST_KEY_ALGOS, r.str());
        this.negCipherC2S = pickAlgo(CIPHER_ALGOS, r.str());
        this.negCipherS2C = pickAlgo(CIPHER_ALGOS, r.str());
        this.negMacC2S = pickAlgo(MAC_ALGOS, r.str());
        this.negMacS2C = pickAlgo(MAC_ALGOS, r.str());
        if (!kex || !this.negCipherC2S || !this.negCipherS2C) {
          throw new Error(`No common SSH algorithm (cipher=${this.negCipherC2S}/${this.negCipherS2C})`);
        }
        this.ecdhKeys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
        this.clientQ = new Uint8Array(await crypto.subtle.exportKey('raw', this.ecdhKeys.publicKey));
        await this._sendPacket(concat(new Uint8Array([MSG_KEX_ECDH_INIT]), sshString(this.clientQ)));
        return;
      }

      if (type === MSG_KEX_ECDH_REPLY) {
        const hostKeyBlob = r.strBytes();
        const serverQ = r.strBytes();
        const _sigBlob = r.strBytes();
        const fp = 'SHA256:' + b64FromBytes(await sha256(hostKeyBlob));
        this.onFingerprint(fp);

        const srvPub = await crypto.subtle.importKey('raw', serverQ, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
        const sharedRaw = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: srvPub }, this.ecdhKeys.privateKey, 256));
        const K_mpint = sshMpint(sharedRaw);
        const H = await sha256(concat(
          sshString(CLIENT_VERSION),
          sshString(this.serverVersion),
          sshString(this.clientKexInit),
          sshString(this.serverKexInit),
          sshString(hostKeyBlob),
          sshString(this.clientQ),
          sshString(serverQ),
          K_mpint
        ));
        if (!this.sessionId) this.sessionId = H;
        this.pendingKeys = { K_mpint, H };
        await this._sendPacket(new Uint8Array([MSG_NEWKEYS]));
        return;
      }

      if (type === MSG_NEWKEYS) {
        const { K_mpint, H } = this.pendingKeys;
        const sid = this.sessionId;
        const isGcm = (c) => c === 'aes256-gcm@openssh.com';
        const keyLen = (c) => (c === 'aes128-ctr' ? 16 : 32);

        const c2sIvLen = isGcm(this.negCipherC2S) ? 12 : 16;
        const s2cIvLen = isGcm(this.negCipherS2C) ? 12 : 16;
        const c2sIv = await deriveKeyBytes(K_mpint, H, 'A', sid, c2sIvLen);
        const s2cIv = await deriveKeyBytes(K_mpint, H, 'B', sid, s2cIvLen);
        const c2sKeyRaw = await deriveKeyBytes(K_mpint, H, 'C', sid, keyLen(this.negCipherC2S));
        const s2cKeyRaw = await deriveKeyBytes(K_mpint, H, 'D', sid, keyLen(this.negCipherS2C));

        if (isGcm(this.negCipherC2S)) {
          this.encIv = c2sIv.slice();
          this.encKey = await crypto.subtle.importKey('raw', c2sKeyRaw, { name: 'AES-GCM' }, false, ['encrypt']);
          this.encMode = 'gcm';
        } else {
          this.encIv = c2sIv.slice();
          this.encKey = await crypto.subtle.importKey('raw', c2sKeyRaw, { name: 'AES-CTR' }, false, ['encrypt']);
          const macRaw = await deriveKeyBytes(K_mpint, H, 'E', sid, 32);
          this.encMacKey = await crypto.subtle.importKey('raw', macRaw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
          this.encMode = 'ctr';
        }

        if (isGcm(this.negCipherS2C)) {
          this.decIv = s2cIv.slice();
          this.decKey = await crypto.subtle.importKey('raw', s2cKeyRaw, { name: 'AES-GCM' }, false, ['decrypt']);
          this.decMode = 'gcm';
        } else {
          this.decIv = s2cIv.slice();
          this.decKey = await crypto.subtle.importKey('raw', s2cKeyRaw, { name: 'AES-CTR' }, false, ['decrypt']);
          const macRaw = await deriveKeyBytes(K_mpint, H, 'F', sid, 32);
          this.decMacKey = await crypto.subtle.importKey('raw', macRaw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
          this.decMode = 'ctr';
        }

        await this._sendPacket(concat(new Uint8Array([MSG_SERVICE_REQUEST]), sshString('ssh-userauth')));
        return;
      }

      if (type === MSG_SERVICE_ACCEPT) {
        if (this.creds.privateKey && this.creds.privateKey.trim()) {
          try {
            const imported = await importPrivateKey(this.creds.privateKey);
            this.authState = 'pubkey';
            const signPayload = concat(
              sshString(this.sessionId),
              new Uint8Array([MSG_USERAUTH_REQUEST]),
              sshString(this.creds.username),
              sshString('ssh-connection'),
              sshString('publickey'),
              new Uint8Array([1]),
              sshString(imported.algo),
              sshString(imported.pubBlob)
            );
            const sigBlob = await signSshPublicKey(imported, signPayload);
            await this._sendPacket(concat(
              new Uint8Array([MSG_USERAUTH_REQUEST]),
              sshString(this.creds.username),
              sshString('ssh-connection'),
              sshString('publickey'),
              new Uint8Array([1]),
              sshString(imported.algo),
              sshString(imported.pubBlob),
              sshString(sigBlob)
            ));
            return;
          } catch (err) {
            if (!this.creds.password) throw err;
          }
        }
        this.authState = 'password';
        await this._sendPacket(concat(
          new Uint8Array([MSG_USERAUTH_REQUEST]),
          sshString(this.creds.username),
          sshString('ssh-connection'),
          sshString('password'),
          new Uint8Array([0]),
          sshString(this.creds.password)
        ));
        return;
      }

      if (type === MSG_USERAUTH_BANNER) {
        this.onData(r.str().replace(/\r?\n/g, '\r\n'));
        return;
      }

      if (type === MSG_USERAUTH_FAILURE) {
        const methods = r.str();
        if (this.authState === 'pubkey' && this.creds.password && methods.includes('password')) {
          this.authState = 'password';
          await this._sendPacket(concat(
            new Uint8Array([MSG_USERAUTH_REQUEST]),
            sshString(this.creds.username),
            sshString('ssh-connection'),
            sshString('password'),
            new Uint8Array([0]),
            sshString(this.creds.password)
          ));
          return;
        }
        if ((this.authState === 'idle' || this.authState === 'password') && methods.includes('keyboard-interactive')) {
          this.authState = 'kbd';
          await this._sendPacket(concat(
            new Uint8Array([MSG_USERAUTH_REQUEST]),
            sshString(this.creds.username),
            sshString('ssh-connection'),
            sshString('keyboard-interactive'),
            sshString(''),
            sshString('')
          ));
          return;
        }
        throw new Error('Authentication failed (allowed: ' + methods + ')');
      }

      if (type === MSG_USERAUTH_INFO_REQUEST) {
        r.str(); r.str(); r.str();
        const n = r.u32();
        const parts = [new Uint8Array([MSG_USERAUTH_INFO_RESPONSE]), u32be(n)];
        for (let i = 0; i < n; i++) parts.push(sshString(this.creds.password));
        await this._sendPacket(concat(...parts));
        return;
      }

      if (type === MSG_USERAUTH_SUCCESS) {
        this.authState = 'authenticated';
        await this._openChannel('shell');
        return;
      }

      if (type === MSG_GLOBAL_REQUEST) {
        r.str();
        const want = r.bool();
        if (want) await this._sendPacket(new Uint8Array([MSG_REQUEST_FAILURE]));
        return;
      }

      if (type === MSG_CHANNEL_OPEN_CONFIRMATION) {
        const localId = r.u32();
        const remoteId = r.u32();
        const initWin = r.u32();
        const maxPkt = r.u32();
        const ch = this.channels.get(localId);
        if (!ch) return;
        ch.remoteId = remoteId;
        ch.remoteWin = initWin;
        ch.maxPkt = maxPkt;
        if (ch.kind === 'shell') {
          await this._sendPacket(concat(
            new Uint8Array([MSG_CHANNEL_REQUEST]),
            u32be(remoteId),
            sshString('pty-req'),
            new Uint8Array([1]),
            sshString('xterm-256color'),
            u32be(this.creds.cols || 80),
            u32be(this.creds.rows || 24),
            u32be(0), u32be(0),
            sshString(new Uint8Array(0))
          ));
          ch.pendingReq = 'pty';
        } else if (ch.kind === 'sftp') {
          await this._sendPacket(concat(
            new Uint8Array([MSG_CHANNEL_REQUEST]),
            u32be(remoteId),
            sshString('subsystem'),
            new Uint8Array([1]),
            sshString('sftp')
          ));
          ch.pendingReq = 'sftp';
        }
        return;
      }

      if (type === MSG_CHANNEL_SUCCESS) {
        const localId = r.u32();
        const ch = this.channels.get(localId);
        if (!ch) return;
        if (ch.pendingReq === 'pty') {
          ch.pendingReq = 'shell';
          await this._sendPacket(concat(
            new Uint8Array([MSG_CHANNEL_REQUEST]),
            u32be(ch.remoteId),
            sshString('shell'),
            new Uint8Array([1])
          ));
        } else if (ch.pendingReq === 'shell') {
          ch.pendingReq = null;
          this.shellCh = ch;
          this.onState({ status: 'connected', msg: 'SSH connected' });
        } else if (ch.pendingReq === 'sftp') {
          ch.pendingReq = null;
          this.sftp = new KwikrSftp(this, ch.localId);
          const sftp = this.sftp;
          sftp.init()
            .then(() => { if (ch.onReady) ch.onReady(sftp); })
            .catch((err) => { if (ch.onFail) ch.onFail(err); });
        }
        return;
      }

      if (type === MSG_CHANNEL_OPEN_FAILURE || type === MSG_CHANNEL_FAILURE) {
        const localId = r.u32();
        const ch = this.channels.get(localId);
        if (ch && ch.onFail) ch.onFail(new Error('SSH channel rejected'));
        return;
      }

      if (type === MSG_CHANNEL_WINDOW_ADJUST) {
        const localId = r.u32();
        const inc = r.u32();
        const ch = this.channels.get(localId);
        if (ch) ch.remoteWin += inc;
        return;
      }

      if (type === MSG_CHANNEL_DATA) {
        const localId = r.u32();
        const data = r.strBytes();
        const ch = this.channels.get(localId);
        if (!ch) return;
        // Replenish window
        ch.localWin -= data.byteLength;
        if (ch.localWin < 512 * 1024) {
          ch.localWin += 1024 * 1024;
          await this._sendPacket(concat(new Uint8Array([MSG_CHANNEL_WINDOW_ADJUST]), u32be(ch.remoteId), u32be(1024 * 1024)));
        }
        if (ch.kind === 'shell') {
          this.onData(dec.decode(data));
        } else if (ch.kind === 'sftp' && this.sftp) {
          this.sftp.onData(data);
        }
        return;
      }

      if (type === MSG_CHANNEL_EXTENDED_DATA) {
        const localId = r.u32(); r.u32();
        const data = r.strBytes();
        const ch = this.channels.get(localId);
        if (ch && ch.kind === 'shell') this.onData(dec.decode(data));
        return;
      }

      if (type === MSG_CHANNEL_EOF || type === MSG_CHANNEL_CLOSE) {
        const localId = r.u32();
        const ch = this.channels.get(localId);
        if (ch && ch.kind === 'shell' && type === MSG_CHANNEL_CLOSE) {
          this.onState({ status: 'disconnected', msg: 'Remote shell closed' });
        }
      }
    }

    async _openChannel(kind) {
      const localId = this.nextLocalCh++;
      const ch = { localId, remoteId: 0, kind, localWin: 2 * 1024 * 1024, remoteWin: 0, maxPkt: 32768, pendingReq: null };
      this.channels.set(localId, ch);
      await this._sendPacket(concat(
        new Uint8Array([MSG_CHANNEL_OPEN]),
        sshString('session'),
        u32be(localId),
        u32be(ch.localWin),
        u32be(32768)
      ));
      return ch;
    }

    async openSftp() {
      if (this.sftp) return this.sftp;
      if (this.authState !== 'authenticated') throw new Error('SSH not authenticated');
      const ch = await this._openChannel('sftp');
      return new Promise((res, rej) => {
        const t = setTimeout(() => rej(new Error('SFTP open timeout')), 10000);
        ch.onReady = (sftp) => { clearTimeout(t); res(sftp); };
        ch.onFail = (e) => { clearTimeout(t); rej(e); };
      });
    }

    async _sendChannelData(localId, data) {
      const ch = this.channels.get(localId);
      if (!ch) return;
      const u8 = typeof data === 'string' ? enc.encode(data) : data;
      const maxChunk = Math.min(ch.maxPkt || 16384, 16384);
      for (let off = 0; off < u8.byteLength; off += maxChunk) {
        const part = u8.subarray(off, Math.min(u8.byteLength, off + maxChunk));
        await this._sendPacket(concat(new Uint8Array([MSG_CHANNEL_DATA]), u32be(ch.remoteId), sshString(part)));
      }
    }

    sendInput(text) {
      if (!this.shellCh) return;
      this.chain = this.chain.then(() => this._sendChannelData(this.shellCh.localId, text)).catch(() => {});
    }

    resize(cols, rows) {
      if (!this.shellCh) return;
      this.chain = this.chain.then(() => this._sendPacket(concat(
        new Uint8Array([MSG_CHANNEL_REQUEST]),
        u32be(this.shellCh.remoteId),
        sshString('window-change'),
        new Uint8Array([0]),
        u32be(Math.max(10, cols)),
        u32be(Math.max(4, rows)),
        u32be(0), u32be(0)
      ))).catch(() => {});
    }
  }

  function isPrivateLanHost(rawHost) {
    const h = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
    if (!h) return false;
    if (h === 'localhost' || h === '::1' || h.endsWith('.local') || h.endsWith('.lan') || h.endsWith('.internal')) return true;
    if (/^(fc|fd)[0-9a-f]{2}:/i.test(h) || /^fe80:/i.test(h)) return true;
    const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return false;
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    return false;
  }

  function probeSshTarget({ wsUrl, host, port = 22, timeoutMs = 6000 }) {
    const t0 = performance.now();
    let target = String(wsUrl || '').trim();
    const isLocalOrigin = typeof location !== 'undefined' && /^(localhost|127\.0\.0\.1|\[::1\])$/i.test(location.hostname || '');
    const usingDefault = !target;
    if (!target) {
      if (!isLocalOrigin && isPrivateLanHost(host)) {
        return Promise.resolve({
          ok: false,
          code: 'LAN_BLOCKED',
          error: `LAN host (${host}:${port}) is blocked on the public edge gateway.`
        });
      }
      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
      target = `${proto}//${location.host}/tcp?host=${encodeURIComponent(host)}&port=${encodeURIComponent(port)}`;
    }
    return new Promise((resolve) => {
      let settled = false;
      const done = (res) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { ws.close(); } catch (_) {}
        resolve(res);
      };
      const timer = setTimeout(() => done({ ok: false, code: 'TIMEOUT', error: `Timeout after ${timeoutMs} ms` }), timeoutMs);
      let ws;
      try {
        ws = new WebSocket(target);
        ws.binaryType = 'arraybuffer';
      } catch (err) {
        done({ ok: false, error: String(err?.message || err) });
        return;
      }
      let buf = '';
      ws.addEventListener('message', (ev) => {
        if (!(ev.data instanceof ArrayBuffer)) return;
        buf += dec.decode(new Uint8Array(ev.data));
        const nl = buf.indexOf('\n');
        if (nl >= 0 || buf.length >= 64) {
          const line = (nl >= 0 ? buf.slice(0, nl) : buf).trim();
          done({ ok: true, banner: line, rttMs: Math.max(1, Math.round(performance.now() - t0)) });
        }
      });
      ws.addEventListener('error', async () => {
        let detail = 'WebSocket gateway unreachable';
        let code = 'NET_ERR';
        if (usingDefault && typeof fetch === 'function') {
          try {
            const httpUrl = target.replace(/^wss:/i, 'https:').replace(/^ws:/i, 'http:');
            const res = await fetch(httpUrl, { cache: 'no-store' });
            const txt = await res.text();
            if (res.status === 403) code = 'LAN_BLOCKED';
            try { detail = JSON.parse(txt).error || detail; } catch (_) { if (txt) detail = txt.slice(0, 140); }
          } catch (_) {}
        }
        done({ ok: false, code, error: detail });
      });
      ws.addEventListener('close', () => {
        done({ ok: false, error: 'Connection closed before SSH banner' });
      });
    });
  }

  const api = { KwikrSshClient, KwikrSftp, importPrivateKey, isPrivateLanHost, probeSshTarget };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrSsh = api;
})(typeof window !== 'undefined' ? window : globalThis);
