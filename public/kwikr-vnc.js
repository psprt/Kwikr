/**
 * Kwikr — Pure-JS RFB (VNC 3.3 / 3.7 / 3.8) Remote Desktop Client
 * Supports None & VNC Authentication (standard 16-round DES with LSB-reversed key),
 * Raw / CopyRect / RRE / Hextile / DesktopSize encodings, full pointer & X11 KeySym
 * keyboard input, Ctrl+Alt+Del, and clipboard sync.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  /* ---------------- Compact Pure-JS Standard DES (FIPS 46-3) for VNC Auth ---------------- */
  const DES_IP = [
    58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7
  ];
  const DES_FP = [
    40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25
  ];
  const DES_E = [
    32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
    16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1
  ];
  const DES_P = [
    16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
    2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25
  ];
  const DES_PC1 = [
    57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
    63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4
  ];
  const DES_PC2 = [
    14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
    41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32
  ];
  const DES_SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
  const DES_S = [
    [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
    [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
    [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
    [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
    [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
    [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
    [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
    [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
  ];

  function bitGet(bytes, pos1) {
    const i = pos1 - 1;
    return (bytes[i >> 3] >> (7 - (i & 7))) & 1;
  }
  function permute(src, table) {
    const out = new Uint8Array(table.length >> 3);
    for (let i = 0; i < table.length; i++) {
      if (bitGet(src, table[i])) out[i >> 3] |= 1 << (7 - (i & 7));
    }
    return out;
  }
  function reverseByte(b) {
    let r = 0;
    for (let i = 0; i < 8; i++) r = (r << 1) | ((b >> i) & 1);
    return r;
  }
  function desSubkeys(rawKey8) {
    const pc1 = permute(rawKey8, DES_PC1);
    let c = ((pc1[0] << 20) | (pc1[1] << 12) | (pc1[2] << 4) | (pc1[3] >> 4)) & 0x0fffffff;
    let d = (((pc1[3] & 0x0f) << 24) | (pc1[4] << 16) | (pc1[5] << 8) | pc1[6]) & 0x0fffffff;
    const ks = [];
    for (let r = 0; r < 16; r++) {
      const sh = DES_SHIFTS[r];
      c = ((c << sh) | (c >>> (28 - sh))) & 0x0fffffff;
      d = ((d << sh) | (d >>> (28 - sh))) & 0x0fffffff;
      const cd = new Uint8Array(7);
      cd[0] = (c >> 20) & 0xff;
      cd[1] = (c >> 12) & 0xff;
      cd[2] = (c >> 4) & 0xff;
      cd[3] = ((c & 0x0f) << 4) | ((d >> 24) & 0x0f);
      cd[4] = (d >> 16) & 0xff;
      cd[5] = (d >> 8) & 0xff;
      cd[6] = d & 0xff;
      ks.push(permute(cd, DES_PC2));
    }
    return ks;
  }
  function desEncryptBlock(block8, subkeys) {
    const ip = permute(block8, DES_IP);
    let l = ip.slice(0, 4);
    let r = ip.slice(4, 8);
    for (let round = 0; round < 16; round++) {
      const er = permute(r, DES_E);
      const k = subkeys[round];
      const x = new Uint8Array(6);
      for (let i = 0; i < 6; i++) x[i] = er[i] ^ k[i];
      // Extract eight 6-bit groups
      const sOut = new Uint8Array(4);
      for (let s = 0; s < 8; s++) {
        const bitPos = s * 6;
        let v = 0;
        for (let b = 0; b < 6; b++) v = (v << 1) | bitGet(x, bitPos + b + 1);
        const row = ((v & 0x20) >> 4) | (v & 0x01);
        const col = (v >> 1) & 0x0f;
        const nibble = DES_S[s][(row << 4) | col];
        if ((s & 1) === 0) sOut[s >> 1] = nibble << 4;
        else sOut[s >> 1] |= nibble;
      }
      const p = permute(sOut, DES_P);
      const nextR = new Uint8Array(4);
      for (let i = 0; i < 4; i++) nextR[i] = l[i] ^ p[i];
      l = r;
      r = nextR;
    }
    const pre = new Uint8Array(8);
    pre.set(r, 0);
    pre.set(l, 4);
    return permute(pre, DES_FP);
  }
  function vncDesChallenge(password, challenge16) {
    const pwBytes = enc.encode(String(password || ''));
    const key = new Uint8Array(8);
    for (let i = 0; i < 8; i++) key[i] = reverseByte(i < pwBytes.length ? pwBytes[i] : 0);
    const subkeys = desSubkeys(key);
    const out = new Uint8Array(16);
    out.set(desEncryptBlock(challenge16.subarray(0, 8), subkeys), 0);
    out.set(desEncryptBlock(challenge16.subarray(8, 16), subkeys), 8);
    return out;
  }

  /* ---------------- Byte Stream Reader ---------------- */
  class AsyncByteReader {
    constructor() {
      this.chunks = [];
      this.total = 0;
      this.waiters = [];
      this.closed = false;
      this.err = null;
    }
    push(u8) {
      if (!u8 || !u8.byteLength) return;
      this.chunks.push(u8);
      this.total += u8.byteLength;
      this._flush();
    }
    close(err) {
      this.closed = true;
      this.err = err || new Error('Connection closed');
      this._flush();
    }
    _flush() {
      while (this.waiters.length) {
        const w = this.waiters[0];
        if (this.total >= w.n) {
          this.waiters.shift();
          w.res(this._take(w.n));
        } else if (this.closed) {
          this.waiters.shift();
          w.rej(this.err || new Error('EOF'));
        } else {
          break;
        }
      }
    }
    _take(n) {
      const out = new Uint8Array(n);
      let off = 0;
      while (off < n) {
        const head = this.chunks[0];
        const need = n - off;
        if (head.byteLength <= need) {
          out.set(head, off);
          off += head.byteLength;
          this.chunks.shift();
        } else {
          out.set(head.subarray(0, need), off);
          this.chunks[0] = head.subarray(need);
          off += need;
        }
      }
      this.total -= n;
      return out;
    }
    read(n) {
      if (this.total >= n) return Promise.resolve(this._take(n));
      if (this.closed) return Promise.reject(this.err || new Error('EOF'));
      return new Promise((res, rej) => this.waiters.push({ n, res, rej }));
    }
    async readU8() { return (await this.read(1))[0]; }
    async readU16() { const b = await this.read(2); return (b[0] << 8) | b[1]; }
    async readU32() { const b = await this.read(4); return new DataView(b.buffer, b.byteOffset, 4).getUint32(0, false); }
    async readS32() { const b = await this.read(4); return new DataView(b.buffer, b.byteOffset, 4).getInt32(0, false); }
  }

  /* ---------------- X11 KeySym Mapping ---------------- */
  const KEYSYM_MAP = {
    Backspace: 0xff08, Tab: 0xff09, Enter: 0xff0d, Escape: 0xff1b,
    Insert: 0xff63, Delete: 0xffff, Home: 0xff50, End: 0xff57,
    PageUp: 0xff55, PageDown: 0xff56,
    ArrowLeft: 0xff51, ArrowUp: 0xff52, ArrowRight: 0xff53, ArrowDown: 0xff54,
    Shift: 0xffe1, Control: 0xffe3, Alt: 0xffe9, Meta: 0xffeb, CapsLock: 0xffe5,
    F1: 0xffbe, F2: 0xffbf, F3: 0xffc0, F4: 0xffc1, F5: 0xffc2, F6: 0xffc3,
    F7: 0xffc4, F8: 0xffc5, F9: 0xffc6, F10: 0xffc7, F11: 0xffc8, F12: 0xffc9
  };
  function domKeyToKeysym(key) {
    if (KEYSYM_MAP[key]) return KEYSYM_MAP[key];
    if (key && key.length === 1) {
      const code = key.charCodeAt(0);
      if (code >= 0x20 && code <= 0x7e) return code;
      if (code >= 0xa0 && code <= 0xff) return code;
      return 0x01000000 | code;
    }
    return 0;
  }

  /* ---------------- KwikrVncClient ---------------- */
  class KwikrVncClient {
    constructor(canvas, opts = {}) {
      this.canvas = canvas;
      this.ctx = canvas.getContext('2d', { alpha: false });
      this.onState = opts.onState || (() => {});
      this.onClipboard = opts.onClipboard || (() => {});
      this.ws = null;
      this.reader = null;
      this.connected = false;
      this.closed = false;
      this.fbW = 0;
      this.fbH = 0;
      this.desktopName = '';
      this.buttonMask = 0;
      this.frameCount = 0;
      this._bound = false;
      this._bindInput();
    }

    _send(u8) {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.send(u8);
    }

    connect({ wsUrl, host, port = 5900, password = '', shared = true }) {
      this.disconnect();
      this.closed = false;
      this.frameCount = 0;
      let target = (wsUrl || '').trim();
      if (!target) {
        const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
        target = `${proto}//${location.host}/tcp?host=${encodeURIComponent(host)}&port=${encodeURIComponent(port)}`;
      }
      this.onState({ status: 'connecting', msg: `Connecting to ${host || target}…` });
      const reader = new AsyncByteReader();
      this.reader = reader;
      const ws = new WebSocket(target);
      ws.binaryType = 'arraybuffer';
      this.ws = ws;

      ws.addEventListener('message', (ev) => {
        if (ev.data instanceof ArrayBuffer) reader.push(new Uint8Array(ev.data));
      });
      ws.addEventListener('close', () => {
        reader.close(new Error('WebSocket closed'));
        if (!this.closed) {
          this.connected = false;
          this.onState({ status: 'disconnected', msg: 'Disconnected' });
        }
      });
      ws.addEventListener('error', () => {
        reader.close(new Error('WebSocket error'));
        this.onState({ status: 'error', msg: 'Connection error' });
      });

      this._runProtocol(reader, password, shared).catch((err) => {
        if (!this.closed) {
          this.connected = false;
          this.onState({ status: 'error', msg: String(err?.message || err) });
        }
      });
    }

    disconnect() {
      this.closed = true;
      this.connected = false;
      if (this.ws) { try { this.ws.close(); } catch (_) {} this.ws = null; }
      if (this.reader) { this.reader.close(new Error('Closed by user')); this.reader = null; }
    }

    async _runProtocol(r, password, shared) {
      // 1. Version handshake
      const verBytes = await r.read(12);
      const serverVer = dec.decode(verBytes);
      const m = serverVer.match(/RFB (\d{3})\.(\d{3})/);
      if (!m) throw new Error('Invalid RFB banner: ' + serverVer);
      const minor = Number(m[2]);
      const chosen = minor >= 8 ? 8 : (minor >= 7 ? 7 : 3);
      this._send(enc.encode(`RFB 003.00${chosen}\n`));

      // 2. Security negotiation
      let secType = 0;
      if (chosen >= 7) {
        const count = await r.readU8();
        if (count === 0) {
          const rLen = await r.readU32();
          throw new Error(dec.decode(await r.read(rLen)));
        }
        const types = Array.from(await r.read(count));
        if (types.includes(1)) secType = 1;
        else if (types.includes(2)) secType = 2;
        else throw new Error('Unsupported VNC security types: ' + types.join(','));
        this._send(new Uint8Array([secType]));
      } else {
        secType = await r.readU32();
        if (secType === 0) {
          const rLen = await r.readU32();
          throw new Error(dec.decode(await r.read(rLen)));
        }
      }

      if (secType === 2) {
        const challenge = await r.read(16);
        const resp = vncDesChallenge(password, challenge);
        this._send(resp);
      }

      if (chosen >= 8 || secType === 2) {
        const secResult = await r.readU32();
        if (secResult !== 0) {
          let msg = 'VNC authentication failed';
          if (chosen >= 8 && r.total >= 4) {
            const rl = await r.readU32();
            msg = dec.decode(await r.read(rl));
          }
          throw new Error(msg);
        }
      }

      // 3. ClientInit & ServerInit
      this._send(new Uint8Array([shared ? 1 : 0]));
      this.fbW = await r.readU16();
      this.fbH = await r.readU16();
      await r.read(16); // server pixel format (we override below)
      const nameLen = await r.readU32();
      this.desktopName = dec.decode(await r.read(nameLen));

      this.canvas.width = Math.max(1, this.fbW);
      this.canvas.height = Math.max(1, this.fbH);

      // 4. SetPixelFormat: 32bpp RGBA little-endian (R@0, G@8, B@16)
      const pf = new Uint8Array(20);
      pf[0] = 0;  // SetPixelFormat
      pf[4] = 32; // bpp
      pf[5] = 24; // depth
      pf[6] = 0;  // little-endian
      pf[7] = 1;  // true-color
      const pfv = new DataView(pf.buffer);
      pfv.setUint16(8, 255, false);  // red-max
      pfv.setUint16(10, 255, false); // green-max
      pfv.setUint16(12, 255, false); // blue-max
      pf[14] = 0;  // red-shift
      pf[15] = 8;  // green-shift
      pf[16] = 16; // blue-shift
      this._send(pf);

      // 5. SetEncodings: Raw(0), CopyRect(1), RRE(2), Hextile(5), DesktopSize(-223)
      const encodings = [0, 1, 2, 5, -223];
      const encMsg = new Uint8Array(4 + encodings.length * 4);
      const ev = new DataView(encMsg.buffer);
      encMsg[0] = 2; // SetEncodings
      ev.setUint16(2, encodings.length, false);
      encodings.forEach((e, idx) => ev.setInt32(4 + idx * 4, e, false));
      this._send(encMsg);

      this.connected = true;
      this.onState({ status: 'connected', width: this.fbW, height: this.fbH, name: this.desktopName, frameCount: 0 });
      this._requestUpdate(false);

      // 6. Main Server -> Client loop
      while (!this.closed) {
        const msgType = await r.readU8();
        if (msgType === 0) {
          await r.readU8(); // padding
          const nRects = await r.readU16();
          for (let i = 0; i < nRects; i++) {
            const x = await r.readU16();
            const y = await r.readU16();
            const w = await r.readU16();
            const h = await r.readU16();
            const encoding = await r.readS32();
            if (encoding === -223) {
              this.fbW = w; this.fbH = h;
              this.canvas.width = Math.max(1, w);
              this.canvas.height = Math.max(1, h);
              this.onState({ status: 'connected', width: w, height: h, name: this.desktopName, frameCount: this.frameCount });
            } else if (encoding === 0) {
              const raw = await r.read(w * h * 4);
              const img = this.ctx.createImageData(w, h);
              const d = img.data;
              for (let p = 0; p < raw.byteLength; p += 4) {
                d[p] = raw[p];
                d[p + 1] = raw[p + 1];
                d[p + 2] = raw[p + 2];
                d[p + 3] = 255;
              }
              this.ctx.putImageData(img, x, y);
            } else if (encoding === 1) {
              const sx = await r.readU16();
              const sy = await r.readU16();
              const snap = this.ctx.getImageData(sx, sy, w, h);
              this.ctx.putImageData(snap, x, y);
            } else if (encoding === 2) {
              const nSub = await r.readU32();
              const bg = await r.read(4);
              this.ctx.fillStyle = `rgb(${bg[0]},${bg[1]},${bg[2]})`;
              this.ctx.fillRect(x, y, w, h);
              for (let s = 0; s < nSub; s++) {
                const col = await r.read(4);
                const sx = await r.readU16(), sy = await r.readU16(), sw = await r.readU16(), sh = await r.readU16();
                this.ctx.fillStyle = `rgb(${col[0]},${col[1]},${col[2]})`;
                this.ctx.fillRect(x + sx, y + sy, sw, sh);
              }
            } else if (encoding === 5) {
              await this._decodeHextile(r, x, y, w, h);
            } else {
              throw new Error('Unsupported RFB encoding: ' + encoding);
            }
          }
          this.frameCount++;
          this.onState({ status: 'connected', width: this.fbW, height: this.fbH, name: this.desktopName, frameCount: this.frameCount });
          this._requestUpdate(true);
        } else if (msgType === 1) {
          await r.read(1);
          await r.readU16();
          const nColors = await r.readU16();
          await r.read(nColors * 6);
        } else if (msgType === 2) {
          // Bell
        } else if (msgType === 3) {
          await r.read(3);
          const len = await r.readU32();
          const txt = dec.decode(await r.read(len));
          this.onClipboard(txt);
        }
      }
    }

    async _decodeHextile(r, rx, ry, rw, rh) {
      let bg = 'rgb(0,0,0)';
      let fg = 'rgb(255,255,255)';
      for (let ty = 0; ty < rh; ty += 16) {
        const th = Math.min(16, rh - ty);
        for (let tx = 0; tx < rw; tx += 16) {
          const tw = Math.min(16, rw - tx);
          const sub = await r.readU8();
          if (sub & 1) {
            const raw = await r.read(tw * th * 4);
            const img = this.ctx.createImageData(tw, th);
            const d = img.data;
            for (let p = 0; p < raw.byteLength; p += 4) {
              d[p] = raw[p]; d[p + 1] = raw[p + 1]; d[p + 2] = raw[p + 2]; d[p + 3] = 255;
            }
            this.ctx.putImageData(img, rx + tx, ry + ty);
            continue;
          }
          if (sub & 2) {
            const c = await r.read(4);
            bg = `rgb(${c[0]},${c[1]},${c[2]})`;
          }
          this.ctx.fillStyle = bg;
          this.ctx.fillRect(rx + tx, ry + ty, tw, th);
          if (sub & 4) {
            const c = await r.read(4);
            fg = `rgb(${c[0]},${c[1]},${c[2]})`;
          }
          if (sub & 8) {
            const nSub = await r.readU8();
            const colored = (sub & 16) !== 0;
            for (let i = 0; i < nSub; i++) {
              if (colored) {
                const c = await r.read(4);
                fg = `rgb(${c[0]},${c[1]},${c[2]})`;
              }
              const xy = await r.readU8();
              const wh = await r.readU8();
              this.ctx.fillStyle = fg;
              this.ctx.fillRect(rx + tx + (xy >> 4), ry + ty + (xy & 0x0f), ((wh >> 4) + 1), ((wh & 0x0f) + 1));
            }
          }
        }
      }
    }

    _requestUpdate(incremental) {
      const m = new Uint8Array(10);
      const dv = new DataView(m.buffer);
      m[0] = 3; // FramebufferUpdateRequest
      m[1] = incremental ? 1 : 0;
      dv.setUint16(2, 0, false);
      dv.setUint16(4, 0, false);
      dv.setUint16(6, this.fbW, false);
      dv.setUint16(8, this.fbH, false);
      this._send(m);
    }

    sendPointer(x, y, mask) {
      if (!this.connected) return;
      const m = new Uint8Array(6);
      const dv = new DataView(m.buffer);
      m[0] = 5;
      m[1] = mask & 0xff;
      dv.setUint16(2, Math.max(0, Math.min(this.fbW - 1, Math.round(x))), false);
      dv.setUint16(4, Math.max(0, Math.min(this.fbH - 1, Math.round(y))), false);
      this._send(m);
    }

    sendKey(keysym, down) {
      if (!this.connected || !keysym) return;
      const m = new Uint8Array(8);
      const dv = new DataView(m.buffer);
      m[0] = 4;
      m[1] = down ? 1 : 0;
      dv.setUint32(4, keysym >>> 0, false);
      this._send(m);
    }

    sendCtrlAltDel() {
      this.sendKey(0xffe3, true);
      this.sendKey(0xffe9, true);
      this.sendKey(0xffff, true);
      this.sendKey(0xffff, false);
      this.sendKey(0xffe9, false);
      this.sendKey(0xffe3, false);
    }

    sendCutText(text) {
      if (!this.connected) return;
      const b = enc.encode(String(text || ''));
      const m = new Uint8Array(8 + b.byteLength);
      m[0] = 6;
      new DataView(m.buffer).setUint32(4, b.byteLength, false);
      m.set(b, 8);
      this._send(m);
    }

    _canvasCoords(ev) {
      const rect = this.canvas.getBoundingClientRect();
      return {
        x: ((ev.clientX - rect.left) / (rect.width || 1)) * this.fbW,
        y: ((ev.clientY - rect.top) / (rect.height || 1)) * this.fbH
      };
    }

    _bindInput() {
      if (this._bound) return;
      this._bound = true;
      const c = this.canvas;
      c.tabIndex = 0;

      const btnBit = (b) => (b === 0 ? 1 : (b === 1 ? 2 : (b === 2 ? 4 : 0)));
      c.addEventListener('contextmenu', (e) => e.preventDefault());
      c.addEventListener('pointermove', (e) => {
        const p = this._canvasCoords(e);
        this.sendPointer(p.x, p.y, this.buttonMask);
      });
      c.addEventListener('pointerdown', (e) => {
        c.focus();
        this.buttonMask |= btnBit(e.button);
        const p = this._canvasCoords(e);
        this.sendPointer(p.x, p.y, this.buttonMask);
      });
      c.addEventListener('pointerup', (e) => {
        this.buttonMask &= ~btnBit(e.button);
        const p = this._canvasCoords(e);
        this.sendPointer(p.x, p.y, this.buttonMask);
      });
      c.addEventListener('wheel', (e) => {
        if (!this.connected) return;
        e.preventDefault();
        const p = this._canvasCoords(e);
        const bit = e.deltaY < 0 ? 8 : 16;
        this.sendPointer(p.x, p.y, this.buttonMask | bit);
        this.sendPointer(p.x, p.y, this.buttonMask);
      }, { passive: false });
      c.addEventListener('keydown', (e) => {
        if (!this.connected) return;
        const ks = domKeyToKeysym(e.key);
        if (ks) { e.preventDefault(); this.sendKey(ks, true); }
      });
      c.addEventListener('keyup', (e) => {
        if (!this.connected) return;
        const ks = domKeyToKeysym(e.key);
        if (ks) { e.preventDefault(); this.sendKey(ks, false); }
      });
    }
  }

  const api = { KwikrVncClient, vncDesChallenge, domKeyToKeysym };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrVnc = api;
})(typeof window !== 'undefined' ? window : globalThis);
