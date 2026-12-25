/**
 * KwikrQR — Minimal Zero-Dependency QR Code SVG Generator
 * Supports Byte mode, ECC Level M (15% recovery), Versions 1–6 (up to 106 bytes).
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  /* GF(256) arithmetic with primitive polynomial 0x11d */
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  }
  const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);

  function rsGenerator(degree) {
    let g = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(g.length + 1).fill(0);
      const factor = EXP[i];
      for (let j = 0; j < g.length; j++) {
        next[j] ^= g[j];
        next[j + 1] ^= gfMul(g[j], factor);
      }
      g = next;
    }
    return g;
  }

  function rsEncode(data, ecCount) {
    const gen = rsGenerator(ecCount);
    const msg = new Uint8Array(data.length + ecCount);
    msg.set(data, 0);
    for (let i = 0; i < data.length; i++) {
      const coef = msg[i];
      if (coef !== 0) {
        for (let j = 1; j < gen.length; j++) {
          msg[i + j] ^= gfMul(gen[j], coef);
        }
      }
    }
    return msg.slice(data.length);
  }

  /* Version specs for ECC Level M: [ver, size, totalDataBytes, ecPerBlock, blocksG1, dataG1, blocksG2, dataG2, alignCenters] */
  const VERSIONS = [
    [1, 21, 16, 10, 1, 16, 0, 0, []],
    [2, 25, 28, 16, 1, 28, 0, 0, [6, 18]],
    [3, 29, 44, 26, 1, 44, 0, 0, [6, 22]],
    [4, 33, 64, 18, 2, 32, 0, 0, [6, 26]],
    [5, 37, 86, 24, 2, 43, 0, 0, [6, 30]],
    [6, 41, 108, 16, 4, 27, 0, 0, [6, 34]]
  ];

  function encodeData(bytes) {
    // Byte mode header: 4 bits mode (0100) + 8 bits len (versions 1-9)
    const spec = VERSIONS.find((v) => bytes.length + 2 <= v[2]);
    if (!spec) throw new Error('QR payload too long (max 106 bytes)');
    const [, , totalData, ecPerBlock, b1, d1, b2, d2] = spec;

    const bits = [];
    const pushBits = (val, n) => {
      for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1);
    };
    pushBits(0b0100, 4);
    pushBits(bytes.length, 8);
    for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
    // Terminator (up to 4 zeros)
    const maxBits = totalData * 8;
    for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);

    const data = new Uint8Array(totalData);
    for (let i = 0; i < bits.length / 8; i++) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
      data[i] = b;
    }
    const pads = [0xec, 0x11];
    for (let i = bits.length / 8, p = 0; i < totalData; i++, p++) data[i] = pads[p & 1];

    // Split into blocks & compute RS EC bytes
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;
    for (let i = 0; i < b1; i++) {
      const blk = data.slice(offset, offset + d1);
      offset += d1;
      dataBlocks.push(blk);
      ecBlocks.push(rsEncode(blk, ecPerBlock));
    }
    for (let i = 0; i < b2; i++) {
      const blk = data.slice(offset, offset + d2);
      offset += d2;
      dataBlocks.push(blk);
      ecBlocks.push(rsEncode(blk, ecPerBlock));
    }

    // Interleave data then EC bytes
    const out = [];
    const maxD = Math.max(d1, d2);
    for (let i = 0; i < maxD; i++) {
      for (const blk of dataBlocks) if (i < blk.length) out.push(blk[i]);
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (const blk of ecBlocks) out.push(blk[i]);
    }
    return { spec, codewords: new Uint8Array(out) };
  }

  /* BCH(15,5) format info for ECC Level M (00) + mask (0..7), masked with 0x5412 */
  function formatBits(mask) {
    const data = (0b00 << 3) | mask;
    let rem = data << 10;
    const gen = 0x537;
    for (let i = 14; i >= 10; i--) {
      if ((rem >> i) & 1) rem ^= gen << (i - 10);
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function buildMatrix(text) {
    const bytes = new TextEncoder().encode(String(text));
    const { spec, codewords } = encodeData(bytes);
    const [, size, , , , , , , align] = spec;
    const grid = Array.from({ length: size }, () => new Int8Array(size).fill(-1)); // -1 unset, 0 light, 1 dark
    const reserved = Array.from({ length: size }, () => new Uint8Array(size));

    const setFunc = (x, y, dark) => {
      if (x < 0 || y < 0 || x >= size || y >= size) return;
      grid[y][x] = dark ? 1 : 0;
      reserved[y][x] = 1;
    };

    const drawFinder = (ox, oy) => {
      for (let dy = -1; dy <= 7; dy++) {
        for (let dx = -1; dx <= 7; dx++) {
          const x = ox + dx, y = oy + dy;
          if (x < 0 || y < 0 || x >= size || y >= size) continue;
          const border = dx === -1 || dx === 7 || dy === -1 || dy === 7;
          const outer = dx === 0 || dx === 6 || dy === 0 || dy === 6;
          const inner = dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4;
          setFunc(x, y, !border && (outer || inner));
        }
      }
    };

    drawFinder(0, 0);
    drawFinder(size - 7, 0);
    drawFinder(0, size - 7);

    // Alignment patterns
    for (const ay of align) {
      for (const ax of align) {
        if ((ax <= 8 && ay <= 8) || (ax >= size - 9 && ay <= 8) || (ax <= 8 && ay >= size - 9)) continue;
        for (let dy = -2; dy <= 2; dy++) {
          for (let dx = -2; dx <= 2; dx++) {
            const d = Math.max(Math.abs(dx), Math.abs(dy));
            setFunc(ax + dx, ay + dy, d === 0 || d === 2);
          }
        }
      }
    }

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      const dark = i % 2 === 0;
      if (!reserved[6][i]) setFunc(i, 6, dark);
      if (!reserved[i][6]) setFunc(6, i, dark);
    }

    // Dark module
    setFunc(8, size - 8, true);

    // Reserve format info strips
    for (let i = 0; i < 9; i++) {
      if (!reserved[8][i]) { reserved[8][i] = 1; grid[8][i] = 0; }
      if (!reserved[i][8]) { reserved[i][8] = 1; grid[i][8] = 0; }
    }
    for (let i = 0; i < 8; i++) {
      if (!reserved[8][size - 1 - i]) { reserved[8][size - 1 - i] = 1; grid[8][size - 1 - i] = 0; }
      if (!reserved[size - 1 - i][8]) { reserved[size - 1 - i][8] = 1; grid[size - 1 - i][8] = 0; }
    }

    // Place data bits (mask 0 initially, choose lowest penalty mask)
    const totalBits = codewords.length * 8;
    const bitAt = (idx) => (idx < totalBits ? (codewords[idx >> 3] >> (7 - (idx & 7))) & 1 : 0);

    const dataCoords = [];
    let dir = -1;
    let x = size - 1;
    let y = size - 1;
    while (x > 0) {
      if (x === 6) x--;
      while (y >= 0 && y < size) {
        for (let dx = 0; dx < 2; dx++) {
          const cx = x - dx;
          if (!reserved[y][cx]) dataCoords.push([cx, y]);
        }
        y += dir;
      }
      dir = -dir;
      y += dir;
      x -= 2;
    }

    const maskFn = [
      (r, c) => (r + c) % 2 === 0,
      (r) => r % 2 === 0,
      (r, c) => c % 3 === 0,
      (r, c) => (r + c) % 3 === 0,
      (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
      (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
      (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
      (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0
    ];

    const applyMask = (mIdx) => {
      const m = grid.map((row) => new Int8Array(row));
      const fn = maskFn[mIdx];
      for (let i = 0; i < dataCoords.length; i++) {
        const [cx, cy] = dataCoords[i];
        m[cy][cx] = bitAt(i) ^ (fn(cy, cx) ? 1 : 0);
      }
      const fmt = formatBits(mIdx);
      for (let i = 0; i < 6; i++) m[8][i] = (fmt >> (14 - i)) & 1;
      m[8][7] = (fmt >> 8) & 1;
      m[8][8] = (fmt >> 7) & 1;
      m[7][8] = (fmt >> 6) & 1;
      for (let i = 0; i < 6; i++) m[5 - i][8] = (fmt >> (5 - i)) & 1;
      for (let i = 0; i < 7; i++) m[size - 1 - i][8] = (fmt >> (14 - i)) & 1;
      for (let i = 0; i < 8; i++) m[8][size - 8 + i] = (fmt >> (7 - i)) & 1;
      return m;
    };

    const penalty = (m) => {
      let p = 0;
      for (let r = 0; r < size; r++) {
        let run = 1;
        for (let c = 1; c < size; c++) {
          if (m[r][c] === m[r][c - 1]) { run++; if (run === 5) p += 3; else if (run > 5) p++; }
          else run = 1;
        }
      }
      for (let c = 0; c < size; c++) {
        let run = 1;
        for (let r = 1; r < size; r++) {
          if (m[r][c] === m[r - 1][c]) { run++; if (run === 5) p += 3; else if (run > 5) p++; }
          else run = 1;
        }
      }
      for (let r = 0; r < size - 1; r++) {
        for (let c = 0; c < size - 1; c++) {
          const s = m[r][c] + m[r][c + 1] + m[r + 1][c] + m[r + 1][c + 1];
          if (s === 0 || s === 4) p += 3;
        }
      }
      return p;
    };

    let bestM = null;
    let bestP = Infinity;
    for (let i = 0; i < 8; i++) {
      const m = applyMask(i);
      const sc = penalty(m);
      if (sc < bestP) { bestP = sc; bestM = m; }
    }
    return bestM;
  }

  function toSvg(text, opts) {
    const o = opts || {};
    const margin = o.margin !== undefined ? o.margin : 2;
    const fg = o.fg || '#15171C';
    const bg = o.bg || '#FFFFFF';
    const m = buildMatrix(text);
    const n = m.length;
    const vb = n + margin * 2;
    let path = '';
    for (let y = 0; y < n; y++) {
      for (let x = 0; x < n; x++) {
        if (m[y][x]) path += `M${x + margin},${y + margin}h1v1h-1z`;
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${vb} ${vb}" shape-rendering="crispEdges" role="img" aria-label="QR Code"><rect width="${vb}" height="${vb}" fill="${bg}"/><path d="${path}" fill="${fg}"/></svg>`;
  }

  const api = { buildMatrix, toSvg };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrQR = api;
})(typeof window !== 'undefined' ? window : globalThis);
