/**
 * Kwikr — Zero-Upload Local Privacy Media & Pure-JS PDF Toolkit
 *  - Image conversion (WebP / JPEG / PNG), resize, and complete EXIF/GPS stripping
 *  - JPEG APP1 EXIF detector (`hasJpegExif`)
 *  - Pure-JS PDF 1.4 writer (`imagesToPdf`)
 *  - Pure-JS PDF page inspector & splitter (`inspectPdf`, `splitPdfPages`)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  const enc = new TextEncoder();
  const latin1Dec = new TextDecoder('latin1');

  function concatU8(parts) {
    let total = 0;
    for (const p of parts) total += p.byteLength;
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.byteLength; }
    return out;
  }

  /* Detect JPEG APP1 Exif\0\0 metadata marker */
  function hasJpegExif(u8) {
    const b = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8);
    if (b.byteLength < 4 || b[0] !== 0xff || b[1] !== 0xd8) return false;
    let off = 2;
    while (off + 4 <= b.byteLength) {
      if (b[off] !== 0xff) break;
      const marker = b[off + 1];
      if (marker === 0xda || marker === 0xd9) break; // SOS / EOI
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { off += 2; continue; }
      const segLen = (b[off + 2] << 8) | b[off + 3];
      if (segLen < 2) break;
      if (marker === 0xe1 && off + 10 <= b.byteLength) {
        if (b[off + 4] === 0x45 && b[off + 5] === 0x78 && b[off + 6] === 0x69 && b[off + 7] === 0x66 && b[off + 8] === 0x00 && b[off + 9] === 0x00) {
          return true;
        }
      }
      off += 2 + segLen;
    }
    return false;
  }

  function loadImageFromBlob(blob) {
    return new Promise((resolve, reject) => {
      const url = URL.createObjectURL(blob);
      const img = new Image();
      img.onload = () => { URL.revokeObjectURL(url); resolve(img); };
      img.onerror = (e) => { URL.revokeObjectURL(url); reject(e); };
      img.src = url;
    });
  }

  async function processImage(fileOrBlob, opts = {}) {
    const format = opts.format || 'image/webp';
    const quality = Math.max(0.1, Math.min(1, Number(opts.quality ?? 0.82)));
    const maxWidth = Number(opts.maxWidth || 0);
    const origBytes = new Uint8Array(await fileOrBlob.arrayBuffer());
    const hadExif = hasJpegExif(origBytes);
    const img = await loadImageFromBlob(fileOrBlob);
    let w = img.naturalWidth || img.width;
    let h = img.naturalHeight || img.height;
    if (maxWidth > 0 && w > maxWidth) {
      h = Math.max(1, Math.round(h * (maxWidth / w)));
      w = maxWidth;
    }
    const c = document.createElement('canvas');
    c.width = w;
    c.height = h;
    const ctx = c.getContext('2d');
    if (format === 'image/jpeg') {
      ctx.fillStyle = '#FFFFFF';
      ctx.fillRect(0, 0, w, h);
    }
    ctx.drawImage(img, 0, 0, w, h);
    const blob = await new Promise((res) => c.toBlob((b) => res(b), format, quality));
    if (!blob) throw new Error('Image encode failed');
    const newBytes = new Uint8Array(await blob.arrayBuffer());
    const hasExifAfter = hasJpegExif(newBytes);
    return {
      blob,
      origSize: origBytes.byteLength,
      newSize: newBytes.byteLength,
      width: w,
      height: h,
      format: blob.type || format,
      hadExif,
      hasExifAfter
    };
  }

  /* Pure-JS PDF 1.4 Writer from an array of Image Blobs/Files */
  function buildPdfFromObjects(objsMap, catalogId) {
    // objsMap: array of { id, data: Uint8Array } sorted ascending by id
    const parts = [enc.encode('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n')];
    const maxId = objsMap.reduce((m, o) => Math.max(m, o.id), 0);
    const offsets = new Array(maxId + 1).fill(0);
    let cursor = parts[0].byteLength;

    for (const o of objsMap) {
      offsets[o.id] = cursor;
      const head = enc.encode(`${o.id} 0 obj\n`);
      const tail = enc.encode('\nendobj\n');
      parts.push(head, o.data, tail);
      cursor += head.byteLength + o.data.byteLength + tail.byteLength;
    }

    const xrefOff = cursor;
    let xref = `xref\n0 ${maxId + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i <= maxId; i++) {
      xref += String(offsets[i]).padStart(10, '0') + ' 00000 n \n';
    }
    xref += `trailer\n<< /Size ${maxId + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefOff}\n%%EOF\n`;
    parts.push(enc.encode(xref));
    return new Blob(parts, { type: 'application/pdf' });
  }

  async function imagesToPdf(files) {
    const list = Array.from(files || []);
    if (!list.length) throw new Error('No images provided');
    const objs = [];
    let nextId = 3; // 1 = Catalog, 2 = Pages
    const pageIds = [];

    for (const f of list) {
      const proc = await processImage(f, { format: 'image/jpeg', quality: 0.88, maxWidth: 2000 });
      const jpegBytes = new Uint8Array(await proc.blob.arrayBuffer());
      const imgId = nextId++;
      const contentId = nextId++;
      const pageId = nextId++;
      pageIds.push(pageId);

      // Fit within A4-ish proportional points (max 595 pt wide)
      const ptW = Math.min(595, proc.width);
      const ptH = Math.round(ptW * (proc.height / proc.width) * 100) / 100;

      const imgHead = enc.encode(`<< /Type /XObject /Subtype /Image /Width ${proc.width} /Height ${proc.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpegBytes.byteLength} >>\nstream\n`);
      const imgTail = enc.encode('\nendstream');
      objs.push({ id: imgId, data: concatU8([imgHead, jpegBytes, imgTail]) });

      const contentStr = `q\n${ptW} 0 0 ${ptH} 0 0 cm\n/Im0 Do\nQ\n`;
      const contentBytes = enc.encode(contentStr);
      objs.push({ id: contentId, data: enc.encode(`<< /Length ${contentBytes.byteLength} >>\nstream\n${contentStr}endstream`) });

      objs.push({
        id: pageId,
        data: enc.encode(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${ptW} ${ptH}] /Resources << /XObject << /Im0 ${imgId} 0 R >> >> /Contents ${contentId} 0 R >>`)
      });
    }

    objs.unshift(
      { id: 1, data: enc.encode('<< /Type /Catalog /Pages 2 0 R >>') },
      { id: 2, data: enc.encode(`<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageIds.length} >>`) }
    );
    return buildPdfFromObjects(objs, 1);
  }

  /* Pure-JS PDF Object Parser & Page Splitter */
  function parsePdfObjects(u8) {
    const src = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8);
    const text = latin1Dec.decode(src);
    const objMap = new Map();
    const re = /(\d+)\s+0\s+obj\b/g;
    let m;
    while ((m = re.exec(text)) !== null) {
      const id = Number(m[1]);
      const bodyStart = m.index + m[0].length;
      const endIdx = text.indexOf('endobj', bodyStart);
      if (endIdx < 0) continue;
      // Preserve exact raw bytes (crucial for binary JPEG streams inside PDF!)
      let s = bodyStart;
      while (s < endIdx && (src[s] === 10 || src[s] === 13 || src[s] === 32)) s++;
      let e = endIdx;
      while (e > s && (src[e - 1] === 10 || src[e - 1] === 13 || src[e - 1] === 32)) e--;
      const raw = src.slice(s, e);
      const str = text.slice(s, e);
      objMap.set(id, { id, raw, str });
    }
    return objMap;
  }

  function inspectPdf(u8) {
    const objMap = parsePdfObjects(u8);
    let pageIds = [];
    // Prefer /Type /Pages root /Kids order when flat
    for (const o of objMap.values()) {
      if (/\/Type\s*\/Pages\b/.test(o.str) && !/\/Parent\b/.test(o.str)) {
        const km = o.str.match(/\/Kids\s*\[([\s\S]*?)\]/);
        if (km) {
          const ids = [];
          const kr = /(\d+)\s+0\s+R/g;
          let k;
          while ((k = kr.exec(km[1])) !== null) {
            const child = objMap.get(Number(k[1]));
            if (child && /\/Type\s*\/Page\b(?!s)/.test(child.str)) ids.push(child.id);
          }
          if (ids.length) { pageIds = ids; break; }
        }
      }
    }
    if (!pageIds.length) {
      for (const o of objMap.values()) {
        if (/\/Type\s*\/Page\b(?!s)/.test(o.str)) pageIds.push(o.id);
      }
    }
    return { pageCount: pageIds.length, pageObjIds: pageIds };
  }

  function splitPdfPages(u8, pageNums1Based) {
    const objMap = parsePdfObjects(u8);
    const info = inspectPdf(u8);
    if (!info.pageCount) throw new Error('No pages found in PDF');
    const selectedPageIds = [];
    for (const p of pageNums1Based || []) {
      const idx = Math.floor(Number(p)) - 1;
      if (idx >= 0 && idx < info.pageObjIds.length) selectedPageIds.push(info.pageObjIds[idx]);
    }
    if (!selectedPageIds.length) throw new Error('Selected page range is empty');

    // Collect transitive dependencies excluding /Parent references
    const included = new Set();
    const stack = [...selectedPageIds];
    while (stack.length) {
      const curId = stack.pop();
      if (included.has(curId)) continue;
      const obj = objMap.get(curId);
      if (!obj) continue;
      included.add(curId);
      const cleaned = obj.str.replace(/\/Parent\s+\d+\s+0\s+R/g, '');
      const refRe = /(\d+)\s+0\s+R/g;
      let rm;
      while ((rm = refRe.exec(cleaned)) !== null) {
        const refId = Number(rm[1]);
        if (!included.has(refId) && objMap.has(refId)) stack.push(refId);
      }
    }

    let maxId = 0;
    for (const id of included) if (id > maxId) maxId = id;
    const newPagesId = maxId + 1;
    const newCatalogId = maxId + 2;

    const outObjs = [];
    for (const id of Array.from(included).sort((a, b) => a - b)) {
      const obj = objMap.get(id);
      if (selectedPageIds.includes(id)) {
        // Repoint /Parent to our new /Pages node
        const patched = obj.str.replace(/\/Parent\s+\d+\s+0\s+R/, `/Parent ${newPagesId} 0 R`);
        outObjs.push({ id, data: enc.encode(patched) });
      } else {
        outObjs.push({ id, data: obj.raw });
      }
    }
    outObjs.push({ id: newPagesId, data: enc.encode(`<< /Type /Pages /Kids [${selectedPageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${selectedPageIds.length} >>`) });
    outObjs.push({ id: newCatalogId, data: enc.encode(`<< /Type /Catalog /Pages ${newPagesId} 0 R >>`) });
    return buildPdfFromObjects(outObjs, newCatalogId);
  }

  function parsePageRange(str, maxPages) {
    const out = new Set();
    for (const part of String(str || '').split(',')) {
      const t = part.trim();
      if (!t) continue;
      const m = t.match(/^(\d+)\s*-\s*(\d+)$/);
      if (m) {
        const a = Math.max(1, Number(m[1]));
        const b = Math.min(maxPages || 999, Number(m[2]));
        for (let i = a; i <= b; i++) out.add(i);
      } else if (/^\d+$/.test(t)) {
        const v = Number(t);
        if (v >= 1 && (!maxPages || v <= maxPages)) out.add(v);
      }
    }
    return Array.from(out).sort((a, b) => a - b);
  }

  const api = { hasJpegExif, processImage, imagesToPdf, inspectPdf, splitPdfPages, parsePageRange };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrTools = api;
})(typeof window !== 'undefined' ? window : globalThis);
