/**
 * Kwikr — Zero-Dependency WebDAV & S3 Compatible Cloud Mount Client
 * Supports WebDAV (PROPFIND/GET/PUT/MKCOL/DELETE) and S3 (AWS SigV4 ListObjectsV2/GET/PUT/DELETE)
 * with optional same-origin `/api/proxy` CORS pass-through.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  const enc = new TextEncoder();

  function toHex(buf) {
    const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, '0');
    return s;
  }

  async function sha256Hex(data) {
    const u8 = typeof data === 'string' ? enc.encode(data) : (data instanceof Uint8Array ? data : new Uint8Array(data));
    const h = await crypto.subtle.digest('SHA-256', u8);
    return toHex(h);
  }

  async function hmacSha256(keyBytes, msg) {
    const k = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const data = typeof msg === 'string' ? enc.encode(msg) : msg;
    return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
  }

  function awsEncode(str) {
    return encodeURIComponent(str).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  }

  function proxyUrl(targetUrl, useProxy) {
    if (!useProxy) return targetUrl;
    return `/api/proxy?url=${encodeURIComponent(targetUrl)}`;
  }

  function byLocalName(node, name) {
    const all = node.getElementsByTagName('*');
    const target = name.toLowerCase();
    for (let i = 0; i < all.length; i++) {
      if ((all[i].localName || all[i].tagName || '').toLowerCase() === target) return all[i];
    }
    return null;
  }

  function allByLocalName(node, name) {
    const all = node.getElementsByTagName('*');
    const target = name.toLowerCase();
    const out = [];
    for (let i = 0; i < all.length; i++) {
      if ((all[i].localName || all[i].tagName || '').toLowerCase() === target) out.push(all[i]);
    }
    return out;
  }

  /* ---------------- WebDAV Engine ---------------- */
  function webdavAuthHeader(profile) {
    if (!profile.username && !profile.password) return '';
    const raw = `${profile.username || ''}:${profile.password || ''}`;
    const bytes = enc.encode(raw);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return 'Basic ' + btoa(bin);
  }

  function joinDavUrl(baseUrl, relPath) {
    const base = String(baseUrl || '').replace(/\/+$/, '');
    const clean = String(relPath || '').replace(/^\/+/, '');
    if (!clean) return base + '/';
    return base + '/' + clean.split('/').map(encodeURIComponent).join('/');
  }

  async function webdavList(profile, dirPath = '') {
    const target = joinDavUrl(profile.url, dirPath).replace(/\/?$/, '/');
    const headers = { 'Depth': '1', 'Content-Type': 'application/xml; charset=utf-8' };
    const auth = webdavAuthHeader(profile);
    if (auth) headers[profile.useProxy ? 'X-Kwikr-Auth' : 'Authorization'] = auth;
    const body = '<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:displayname/><d:getcontentlength/><d:getcontenttype/><d:getlastmodified/><d:resourcetype/></d:prop></d:propfind>';

    const res = await fetch(proxyUrl(target, profile.useProxy), {
      method: 'PROPFIND',
      headers,
      body
    });
    if (!res.ok && res.status !== 207) {
      throw new Error(`WebDAV PROPFIND failed: HTTP ${res.status}`);
    }
    const xmlText = await res.text();
    const doc = new DOMParser().parseFromString(xmlText, 'application/xml');
    const responses = allByLocalName(doc, 'response');
    const basePathname = new URL(profile.url).pathname.replace(/\/+$/, '');
    const reqPathname = new URL(target).pathname.replace(/\/+$/, '');

    const entries = [];
    for (const resp of responses) {
      const hrefEl = byLocalName(resp, 'href');
      if (!hrefEl) continue;
      let href = (hrefEl.textContent || '').trim();
      let itemPathname;
      try {
        itemPathname = href.startsWith('http') ? new URL(href).pathname : href;
      } catch (_) {
        itemPathname = href;
      }
      const decodedPath = decodeURIComponent(itemPathname).replace(/\/+$/, '');
      if (decodedPath === decodeURIComponent(reqPathname)) continue; // skip self

      const rtEl = byLocalName(resp, 'resourcetype');
      const isDir = !!(rtEl && byLocalName(rtEl, 'collection'));
      const sizeEl = byLocalName(resp, 'getcontentlength');
      const mimeEl = byLocalName(resp, 'getcontenttype');
      const mtimeEl = byLocalName(resp, 'getlastmodified');
      const nameEl = byLocalName(resp, 'displayname');

      const rel = decodedPath.startsWith(decodeURIComponent(basePathname))
        ? decodedPath.slice(decodeURIComponent(basePathname).length).replace(/^\/+/, '')
        : decodedPath.replace(/^\/+/, '');
      const fallbackName = rel.split('/').filter(Boolean).pop() || rel;
      const name = (nameEl && nameEl.textContent.trim()) || fallbackName;
      entries.push({
        name,
        path: rel,
        isDir,
        size: isDir ? 0 : Number((sizeEl && sizeEl.textContent) || 0),
        type: (mimeEl && mimeEl.textContent.trim()) || (isDir ? 'dir' : 'application/octet-stream'),
        mtime: mtimeEl && mtimeEl.textContent ? Date.parse(mtimeEl.textContent) || 0 : 0
      });
    }
    entries.sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : (a.isDir ? -1 : 1)));
    return entries;
  }

  async function webdavGet(profile, relPath) {
    const target = joinDavUrl(profile.url, relPath);
    const headers = {};
    const auth = webdavAuthHeader(profile);
    if (auth) headers[profile.useProxy ? 'X-Kwikr-Auth' : 'Authorization'] = auth;
    const res = await fetch(proxyUrl(target, profile.useProxy), { method: 'GET', headers });
    if (!res.ok) throw new Error(`WebDAV GET failed: HTTP ${res.status}`);
    return await res.blob();
  }

  async function webdavPut(profile, relPath, fileOrBlob) {
    const target = joinDavUrl(profile.url, relPath);
    const headers = { 'Content-Type': fileOrBlob.type || 'application/octet-stream' };
    const auth = webdavAuthHeader(profile);
    if (auth) headers[profile.useProxy ? 'X-Kwikr-Auth' : 'Authorization'] = auth;
    const res = await fetch(proxyUrl(target, profile.useProxy), { method: 'PUT', headers, body: fileOrBlob });
    if (!res.ok) throw new Error(`WebDAV PUT failed: HTTP ${res.status}`);
  }

  async function webdavMkcol(profile, relPath) {
    const target = joinDavUrl(profile.url, relPath).replace(/\/?$/, '/');
    const headers = {};
    const auth = webdavAuthHeader(profile);
    if (auth) headers[profile.useProxy ? 'X-Kwikr-Auth' : 'Authorization'] = auth;
    const res = await fetch(proxyUrl(target, profile.useProxy), { method: 'MKCOL', headers });
    if (!res.ok) throw new Error(`WebDAV MKCOL failed: HTTP ${res.status}`);
  }

  async function webdavDelete(profile, relPath) {
    const target = joinDavUrl(profile.url, relPath);
    const headers = {};
    const auth = webdavAuthHeader(profile);
    if (auth) headers[profile.useProxy ? 'X-Kwikr-Auth' : 'Authorization'] = auth;
    const res = await fetch(proxyUrl(target, profile.useProxy), { method: 'DELETE', headers });
    if (!res.ok && res.status !== 204) throw new Error(`WebDAV DELETE failed: HTTP ${res.status}`);
  }

  /* ---------------- S3 Compatible Engine (AWS SigV4) ---------------- */
  async function signAwsV4({ method, url, region, service = 's3', accessKey, secretKey, sessionToken, payloadHash, extraHeaders = {} }) {
    const u = new URL(url);
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const host = u.host;

    const hdrs = {
      host,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate
    };
    if (sessionToken) hdrs['x-amz-security-token'] = sessionToken;
    for (const [k, v] of Object.entries(extraHeaders)) {
      if (v !== undefined && v !== null) hdrs[k.toLowerCase()] = String(v).trim();
    }

    const sortedKeys = Object.keys(hdrs).sort();
    const canonicalHeaders = sortedKeys.map((k) => `${k}:${hdrs[k]}\n`).join('');
    const signedHeaders = sortedKeys.join(';');

    const canonicalUri = u.pathname.split('/').map((seg) => awsEncode(decodeURIComponent(seg))).join('/') || '/';
    const qp = [];
    u.searchParams.forEach((v, k) => qp.push([awsEncode(k), awsEncode(v)]));
    qp.sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : (a[0] < b[0] ? -1 : 1)));
    const canonicalQuery = qp.map(([k, v]) => `${k}=${v}`).join('&');

    const canonicalReq = [
      method.toUpperCase(),
      canonicalUri,
      canonicalQuery,
      canonicalHeaders,
      signedHeaders,
      payloadHash
    ].join('\n');

    const scope = `${dateStamp}/${region}/${service}/aws4_request`;
    const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, await sha256Hex(canonicalReq)].join('\n');

    const kDate = await hmacSha256(enc.encode('AWS4' + secretKey), dateStamp);
    const kRegion = await hmacSha256(kDate, region);
    const kService = await hmacSha256(kRegion, service);
    const kSigning = await hmacSha256(kService, 'aws4_request');
    const signature = toHex(await hmacSha256(kSigning, stringToSign));

    const authHeader = `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
    return {
      authHeader,
      amzDate,
      payloadHash,
      sessionToken
    };
  }

  function buildS3ObjectUrl(profile, key = '') {
    const endpoint = String(profile.url || '').replace(/\/+$/, '');
    const bucket = String(profile.bucket || '').trim();
    const cleanKey = String(key || '').replace(/^\/+/, '');
    const encodedKey = cleanKey ? cleanKey.split('/').map(encodeURIComponent).join('/') : '';
    if (profile.pathStyle !== false) {
      return `${endpoint}/${encodeURIComponent(bucket)}${encodedKey ? '/' + encodedKey : ''}`;
    }
    const u = new URL(endpoint);
    return `${u.protocol}//${bucket}.${u.host}${encodedKey ? '/' + encodedKey : ''}`;
  }

  async function s3Request(profile, method, targetUrl, bodyBytes = null, extraHeaders = {}) {
    const payloadHash = bodyBytes ? await sha256Hex(bodyBytes) : await sha256Hex('');
    const sig = await signAwsV4({
      method,
      url: targetUrl,
      region: profile.region || 'us-east-1',
      accessKey: profile.accessKey || '',
      secretKey: profile.secretKey || '',
      sessionToken: profile.sessionToken || '',
      payloadHash,
      extraHeaders
    });
    const reqHeaders = {
      'x-amz-date': sig.amzDate,
      'x-amz-content-sha256': sig.payloadHash,
      ...extraHeaders
    };
    if (sig.sessionToken) reqHeaders['x-amz-security-token'] = sig.sessionToken;
    reqHeaders[profile.useProxy ? 'X-Kwikr-Auth' : 'Authorization'] = sig.authHeader;

    return fetch(proxyUrl(targetUrl, profile.useProxy), {
      method,
      headers: reqHeaders,
      body: bodyBytes || undefined
    });
  }

  async function s3List(profile, prefix = '') {
    const base = buildS3ObjectUrl(profile, '');
    const normPrefix = String(prefix || '').replace(/^\/+/, '');
    const fullPrefix = normPrefix ? (normPrefix.endsWith('/') ? normPrefix : normPrefix + '/') : '';
    const u = new URL(base);
    u.searchParams.set('list-type', '2');
    u.searchParams.set('delimiter', '/');
    if (fullPrefix) u.searchParams.set('prefix', fullPrefix);

    const res = await s3Request(profile, 'GET', u.toString());
    if (!res.ok) throw new Error(`S3 ListObjectsV2 failed: HTTP ${res.status}`);
    const xml = await res.text();
    const doc = new DOMParser().parseFromString(xml, 'application/xml');
    const entries = [];

    for (const cp of allByLocalName(doc, 'CommonPrefixes')) {
      const p = (byLocalName(cp, 'Prefix')?.textContent || '').replace(/\/+$/, '');
      if (!p || p + '/' === fullPrefix) continue;
      const name = p.split('/').pop() || p;
      entries.push({ name, path: p, isDir: true, size: 0, type: 'dir', mtime: 0 });
    }
    for (const item of allByLocalName(doc, 'Contents')) {
      const key = byLocalName(item, 'Key')?.textContent || '';
      if (!key || key === fullPrefix || key.endsWith('/')) continue;
      const size = Number(byLocalName(item, 'Size')?.textContent || 0);
      const lm = byLocalName(item, 'LastModified')?.textContent || '';
      const name = key.split('/').pop() || key;
      entries.push({ name, path: key, isDir: false, size, type: 'application/octet-stream', mtime: lm ? Date.parse(lm) || 0 : 0 });
    }
    entries.sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : (a.isDir ? -1 : 1)));
    return entries;
  }

  async function s3Get(profile, key) {
    const res = await s3Request(profile, 'GET', buildS3ObjectUrl(profile, key));
    if (!res.ok) throw new Error(`S3 GET failed: HTTP ${res.status}`);
    return await res.blob();
  }

  async function s3Put(profile, key, fileOrBlob) {
    const bytes = new Uint8Array(await fileOrBlob.arrayBuffer());
    const ct = fileOrBlob.type || 'application/octet-stream';
    const res = await s3Request(profile, 'PUT', buildS3ObjectUrl(profile, key), bytes, { 'content-type': ct });
    if (!res.ok) throw new Error(`S3 PUT failed: HTTP ${res.status}`);
  }

  async function s3Delete(profile, key) {
    const res = await s3Request(profile, 'DELETE', buildS3ObjectUrl(profile, key));
    if (!res.ok && res.status !== 204) throw new Error(`S3 DELETE failed: HTTP ${res.status}`);
  }

  /* ---------------- Unified API ---------------- */
  async function list(profile, dirPath = '') {
    return profile.type === 's3' ? s3List(profile, dirPath) : webdavList(profile, dirPath);
  }
  async function get(profile, relPath) {
    return profile.type === 's3' ? s3Get(profile, relPath) : webdavGet(profile, relPath);
  }
  async function put(profile, relPath, fileOrBlob) {
    return profile.type === 's3' ? s3Put(profile, relPath, fileOrBlob) : webdavPut(profile, relPath, fileOrBlob);
  }
  async function mkdir(profile, relPath) {
    if (profile.type === 's3') {
      const key = String(relPath || '').replace(/^\/+|\/+$/g, '') + '/.keep';
      return s3Put(profile, key, new Blob([], { type: 'application/octet-stream' }));
    }
    return webdavMkcol(profile, relPath);
  }
  async function remove(profile, relPath) {
    return profile.type === 's3' ? s3Delete(profile, relPath) : webdavDelete(profile, relPath);
  }

  const STORAGE_KEY = 'kwikr_cloud_profiles';
  function loadProfiles() {
    try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]'); } catch (_) { return []; }
  }
  function saveProfiles(list) {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(list)); } catch (_) {}
  }

  const api = { list, get, put, mkdir, remove, signAwsV4, loadProfiles, saveProfiles };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrCloud = api;
})(typeof window !== 'undefined' ? window : globalThis);
