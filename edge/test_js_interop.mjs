#!/usr/bin/env node
/**
 * Real JS <-> Go E2EE Interoperability Test
 *
 * Loads the ACTUAL browser client `public/kwikr-protocol.js` (KwikrClient)
 * under Node 22 (with native WebSocket & WebCrypto) and talks directly to the
 * compiled Go `kwikr-edge` binary over WebSocket + KTP/1 v4.0 E2EE.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const KwikrProtocol = require(path.resolve(__dirname, '../public/kwikr-protocol.js'));

const BIN_PATH = path.join(__dirname, 'dist', 'kwikr-edge-linux-amd64');
assert.ok(fs.existsSync(BIN_PATH), `Missing compiled binary at ${BIN_PATH}`);

// Node 22 provides globalThis.WebSocket, crypto.subtle, Blob, File
if (typeof globalThis.Blob !== 'function' || typeof globalThis.File !== 'function') {
  throw new Error('Node 22+ with global Blob/File/WebSocket/WebCrypto is required');
}

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kwikr-edge-interop-'));
const driveDir = path.join(tmpRoot, 'drive');
const inboxDir = path.join(driveDir, 'Inbox');
fs.mkdirSync(inboxDir, { recursive: true });
fs.writeFileSync(path.join(driveDir, 'welcome.txt'), 'Hello from GL-MT5000 Edge!\n');

const edgeProc = spawn(BIN_PATH, [
  '-listen', '127.0.0.1:0',
  '-public', path.resolve(__dirname, '../public'),
  '-drive', driveDir,
  '-inbox', inboxDir,
  '-name', 'Interop Edge',
  '-space', 'INTEROP1',
], { stdio: ['ignore', 'pipe', 'pipe'] });

function waitForListening(proc) {
  return new Promise((resolve, reject) => {
    let logs = '';
    const timer = setTimeout(() => reject(new Error('Edge startup timeout\n' + logs)), 8000);
    const onData = (buf) => {
      const s = buf.toString('utf8');
      logs += s;
      const m = s.match(/listening on https?:\/\/([^:\s]+):(\d+)/i);
      if (m) {
        clearTimeout(timer);
        resolve({ host: m[1], port: Number(m[2]) });
      }
    };
    proc.stdout.on('data', onData);
    proc.stderr.on('data', onData);
    proc.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Edge exited early (${code})\n${logs}`));
    });
  });
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

let client = null;
try {
  const { port } = await waitForListening(edgeProc);
  const baseHttp = `http://127.0.0.1:${port}`;
  const wsUrl = `ws://127.0.0.1:${port}/ws`;

  // 1. Verify /api/health
  const healthRes = await fetch(`${baseHttp}/api/health`);
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.ok, true);
  assert.equal(health.edge, true);
  assert.equal(health.capabilities.drive, true);
  assert.equal(health.capabilities.inbox, true);
  assert.equal(health.capabilities.wol, true);
  console.log('[PASS] /api/health:', health.nodeName, health.capabilities);

  // 2. Connect real KwikrClient
  client = new KwikrProtocol.KwikrClient({
    deviceId: 'js-interop-node22',
    name: 'Node22-Browser',
    os: 'Linux',
    browser: 'Node22',
    space: 'INTEROP1',
    relayUrl: wsUrl,
    transportMode: 'relay',
    autoAcceptInSpace: true,
  });

  const drivePeer = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timed out waiting for EdgePeer drive announcement')), 6000);
    client.on('drive-peers', (list) => {
      if (Array.isArray(list) && list.length > 0 && list[0].active) {
        clearTimeout(t);
        resolve(list[0]);
      }
    });
    client.connect().catch(reject);
  });
  assert.equal(drivePeer.writable, true);
  console.log('[PASS] Discovered EdgePeer + Drive announce:', drivePeer.peerName, drivePeer.rootName);

  // 3. listRemoteDrive() returns pre-seeded file
  const rootList = await client.listRemoteDrive(drivePeer.peerId, '');
  const names = rootList.entries.map((e) => e.name);
  assert.ok(names.includes('welcome.txt'), `Expected welcome.txt in ${names}`);
  console.log('[PASS] listRemoteDrive:', names);

  // 4. createRemoteDriveDir() creates real directory on disk
  const mkdirRes = await client.createRemoteDriveDir(drivePeer.peerId, '', 'uploads');
  assert.equal(mkdirRes.ok, true);
  assert.ok(fs.statSync(path.join(driveDir, 'uploads')).isDirectory());
  console.log('[PASS] createRemoteDriveDir:', mkdirRes.path);

  // 5. uploadToRemoteDrive() uploads > 300 KB random binary across multiple KTP/1 chunks
  const uploadBuf = crypto.randomBytes(320 * 1024 + 333);
  const uploadHash = sha256Hex(uploadBuf);
  const uploadFile = new File([uploadBuf], 'interop-test.bin', { type: 'application/octet-stream' });
  const doneRes = await client.uploadToRemoteDrive(drivePeer.peerId, 'uploads', uploadFile);
  assert.equal(doneRes.ok, true);
  const diskBytes = fs.readFileSync(path.join(driveDir, 'uploads', 'interop-test.bin'));
  assert.equal(sha256Hex(diskBytes), uploadHash);
  console.log('[PASS] uploadToRemoteDrive (320 KiB+): SHA-256 verified on disk');

  // 6. fetchRemoteDriveFile() downloads uploaded file back through Go -> AES-256-GCM -> JS WebCrypto
  const downloadedTx = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timed out waiting for fetched file')), 10000);
    const handler = (tx) => {
      if (tx.direction === 'in' && tx.drivePath === 'uploads/interop-test.bin') {
        clearTimeout(t);
        resolve(tx);
      }
    };
    client.on('tx-complete', handler);
    client.fetchRemoteDriveFile(drivePeer.peerId, 'uploads/interop-test.bin').catch(reject);
  });
  assert.equal(downloadedTx.verified, true);
  assert.equal(downloadedTx.sha256, uploadHash);
  console.log('[PASS] fetchRemoteDriveFile: SHA-256 verified in JS WebCrypto');

  // 7. sendFiles() drops directly into Inbox + receives E2EE confirmation text
  const inboxBuf = Buffer.from('Dropped from browser to home router Inbox!\n');
  const inboxFile = new File([inboxBuf], 'drop-note.txt', { type: 'text/plain' });
  const inboxReply = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timed out waiting for Inbox confirmation')), 8000);
    client.on('text-msg', (m) => {
      if (m.text && m.text.includes('Saved to Inbox: drop-note.txt')) {
        clearTimeout(t);
        resolve(m);
      }
    });
    client.sendFiles(drivePeer.peerId, [inboxFile]).catch(reject);
  });
  assert.deepEqual(fs.readFileSync(path.join(inboxDir, 'drop-note.txt')), inboxBuf);
  console.log('[PASS] Drop-to-Home Inbox:', inboxReply.text);

  // 8. sendText('/status') receives E2EE status response
  const statusMsg = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timed out waiting for /status reply')), 5000);
    client.on('text-msg', (m) => {
      if (m.text && m.text.includes('Node: Interop Edge')) {
        clearTimeout(t);
        resolve(m);
      }
    });
    client.sendText(drivePeer.peerId, '/status').catch(reject);
  });
  assert.ok(statusMsg.text.includes('Drive: Home Drive'));
  console.log('[PASS] E2EE /status reply received');

  console.log('\nALL 8 REAL JS <-> GO KTP/1 v4.0 INTEROP CHECKS PASSED!');
} finally {
  if (client) {
    try { client.destroy(); } catch (_) {}
  }
  edgeProc.kill('SIGTERM');
  await new Promise((r) => edgeProc.once('exit', r));
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}
