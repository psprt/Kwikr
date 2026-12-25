/**
 * Kwikr — Zero-Dependency AES-256-GCM Encrypted Host & Key Vault
 * Derives a 256-bit AES-GCM key via PBKDF2-SHA-256 (150,000 iterations).
 * Supports local save/unlock/lock plus cross-device encrypted JSON export/import.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  const STORAGE_KEY = 'kwikr_vault_v1';
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function b64e(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return btoa(s);
  }
  function b64d(b64) {
    const s = atob(b64);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }

  async function deriveVaultKey(passphrase, salt) {
    const base = await crypto.subtle.importKey('raw', enc.encode(String(passphrase || '')), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 150000, hash: 'SHA-256' },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptObj(passphrase, obj) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveVaultKey(passphrase, salt);
    const plain = enc.encode(JSON.stringify(obj));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
    return JSON.stringify({
      format: 'kwikr-vault-v1',
      salt: b64e(salt),
      iv: b64e(iv),
      ct: b64e(ct)
    });
  }

  async function decryptObj(passphrase, jsonStr) {
    const parsed = JSON.parse(String(jsonStr || ''));
    if (!parsed || parsed.format !== 'kwikr-vault-v1') throw new Error('Invalid vault format');
    const salt = b64d(parsed.salt);
    const iv = b64d(parsed.iv);
    const ct = b64d(parsed.ct);
    const key = await deriveVaultKey(passphrase, salt);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    return JSON.parse(dec.decode(plain));
  }

  let _unlockedData = null;
  let _passphrase = '';

  function hasVault() {
    try { return !!localStorage.getItem(STORAGE_KEY); } catch (_) { return false; }
  }
  function isUnlocked() { return _unlockedData !== null; }
  function getData() { return _unlockedData; }
  function lock() { _unlockedData = null; _passphrase = ''; }

  async function save(passphrase, data) {
    const pw = passphrase || _passphrase;
    if (!pw) throw new Error('Passphrase required');
    const payload = await encryptObj(pw, data);
    try { localStorage.setItem(STORAGE_KEY, payload); } catch (_) {}
    _passphrase = pw;
    _unlockedData = data;
    return payload;
  }

  async function unlock(passphrase) {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      _passphrase = passphrase;
      _unlockedData = { sshHosts: [], cloudProfiles: [], lanServices: [] };
      await save(passphrase, _unlockedData);
      return _unlockedData;
    }
    const obj = await decryptObj(passphrase, raw);
    _passphrase = passphrase;
    _unlockedData = obj;
    return obj;
  }

  function exportEncryptedJson() {
    return localStorage.getItem(STORAGE_KEY) || '';
  }

  async function importEncryptedJson(jsonStr, passphrase) {
    const obj = await decryptObj(passphrase, jsonStr);
    localStorage.setItem(STORAGE_KEY, String(jsonStr));
    _passphrase = passphrase;
    _unlockedData = obj;
    return obj;
  }

  const api = { hasVault, isUnlocked, getData, lock, save, unlock, exportEncryptedJson, importEncryptedJson, encryptObj, decryptObj };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrVault = api;
})(typeof window !== 'undefined' ? window : globalThis);
