/**
 * Kwikr — LAN / Homelab Service Dashboard & TCP Probe Client
 * Pairs seamlessly with `/api/probe` (public hosts on Pages edge; LAN hosts via `kwikr-server.mjs`).
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  const STORAGE_KEY = 'kwikr_lan_services';

  const DEFAULTS = [
    { id: 'def-router', name: 'Router', host: '192.168.1.1', port: 80, kind: 'http' },
    { id: 'def-nas', name: 'NAS Web', host: '192.168.1.10', port: 5000, kind: 'http' },
    { id: 'def-jupyter', name: 'Jupyter Lab', host: '127.0.0.1', port: 8888, kind: 'http' },
    { id: 'def-ollama', name: 'Ollama API', host: '127.0.0.1', port: 11434, kind: 'http' },
    { id: 'def-ssh', name: 'Homelab SSH', host: '192.168.1.20', port: 22, kind: 'ssh' }
  ];

  function loadServices() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) return JSON.parse(raw);
    } catch (_) {}
    return DEFAULTS.slice();
  }

  function saveServices(list) {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(list)); } catch (_) {}
  }

  async function probeService(host, port) {
    try {
      const res = await fetch(`/api/probe?host=${encodeURIComponent(host)}&port=${encodeURIComponent(port)}`, {
        cache: 'no-store'
      });
      const json = await res.json();
      return { ...json, status: res.status };
    } catch (err) {
      return { ok: false, host, port, error: String(err?.message || err) };
    }
  }

  const api = { loadServices, saveServices, probeService };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrLan = api;
})(typeof window !== 'undefined' ? window : globalThis);
