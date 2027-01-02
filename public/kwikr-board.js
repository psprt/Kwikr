/**
 * Kwikr Control Board
 * Unified adapter auto-detecting Kwik Control API and standard External Controllers.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function () {
  'use strict';

  const app = window.kwikrApp;
  if (!app) return;
  const { $, t, toast, fmtBytes } = app;

  const PROFILES_KEY = 'kwikr_board_profiles';
  const LAST_KEY = 'kwikr_board_last';
  const GROUP_TYPES = new Set(['selector', 'urltest', 'fallback', 'smart', 'loadbalance', 'relay', 'url-test', 'load-balance']);
  const IS_SAFARI = /^((?!chrome|crios|fxios|android).)*safari/i.test(navigator.userAgent || '');
  const IS_IOS = /iPad|iPhone|iPod/i.test(navigator.userAgent || '') || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);

  const CHEV_SVG = '<svg class="kb-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>';

  const state = {
    inited: false,
    api: 'http://127.0.0.1:10811',
    secret: '',
    detectedCore: '',     // 'kwik' | 'sing-box' | 'mihomo' | 'clash' | 'external'
    detectedVersion: '',
    connected: false,
    statusKind: '',
    statusZh: '未连接',
    statusEn: 'Disconnected',
    subTab: 'overview',
    connTab: 'active',
    connTabUserChosen: false,
    sortNodesByDelay: false,
    chartPaused: false,
    connsPaused: false,
    logsPaused: false,
    expandedGroups: new Set(),
    groupsInitialized: false,
    es: null,
    wsTraffic: null,
    wsConns: null,
    wsLogs: null,
    wsMemory: null,
    pollTimer: null,
    extPollTimer: null,
    wsFallbackActive: false,
    prevUp: 0,
    prevDown: 0,
    prevTs: 0,
    memoryBytes: 0,
    txSeries: new Array(60).fill(0),
    rxSeries: new Array(60).fill(0),
    health: null,
    runtimeCfg: null,
    groups: [],
    kwikNodeTypes: {},
    proxiesMap: {},
    conns: [],
    closedConns: [],
    prevConnMap: new Map(),
    rules: [],
    ruleProviders: [],
    proxyProviders: [],
    logs: [],
    reqs: [],
    captures: [],
    mitmOn: false,
    sbEvents: [],
    ktpData: null,
    mode: 'rule',
    modes: ['rule', 'global', 'direct'],
    gatewayOn: false,
  };

  function esc(s) {
    return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function isBareHostname(h) {
    if (!h) return false;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':')) return false;
    return h !== 'localhost';
  }

  function normalizeApiUrl(raw) {
    let s = String(raw || '').trim();
    if (!s) return 'http://127.0.0.1:10811';
    if (!/^https?:\/\//i.test(s)) {
      const hasPort = /:\d+(\/|$)/.test(s);
      const hostOnly = s.split('/')[0].split(':')[0].toLowerCase();
      // On HTTPS, bare hostnames without port (e.g. Tailscale MagicDNS) default to https://
      if (location.protocol === 'https:' && !hasPort && isBareHostname(hostOnly)) {
        s = 'https://' + s;
      } else {
        s = 'http://' + s;
      }
    }
    return s.replace(/\/+$/, '');
  }

  function altCandidates(urlStr) {
    const cands = [];
    try {
      const u = new URL(urlStr);
      // 1. Safari / HTTPS loopback fallback: 127.0.0.1 / [::1] -> localhost
      if (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === '[::1]' || u.hostname === '::1')) {
        const lu = new URL(urlStr);
        lu.hostname = 'localhost';
        cands.push(lu.toString().replace(/\/+$/, ''));
      }
      // 2. Non-numeric hostname upgrade: only upgrade http:// -> https:// on HTTPS pages; never downgrade https:// -> http://
      if (isBareHostname(u.hostname)) {
        if (location.protocol === 'https:' && u.protocol === 'http:') {
          const upgraded = new URL(urlStr);
          upgraded.protocol = 'https:';
          cands.push(upgraded.toString().replace(/\/+$/, ''));
        } else if (location.protocol !== 'https:') {
          const flipped = new URL(urlStr);
          flipped.protocol = u.protocol === 'https:' ? 'http:' : 'https:';
          cands.push(flipped.toString().replace(/\/+$/, ''));
        }
      }
    } catch (_) {}
    return cands;
  }

  function baseUrl() {
    return (state.api || '').trim().replace(/\/+$/, '');
  }

  function wsUrl(path) {
    const b = baseUrl();
    const u = b.replace(/^https:\/\//i, 'wss://').replace(/^http:\/\//i, 'ws://') + path;
    if (!state.secret) return u;
    return u + (u.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.secret);
  }

  function headersFor(core, hasBody) {
    const h = {};
    if (hasBody) h['Content-Type'] = 'application/json';
    if (state.secret) {
      // Standard Authorization Bearer avoids CORS preflight failures on external controllers;
      // Kwik also accepts Authorization: Bearer natively.
      h['Authorization'] = 'Bearer ' + state.secret;
    }
    return h;
  }

  // Safe text-first parser: handles 204 No Content and empty bodies without throwing SyntaxError!
  async function req(core, method, path, body, timeoutMs) {
    const ctrl = new AbortController();
    const tid = setTimeout(() => ctrl.abort(), timeoutMs || 8000);
    try {
      const opts = {
        method,
        headers: headersFor(core, body !== undefined),
        signal: ctrl.signal,
      };
      if (body !== undefined) {
        opts.body = typeof body === 'string' ? body : JSON.stringify(body);
      }
      const res = await fetch(baseUrl() + path, opts);
      const raw = await res.text();
      let data = raw;
      if (raw && raw.trim()) {
        try { data = JSON.parse(raw); } catch (_) {}
      } else {
        data = null;
      }
      if (!res.ok) {
        const msg = (data && typeof data === 'object' && (data.error || data.message)) || ('HTTP ' + res.status);
        throw new Error(msg);
      }
      return data;
    } finally {
      clearTimeout(tid);
    }
  }

  function setStatus(kind, zh, en) {
    state.statusKind = kind || '';
    state.statusZh = zh;
    state.statusEn = en;
    const dot = $('kb-conn-dot');
    const lbl = $('kb-conn-label');
    if (dot) dot.className = 'conn-dot ' + state.statusKind;
    if (lbl) lbl.textContent = t(zh, en);
  }

  function coreDisplayName(kind) {
    switch (kind) {
      case 'kwik': return 'Kwik';
      case 'sing-box': return 'sing-box';
      case 'mihomo': return 'Mihomo';
      case 'clash': return 'Clash';
      case 'external': return 'Controller';
      default: return '';
    }
  }

  function formatCleanVersion(kind, rawVer) {
    const label = coreDisplayName(kind);
    const v = String(rawVer || '').trim();
    if (!v) return label;
    const low = v.toLowerCase();
    if (label && low.startsWith(label.toLowerCase())) return v;
    if (low.startsWith('sing-box') || low.startsWith('mihomo') || low.startsWith('clash')) return v;
    return label ? `${label} ${v}` : v;
  }

  function showMixedHint(show) {
    const el = $('kb-mixed-hint');
    if (el) el.style.display = show ? 'block' : 'none';
  }

  function syncMixedHint(urlStr) {
    const normalized = normalizeApiUrl(urlStr);
    const shouldShow = location.protocol === 'https:' && /^http:\/\//i.test(normalized);
    showMixedHint(shouldShow);
    const openBtn = $('kb-btn-open-ui');
    if (openBtn) {
      if (shouldShow && /^http:\/\//i.test(normalized)) {
        openBtn.href = normalized.replace(/\/+$/, '') + '/ui/';
        openBtn.style.display = 'inline-flex';
      } else {
        openBtn.style.display = 'none';
      }
    }
  }

  function isMixedContentRisk(urlStr) {
    if (location.protocol !== 'https:') return false;
    try {
      const u = new URL(urlStr);
      if (u.protocol !== 'http:') return false;
      const h = u.hostname;
      if (h === 'localhost') return false;
      // Safari treats 127.0.0.1 / [::1] differently from localhost under mixed-content checks
      if (IS_SAFARI && (h === '127.0.0.1' || h === '::1' || h === '[::1]')) return true;
      return h !== '127.0.0.1' && h !== '::1' && h !== '[::1]';
    } catch (_) {
      return false;
    }
  }

  function disconnect() {
    if (state.es) { state.es.close(); state.es = null; }
    for (const key of ['wsTraffic', 'wsConns', 'wsLogs', 'wsMemory']) {
      if (state[key]) { try { state[key].close(); } catch (_) {} state[key] = null; }
    }
    if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
    if (state.extPollTimer) { clearInterval(state.extPollTimer); state.extPollTimer = null; }
    state.wsFallbackActive = false;
    state.connected = false;
    state.groupsInitialized = false;
    state.connTabUserChosen = false;
    state.prevConnMap = new Map();
  }

  function switchSubTab(sub) {
    state.subTab = sub;
    document.querySelectorAll('.kb-subtab[data-kb-tab]').forEach((b) => {
      b.classList.toggle('active', b.dataset.kbTab === sub);
    });
    document.querySelectorAll('.kb-panel').forEach((p) => {
      p.classList.toggle('active', p.id === 'kb-panel-' + sub);
    });
    if (sub === 'overview') drawSpark();
  }

  function updateCoreUI() {
    const isKwik = state.detectedCore === 'kwik';
    const hasCore = Boolean(state.detectedCore);
    if ($('kb-kwik-controls')) $('kb-kwik-controls').style.display = isKwik ? 'flex' : 'none';
    if ($('kb-ext-controls')) $('kb-ext-controls').style.display = (!isKwik && hasCore) ? 'flex' : 'none';
    if ($('kb-extras-kwik')) $('kb-extras-kwik').style.display = isKwik ? 'flex' : 'none';
    if ($('kb-extras-ext')) $('kb-extras-ext').style.display = (!isKwik && hasCore) ? 'flex' : 'none';
    const badge = $('kb-core-badge');
    if (badge) {
      if (!hasCore) {
        badge.style.display = 'none';
        badge.textContent = '';
      } else {
        badge.style.display = 'inline-flex';
        badge.className = 'kb-badge info';
        badge.textContent = coreDisplayName(state.detectedCore);
      }
    }
  }

  /* ---------------- Accurate Silent Auto-Detection ---------------- */
  async function detectCore() {
    // 1. Probe Kwik /health
    try {
      const h = await req('kwik', 'GET', '/health', undefined, 2500);
      if (h && typeof h === 'object' && ('inbounds' in h || 'outbounds' in h || 'sandbox_active' in h)) {
        return { kind: 'kwik', version: h.version || '', health: h };
      }
    } catch (_) {}

    // 2. Probe External Controller /version + /configs in parallel
    const [verRes, cfgRes] = await Promise.allSettled([
      req('external', 'GET', '/version', undefined, 3000),
      req('external', 'GET', '/configs', undefined, 3000),
    ]);
    if (verRes.status === 'fulfilled' && verRes.value && typeof verRes.value === 'object' && 'version' in verRes.value) {
      const v = verRes.value;
      const cfg = (cfgRes.status === 'fulfilled' && cfgRes.value && typeof cfgRes.value === 'object') ? cfgRes.value : {};
      const vs = String(v.version || '').toLowerCase();
      let kind = 'clash';
      if (vs.includes('sing-box')) {
        kind = 'sing-box';
      } else if (vs.includes('mihomo') || (v.meta === true && ('mixed-port' in cfg || 'socks-port' in cfg || 'bind-address' in cfg))) {
        kind = 'mihomo';
      } else if (v.meta === true) {
        kind = 'sing-box';
      }
      return { kind, version: String(v.version || ''), cfg };
    }
    throw new Error(t('无法识别控制器 API（请检查地址、Secret 与 CORS）', 'Could not detect controller API (check URL, secret, and CORS)'));
  }

  /* ---------------- Connect ---------------- */
  async function connect() {
    disconnect();
    state.api = normalizeApiUrl($('kb-api-inp')?.value || '');
    if ($('kb-api-inp')) $('kb-api-inp').value = state.api;
    state.secret = ($('kb-secret-inp')?.value || '').trim();
    try {
      localStorage.setItem(LAST_KEY, JSON.stringify({ api: state.api, secret: state.secret }));
    } catch (_) {}

    syncMixedHint(state.api);
    setStatus('', '连接中…', 'Connecting…');
    try {
      let det;
      let autoSwitched = false;
      try {
        det = await detectCore();
      } catch (firstErr) {
        const origApi = state.api;
        const cands = altCandidates(origApi);
        let recovered = false;
        for (const alt of cands) {
          state.api = alt;
          try {
            det = await detectCore();
            autoSwitched = true;
            recovered = true;
            if ($('kb-api-inp')) $('kb-api-inp').value = alt;
            try { localStorage.setItem(LAST_KEY, JSON.stringify({ api: alt, secret: state.secret })); } catch (_) {}
            break;
          } catch (_) {}
        }
        if (!recovered) {
          state.api = origApi;
          throw firstErr;
        }
      }
      state.detectedCore = det.kind;
      state.detectedVersion = det.version;
      state.connected = true;
      state.expandedGroups = new Set();
      state.groupsInitialized = false;
      state.connTabUserChosen = false;
      state.connTab = 'active';
      syncMixedHint(state.api);
      updateCoreUI();
      if (det.kind === 'kwik') {
        await connectKwik(det.health);
      } else {
        await connectExternalController(det.cfg);
      }
      const label = coreDisplayName(det.kind);
      setStatus('ok', `已连接 · ${label}`, `Connected · ${label}`);
      if (autoSwitched) {
        toast(t(`已自动切换为 ${state.api}（适配 Safari 本地连接）`, `Auto-switched to ${state.api} for Safari compatibility`));
      } else {
        toast(`${t('已连接', 'Connected')}: ${formatCleanVersion(det.kind, det.version)}`);
      }
    } catch (err) {
      state.connected = false;
      state.detectedCore = '';
      updateCoreUI();
      setStatus('err', '连接失败', 'Failed');
      if (isMixedContentRisk(state.api) || (location.protocol === 'https:' && /^http:\/\//i.test(state.api))) {
        syncMixedHint(state.api);
      }
      toast(`${t('连接失败', 'Connect failed')}: ${err?.message || err}`);
    }
  }

  /* ---------------- Kwik Adapter ---------------- */
  async function connectKwik(initialHealth) {
    state.kwikNodeTypes = {};
    renderKwikHealth(initialHealth || await req('kwik', 'GET', '/health'));
    req('kwik', 'GET', '/proxies').then((p) => {
      const pm = (p && p.proxies) || {};
      const nt = {};
      Object.keys(pm).forEach((k) => { if (pm[k] && pm[k].type) nt[k] = pm[k].type; });
      state.kwikNodeTypes = nt;
      state.groups.forEach((g) => (g.members || []).forEach((m) => {
        if (m && nt[m.name]) m.type = nt[m.name];
      }));
      renderGroups();
    }).catch(() => {});
    await Promise.allSettled([
      refreshKwikConns(),
      refreshKwikReqs(),
      refreshKwikMetrics(),
      refreshKwikKtp(),
      refreshKwikSandbox(),
      refreshKwikCaptures(),
      refreshKwikBenchHistory(),
      refreshKwikSubs(),
      refreshKwikCacheEBPF(),
      refreshKwikAIGateway(),
      refreshKwikHITL(),
    ]);
    const es = new EventSource(baseUrl() + '/events' + (state.secret ? '?secret=' + encodeURIComponent(state.secret) : ''));
    es.addEventListener('metrics', (e) => {
      try { renderKwikHealth(JSON.parse(e.data)); } catch (_) {}
    });
    es.addEventListener('reload_error', (e) => {
      try {
        const d = JSON.parse(e.data || '{}');
        showKwikReloadAlert(d.error || 'Reload dry-run failed; active router preserved');
      } catch (_) { showKwikReloadAlert(e.data || 'Reload failed'); }
    });
    es.addEventListener('reload', () => {
      hideKwikReloadAlert();
    });
    es.addEventListener('sandbox_approval_pending', () => { refreshKwikHITL().catch(() => {}); });
    es.addEventListener('sandbox_approval_resolved', () => { refreshKwikHITL().catch(() => {}); });
    es.addEventListener('request', (e) => {
      try {
        state.reqs.unshift(JSON.parse(e.data));
        if (state.reqs.length > 150) state.reqs.pop();
        if (!state.logsPaused) {
          renderRulesAndLogs();
        }
      } catch (_) {}
    });
    es.addEventListener('gateway', (e) => {
      try {
        const g = JSON.parse(e.data);
        state.gatewayOn = Boolean(g.enabled);
        updateGatewayBtn();
      } catch (_) {}
    });
    es.addEventListener('mode', (e) => {
      try {
        const m = JSON.parse(e.data);
        if (m.mode) state.mode = String(m.mode).trim();
        if (Array.isArray(m.modes) && m.modes.length) state.modes = m.modes;
        renderKwikModeButtons();
      } catch (_) {}
    });
    es.onerror = () => setStatus('err', 'SSE 重连中', 'SSE Reconnecting');
    es.onopen = () => setStatus('ok', '已连接 · Kwik', 'Connected · Kwik');
    state.es = es;
    state.pollTimer = setInterval(() => {
      if (state.connected && state.detectedCore === 'kwik' && !state.connsPaused) {
        refreshKwikConns().catch(() => {});
      }
    }, 2500);
  }

  function showKwikReloadAlert(msg) {
    const el = $('kb-reload-alert');
    const txt = $('kb-reload-alert-msg');
    if (txt) txt.textContent = String(msg || 'Reload failed');
    if (el) el.style.display = 'flex';
  }

  function hideKwikReloadAlert() {
    const el = $('kb-reload-alert');
    if (el) el.style.display = 'none';
  }

  async function refreshKwikHITL() {
    const r = await req('kwik', 'GET', '/sandbox/approvals');
    renderKwikHITL((r && r.approvals) || []);
  }

  function renderKwikHITL(list) {
    const el = $('kb-hitl-alert');
    const msg = $('kb-hitl-alert-msg');
    const acts = $('kb-hitl-actions');
    if (!el || !msg || !acts) return;
    if (!Array.isArray(list) || list.length === 0) { el.style.display = 'none'; return; }
    const item = list[0];
    msg.textContent = `${item.target || item.host} (${list.length} pending)`;
    acts.innerHTML = '';
    [['allow_once', t('一次', 'Once')], ['allow_10m', '10m'], ['allow_1h', '1h'], ['deny', t('拒绝', 'Deny')]].forEach(([dec, label]) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = dec === 'deny' ? 'pill-btn' : 'btn primary';
      b.style.cssText = 'height:26px;font-size:11px;padding:0 10px;';
      b.textContent = label;
      b.onclick = async () => {
        try {
          await req('kwik', 'POST', '/sandbox/decide', { id: item.id, decision: dec });
          refreshKwikHITL().catch(() => {});
        } catch (err) { toast(err?.message || String(err)); }
      };
      acts.appendChild(b);
    });
    el.style.display = 'flex';
  }

  async function refreshKwikAIGateway() {
    const box = $('kb-ai-gw-box');
    if (!box) return;
    const [lRes, dRes, cRes] = await Promise.allSettled([
      req('kwik', 'GET', '/llm/stats'),
      req('kwik', 'GET', '/dlp/stats'),
      req('kwik', 'GET', '/mitm/cassette'),
    ]);
    const l = lRes.status === 'fulfilled' && lRes.value && lRes.value.stats ? lRes.value.stats : {};
    const d = dRes.status === 'fulfilled' && dRes.value && dRes.value.stats ? dRes.value.stats : {};
    const c = cRes.status === 'fulfilled' && cRes.value && cRes.value.cassette ? cRes.value.cassette : { mode: 'off' };
    const cost = Number(l.estimated_cost_usd || 0).toFixed(4);
    const ttft = Number(l.avg_ttft_ms || 0).toFixed(1);
    const tps = Number(l.avg_tokens_per_sec || 0).toFixed(1);
    box.innerHTML = `<div>LLM: ${l.enabled ? 'on' : 'off'} · req=${l.requests || 0} · tokens=${l.total_tokens || 0} (in=${l.prompt_tokens || 0}/out=${l.completion_tokens || 0}) · cost=$${cost} · TTFT=${ttft}ms · ${tps} tok/s · 429=${l.rate_limited || 0} · retries=${l.retries || 0}</div>`
      + `<div>DLP: mode=${esc(d.mode || 'off')} · scanned=${d.scanned || 0} · hits=${d.hits || 0} · redacted=${d.redacted || 0} · blocked=${d.blocked || 0}</div>`
      + `<div>Cassette: mode=${esc(c.mode || 'off')} · entries=${c.entries || 0} · rec=${c.recorded || 0} · replay=${c.replayed || 0} · miss=${c.replay_miss || 0}${c.path ? ' · ' + esc(c.path) : ''}</div>`;
  }

  async function refreshKwikBenchHistory() {
    const r = await req('kwik', 'GET', '/bench/history');
    renderKwikBenchHistory((r && r.history) || []);
  }

  function fmtBenchDelta(cur, prev) {
    if (!prev || !isFinite(prev) || prev <= 0) return '';
    const pct = ((cur - prev) / prev) * 100;
    const color = pct >= 0 ? '#34d399' : '#f87171';
    return ` <span style="color:${color};font-weight:600;">(${pct >= 0 ? '+' : ''}${pct.toFixed(1)}%)</span>`;
  }

  async function refreshKwikSubs() {
    const r = await req('kwik', 'GET', '/subscriptions');
    renderKwikSubs((r && r.subscriptions) || []);
  }

  function renderKwikSubs(list) {
    const box = $('kb-subs-box');
    if (!box) return;
    if (!Array.isArray(list) || list.length === 0) {
      box.innerHTML = `<div class="kb-muted">${esc(t('未配置远程订阅源。', 'No remote subscription feeds configured.'))}</div>`;
      return;
    }
    const rows = list.map((f) => {
      const badgeColor = f.rolled_back ? '#f59e0b' : (f.last_error ? '#f87171' : '#34d399');
      const badgeTxt = f.rolled_back ? 'rolled back' : (f.last_error ? 'error' : 'ok');
      const ts = f.last_ok_at ? String(f.last_ok_at).replace('T', ' ').slice(0, 19) : '—';
      return `<tr>
        <td class="kb-mono">${esc(f.tag)}</td>
        <td class="kb-mono">${esc(f.group_tag || '—')}</td>
        <td class="kb-mono">${f.node_count || 0}</td>
        <td><span style="font-size:11px;font-weight:700;color:${badgeColor};">${badgeTxt}</span>${f.last_error ? ` <span class="kb-muted">${esc(f.last_error)}</span>` : ''}</td>
        <td class="kb-mono kb-muted">${esc(ts)}</td>
        <td><button type="button" class="pill-btn" style="height:26px;font-size:11px;" data-kb-sub-ref="${esc(f.tag)}">${esc(t('刷新', 'Refresh'))}</button></td>
      </tr>`;
    }).join('');
    box.innerHTML = `<table class="kb-table"><thead><tr><th>TAG</th><th>GROUP</th><th>NODES</th><th>STATUS</th><th>LAST OK</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
    box.querySelectorAll('[data-kb-sub-ref]').forEach((b) => {
      b.onclick = async () => {
        const tag = b.getAttribute('data-kb-sub-ref');
        b.disabled = true;
        try {
          const r = await req('kwik', 'POST', '/subscriptions/refresh?tag=' + encodeURIComponent(tag), {});
          renderKwikSubs((r && r.subscriptions) || []);
          toast(`${tag}: ${r?.applied_nodes ?? 0} nodes`);
        } catch (err) { toast(err?.message || String(err)); }
        finally { b.disabled = false; }
      };
    });
  }

  async function refreshKwikCacheEBPF() {
    const box = $('kb-cache-ebpf-box');
    if (!box) return;
    const [cRes, eRes] = await Promise.allSettled([
      req('kwik', 'GET', '/cache/status'),
      req('kwik', 'GET', '/ebpf/status'),
    ]);
    const c = cRes.status === 'fulfilled' && cRes.value && cRes.value.cache ? cRes.value.cache : {};
    const e = eRes.status === 'fulfilled' && eRes.value ? eRes.value : {};
    const cLine = c.enabled
      ? `cache_file: ${esc(c.path || 'enabled')} · FakeIP4=${c.fakeip4_entries || 0} · FakeIP6=${c.fakeip6_entries || 0} · DNS=${c.dns_entries || 0} · Selected=${c.selected_groups || 0} · Bench=${c.bench_runs || 0}`
      : `cache_file: disabled · FakeIP4=${c.dns_fakeip_enabled ? 'on' : 'off'} · FakeIP6=${c.dns_fakeip6_enabled ? 'on' : 'off'}`;
    const eLine = `eBPF: active=${Boolean(e.active)} · supported=${Boolean(e.supported)} · kernel=${esc(e.kernel || '—')} · ${esc(e.reason || 'ok')}`;
    box.innerHTML = `<div>${cLine}</div><div>${eLine}</div>`;
  }

  function renderKwikBenchTrendSVG(list) {
    const wrap = $('kb-bench-trend');
    if (!wrap) return;
    if (!Array.isArray(list) || list.length < 2) { wrap.style.display = 'none'; wrap.innerHTML = ''; return; }
    const byPath = (r) => { const m = {}; ((r && r.results) || []).forEach((x) => { m[x.path] = x.throughput_mib_s || 0; }); return m; };
    const spPts = list.map((r) => byPath(r)['tcp-splice'] || 0);
    const tuPts = list.map((r) => byPath(r)['tun-userspace'] || 0);
    const maxV = Math.max(1, ...spPts, ...tuPts);
    const W = 640, H = 96, pad = 10;
    const toXY = (vals) => vals.map((v, i) => {
      const x = pad + (i / Math.max(1, vals.length - 1)) * (W - pad * 2);
      const y = H - pad - (v / maxV) * (H - pad * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(' ');
    wrap.style.display = 'block';
    wrap.innerHTML = `<div class="kb-mono kb-muted" style="display:flex;justify-content:space-between;font-size:11px;margin-bottom:4px;">
      <span><span style="color:#38bdf8;">●</span> tcp-splice &nbsp; <span style="color:#10b981;">●</span> tun-userspace</span>
      <span>max ${maxV.toFixed(0)} MiB/s (${list.length} runs)</span>
    </div>
    <svg viewBox="0 0 ${W} ${H}" style="width:100%;height:96px;background:var(--surface);border:1px solid var(--line);border-radius:10px;">
      <polyline fill="none" stroke="#38bdf8" stroke-width="2.2" points="${toXY(spPts)}"/>
      <polyline fill="none" stroke="#10b981" stroke-width="2.2" points="${toXY(tuPts)}"/>
    </svg>`;
  }

  function renderKwikBenchHistory(list) {
    renderKwikBenchTrendSVG(list);
    const box = $('kb-bench-hist');
    if (!box) return;
    if (!Array.isArray(list) || list.length === 0) {
      box.innerHTML = `<div class="kb-muted">${esc(t('暂无历史记录，点击右上角运行基准。', 'No benchmark runs yet. Click Run Bench.'))}</div>`;
      return;
    }
    const rows = list.slice().reverse().map((rep, idx, arr) => {
      const prev = arr[idx + 1];
      const byPath = (r) => {
        const m = {};
        ((r && r.results) || []).forEach((x) => { m[x.path] = x; });
        return m;
      };
      const curM = byPath(rep);
      const prvM = prev ? byPath(prev) : {};
      const sp = curM['tcp-splice']; const psp = prvM['tcp-splice'];
      const tu = curM['tun-userspace']; const ptu = prvM['tun-userspace'];
      const ts = String(rep.timestamp || '').replace('T', ' ').slice(0, 19);
      const ratio = rep.throughput_ratio_splice_vs_tun ? `${rep.throughput_ratio_splice_vs_tun.toFixed(2)}x` : '—';
      return `<tr>
        <td class="kb-mono kb-muted">${esc(ts || '—')}</td>
        <td class="kb-mono">${sp ? sp.throughput_mib_s.toFixed(1) + fmtBenchDelta(sp.throughput_mib_s, psp && psp.throughput_mib_s) : '—'}</td>
        <td class="kb-mono">${tu ? tu.throughput_mib_s.toFixed(1) + fmtBenchDelta(tu.throughput_mib_s, ptu && ptu.throughput_mib_s) : '—'}</td>
        <td class="kb-mono">${ratio}</td>
        <td class="kb-mono">${sp ? sp.latency_p50_ms.toFixed(3) : '—'} / ${tu ? tu.latency_p50_ms.toFixed(3) : '—'}</td>
        <td class="kb-mono">${sp ? Math.round(sp.allocs_per_mib) : '—'} / ${tu ? Math.round(tu.allocs_per_mib) : '—'}</td>
      </tr>`;
    }).join('');
    box.innerHTML = `<table class="kb-table"><thead><tr><th>TIME</th><th>SPLICE MiB/s</th><th>TUN MiB/s</th><th>RATIO</th><th>p50 (ms)</th><th>Alloc/MiB</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  function renderKwikHealth(h) {
    state.health = h;
    const now = Date.now();
    const up = Number(h.total_up_bytes) || 0;
    const down = Number(h.total_down_bytes) || 0;
    if (state.prevTs > 0 && now > state.prevTs) {
      const dt = (now - state.prevTs) / 1000;
      pushTraffic(Math.max(0, (up - state.prevUp) / dt), Math.max(0, (down - state.prevDown) / dt));
    }
    state.prevUp = up;
    state.prevDown = down;
    state.prevTs = now;
    state.gatewayOn = Boolean(h.gateway_active);
    updateGatewayBtn();
    if (h.reload && h.reload.last_error) showKwikReloadAlert(h.reload.last_error);
    else if (h.reload && !h.reload.last_error) hideKwikReloadAlert();
    if (h.outbound_mode) state.mode = String(h.outbound_mode).trim();
    if (Array.isArray(h.outbound_modes) && h.outbound_modes.length) {
      state.modes = h.outbound_modes;
    }
    renderKwikModeButtons();
    const ts = (h.tun_stats && h.tun_stats[0]) || { active_tcp: 0, active_udp: 0, dns_queries: 0, ipv6_packets: 0 };
    updateStatsCards({
      totalTx: up,
      totalRx: down,
      connsActive: h.active_connections || 0,
      connsSub: `${h.total_connections || 0} ${t('累计', 'total')}`,
      extraLabel: 'TUN / IPv6 / DNS',
      extraVal: `${ts.active_tcp || 0} / ${ts.active_udp || 0}`,
      extraSub: `DNS ${ts.dns_queries || 0} · v6 ${ts.ipv6_packets || 0}`,
      ver: formatCleanVersion('kwik', h.version),
      verSub: `up ${h.uptime_sec || 0}s · reloads ${h.reload_count || 0}`,
    });
    const prevDelay = new Map();
    state.groups.forEach((g) => (g.members || []).forEach((m) => {
      if (m && typeof m.delay === 'number') prevDelay.set(g.name + '\0' + m.name, m.delay);
    }));
    state.groups = (h.groups || []).map((g, idx) => {
      if (!state.groupsInitialized && idx < 2) state.expandedGroups.add(g.tag);
      return {
        name: g.tag,
        type: g.type,
        now: g.active || g.selected || '',
        members: (g.members || []).map((m) => {
          const name = typeof m === 'string' ? m : (m && (m.tag || m.name) || '');
          const lat = (m && typeof m === 'object' && typeof m.latency_ms === 'number' && m.latency_ms > 0)
            ? m.latency_ms
            : (prevDelay.has(g.tag + '\0' + name) ? prevDelay.get(g.tag + '\0' + name) : null);
          return { name, type: (m && m.type) || (state.kwikNodeTypes && state.kwikNodeTypes[name]) || 'outbound', delay: lat };
        }).filter((m) => m.name),
      };
    });
    state.groupsInitialized = true;
    renderGroups();
  }

  async function refreshKwikConns() {
    const d = await req('kwik', 'GET', '/connections');
    state.conns = (d?.connections || []).map((c) => ({
      id: c.id,
      net: c.network,
      target: `${c.host}:${c.port}`,
      rule: c.rule_summary || '—',
      chain: c.outbound,
      up: c.up_bytes || 0,
      down: c.down_bytes || 0,
      ageSec: Math.round((c.duration_ms || 0) / 1000),
      startMs: Date.now() - (c.duration_ms || 0),
    }));
    renderConns();
  }

  async function refreshKwikReqs() {
    const d = await req('kwik', 'GET', '/requests?limit=100');
    state.reqs = d?.requests || [];
    const seen = new Set();
    state.closedConns = state.reqs.filter((r) => {
      if (!r || r.status === 'open' || (r.id && seen.has(r.id))) return false;
      if (r.id) seen.add(r.id);
      return true;
    }).slice(0, 100).map((r) => ({
      id: r.id,
      net: r.network || 'tcp',
      target: `${r.host}:${r.port}`,
      rule: r.rule_summary || r.status || '—',
      chain: r.outbound,
      up: r.up_bytes || 0,
      down: r.down_bytes || 0,
      ageSec: Math.round((r.duration_ms || 0) / 1000),
      startMs: r.time ? Date.parse(r.time) || 0 : 0,
    }));
    renderRulesAndLogs();
    renderConns();
  }

  async function refreshKwikMetrics() {
    const txt = await req('kwik', 'GET', '/metrics');
    if ($('kb-metrics-box')) $('kb-metrics-box').textContent = typeof txt === 'string' ? txt : JSON.stringify(txt, null, 2);
  }

  async function refreshKwikKtp() {
    state.ktpData = await req('kwik', 'GET', '/ktp/status');
    renderKwikExtras();
  }

  async function refreshKwikSandbox() {
    const d = await req('kwik', 'GET', '/sandbox/audit?limit=80');
    state.sbEvents = d?.events || [];
    renderKwikExtras();
  }

  async function refreshKwikCaptures() {
    const [st, caps] = await Promise.allSettled([
      req('kwik', 'GET', '/mitm/status'),
      req('kwik', 'GET', '/mitm/captures?limit=60'),
    ]);
    if (st.status === 'fulfilled' && st.value) {
      state.mitmOn = Boolean(st.value.enabled);
      if ($('kb-btn-mitm-toggle')) $('kb-btn-mitm-toggle').textContent = 'MITM: ' + (state.mitmOn ? 'ON' : 'OFF');
    }
    if (caps.status === 'fulfilled' && caps.value) {
      state.captures = caps.value.captures || [];
    }
    renderKwikCaptures();
  }

  function renderDiffCards(diffs) {
    if (!Array.isArray(diffs) || !diffs.length) return '';
    return diffs.map((d) => `<div class="kb-diff">
      <div class="kb-diff-hdr"><span>${esc(d.target || 'diff')}</span><span>${esc(d.rule_name || '')}</span></div>
      ${d.before ? `<div class="kb-diff-del">- ${esc(d.before)}</div>` : ''}
      ${d.after ? `<div class="kb-diff-add">+ ${esc(d.after)}</div>` : ''}
    </div>`).join('');
  }

  function renderKwikCaptures() {
    const box = $('kb-caps-list');
    if (!box) return;
    const rwOnly = Boolean($('kb-chk-rw-only')?.checked);
    const list = (state.captures || []).filter((c) => !rwOnly || c.rewritten);
    box.innerHTML = list.length ? list.map((c) => `
      <div class="kb-cap-item">
        <div class="row-wrap" style="justify-content:space-between;gap:6px;align-items:center;">
          <div class="row-wrap" style="gap:5px;align-items:center;">
            <span class="kb-badge info">${esc(c.method)}</span>
            <span class="kb-badge ${c.status >= 400 ? 'err' : 'ok'}">${c.status || 0}</span>
            ${c.rewritten ? `<span class="kb-badge warn">REWRITTEN</span>` : ''}
            ${c.conn_id ? `<button type="button" class="pill-btn" data-kb-trace="${esc(c.conn_id)}" style="height:22px;font-size:10.5px;">#${esc(c.conn_id)}</button>` : ''}
          </div>
          <span class="kb-muted kb-mono">${c.ttfb_ms ? 'TTFB ' + c.ttfb_ms + 'ms' : (c.duration_ms || 0) + 'ms'}</span>
        </div>
        <div class="kb-mono" style="font-size:11.5px;word-break:break-all;">${esc(c.url || '')}</div>
        ${renderDiffCards(c.rewrite_diffs)}
      </div>
    `).join('') : `<div class="kb-muted" style="padding:6px;">${t('暂无抓包记录', 'No captures yet')}</div>`;
    box.querySelectorAll('[data-kb-trace]').forEach((b) => {
      b.onclick = () => openKwikTrace(b.dataset.kbTrace);
    });
  }

  function closeKwikTrace() {
    $('kb-trace-backdrop')?.classList.remove('open');
    $('kb-trace-drawer')?.classList.remove('open');
  }

  async function openKwikTrace(id) {
    if (!id) return;
    if ($('kb-trace-title')) $('kb-trace-title').textContent = `ConnTrace #${id}`;
    if ($('kb-trace-sub')) $('kb-trace-sub').textContent = t('加载中…', 'Loading…');
    if ($('kb-trace-body')) $('kb-trace-body').innerHTML = `<div class="kb-muted">${t('正在拉取生命周期事件…', 'Loading lifecycle events…')}</div>`;
    $('kb-trace-backdrop')?.classList.add('open');
    $('kb-trace-drawer')?.classList.add('open');
    try {
      const res = await req('kwik', 'GET', `/connections/${encodeURIComponent(id)}/trace`);
      const tr = res?.trace || {};
      const subs = Array.isArray(res?.sub_requests) ? res.sub_requests : [];
      if ($('kb-trace-sub')) $('kb-trace-sub').textContent = `${tr.network || 'tcp'} ${tr.host || ''}:${tr.port || ''} → ${tr.outbound || '—'}`;
      const pills = [
        `<span class="kb-badge ${tr.status === 'error' ? 'err' : (tr.status === 'open' ? 'ok' : 'info')}">${esc(tr.status || '—')}</span>`,
        tr.rule_summary ? `<span class="kb-badge muted">${esc(tr.rule_summary)}</span>` : '',
        tr.dns_ms ? `<span class="kb-badge warn">DNS ${tr.dns_ms}ms</span>` : '',
        tr.dial_ms ? `<span class="kb-badge ok">Dial ${tr.dial_ms}ms</span>` : '',
        `<span class="kb-badge info">${fmtBytes(tr.up_bytes || 0)} / ${fmtBytes(tr.down_bytes || 0)}</span>`,
      ].filter(Boolean).join(' ');
      const events = Array.isArray(tr.events) ? tr.events : [];
      const tlHtml = events.length ? `<div class="kb-tl">${events.map((ev) => {
        const ph = String(ev.phase || '').toLowerCase();
        const cls = ph === 'error' || ph === 'killed' ? 'err' : (ph === 'dial' || ph === 'mitm' ? 'ok' : (ph === 'dns' ? 'warn' : ''));
        return `<div class="kb-tl-item"><span class="kb-tl-dot ${cls}"></span><div class="row-wrap" style="gap:8px;font-size:11.5px;"><strong class="kb-mono" style="text-transform:uppercase;">${esc(ev.phase)}</strong><span class="kb-muted kb-mono">+${ev.offset_ms || 0}ms</span></div><div class="kb-mono" style="font-size:11.5px;color:var(--ink-2);word-break:break-word;">${esc(ev.detail || '')}</div></div>`;
      }).join('')}</div>` : `<div class="kb-muted">${t('暂无事件', 'No trace events')}</div>`;
      const subsHtml = subs.length ? `<div><strong>${t('关联子请求 (MITM)', 'Sub-Requests (MITM)')} (${subs.length})</strong>${subs.map((s) => `
        <div class="kb-cap-item" style="margin-top:6px;">
          <div class="row-wrap" style="justify-content:space-between;gap:6px;">
            <div class="row-wrap" style="gap:5px;"><span class="kb-badge muted">#${s.seq || s.id}</span><span class="kb-badge info">${esc(s.method)}</span><span class="kb-badge ${s.status >= 400 ? 'err' : 'ok'}">${s.status || 0}</span>${s.rewritten ? `<span class="kb-badge warn">REWRITTEN</span>` : ''}</div>
            <span class="kb-muted kb-mono">${s.ttfb_ms ? 'TTFB ' + s.ttfb_ms + 'ms' : (s.duration_ms || 0) + 'ms'}</span>
          </div>
          <div class="kb-mono" style="font-size:11.5px;word-break:break-all;">${esc(s.url || '')}</div>
          ${renderDiffCards(s.rewrite_diffs)}
        </div>`).join('')}</div>` : `<div class="kb-muted">${t('暂无关联 HTTP/HTTPS 子请求', 'No correlated MITM sub-requests')}</div>`;
      if ($('kb-trace-body')) $('kb-trace-body').innerHTML = `<div class="row-wrap" style="gap:6px;">${pills}</div><strong>${t('生命周期时间线', 'Lifecycle Timeline')}</strong>${tlHtml}${subsHtml}`;
    } catch (err) {
      if ($('kb-trace-sub')) $('kb-trace-sub').textContent = t('拉取失败', 'Failed');
      if ($('kb-trace-body')) $('kb-trace-body').innerHTML = `<div class="kb-mono" style="color:var(--danger);">${esc(err?.message || err)}</div>`;
    }
  }

  /* ---------------- External Controller Adapter ---------------- */
  async function connectExternalController(initialCfg) {
    state.runtimeCfg = initialCfg || {};
    state.mode = String(state.runtimeCfg.mode || 'rule').trim() || 'rule';
    state.modes = extractModes(state.runtimeCfg, []);
    renderModeButtons();
    renderExternalConfigInspector();

    const [proxiesRes, rulesRes, rpRes, ppRes] = await Promise.allSettled([
      req(state.detectedCore, 'GET', '/proxies'),
      req(state.detectedCore, 'GET', '/rules'),
      req(state.detectedCore, 'GET', '/providers/rules'),
      req(state.detectedCore, 'GET', '/providers/proxies'),
    ]);
    if (proxiesRes.status === 'fulfilled' && proxiesRes.value) {
      parseExternalProxies(proxiesRes.value.proxies || {});
    }
    if (rulesRes.status === 'fulfilled' && rulesRes.value) {
      state.rules = rulesRes.value.rules || [];
    }
    // Re-sync mode list using both /configs mode-list and any custom mode rules
    state.modes = extractModes(state.runtimeCfg, state.rules);
    renderModeButtons();
    state.ruleProviders = (rpRes.status === 'fulfilled' && rpRes.value && rpRes.value.providers)
      ? Object.entries(rpRes.value.providers).map(([name, info]) => ({ kind: 'rule', name, ...info }))
      : [];
    state.proxyProviders = (ppRes.status === 'fulfilled' && ppRes.value && ppRes.value.providers)
      ? Object.entries(ppRes.value.providers).map(([name, info]) => ({ kind: 'proxy', name, ...info }))
      : [];

    updateStatsCards({
      totalTx: 0,
      totalRx: 0,
      connsActive: 0,
      connsSub: 'WS live',
      extraLabel: t('模式 / 内存', 'Mode / Memory'),
      extraVal: state.mode.toUpperCase(),
      extraSub: `${state.rules.length} ${t('条规则', 'rules')}`,
      ver: formatCleanVersion(state.detectedCore, state.detectedVersion),
      verSub: coreDisplayName(state.detectedCore),
    });
    renderGroups();
    renderRulesAndLogs();
    renderProviders();

    function startExternalPolling() {
      if (state.extPollTimer || state.wsFallbackActive) return;
      state.wsFallbackActive = true;
      refreshExternalConns().catch(() => {});
      state.extPollTimer = setInterval(() => {
        if (!state.connected || state.detectedCore === 'kwik' || state.connsPaused) return;
        refreshExternalConns().catch(() => {});
      }, 2000);
    }

    // Open WebSockets for traffic, connections, logs, memory (with automatic HTTP polling fallback for Safari)
    let trafficWsOpened = false;
    try {
      const wt = new WebSocket(wsUrl('/traffic'));
      wt.onopen = () => { trafficWsOpened = true; };
      wt.onmessage = (e) => {
        try {
          const d = JSON.parse(e.data);
          pushTraffic(Number(d.up) || 0, Number(d.down) || 0);
        } catch (_) {}
      };
      wt.onerror = () => { if (!trafficWsOpened) startExternalPolling(); };
      state.wsTraffic = wt;
    } catch (_) {
      startExternalPolling();
    }

    let connsWsOpened = false;
    try {
      const wc = new WebSocket(wsUrl('/connections'));
      wc.onopen = () => { connsWsOpened = true; };
      wc.onmessage = (e) => {
        if (state.connsPaused) return;
        try { parseExternalConns(JSON.parse(e.data)); } catch (_) {}
      };
      wc.onerror = () => { if (!connsWsOpened) startExternalPolling(); };
      state.wsConns = wc;
    } catch (_) {
      startExternalPolling();
    }

    try {
      const wl = new WebSocket(wsUrl('/logs?level=info'));
      wl.onmessage = (e) => {
        if (state.logsPaused) return;
        try {
          const d = JSON.parse(e.data);
          state.logs.unshift({
            time: new Date().toTimeString().slice(0, 8),
            level: String(d.type || 'info').toLowerCase(),
            payload: String(d.payload || ''),
          });
          if (state.logs.length > 250) state.logs.pop();
          if (state.subTab === 'logs') renderLogs();
        } catch (_) {}
      };
      state.wsLogs = wl;
    } catch (_) {}

    try {
      const wm = new WebSocket(wsUrl('/memory'));
      wm.onmessage = (e) => {
        try {
          const d = JSON.parse(e.data);
          state.memoryBytes = Number(d.inuse) || 0;
          const el = $('kb-st-extra-sub');
          if (el && state.memoryBytes > 0) {
            el.textContent = `${fmtBytes(state.memoryBytes)} · ${state.rules.length} ${t('规则', 'rules')}`;
          }
        } catch (_) {}
      };
      state.wsMemory = wm;
    } catch (_) {}
  }

  function parseExternalProxies(map) {
    state.proxiesMap = map || {};
    const orderFromGlobal = Array.isArray(map?.GLOBAL?.all) ? map.GLOBAL.all : [];
    const seen = new Set();
    const orderedNames = [];
    for (const n of orderFromGlobal) {
      if (map[n] && !seen.has(n)) { seen.add(n); orderedNames.push(n); }
    }
    for (const n of Object.keys(map)) {
      if (n !== 'GLOBAL' && !seen.has(n)) { seen.add(n); orderedNames.push(n); }
    }
    if (map.GLOBAL && !seen.has('GLOBAL')) orderedNames.push('GLOBAL');

    const groups = [];
    for (const name of orderedNames) {
      const item = map[name];
      if (!item || typeof item !== 'object') continue;
      const typ = String(item.type || '').toLowerCase();
      if (!GROUP_TYPES.has(typ) && !Array.isArray(item.all)) continue;
      const members = (item.all || []).map((m) => {
        const node = map[m] || {};
        const hist = Array.isArray(node.history) ? node.history : [];
        const last = hist.length ? hist[hist.length - 1] : null;
        return {
          name: m,
          type: node.type || 'Node',
          delay: last && typeof last.delay === 'number' ? last.delay : null,
        };
      });
      groups.push({ name, type: item.type || 'Selector', now: item.now || '', members });
    }
    // Keep primary groups expanded on first load only; never snap back open after user collapses all
    if (!state.groupsInitialized) {
      groups.forEach((g, idx) => {
        if ((g.name !== 'GLOBAL' && idx < 4) || (g.name === 'GLOBAL' && String(state.mode).toLowerCase() === 'global')) {
          state.expandedGroups.add(g.name);
        }
      });
      state.groupsInitialized = true;
    }
    state.groups = groups;
  }

  async function refreshExternalProxies() {
    const p = await req(state.detectedCore, 'GET', '/proxies');
    if (p && p.proxies) parseExternalProxies(p.proxies);
    renderGroups();
  }

  function parseExternalConns(d) {
    const up = Number(d.uploadTotal) || 0;
    const down = Number(d.downloadTotal) || 0;
    const list = Array.isArray(d.connections) ? d.connections : [];
    const nextMap = new Map();
    const formatted = list.map((c) => {
      const md = c.metadata || {};
      const host = md.host || md.destinationIP || '?';
      const port = md.destinationPort || '';
      const chain = Array.isArray(c.chains) ? c.chains.slice().reverse().join(' → ') : '';
      const startMs = c.start ? Date.parse(c.start) : Date.now();
      const item = {
        id: c.id,
        net: md.network || md.type || 'tcp',
        target: port ? `${host}:${port}` : host,
        process: md.process || md.processPath || '',
        rule: [c.rule, c.rulePayload].filter(Boolean).join(': ') || '—',
        chain,
        up: c.upload || 0,
        down: c.download || 0,
        ageSec: Math.max(0, Math.round((Date.now() - startMs) / 1000)),
        startMs,
      };
      nextMap.set(c.id, item);
      return item;
    });
    // Track recently closed connections
    for (const [id, prev] of state.prevConnMap.entries()) {
      if (!nextMap.has(id)) {
        state.closedConns.unshift(prev);
        if (state.closedConns.length > 100) state.closedConns.pop();
      }
    }
    // When polling fallback is active, synthesize live TX/RX throughput from total counters
    if (state.wsFallbackActive) {
      const now = Date.now();
      if (state.prevTs > 0 && now > state.prevTs) {
        const dt = (now - state.prevTs) / 1000;
        pushTraffic(Math.max(0, (up - state.prevUp) / dt), Math.max(0, (down - state.prevDown) / dt));
      }
      state.prevUp = up;
      state.prevDown = down;
      state.prevTs = now;
    }
    state.prevConnMap = nextMap;
    state.conns = formatted;
    if ($('kb-st-total')) $('kb-st-total').textContent = `${t('累计', 'Total')} ${fmtBytes(up)} / ${fmtBytes(down)}`;
    if ($('kb-st-conns')) $('kb-st-conns').textContent = String(formatted.length);
    if ($('kb-st-conns-sub')) $('kb-st-conns-sub').textContent = `${state.closedConns.length} ${t('已关闭', 'closed')}`;
    renderConns();
  }

  async function refreshExternalConns() {
    const d = await req(state.detectedCore, 'GET', '/connections');
    if (d && typeof d === 'object') parseExternalConns(d);
  }

  function renderExternalConfigInspector() {
    const cfg = state.runtimeCfg || {};
    if ($('kb-cfg-out')) $('kb-cfg-out').textContent = JSON.stringify(cfg, null, 2);
    if ($('kb-chk-allowlan')) $('kb-chk-allowlan').checked = Boolean(cfg['allow-lan']);
    if ($('kb-cfg-loglevel') && cfg['log-level']) $('kb-cfg-loglevel').value = String(cfg['log-level']).toLowerCase();
  }

  function extractModes(cfg, rules) {
    const rawList = Array.isArray(cfg?.['mode-list'])
      ? cfg['mode-list']
      : (Array.isArray(cfg?.modes) ? cfg.modes : []);
    const seen = new Set();
    const out = [];
    const add = (val) => {
      const m = String(val ?? '').trim();
      if (!m) return;
      const key = m.toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      out.push(m);
    };
    for (const item of rawList) add(item);
    if (out.length === 0) {
      for (const fallback of ['rule', 'global', 'direct']) add(fallback);
    }
    // Safety net: also discover custom mode values referenced in /rules
    if (Array.isArray(rules)) {
      for (const r of rules) {
        const typ = String(r?.type || '').toLowerCase();
        if (typ.endsWith('mode')) {
          add(r?.payload);
        }
      }
    }
    add(cfg?.mode);
    add(state.mode);
    return out;
  }

  function formatModeLabel(m) {
    const s = String(m || '').trim();
    if (!s) return '';
    if (/^[a-z]/.test(s) && s === s.toLowerCase()) {
      return s.charAt(0).toUpperCase() + s.slice(1);
    }
    return s;
  }

  function renderKwikModeButtons() {
    const wrap = $('kb-kwik-mode-buttons');
    if (!wrap) return;
    const modes = Array.isArray(state.modes) && state.modes.length ? state.modes : ['rule', 'global', 'direct'];
    const cur = String(state.mode || 'rule').trim().toLowerCase();
    wrap.innerHTML = modes.map((m) => `
      <button type="button" class="pill-btn kb-mode-btn${String(m).trim().toLowerCase() === cur ? ' active' : ''}" data-kb-kwik-mode="${esc(m)}" style="height:28px;font-size:11.5px;">${esc(formatModeLabel(m))}</button>
    `).join('');
    wrap.querySelectorAll('[data-kb-kwik-mode]').forEach((btn) => {
      btn.onclick = async () => {
        const mode = btn.dataset.kbKwikMode;
        if (!mode || !state.connected || state.detectedCore !== 'kwik') return;
        try {
          const r = await req('kwik', 'POST', '/mode', { mode });
          if (r && r.mode) state.mode = String(r.mode).trim();
          else state.mode = mode;
          if (r && Array.isArray(r.modes)) state.modes = r.modes;
          renderKwikModeButtons();
          toast(`${t('已切换模式', 'Mode set')}: ${formatModeLabel(state.mode)}`);
        } catch (err) {
          toast(`${t('切换模式失败', 'Mode switch failed')}: ${err?.message || err}`);
        }
      };
    });
  }

  function renderModeButtons() {
    const wrap = $('kb-mode-buttons');
    if (!wrap) return;
    const modes = Array.isArray(state.modes) && state.modes.length ? state.modes : ['rule', 'global', 'direct'];
    wrap.innerHTML = modes.map((m) => `
      <button type="button" class="pill-btn kb-mode-btn" data-kb-mode="${esc(m)}" style="height:28px;font-size:11.5px;">${esc(formatModeLabel(m))}</button>
    `).join('');
    wrap.querySelectorAll('.kb-mode-btn').forEach((btn) => {
      btn.onclick = async () => {
        const mode = btn.dataset.kbMode;
        if (!mode || !state.connected || state.detectedCore === 'kwik') return;
        try {
          await req(state.detectedCore, 'PATCH', '/configs', { mode });
          state.mode = mode;
          if (state.runtimeCfg && typeof state.runtimeCfg === 'object') {
            state.runtimeCfg.mode = mode;
            renderExternalConfigInspector();
          }
          updateModeButtons();
          toast(`${t('已切换模式', 'Mode set')}: ${formatModeLabel(mode)}`);
        } catch (err) {
          toast(`${t('切换模式失败', 'Mode switch failed')}: ${err?.message || err}`);
        }
      };
    });
    updateModeButtons();
  }

  async function refreshExternalConfig() {
    const cfg = await req(state.detectedCore, 'GET', '/configs');
    if (cfg && typeof cfg === 'object') {
      state.runtimeCfg = cfg;
      if (cfg.mode) state.mode = String(cfg.mode).trim();
      state.modes = extractModes(cfg, state.rules);
      renderModeButtons();
      renderExternalConfigInspector();
    }
  }

  /* ---------------- Rendering ---------------- */
  function pushTraffic(tx, rx) {
    if (state.chartPaused) return;
    state.txSeries.push(tx); state.txSeries.shift();
    state.rxSeries.push(rx); state.rxSeries.shift();
    if ($('kb-st-rate')) $('kb-st-rate').textContent = `${fmtBytes(tx)}/s · ${fmtBytes(rx)}/s`;
    drawSpark();
  }

  function updateStatsCards(s) {
    const map = {
      'kb-st-total': `${t('累计', 'Total')} ${fmtBytes(s.totalTx)} / ${fmtBytes(s.totalRx)}`,
      'kb-st-conns': String(s.connsActive),
      'kb-st-conns-sub': s.connsSub,
      'kb-st-extra-label': s.extraLabel,
      'kb-st-extra': s.extraVal,
      'kb-st-extra-sub': s.extraSub,
      'kb-st-ver': s.ver,
      'kb-st-ver-sub': s.verSub,
    };
    for (const [id, val] of Object.entries(map)) {
      if ($(id)) $(id).textContent = val;
    }
  }

  function updateGatewayBtn() {
    if (!$('kb-btn-gateway')) return;
    $('kb-btn-gateway').textContent = state.gatewayOn ? t('网关模式: 开', 'Gateway: ON') : t('网关模式: 关', 'Gateway: OFF');
  }

  function updateModeButtons() {
    const cur = String(state.mode || '').trim().toLowerCase();
    document.querySelectorAll('.kb-mode-btn').forEach((b) => {
      b.classList.toggle('active', String(b.dataset.kbMode || '').trim().toLowerCase() === cur);
    });
    if ($('kb-st-extra') && state.detectedCore && state.detectedCore !== 'kwik') {
      $('kb-st-extra').textContent = String(state.mode || '').toUpperCase();
    }
  }

  function drawSpark() {
    const c = $('kb-spark');
    if (!c) return;
    const ctx = c.getContext('2d');
    const w = c.width, h = c.height;
    ctx.clearRect(0, 0, w, h);
    const maxVal = Math.max(1024, ...state.txSeries, ...state.rxSeries) * 1.15;
    const cs = getComputedStyle(document.documentElement);
    const lineCol = cs.getPropertyValue('--line').trim() || 'rgba(128,128,128,0.2)';
    const mutedCol = cs.getPropertyValue('--muted').trim() || '#666';
    const txCol = cs.getPropertyValue('--ok').trim() || '#059669';
    const rxCol = cs.getPropertyValue('--accent').trim() || '#0284C7';
    ctx.strokeStyle = lineCol; ctx.lineWidth = 1;
    for (let i = 1; i < 4; i++) {
      const y = (h / 4) * i;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    }
    const drawSeries = (arr, col, fillAlpha) => {
      ctx.beginPath();
      arr.forEach((v, i) => {
        const x = (i / (arr.length - 1)) * w;
        const y = h - 8 - (v / maxVal) * (h - 24);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = col; ctx.lineWidth = 2.1; ctx.stroke();
      ctx.lineTo(w, h); ctx.lineTo(0, h); ctx.closePath();
      ctx.save(); ctx.globalAlpha = fillAlpha; ctx.fillStyle = col; ctx.fill(); ctx.restore();
    };
    drawSeries(state.rxSeries, rxCol, 0.14);
    drawSeries(state.txSeries, txCol, 0.10);
    ctx.fillStyle = mutedCol;
    ctx.font = '11px ui-monospace, monospace';
    ctx.fillText(fmtBytes(maxVal) + '/s', 8, 15);
  }

  function renderGroups() {
    const el = $('kb-groups');
    if (!el) return;
    const q = ($('kb-node-filter')?.value || '').trim().toLowerCase();
    const canTest = Boolean(state.detectedCore);
    const filtered = state.groups.map((g) => {
      const groupHit = !q || g.name.toLowerCase().includes(q);
      let members = g.members.filter((m) => groupHit || m.name.toLowerCase().includes(q));
      if (state.sortNodesByDelay) {
        members = members.slice().sort((a, b) => {
          const da = a.delay && a.delay > 0 ? a.delay : 999999;
          const db = b.delay && b.delay > 0 ? b.delay : 999999;
          return da - db;
        });
      }
      return { ...g, members };
    }).filter((g) => !q || g.name.toLowerCase().includes(q) || g.members.length > 0);

    if (!filtered.length) {
      el.innerHTML = `<div class="kb-card kb-muted">${t('暂无策略组或无匹配节点', 'No policy groups or matching nodes')}</div>`;
      return;
    }

    el.innerHTML = filtered.map((g) => {
      const expanded = state.expandedGroups.has(g.name) || Boolean(q);
      return `<div class="kb-group ${expanded ? 'expanded' : ''}" data-kb-gcard="${esc(g.name)}">
        <div class="kb-group-hdr" role="button" tabindex="0" data-kb-toggle="${esc(g.name)}">
          <div class="kb-group-left">
            ${CHEV_SVG}
            <strong style="font-size:13.5px;">${esc(g.name)}</strong>
            <span class="kb-badge info">${esc(g.type)}</span>
            <span class="kb-badge muted">${g.members.length}</span>
            <span class="kb-badge ok kb-mono" style="max-width:200px;overflow:hidden;text-overflow:ellipsis;">${esc(g.now || '—')}</span>
          </div>
          <div class="kb-group-right">
            ${canTest ? `<button type="button" class="pill-btn" data-kb-test-grp="${esc(g.name)}" style="height:26px;font-size:11px;">${t('测速', 'Test')}</button>` : ''}
          </div>
        </div>
        <div class="kb-group-body">
          <div class="kb-node-grid">
            ${g.members.map((m) => {
              const dCls = m.delay === 0 ? 'err' : m.delay && m.delay < 150 ? 'ok' : m.delay && m.delay < 400 ? 'warn' : m.delay ? 'err' : '';
              const dTxt = m.delay === null ? '' : m.delay === 0 ? 'timeout' : `${m.delay}ms`;
              const isAct = m.name === g.now;
              return `<div class="kb-node ${isAct ? 'active' : ''}" role="button" tabindex="0" data-kb-grp="${esc(g.name)}" data-kb-mem="${esc(m.name)}">
                <div class="kb-node-name" title="${esc(m.name)}">${esc(m.name)}</div>
                <div class="kb-node-meta">
                  <span>${esc(m.type || 'Node')}</span>
                  ${canTest
                    ? `<button type="button" class="kb-node-ping ${dCls}" data-kb-ping="${esc(m.name)}" data-kb-ping-grp="${esc(g.name)}" title="Ping">${dTxt || 'ping'}</button>`
                    : `<span class="kb-delay ${dCls}">${dTxt}</span>`}
                </div>
              </div>`;
            }).join('')}
          </div>
        </div>
      </div>`;
    }).join('');

    el.querySelectorAll('[data-kb-toggle]').forEach((hdr) => {
      hdr.onclick = (e) => {
        if (e.target.closest('[data-kb-test-grp]')) return;
        const name = hdr.dataset.kbToggle;
        if (state.expandedGroups.has(name)) state.expandedGroups.delete(name);
        else state.expandedGroups.add(name);
        hdr.closest('.kb-group')?.classList.toggle('expanded');
      };
    });
    el.querySelectorAll('[data-kb-test-grp]').forEach((btn) => {
      btn.onclick = (e) => { e.stopPropagation(); testGroupDelay(btn.dataset.kbTestGrp); };
    });
    el.querySelectorAll('[data-kb-ping]').forEach((btn) => {
      btn.onclick = (e) => { e.stopPropagation(); testSingleNode(btn.dataset.kbPingGrp, btn.dataset.kbPing); };
    });
    el.querySelectorAll('[data-kb-grp]').forEach((card) => {
      card.onclick = () => selectMember(card.dataset.kbGrp, card.dataset.kbMem);
    });
  }

  async function selectMember(group, member) {
    try {
      if (state.detectedCore === 'kwik') {
        await req('kwik', 'POST', '/select', { group, outbound: member });
      } else {
        await req(state.detectedCore, 'PUT', '/proxies/' + encodeURIComponent(group), { name: member });
        refreshExternalProxies().catch(() => {});
      }
      const g = state.groups.find((x) => x.name === group);
      if (g) g.now = member;
      renderGroups();
      toast(`${group} → ${member}`);
    } catch (err) {
      toast(`${t('切换失败', 'Switch failed')}: ${err?.message || err}`);
    }
  }

  function delayTestUrl() {
    const raw = ($('kb-test-url')?.value || '').trim();
    if (raw) return raw;
    return state.detectedCore === 'kwik' ? 'http://cp.cloudflare.com/generate_204' : 'https://www.gstatic.com/generate_204';
  }

  async function testSingleNode(groupName, nodeName) {
    const g = state.groups.find((x) => x.name === groupName);
    const m = g?.members.find((x) => x.name === nodeName);
    if (!m) return;
    try {
      const d = await req(state.detectedCore, 'GET', `/proxies/${encodeURIComponent(nodeName)}/delay?timeout=5000&url=${encodeURIComponent(delayTestUrl())}`, undefined, 6500);
      m.delay = (d && typeof d.delay === 'number') ? d.delay : 0;
    } catch (_) {
      m.delay = 0;
    }
    renderGroups();
  }

  async function testGroupDelay(groupName) {
    const g = state.groups.find((x) => x.name === groupName);
    if (!g) return;
    toast(`${t('测速中', 'Testing')}: ${groupName}…`);
    const url = delayTestUrl();
    // Try batch /group/{name}/delay first; fall back to per-node probes.
    let batchOK = false;
    try {
      const res = await req(state.detectedCore, 'GET', `/group/${encodeURIComponent(groupName)}/delay?timeout=5000&url=${encodeURIComponent(url)}`, undefined, 8000);
      if (res && typeof res === 'object' && Object.keys(res).length > 0) {
        g.members.forEach((m) => {
          if (typeof res[m.name] === 'number') m.delay = res[m.name];
        });
        batchOK = true;
      }
    } catch (_) {}
    if (!batchOK) {
      await Promise.allSettled(g.members.map(async (m) => {
        try {
          const d = await req(state.detectedCore, 'GET', `/proxies/${encodeURIComponent(m.name)}/delay?timeout=5000&url=${encodeURIComponent(url)}`, undefined, 6500);
          m.delay = (d && typeof d.delay === 'number') ? d.delay : 0;
        } catch (_) {
          m.delay = 0;
        }
      }));
    }
    renderGroups();
  }

  function renderConns() {
    const body = $('kb-conn-body');
    if (!body) return;
    if (state.detectedCore === 'kwik' && !state.connTabUserChosen && state.connTab === 'active' && !state.conns.length && state.closedConns.length) {
      state.connTab = 'closed';
    }
    const isClosed = state.connTab === 'closed';
    if ($('kb-conn-tab-active')) {
      $('kb-conn-tab-active').classList.toggle('active', !isClosed);
      $('kb-conn-tab-active').textContent = `${t('活跃', 'Active')} (${state.conns.length})`;
    }
    if ($('kb-conn-tab-closed')) {
      $('kb-conn-tab-closed').classList.toggle('active', isClosed);
      $('kb-conn-tab-closed').textContent = `${t('已关闭', 'Closed')} (${state.closedConns.length})`;
    }
    const src = isClosed ? state.closedConns : state.conns;
    const q = ($('kb-conn-filter')?.value || '').trim().toLowerCase();
    const sortBy = $('kb-conn-sort')?.value || 'time';
    let list = src.filter((c) => !q || `${c.target} ${c.chain} ${c.rule} ${c.process || ''}`.toLowerCase().includes(q));
    list = list.slice().sort((a, b) => {
      if (sortBy === 'down') return (b.down || 0) - (a.down || 0);
      if (sortBy === 'up') return (b.up || 0) - (a.up || 0);
      if (sortBy === 'host') return a.target.localeCompare(b.target);
      return (b.startMs || 0) - (a.startMs || 0);
    });
    body.innerHTML = list.length ? list.map((c) => `
      <tr>
        <td><span class="kb-badge info">${esc(c.net)}</span></td>
        <td class="kb-mono">${esc(c.target)}${c.process ? `<div class="kb-muted">${esc(c.process)}</div>` : ''}</td>
        <td class="kb-mono kb-muted">${esc(c.rule || '—')}</td>
        <td class="kb-mono">${esc(c.chain)}</td>
        <td class="kb-mono">${fmtBytes(c.up)} / ${fmtBytes(c.down)}</td>
        <td class="kb-mono">${c.ageSec || 0}s</td>
        <td>${state.detectedCore === 'kwik' ? `<button type="button" class="pill-btn" data-kb-trace="${esc(c.id)}" style="height:24px;font-size:11px;margin-right:4px;">Trace</button>` : ''}${isClosed ? '' : `<button type="button" class="pill-btn" data-kb-kill="${esc(c.id)}" style="height:24px;font-size:11px;color:var(--danger);">Kill</button>`}</td>
      </tr>
    `).join('') : `<tr><td colspan="7" class="kb-muted">${isClosed ? t('暂无已关闭连接', 'No closed connections') : t('暂无活跃连接', 'No active connections')}</td></tr>`;

    body.querySelectorAll('[data-kb-trace]').forEach((b) => {
      b.onclick = () => openKwikTrace(b.dataset.kbTrace);
    });
    body.querySelectorAll('[data-kb-kill]').forEach((b) => {
      b.onclick = async () => {
        const id = b.dataset.kbKill;
        try {
          await req(state.detectedCore, 'DELETE', '/connections/' + encodeURIComponent(id));
          if (state.detectedCore === 'kwik') refreshKwikConns();
          else refreshExternalConns();
        } catch (err) { toast(err?.message || String(err)); }
      };
    });
  }

  function renderRulesAndLogs() {
    const rBody = $('kb-rules-body');
    const rCount = $('kb-rules-count');
    const q = ($('kb-rules-filter')?.value || '').trim().toLowerCase();
    if (rBody) {
      if (state.detectedCore === 'kwik') {
        const list = state.reqs.filter((r) => !q || `${r.host} ${r.outbound} ${r.rule_summary}`.toLowerCase().includes(q));
        if (rCount) rCount.textContent = String(list.length);
        rBody.innerHTML = list.length ? list.slice(0, 120).map((r) => `
          <tr>
            <td class="kb-mono">${esc((r.time || '').slice(11, 19))}</td>
            <td class="kb-mono">${esc(r.host)}:${esc(r.port)}</td>
            <td class="kb-mono">${esc(r.outbound)}</td>
            <td class="kb-mono kb-muted">${esc(r.rule_summary || r.status || '—')}</td>
          </tr>
        `).join('') : `<tr><td colspan="4" class="kb-muted">${t('暂无请求日志', 'No request logs')}</td></tr>`;
      } else {
        const list = state.rules.filter((r) => !q || `${r.type} ${r.payload} ${r.proxy}`.toLowerCase().includes(q));
        if (rCount) rCount.textContent = String(list.length);
        rBody.innerHTML = list.length ? list.slice(0, 200).map((r) => `
          <tr>
            <td><span class="kb-badge info">${esc(r.type)}</span></td>
            <td class="kb-mono">${esc(r.payload)}</td>
            <td class="kb-mono">${esc(r.proxy)}</td>
            <td class="kb-mono kb-muted">${r.size !== undefined ? r.size : '—'}</td>
          </tr>
        `).join('') : `<tr><td colspan="4" class="kb-muted">${t('暂无规则', 'No rules loaded')}</td></tr>`;
      }
    }
    renderLogs();
  }

  function renderProviders() {
    const card = $('kb-providers-card');
    const listEl = $('kb-providers-list');
    if (!card || !listEl) return;
    const all = [...state.ruleProviders, ...state.proxyProviders];
    if (!all.length) {
      card.style.display = 'none';
      return;
    }
    card.style.display = 'block';
    listEl.innerHTML = all.map((p) => `
      <div class="kb-prof-row">
        <div>
          <strong>${esc(p.name)}</strong> <span class="kb-badge muted">${p.kind === 'rule' ? 'RULE' : 'PROXY'}</span>
          <div class="kb-muted kb-mono">${p.ruleCount ? p.ruleCount + ' rules' : (p.proxies ? p.proxies.length + ' nodes' : '')} ${p.updatedAt ? '· ' + esc(String(p.updatedAt).slice(0, 10)) : ''}</div>
        </div>
        <button type="button" class="pill-btn" data-kb-upd-prov="${esc(p.name)}" data-kb-upd-kind="${p.kind}" style="height:26px;font-size:11px;">${t('更新', 'Update')}</button>
      </div>
    `).join('');
    listEl.querySelectorAll('[data-kb-upd-prov]').forEach((b) => {
      b.onclick = async () => {
        const path = b.dataset.kbUpdKind === 'rule' ? '/providers/rules/' : '/providers/proxies/';
        try {
          await req(state.detectedCore, 'PUT', path + encodeURIComponent(b.dataset.kbUpdProv));
          toast(`${t('已更新', 'Updated')}: ${b.dataset.kbUpdProv}`);
        } catch (err) { toast(err?.message || String(err)); }
      };
    });
  }

  function renderLogs() {
    const box = $('kb-logs-list');
    if (!box) return;
    const lvl = $('kb-log-level')?.value || 'all';
    const q = ($('kb-log-filter')?.value || '').trim().toLowerCase();
    const list = state.logs.filter((l) => (lvl === 'all' || l.level === lvl) && (!q || l.payload.toLowerCase().includes(q)));
    box.innerHTML = list.length ? list.slice(0, 150).map((l) => {
      const cls = l.level === 'error' ? 'err' : l.level === 'warning' || l.level === 'warn' ? 'warn' : l.level === 'debug' ? 'muted' : 'info';
      return `<div class="kb-log-row"><span class="kb-muted">${esc(l.time)}</span><span class="kb-badge ${cls}">${esc(l.level.toUpperCase())}</span><span style="word-break:break-word;">${esc(l.payload)}</span></div>`;
    }).join('') : `<div class="kb-muted" style="padding:10px;">${t('暂无日志', 'No logs yet')}</div>`;
  }

  function renderKwikExtras() {
    if ($('kb-sb-body')) {
      $('kb-sb-body').innerHTML = state.sbEvents.length ? state.sbEvents.slice(0, 40).map((e) => `
        <tr>
          <td class="kb-mono">${esc((e.time || '').slice(11, 19))}</td>
          <td><span class="kb-badge ${e.allowed ? 'ok' : 'err'}">${e.allowed ? 'ALLOW' : 'DENY'}</span></td>
          <td class="kb-mono">${esc(e.target)}</td>
          <td class="kb-mono kb-muted">${esc(e.reason || '—')}</td>
        </tr>
      `).join('') : `<tr><td colspan="4" class="kb-muted">${t('暂无审计事件', 'No audit events')}</td></tr>`;
    }
    if ($('kb-ktp-caps') && state.ktpData) {
      const caps = state.ktpData.capabilities || {};
      $('kb-ktp-caps').innerHTML = Object.entries(caps).map(([k, v]) =>
        `<span class="kb-badge ${v ? 'ok' : 'warn'}">${esc(k)}:${v ? 'ON' : 'OFF'}</span>`
      ).join('') + (state.ktpData.directUpgraded ? `<span class="kb-badge info">direct:${state.ktpData.directUpgraded}</span>` : '');
    }
  }

  /* ---------------- Profiles ---------------- */
  function loadProfiles() {
    try { return JSON.parse(localStorage.getItem(PROFILES_KEY) || '[]'); } catch (_) { return []; }
  }
  function saveProfiles(arr) {
    try { localStorage.setItem(PROFILES_KEY, JSON.stringify(arr)); } catch (_) {}
  }
  function renderProfiles() {
    const el = $('kb-profiles-list');
    if (!el) return;
    const arr = loadProfiles();
    el.innerHTML = arr.length ? arr.map((p, i) => `
      <div class="kb-prof-row">
        <div><strong>${esc(p.name)}</strong><div class="kb-mono kb-muted">${esc(p.api)}</div></div>
        <div class="row-wrap" style="gap:6px;">
          <button type="button" class="pill-btn" data-kb-use="${i}" style="height:26px;font-size:11px;">${t('使用', 'Use')}</button>
          <button type="button" class="pill-btn" data-kb-del="${i}" style="height:26px;font-size:11px;color:var(--danger);">×</button>
        </div>
      </div>
    `).join('') : '';
    el.querySelectorAll('[data-kb-use]').forEach((b) => {
      b.onclick = () => {
        const p = loadProfiles()[Number(b.dataset.kbUse)];
        if (!p) return;
        $('kb-api-inp').value = p.api;
        $('kb-secret-inp').value = p.secret || '';
        connect();
      };
    });
    el.querySelectorAll('[data-kb-del]').forEach((b) => {
      b.onclick = () => {
        const list = loadProfiles();
        list.splice(Number(b.dataset.kbDel), 1);
        saveProfiles(list);
        renderProfiles();
      };
    });
  }

  function applyReactiveChrome() {
    setStatus(state.statusKind, state.statusZh, state.statusEn);
    updateGatewayBtn();
    if ($('kb-btn-sort-nodes')) $('kb-btn-sort-nodes').textContent = state.sortNodesByDelay ? t('排序: 延迟', 'Sort: Delay') : t('排序: 默认', 'Sort: Default');
    if ($('kb-btn-pause-chart')) $('kb-btn-pause-chart').textContent = state.chartPaused ? t('继续', 'Resume') : t('暂停', 'Pause');
    if ($('kb-btn-pause-conns')) $('kb-btn-pause-conns').textContent = state.connsPaused ? t('继续', 'Resume') : t('暂停', 'Pause');
    if ($('kb-btn-pause-logs')) $('kb-btn-pause-logs').textContent = state.logsPaused ? t('继续', 'Resume') : t('暂停', 'Pause');
    if ($('kb-secret-inp')) $('kb-secret-inp').placeholder = t('Secret（可选）', 'Secret (optional)');
    if ($('kb-node-filter')) $('kb-node-filter').placeholder = t('搜索策略组 / 节点…', 'Search groups / nodes…');
    if ($('kb-conn-filter')) $('kb-conn-filter').placeholder = t('筛选目标 / 规则 / 链路…', 'Filter host / rule / chain…');
    if ($('kb-log-filter')) $('kb-log-filter').placeholder = t('搜索日志…', 'Search logs…');
    if ($('kb-rules-filter')) $('kb-rules-filter').placeholder = t('筛选规则…', 'Filter rules…');
    renderGroups();
    renderConns();
    renderRulesAndLogs();
    renderProviders();
    renderProfiles();
    renderKwikExtras();
    drawSpark();
  }

  /* ---------------- Init ---------------- */
  function init() {
    if (state.inited) return;
    state.inited = true;

    try {
      const last = JSON.parse(localStorage.getItem(LAST_KEY) || '{}');
      if (last.api) state.api = last.api;
      if (last.secret) state.secret = last.secret;
    } catch (_) {}

    // Same-origin auto-detect when hosted directly under controller external_ui (e.g. http://127.0.0.1:9090/ui)
    const shouldAutoConnectSameOrigin = location.protocol === 'http:' &&
      (/^\/ui(\/|$)/i.test(location.pathname) || (location.port && location.port !== '80' && location.port !== '8080'));
    if (shouldAutoConnectSameOrigin && !localStorage.getItem(LAST_KEY)) {
      state.api = location.origin;
    }

    if ($('kb-api-inp')) {
      $('kb-api-inp').value = state.api;
      $('kb-api-inp').oninput = () => syncMixedHint($('kb-api-inp').value);
    }
    if ($('kb-secret-inp')) $('kb-secret-inp').value = state.secret;
    syncMixedHint(state.api);

    if ($('kb-btn-connect')) $('kb-btn-connect').onclick = connect;
    if ($('kb-api-inp')) $('kb-api-inp').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); connect(); } });
    if ($('kb-secret-inp')) $('kb-secret-inp').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); connect(); } });
    if ($('kb-dns-name')) $('kb-dns-name').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); $('kb-btn-dns-query')?.click(); } });
    if ($('kb-nl-inp')) $('kb-nl-inp').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); $('kb-btn-nl')?.click(); } });
    if ($('kb-exp-host')) $('kb-exp-host').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); $('kb-btn-explain')?.click(); } });

    ['kb-node-filter', 'kb-conn-filter', 'kb-rules-filter', 'kb-log-filter'].forEach((id) => {
      const el = $(id);
      if (!el) return;
      el.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
          el.value = '';
          el.dispatchEvent(new Event('input'));
          el.blur();
        }
      });
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && $('kb-trace-drawer')?.classList.contains('open')) { closeKwikTrace(); return; }
      const boardView = $('view-board');
      if (!boardView || !boardView.classList.contains('active')) return;
      const tag = (document.activeElement?.tagName || '').toLowerCase();
      const isTyping = tag === 'input' || tag === 'textarea' || tag === 'select';
      if (((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') || (!isTyping && e.key === '/')) {
        const filterMap = {
          policies: 'kb-node-filter',
          conns: 'kb-conn-filter',
          rules: 'kb-rules-filter',
          logs: 'kb-log-filter',
        };
        const targetId = filterMap[state.subTab];
        const targetEl = targetId ? $(targetId) : null;
        if (targetEl) {
          e.preventDefault();
          targetEl.focus();
          targetEl.select();
        }
      }
    });

    if ($('kb-btn-dl-offline')) $('kb-btn-dl-offline').onclick = async () => {
      try {
        const res = await fetch('./board.html');
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const blob = await res.blob();
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'index.html';
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
        toast(t('已下载离线面板 index.html', 'Downloaded Kwik Board index.html'));
      } catch (err) {
        toast(err?.message || String(err));
      }
    };
    if ($('kb-node-filter')) $('kb-node-filter').oninput = renderGroups;
    if ($('kb-conn-filter')) $('kb-conn-filter').oninput = renderConns;
    if ($('kb-conn-sort')) $('kb-conn-sort').onchange = renderConns;
    if ($('kb-rules-filter')) $('kb-rules-filter').oninput = renderRulesAndLogs;
    if ($('kb-log-level')) $('kb-log-level').onchange = renderLogs;
    if ($('kb-log-filter')) $('kb-log-filter').oninput = renderLogs;

    if ($('kb-btn-sort-nodes')) $('kb-btn-sort-nodes').onclick = () => { state.sortNodesByDelay = !state.sortNodesByDelay; applyReactiveChrome(); };
    if ($('kb-btn-expand-all')) $('kb-btn-expand-all').onclick = () => { state.groups.forEach((g) => state.expandedGroups.add(g.name)); renderGroups(); };
    if ($('kb-btn-collapse-all')) $('kb-btn-collapse-all').onclick = () => { state.expandedGroups.clear(); renderGroups(); };
    if ($('kb-btn-refresh-proxies')) $('kb-btn-refresh-proxies').onclick = () => {
      if (state.detectedCore === 'kwik') req('kwik', 'GET', '/health').then(renderKwikHealth).catch((e) => toast(e.message));
      else if (state.detectedCore) refreshExternalProxies().catch((e) => toast(e.message));
    };

    if ($('kb-btn-pause-chart')) $('kb-btn-pause-chart').onclick = () => { state.chartPaused = !state.chartPaused; applyReactiveChrome(); };
    if ($('kb-btn-pause-conns')) $('kb-btn-pause-conns').onclick = () => { state.connsPaused = !state.connsPaused; applyReactiveChrome(); };
    if ($('kb-btn-pause-logs')) $('kb-btn-pause-logs').onclick = () => { state.logsPaused = !state.logsPaused; applyReactiveChrome(); };
    if ($('kb-btn-clear-logs')) $('kb-btn-clear-logs').onclick = () => { state.logs = []; renderLogs(); };

    if ($('kb-conn-tab-active')) $('kb-conn-tab-active').onclick = () => {
      state.connTab = 'active';
      state.connTabUserChosen = true;
      $('kb-conn-tab-active').classList.add('active');
      $('kb-conn-tab-closed').classList.remove('active');
      renderConns();
    };
    if ($('kb-conn-tab-closed')) $('kb-conn-tab-closed').onclick = () => {
      state.connTab = 'closed';
      state.connTabUserChosen = true;
      $('kb-conn-tab-closed').classList.add('active');
      $('kb-conn-tab-active').classList.remove('active');
      renderConns();
    };

    if ($('kb-btn-save-prof')) $('kb-btn-save-prof').onclick = () => {
      const api = ($('kb-api-inp')?.value || '').trim();
      if (!api) return;
      const secret = ($('kb-secret-inp')?.value || '').trim();
      const label = state.detectedCore ? coreDisplayName(state.detectedCore) : 'API';
      const arr = loadProfiles();
      arr.push({ name: `${label} · ${api.replace(/^https?:\/\//, '')}`, api, secret });
      saveProfiles(arr);
      renderProfiles();
      toast(t('已保存后端节点', 'Backend saved'));
    };

    if ($('kb-btn-kill-all')) $('kb-btn-kill-all').onclick = async () => {
      try {
        if (state.detectedCore === 'kwik') { await req('kwik', 'POST', '/connections/kill', { id: 'all' }); refreshKwikConns(); }
        else { await req(state.detectedCore, 'DELETE', '/connections'); refreshExternalConns(); }
        toast(t('已断开全部连接', 'All connections killed'));
      } catch (err) { toast(err?.message || String(err)); }
    };

    if ($('kb-btn-reload')) $('kb-btn-reload').onclick = async () => {
      try {
        const r = await req('kwik', 'POST', '/reload', {});
        hideKwikReloadAlert();
        toast(`Reloaded #${r?.reload_count ?? 1}`);
      } catch (err) {
        showKwikReloadAlert(err?.message || String(err));
        toast(err?.message || String(err));
      }
    };
    if ($('kb-btn-retry-reload')) $('kb-btn-retry-reload').onclick = async () => {
      try {
        const r = await req('kwik', 'POST', '/reload', {});
        hideKwikReloadAlert();
        toast(`Reloaded #${r?.reload_count ?? 1}`);
      } catch (err) { showKwikReloadAlert(err?.message || String(err)); }
    };
    if ($('kb-btn-dismiss-reload')) $('kb-btn-dismiss-reload').onclick = hideKwikReloadAlert;
    if ($('kb-btn-run-bench')) $('kb-btn-run-bench').onclick = async () => {
      const btn = $('kb-btn-run-bench'); btn.disabled = true;
      try {
        const r = await req('kwik', 'POST', '/bench', { size_mb: 4, tun_mb: 1, lat_iters: 15 });
        renderKwikBenchHistory((r && r.history) || []);
        toast(t('基准测试完成', 'Benchmark finished'));
      } catch (err) { toast(err?.message || String(err)); }
      finally { btn.disabled = false; }
    };
    if ($('kb-btn-ref-bench')) $('kb-btn-ref-bench').onclick = () => refreshKwikBenchHistory().catch(() => {});
    if ($('kb-btn-ref-ai')) $('kb-btn-ref-ai').onclick = () => refreshKwikAIGateway().catch((err) => toast(err?.message || String(err)));
    if ($('kb-btn-cas-rec')) $('kb-btn-cas-rec').onclick = async () => {
      const p = prompt(t('录制 Cassette 文件路径：', 'Cassette file path to record:'), 'kwik-llm.cassette.json');
      if (!p) return;
      try { await req('kwik', 'POST', '/mitm/cassette/record', { path: p }); refreshKwikAIGateway(); toast(t('开始录制', 'Recording')); }
      catch (err) { toast(err?.message || String(err)); }
    };
    if ($('kb-btn-cas-play')) $('kb-btn-cas-play').onclick = async () => {
      const p = prompt(t('回放 Cassette 文件路径：', 'Cassette file path to replay:'), 'kwik-llm.cassette.json');
      if (!p) return;
      try { const r = await req('kwik', 'POST', '/mitm/cassette/replay', { path: p }); refreshKwikAIGateway(); toast(`Replay (${r?.loaded ?? 0})`); }
      catch (err) { toast(err?.message || String(err)); }
    };
    if ($('kb-btn-cas-stop')) $('kb-btn-cas-stop').onclick = async () => {
      try { await req('kwik', 'POST', '/mitm/cassette/stop', {}); refreshKwikAIGateway(); toast(t('已停止', 'Stopped')); }
      catch (err) { toast(err?.message || String(err)); }
    };
    if ($('kb-btn-ref-all-subs')) $('kb-btn-ref-all-subs').onclick = async () => {
      const btn = $('kb-btn-ref-all-subs'); btn.disabled = true;
      try {
        const r = await req('kwik', 'POST', '/subscriptions/refresh', {});
        renderKwikSubs((r && r.subscriptions) || []);
        toast(t(`已刷新并应用 ${r?.applied_nodes ?? 0} 个节点`, `Applied ${r?.applied_nodes ?? 0} node(s)`));
      } catch (err) { toast(err?.message || String(err)); }
      finally { btn.disabled = false; }
    };
    if ($('kb-btn-flush-cache')) $('kb-btn-flush-cache').onclick = async () => {
      try {
        await req('kwik', 'POST', '/cache/flush', {});
        await refreshKwikCacheEBPF();
        toast(t('已清空缓存', 'Cache flushed'));
      } catch (err) { toast(err?.message || String(err)); }
    };
    if ($('kb-btn-sys-doctor')) $('kb-btn-sys-doctor').onclick = async () => {
      try {
        const r = await req('kwik', 'GET', '/doctor/system');
        if ($('kb-exp-out')) $('kb-exp-out').textContent = JSON.stringify(r, null, 2);
        toast(`System Doctor: ${r?.overall_status || 'ok'}`);
      } catch (err) { toast(err?.message || String(err)); }
    };

    if ($('kb-btn-gateway')) $('kb-btn-gateway').onclick = async () => {
      const next = !state.gatewayOn;
      try {
        const r = await req('kwik', 'POST', '/gateway', { enabled: next });
        state.gatewayOn = Boolean(r?.enabled);
        updateGatewayBtn();
      } catch (err) { toast(err?.message || String(err)); }
    };

    renderModeButtons();

    if ($('kb-btn-flush-fakeip')) $('kb-btn-flush-fakeip').onclick = async () => {
      try {
        await req(state.detectedCore, 'POST', '/cache/fakeip/flush');
        toast(t('已清空 FakeIP 缓存', 'FakeIP cache flushed'));
      } catch (err) { toast(err?.message || String(err)); }
    };

    if ($('kb-btn-reload-ext')) $('kb-btn-reload-ext').onclick = async () => {
      try {
        await req(state.detectedCore, 'PUT', '/configs?force=true', {});
        await Promise.allSettled([refreshExternalConfig(), refreshExternalProxies()]);
        toast(t('已触发配置重载', 'Config reload requested'));
      } catch (err) { toast(err?.message || String(err)); }
    };

    if ($('kb-btn-dns-query')) $('kb-btn-dns-query').onclick = async () => {
      const name = ($('kb-dns-name')?.value || '').trim();
      const type = $('kb-dns-type')?.value || 'A';
      if (!name) return;
      try {
        const d = await req(state.detectedCore, 'GET', `/dns/query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`);
        $('kb-dns-out').textContent = JSON.stringify(d, null, 2);
      } catch (err) { $('kb-dns-out').textContent = err?.message || String(err); }
    };

    if ($('kb-chk-allowlan')) $('kb-chk-allowlan').onchange = async () => {
      const val = Boolean($('kb-chk-allowlan').checked);
      try { await req(state.detectedCore, 'PATCH', '/configs', { 'allow-lan': val }); toast(`allow-lan: ${val}`); }
      catch (err) { toast(err?.message || String(err)); }
    };

    if ($('kb-cfg-loglevel')) $('kb-cfg-loglevel').onchange = async () => {
      const val = $('kb-cfg-loglevel').value;
      try { await req(state.detectedCore, 'PATCH', '/configs', { 'log-level': val }); toast(`log-level: ${val}`); }
      catch (err) { toast(err?.message || String(err)); }
    };

    if ($('kb-btn-nl')) $('kb-btn-nl').onclick = async () => {
      const intent = ($('kb-nl-inp')?.value || '').trim();
      if (!intent) return;
      try {
        const r = await req('kwik', 'POST', '/nl-rule', { intent });
        $('kb-nl-out').textContent = r?.jsonc || JSON.stringify(r, null, 2);
      } catch (err) { $('kb-nl-out').textContent = err?.message || String(err); }
    };

    if ($('kb-btn-explain')) $('kb-btn-explain').onclick = async () => {
      const host = ($('kb-exp-host')?.value || '').trim();
      if (!host) return;
      try {
        const r = await req('kwik', 'GET', `/explain?host=${encodeURIComponent(host)}&port=443`);
        $('kb-exp-out').textContent = JSON.stringify(r, null, 2);
      } catch (err) { $('kb-exp-out').textContent = err?.message || String(err); }
    };
    if ($('kb-btn-close-trace')) $('kb-btn-close-trace').onclick = closeKwikTrace;
    if ($('kb-trace-backdrop')) $('kb-trace-backdrop').onclick = closeKwikTrace;
    if ($('kb-btn-ref-caps')) $('kb-btn-ref-caps').onclick = () => refreshKwikCaptures().catch((e) => toast(e.message));
    if ($('kb-chk-rw-only')) $('kb-chk-rw-only').onchange = renderKwikCaptures;
    if ($('kb-btn-mitm-toggle')) $('kb-btn-mitm-toggle').onclick = async () => {
      try {
        const r = await req('kwik', 'POST', '/mitm/toggle', { enabled: !state.mitmOn });
        state.mitmOn = Boolean(r?.enabled);
        $('kb-btn-mitm-toggle').textContent = 'MITM: ' + (state.mitmOn ? 'ON' : 'OFF');
      } catch (err) { toast(err?.message || String(err)); }
    };

    document.querySelectorAll('.kb-subtab[data-kb-tab]').forEach((b) => {
      b.onclick = () => switchSubTab(b.dataset.kbTab);
    });

    // React instantly to Kwikr topbar ZH/EN & Light/Dark toggles
    new MutationObserver(() => applyReactiveChrome()).observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-lang', 'data-theme'],
    });

    applyReactiveChrome();
    updateCoreUI();
  }

  window.kwikrBoard = {
    onShow: () => { init(); drawSpark(); },
    connect,
  };
})();
