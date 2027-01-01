/**
 * Kwikr v2.0 — Unified Workspace Controller
 * Wires LAN Drive, WebDAV/S3 Cloud, SSH2+SFTP, VNC, Collaborative Whiteboard,
 * Ephemeral Dead-Drop, Clipboard Image Paste, Folder ZIP, Voice Intercom,
 * and Screen Share Pro controls.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function () {
  'use strict';
  const app = window.kwikrApp;
  if (!app) return;
  const { $, state, client, t, fmtErr, toast, fmtBytes, genCode, renderPeers, renderMsgs, renderTxs } = app;

  const mkIco = (inner, cls = 'ui-ico', sw = '2') =>
    `<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${inner}</svg>`;
  const ICO_MIC = mkIco('<path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="22"/>');
  const ICO_MIC_OFF = mkIco('<line x1="2" y1="2" x2="22" y2="22"/><path d="M18.89 13.23A7.12 7.12 0 0 0 19 12v-2"/><path d="M5 10v2a7 7 0 0 0 12 5"/><path d="M15 9.34V5a3 3 0 0 0-5.68-1.33"/><path d="M9 9v3a3 3 0 0 0 5.12 2.12"/><line x1="12" y1="19" x2="12" y2="22"/>');
  const ICO_CAM = mkIco('<polygon points="23 7 16 12 23 17 23 7"/><rect x="1" y="5" width="15" height="14" rx="2"/>');
  const ICO_CAM_OFF = mkIco('<path d="M10.66 5H14a2 2 0 0 1 2 2v3.34l1 1L23 7v10"/><path d="M16 16a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h2"/><line x1="2" y1="2" x2="22" y2="22"/>');
  const ICO_STAR = mkIco('<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>');
  const ICO_STAR_FILL = '<svg class="ui-ico" viewBox="0 0 24 24" fill="currentColor" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>';
  const ICO_FOLDER = mkIco('<path d="M3 7a2 2 0 0 1 2-2h4.6l2 2H19a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>');
  const ICO_FILE = mkIco('<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>');
  const ICO_CLOUD = mkIco('<path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/>');
  const ICO_DATABASE = mkIco('<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>');
  const ICO_CHECK = mkIco('<polyline points="20 6 9 17 4 12"/>', 'ui-ico', '2.5');
  const ICO_ROTATE = mkIco('<path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/>');

  let activeTab = 'transfer';
  let viewerRotation = 0;

  /* ---------------- 1. Workspace Tab Switcher ---------------- */
  function switchTab(tab) {
    const resolved = tab === 'vnc' ? 'assist' : tab;
    activeTab = resolved;
    document.querySelectorAll('#ws-tabs .ws-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === resolved);
    });
    document.querySelectorAll('.ws-view').forEach((v) => {
      v.classList.toggle('active', v.id === `view-${resolved}`);
    });
    if (resolved === 'ssh') {
      ensureSshTerminal();
      setTimeout(() => { try { fitAddon && fitAddon.fit(); } catch (_) {} }, 60);
    }
    if (resolved === 'drive') renderDrivePeers();
    if (resolved === 'cloud') renderCloudProfiles();
    if (resolved === 'assist') renderAssistPeers();
    if (resolved === 'edge') initEdgeTab();
    if (resolved === 'board' && window.kwikrBoard) window.kwikrBoard.onShow();
  }
  document.querySelectorAll('#ws-tabs .ws-tab').forEach((b) => {
    b.onclick = () => switchTab(b.dataset.tab);
  });

  /* ---------------- 2. Folder ZIP Picker & Clipboard Paste ---------------- */
  $('folder-picker').onchange = async (e) => {
    const files = Array.from(e.target.files || []);
    const pid = state.fileTargetPeerId;
    e.target.value = '';
    if (!files.length || !pid) return;
    try {
      const entries = files.map((f) => ({ path: f.webkitRelativePath || f.name, file: f, mtime: f.lastModified }));
      const root = (entries[0].path.split('/')[0] || 'folder');
      const zipBlob = await KwikrZip.buildZipBlob(entries);
      const zipFile = new File([zipBlob], `${root}.zip`, { type: 'application/zip' });
      await client.sendFiles(pid, [zipFile], { isFolder: true });
      toast(`${t('已打包发送', 'Zipped & sending')}: ${root}.zip (${files.length})`);
    } catch (err) {
      toast(err?.message || String(err));
    }
  };

  const CLIP_MIME_EXT = {
    'application/pdf': 'pdf',
    'application/zip': 'zip',
    'application/x-zip-compressed': 'zip',
    'application/x-7z-compressed': '7z',
    'application/x-rar-compressed': 'rar',
    'application/gzip': 'gz',
    'application/x-tar': 'tar',
    'application/json': 'json',
    'application/xml': 'xml',
    'application/javascript': 'js',
    'text/markdown': 'md',
    'text/csv': 'csv',
    'application/msword': 'doc',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'docx',
    'application/vnd.ms-excel': 'xls',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': 'xlsx',
    'application/vnd.ms-powerpoint': 'ppt',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation': 'pptx',
    'application/rtf': 'rtf',
    'application/epub+zip': 'epub',
    'audio/mpeg': 'mp3',
    'audio/mp4': 'm4a',
    'audio/wav': 'wav',
    'audio/ogg': 'ogg',
    'audio/flac': 'flac',
    'video/mp4': 'mp4',
    'video/webm': 'webm',
    'video/quicktime': 'mov',
    'image/jpeg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp',
    'image/gif': 'gif',
    'image/svg+xml': 'svg',
    'image/avif': 'avif',
    'image/heic': 'heic',
    'image/bmp': 'bmp',
    'image/tiff': 'tiff',
  };

  function extFromMime(mime) {
    const m = String(mime || '').toLowerCase().split(';')[0].trim();
    if (CLIP_MIME_EXT[m]) return CLIP_MIME_EXT[m];
    const sub = (m.split('/')[1] || '').replace(/\+.*$/, '').replace(/[^a-z0-9]/g, '');
    return sub && sub.length <= 8 ? sub : 'bin';
  }

  function clipFileBadge(name, mime) {
    const extMatch = String(name || '').match(/\.([a-z0-9]{1,6})$/i);
    if (extMatch) return extMatch[1].toUpperCase();
    const m = String(mime || '').toLowerCase();
    if (m.includes('pdf')) return 'PDF';
    if (m.startsWith('image/')) return 'IMG';
    if (m.startsWith('video/')) return 'VID';
    if (m.startsWith('audio/')) return 'AUD';
    if (m.includes('zip') || m.includes('tar') || m.includes('7z') || m.includes('rar')) return 'ZIP';
    if (m.includes('word') || m.includes('document')) return 'DOC';
    if (m.includes('sheet') || m.includes('excel')) return 'XLS';
    if (m.includes('presentation') || m.includes('powerpoint')) return 'PPT';
    return 'FILE';
  }

  function normalizeClipboardFile(blob) {
    if (!blob) return null;
    const type = String(blob.type || '').trim() || 'application/octet-stream';
    const rawName = String(blob.name || '').trim();
    const isGeneric = !rawName || /^(image|blob|clipboard)\.(png|jpg|jpeg|webp|bin)$/i.test(rawName);
    if (!isGeneric) {
      return blob instanceof File ? blob : new File([blob], rawName, { type });
    }
    const ext = extFromMime(type);
    return new File([blob], `clipboard-${Date.now()}-${Math.floor(Math.random() * 1000)}.${ext}`, { type });
  }

  function extractClipboardFiles(clipboardData) {
    if (!clipboardData) return [];
    const seen = new Set();
    const out = [];
    const pushFile = (f) => {
      const nf = normalizeClipboardFile(f);
      if (!nf || nf.size === 0) return;
      const key = `${nf.name}|${nf.size}|${nf.type}`;
      if (seen.has(key)) return;
      seen.add(key);
      out.push(nf);
    };
    for (const f of Array.from(clipboardData.files || [])) pushFile(f);
    for (const it of Array.from(clipboardData.items || [])) {
      if (it.kind === 'file') {
        const f = it.getAsFile();
        if (f) pushFile(f);
      }
    }
    return out;
  }

  window.addEventListener('paste', async (e) => {
    if (activeTab !== 'transfer') return;
    const tag = (document.activeElement?.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea') return;
    const peers = client.getPeers();
    if (!peers.length) return;
    let prefs = {};
    try { prefs = JSON.parse(localStorage.getItem('kwikr_peer_prefs') || '{}'); } catch (_) {}
    const targetPeer = peers.find((p) => prefs[p.name]?.pinned) || peers[0];
    const files = extractClipboardFiles(e.clipboardData);
    if (files.length) {
      e.preventDefault();
      await client.sendFiles(targetPeer.id, files, { isClipboard: true }).catch(() => {});
      if (files.length === 1) {
        const label = (files[0].type || '').startsWith('image/')
          ? t('已发送剪贴板图片给', 'Sent clipboard image to')
          : t(`已发送剪贴板文件 (${files[0].name}) 给`, `Sent clipboard file (${files[0].name}) to`);
        toast(`${label} ${targetPeer.name}`);
      } else {
        toast(`${t(`已发送 ${files.length} 个剪贴板文件给`, `Sent ${files.length} clipboard files to`)} ${targetPeer.name}`);
      }
      return;
    }
    const text = e.clipboardData?.getData('text/plain');
    if (text && text.trim()) {
      e.preventDefault();
      state.textTargetPeerId = targetPeer.id;
      state.textReplyTo = null;
      const rp = $('text-reply-preview');
      if (rp) { rp.style.display = 'none'; rp.textContent = ''; }
      $('modal-text-title').textContent = `${t('发送给', 'Send to')} ${targetPeer.name}`;
      $('inp-text-body').value = text;
      if ($('chk-text-burn')) $('chk-text-burn').checked = true;
      $('modal-text').classList.add('open');
      setTimeout(() => $('inp-text-body').focus(), 40);
    }
  });

  // Render received clipboard images & files (PDF, docs, archives, media, etc.) cleanly inside message list
  client.on('tx-complete', (tx) => {
    if (tx.direction === 'in' && tx.verified && tx.blobUrl && tx.isClipboard) {
      const mime = String(tx.mime || '');
      if (mime.startsWith('image/')) {
        state.msgs.push({
          peerId: tx.peerId,
          peerName: tx.peerName,
          sas: client.peers.get(tx.peerId)?.sas || '',
          text: `[图片] ${tx.name}`,
          imgUrl: tx.blobUrl,
          name: tx.name,
          ts: Date.now()
        });
      } else {
        state.msgs.push({
          peerId: tx.peerId,
          peerName: tx.peerName,
          sas: client.peers.get(tx.peerId)?.sas || '',
          text: `[文件] ${tx.name}`,
          fileUrl: tx.blobUrl,
          name: tx.name,
          mime,
          size: tx.size || 0,
          badge: clipFileBadge(tx.name, mime),
          ts: Date.now()
        });
      }
      renderClipGallery();
    } else if (tx.direction === 'in' && tx.verified && tx.blobUrl && tx.drivePath && tx.isPreview) {
      openPreviewModal(tx.name, tx.mime, tx.blobUrl);
    }
  });
  window.kwikrPreviewFile = (name, mime, url) => openPreviewModal(name, mime, url);

  function renderClipGallery() {
    if (typeof renderMsgs === 'function') renderMsgs();
  }

  /* ---------------- 3. Screen Share Pro Controls ---------------- */
  const VALID_QUALITIES = ['ultra', 'hd', 'smooth', 'eco'];
  if (!VALID_QUALITIES.includes(state.shareQuality)) state.shareQuality = 'hd';

  function refreshQualityOptionLabels() {
    const labels = {
      ultra: t('原画', 'Native'),
      hd: '1080p',
      smooth: '720p',
      eco: t('省流', 'Eco')
    };
    ['share-banner-quality', 'assist-quality-select', 'viewer-quality'].forEach((id) => {
      const sel = $(id);
      if (!sel) return;
      Array.from(sel.options).forEach((opt) => {
        if (labels[opt.value]) opt.textContent = labels[opt.value];
      });
    });
  }

  function syncShareQualityUi(q, persist = true) {
    const next = VALID_QUALITIES.includes(q) ? q : 'hd';
    state.shareQuality = next;
    if (persist) {
      try { localStorage.setItem('kwikr_share_quality', next); } catch (_) {}
    }
    document.querySelectorAll('#share-quality-seg button').forEach((x) => x.classList.toggle('active', x.dataset.q === next));
    const sbq = $('share-banner-quality');
    if (sbq && sbq.value !== next) sbq.value = next;
    const asq = $('assist-quality-select');
    if (asq && asq.value !== next) asq.value = next;
    const vq = $('viewer-quality');
    if (vq && !client.incomingShare && vq.value !== next) vq.value = next;
  }
  refreshQualityOptionLabels();
  syncShareQualityUi(state.shareQuality, false);

  document.querySelectorAll('#share-quality-seg button').forEach((b) => {
    b.onclick = () => {
      const q = b.dataset.q || 'hd';
      syncShareQualityUi(q);
      if (client.outgoingShare) client.setShareQuality(q);
    };
  });
  const sbqEl = $('share-banner-quality');
  if (sbqEl) {
    sbqEl.onchange = () => {
      const q = sbqEl.value || 'hd';
      syncShareQualityUi(q);
      if (client.outgoingShare) {
        client.setShareQuality(q);
        toast(t('已切换共享画质', 'Share quality updated'));
      }
    };
  }
  const asqEl = $('assist-quality-select');
  if (asqEl) {
    asqEl.onchange = () => {
      const q = asqEl.value || 'hd';
      syncShareQualityUi(q);
      if (client.outgoingShare) client.setShareQuality(q);
    };
  }
  const vqEl = $('viewer-quality');
  if (vqEl) {
    vqEl.onchange = () => {
      const q = vqEl.value || 'hd';
      if (client.incomingShare) {
        client.requestShareQuality(q);
        toast(t('已请求对方切换画质', 'Requested quality change'));
      }
    };
  }
  $('btn-share-flip').onclick = () => client.flipShareCamera().catch((err) => toast(err?.message || String(err)));
  client.on('media-out-state', (s) => {
    $('btn-share-flip').style.display = s && s.source === 'camera' ? 'inline-flex' : 'none';
  });
  let viewerZoom = 1;
  let autoRotation = 0;
  let manualRotOffset = 0;
  let lastShareOrient = null;
  let lastShareNatW = 0;
  let lastShareNatH = 0;

  function computeAutoRotation(orient, natW, natH) {
    if (!orient || !natW || !natH) return 0;
    const angle = (((Number(orient.angle) || 0) % 360) + 360) % 360;
    const wantLandscape = typeof orient.viewportLandscape === 'boolean'
      ? orient.viewportLandscape
      : (angle === 90 || angle === 270);
    const isPortraitBuf = natH > natW;
    const isLandscapeBuf = natW > natH;
    // Sender is landscape (e.g., iPadOS / iPhone rotated) but browser delivered an unrotated portrait buffer
    if (wantLandscape && isPortraitBuf) {
      if (angle === 90) return 270;
      if (angle === 270) return 90;
      return 270;
    }
    // Sender is portrait but browser delivered a rotated landscape buffer
    if (!wantLandscape && isLandscapeBuf) {
      if (angle === 90) return 90;
      if (angle === 270) return 270;
      return 90;
    }
    return 0;
  }

  function updateRotBtnLabel() {
    const btnRot = $('btn-viewer-rot');
    if (!btnRot) return;
    if (manualRotOffset === 0 && autoRotation !== 0) {
      btnRot.textContent = `${t('自动', 'Auto')} ${viewerRotation}°`;
    } else {
      btnRot.textContent = `${t('旋转', 'Rotate')} ${viewerRotation}°`;
    }
  }

  function syncViewerOrientation(orient, natW, natH) {
    if (orient) lastShareOrient = orient;
    const dimsChanged = natW > 0 && natH > 0 && (natW !== lastShareNatW || natH !== lastShareNatH);
    if (natW > 0 && natH > 0) { lastShareNatW = natW; lastShareNatH = natH; }
    autoRotation = computeAutoRotation(lastShareOrient, lastShareNatW, lastShareNatH);
    const nextRot = (autoRotation + manualRotOffset) % 360;
    const changed = nextRot !== viewerRotation;
    viewerRotation = nextRot;
    updateRotBtnLabel();
    if (changed || dimsChanged) applyViewerTransform();
  }

  function applyViewerTransform() {
    const stage = $('viewer-stage');
    const v = $('viewer-video');
    const c = $('viewer-canvas');
    if (!stage) return;
    const rect = stage.getBoundingClientRect();
    const swapped = (viewerRotation % 180) === 90;
    const trParts = [];
    if (viewerRotation) trParts.push(`rotate(${viewerRotation}deg)`);
    if (viewerZoom !== 1) trParts.push(`scale(${viewerZoom.toFixed(2)})`);
    const tr = trParts.join(' ');
    [v, c].forEach((el) => {
      if (!el) return;
      if (swapped && rect.width > 0 && rect.height > 0) {
        el.style.width = `${rect.height}px`;
        el.style.height = `${rect.width}px`;
        el.style.maxWidth = 'none';
        el.style.maxHeight = 'none';
      } else {
        const elW = el.tagName === 'VIDEO' ? (el.videoWidth || lastShareNatW) : (el.width || lastShareNatW);
        const elH = el.tagName === 'VIDEO' ? (el.videoHeight || lastShareNatH) : (el.height || lastShareNatH);
        const fitCover = !!(window.kwikrApp?.state?.viewerFitCover || stage.classList.contains('fit-cover'));
        if (!fitCover && rect.width > 0 && rect.height > 0 && elW > 0 && elH > 0) {
          const scale = Math.min(rect.width / elW, rect.height / elH);
          const fitW = Math.max(1, Math.round(elW * scale));
          const fitH = Math.max(1, Math.round(elH * scale));
          el.style.width = `${fitW}px`;
          el.style.height = `${fitH}px`;
          el.style.maxWidth = '100%';
          el.style.maxHeight = '100%';
        } else {
          el.style.width = '';
          el.style.height = '';
          el.style.maxWidth = '';
          el.style.maxHeight = '';
        }
      }
      el.style.transform = tr;
    });
  }
  function resetViewerTransform() {
    autoRotation = 0;
    manualRotOffset = 0;
    viewerRotation = 0;
    viewerZoom = 1;
    lastShareOrient = null;
    lastShareNatW = 0;
    lastShareNatH = 0;
    updateRotBtnLabel();
    applyViewerTransform();
  }
  window.addEventListener('resize', () => {
    if ($('modal-viewer')?.classList.contains('open')) applyViewerTransform();
  });
  if (typeof ResizeObserver === 'function' && $('viewer-stage')) {
    let roRaf = 0;
    const ro = new ResizeObserver(() => {
      if (roRaf || !$('modal-viewer')?.classList.contains('open')) return;
      roRaf = requestAnimationFrame(() => {
        roRaf = 0;
        applyViewerTransform();
      });
    });
    ro.observe($('viewer-stage'));
  }

  /* Fullscreen Viewer Clean Auto-Hide Controller (Native + iOS Pseudo-FS fallback) */
  const viewerModal = $('modal-viewer');
  const viewerCard = viewerModal ? viewerModal.querySelector('.viewer-card') : null;
  const btnViewerFs = $('btn-viewer-fs');
  let viewerPseudoFs = false;
  let viewerFsHidden = false;
  let viewerFsTimer = 0;

  function isViewerFullscreen() {
    return !!(viewerCard && (document.fullscreenElement === viewerCard || document.webkitFullscreenElement === viewerCard || viewerPseudoFs));
  }
  function setViewerFsChromeHidden(hidden) {
    viewerFsHidden = !!hidden;
    if (viewerCard) viewerCard.classList.toggle('fs-chrome-hidden', viewerFsHidden);
  }
  function scheduleViewerFsAutoHide(delayMs = 3500) {
    clearTimeout(viewerFsTimer);
    viewerFsTimer = 0;
    if (!isViewerFullscreen()) return;
    viewerFsTimer = setTimeout(() => {
      viewerFsTimer = 0;
      if (!isViewerFullscreen()) return;
      const active = document.activeElement;
      if (active && active.tagName === 'SELECT' && viewerCard?.querySelector('.viewer-head')?.contains(active)) {
        scheduleViewerFsAutoHide(2500);
        return;
      }
      setViewerFsChromeHidden(true);
    }, delayMs);
  }
  function syncViewerFsState() {
    const fs = isViewerFullscreen();
    if (viewerCard) viewerCard.classList.toggle('is-fullscreen', fs);
    if (viewerModal) viewerModal.classList.toggle('pseudo-fs', viewerPseudoFs && !(document.fullscreenElement === viewerCard || document.webkitFullscreenElement === viewerCard));
    if (btnViewerFs) btnViewerFs.textContent = fs ? t('退出全屏', 'Exit FS') : t('全屏', 'Fullscreen');
    if (fs) {
      scheduleViewerFsAutoHide(450);
    } else {
      clearTimeout(viewerFsTimer);
      viewerFsTimer = 0;
      setViewerFsChromeHidden(false);
    }
    requestAnimationFrame(applyViewerTransform);
  }
  function exitViewerFullscreen() {
    viewerPseudoFs = false;
    if (document.fullscreenElement && document.exitFullscreen) {
      document.exitFullscreen().catch(() => {});
    } else if (document.webkitFullscreenElement && document.webkitExitFullscreen) {
      try { document.webkitExitFullscreen(); } catch (_) {}
    }
    syncViewerFsState();
  }
  function toggleViewerFullscreen() {
    if (!viewerCard) return;
    if (isViewerFullscreen()) {
      exitViewerFullscreen();
      return;
    }
    const req = viewerCard.requestFullscreen || viewerCard.webkitRequestFullscreen;
    if (typeof req === 'function') {
      try {
        const res = req.call(viewerCard);
        if (res && typeof res.catch === 'function') {
          res.then(syncViewerFsState).catch(() => {
            viewerPseudoFs = true;
            syncViewerFsState();
          });
          return;
        }
        setTimeout(syncViewerFsState, 60);
        return;
      } catch (_) {}
    }
    viewerPseudoFs = true;
    syncViewerFsState();
  }
  if (btnViewerFs) btnViewerFs.onclick = toggleViewerFullscreen;
  document.addEventListener('fullscreenchange', syncViewerFsState);
  document.addEventListener('webkitfullscreenchange', syncViewerFsState);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && viewerPseudoFs) exitViewerFullscreen();
  });
  if (viewerCard) {
    const vHead = viewerCard.querySelector('.viewer-head');
    const vFoot = viewerCard.querySelector('.viewer-foot');
    [vHead, vFoot].forEach((bar) => {
      if (!bar) return;
      bar.addEventListener('pointerdown', () => { if (isViewerFullscreen()) scheduleViewerFsAutoHide(3500); }, { passive: true });
      bar.addEventListener('change', () => { if (isViewerFullscreen()) scheduleViewerFsAutoHide(3500); }, { passive: true });
    });
    const vStage = $('viewer-stage');
    if (vStage) {
      let fsTap = null;
      vStage.addEventListener('pointerdown', (e) => {
        if (!isViewerFullscreen()) return;
        if (e.target.closest('button, select, input, a')) return;
        fsTap = { id: e.pointerId, x: e.clientX, y: e.clientY };
      }, { passive: true });
      vStage.addEventListener('pointerup', (e) => {
        if (!fsTap || fsTap.id !== e.pointerId || !isViewerFullscreen()) { fsTap = null; return; }
        const dist = Math.hypot(e.clientX - fsTap.x, e.clientY - fsTap.y);
        fsTap = null;
        if (dist >= 10) return;
        if (viewerFsHidden) {
          setViewerFsChromeHidden(false);
          scheduleViewerFsAutoHide(3500);
        } else {
          clearTimeout(viewerFsTimer);
          viewerFsTimer = 0;
          setViewerFsChromeHidden(true);
        }
      }, { passive: true });
      vStage.addEventListener('pointercancel', () => { fsTap = null; }, { passive: true });
    }
  }
  $('btn-viewer-rot').onclick = () => {
    manualRotOffset = (manualRotOffset + 90) % 360;
    viewerRotation = (autoRotation + manualRotOffset) % 360;
    updateRotBtnLabel();
    applyViewerTransform();
  };
  const btnZoomIn = $('btn-viewer-zoom-in');
  const btnZoomOut = $('btn-viewer-zoom-out');
  if (btnZoomIn) btnZoomIn.onclick = () => {
    viewerZoom = Math.min(2.5, +(viewerZoom + 0.25).toFixed(2));
    applyViewerTransform();
  };
  if (btnZoomOut) btnZoomOut.onclick = () => {
    viewerZoom = Math.max(1, +(viewerZoom - 0.25).toFixed(2));
    applyViewerTransform();
  };

  /* Zero-Freeze Mobile PiP Controller (WebRTC + Relay locked canvas) */
  let relayPipVideo = null;
  let relayPipCanvas = null;
  let relayPipCtx = null;
  let relayPipTrack = null;
  let relayPipReady = false;
  let pipKeepaliveTimer = 0;
  let pipActiveEl = null;

  function setViewerPipUi(active, el = null) {
    const stage = $('viewer-stage');
    if (stage) stage.classList.toggle('pip-active', !!active);
    if (typeof client.setViewerInPip === 'function') client.setViewerInPip(!!active);
    pipActiveEl = active ? el : null;
    clearInterval(pipKeepaliveTimer);
    pipKeepaliveTimer = 0;
    if (active && el) {
      const nudgePlay = () => {
        if (!pipActiveEl) return;
        try {
          if (pipActiveEl.paused) pipActiveEl.play().catch(() => {});
          if (pipActiveEl === relayPipVideo) pushRelayPipFrame(true);
        } catch (_) {}
      };
      nudgePlay();
      setTimeout(nudgePlay, 150);
      setTimeout(nudgePlay, 450);
      pipKeepaliveTimer = setInterval(nudgePlay, 400);
    }
  }

  function bindPipLifecycleEvents(el) {
    if (!el || el._kwikrPipBound) return;
    el._kwikrPipBound = true;
    el.addEventListener('enterpictureinpicture', () => setViewerPipUi(true, el));
    el.addEventListener('leavepictureinpicture', () => setViewerPipUi(false, null));
    el.addEventListener('webkitpresentationmodechanged', () => {
      const active = el.webkitPresentationMode === 'picture-in-picture';
      setViewerPipUi(active, active ? el : null);
    });
  }
  bindPipLifecycleEvents($('viewer-video'));

  function pushRelayPipFrame(keepaliveOnly = false) {
    const src = $('viewer-canvas');
    if (!src || !src.width || !src.height) return;
    if (!relayPipCanvas) {
      relayPipCanvas = document.createElement('canvas');
      relayPipCtx = relayPipCanvas.getContext('2d', { alpha: false });
    }
    // Lock canvas resolution while PiP is active so iOS/Android never resets the PiP decoder track!
    const swapped = (viewerRotation % 180) === 90;
    const tw = swapped ? src.height : src.width;
    const th = swapped ? src.width : src.height;
    if (!pipActiveEl || !relayPipCanvas.width || !relayPipCanvas.height) {
      if (relayPipCanvas.width !== tw || relayPipCanvas.height !== th) {
        relayPipCanvas.width = Math.max(2, tw);
        relayPipCanvas.height = Math.max(2, th);
      }
    }
    if (!keepaliveOnly && relayPipCtx) {
      const cw = relayPipCanvas.width;
      const ch = relayPipCanvas.height;
      relayPipCtx.save();
      relayPipCtx.fillStyle = '#05070B';
      relayPipCtx.fillRect(0, 0, cw, ch);
      relayPipCtx.translate(cw / 2, ch / 2);
      if (viewerRotation) relayPipCtx.rotate((viewerRotation * Math.PI) / 180);
      const drawW = swapped ? ch : cw;
      const drawH = swapped ? cw : ch;
      relayPipCtx.drawImage(src, -drawW / 2, -drawH / 2, drawW, drawH);
      relayPipCtx.restore();
    }
    if (relayPipTrack && typeof relayPipTrack.requestFrame === 'function') {
      try { relayPipTrack.requestFrame(); } catch (_) {}
    }
    if (!relayPipReady) warmRelayPip();
  }

  function warmRelayPip() {
    if (!relayPipCanvas) pushRelayPipFrame();
    const c = relayPipCanvas || $('viewer-canvas');
    if (!c || !c.width || !c.height || typeof c.captureStream !== 'function') return;
    if (!relayPipVideo) {
      relayPipVideo = document.createElement('video');
      relayPipVideo.muted = true;
      relayPipVideo.playsInline = true;
      relayPipVideo.setAttribute('playsinline', '');
      relayPipVideo.setAttribute('webkit-playsinline', '');
      relayPipVideo.autoplay = true;
      relayPipVideo.style.cssText = 'position:fixed;right:0;bottom:0;width:2px;height:2px;opacity:0.002;pointer-events:none;z-index:-1;';
      document.body.appendChild(relayPipVideo);
      bindPipLifecycleEvents(relayPipVideo);
    }
    if (!relayPipVideo.srcObject) {
      try {
        const st = c.captureStream(0); // manual requestFrame() prevents frozen/duplicated buffer races on mobile
        relayPipTrack = st.getVideoTracks()[0] || null;
        relayPipVideo.srcObject = st;
        const pr = relayPipVideo.play();
        if (pr && typeof pr.catch === 'function') pr.catch(() => {});
        relayPipReady = true;
        if (relayPipTrack && typeof relayPipTrack.requestFrame === 'function') {
          try { relayPipTrack.requestFrame(); } catch (_) {}
        }
      } catch (_) {}
    }
  }
  function isWebkitPipActive(el) {
    return !!(el && el.webkitPresentationMode === 'picture-in-picture');
  }
  function exitViewerPipIfActive() {
    const v = $('viewer-video');
    if (document.pictureInPictureElement) {
      try { document.exitPictureInPicture().catch(() => {}); } catch (_) {}
    }
    if (isWebkitPipActive(v)) {
      try { v.webkitSetPresentationMode('inline'); } catch (_) {}
    }
    if (isWebkitPipActive(relayPipVideo)) {
      try { relayPipVideo.webkitSetPresentationMode('inline'); } catch (_) {}
    }
    setViewerPipUi(false, null);
  }
  function tryEnterPipSync(el, isRelay) {
    if (!el) return false;
    bindPipLifecycleEvents(el);
    // CRITICAL for iPadOS/iOS Safari: call webkitSetPresentationMode SYNCHRONOUSLY inside user gesture
    if (typeof el.webkitSetPresentationMode === 'function') {
      try {
        if (typeof el.webkitSupportsPresentationMode !== 'function' || el.webkitSupportsPresentationMode('picture-in-picture')) {
          el.webkitSetPresentationMode('picture-in-picture');
          return true;
        }
      } catch (_) {}
    }
    if (typeof el.requestPictureInPicture === 'function') {
      el.requestPictureInPicture().catch(() => {
        if (typeof el.webkitSetPresentationMode === 'function') {
          try { el.webkitSetPresentationMode('picture-in-picture'); return; } catch (_) {}
        }
        toast(isRelay
          ? t('当前为中继画布模式，iPadOS Safari 仅支持 WebRTC 直连画面的原生画中画', 'In relay canvas mode, iPadOS Safari only supports native PiP for WebRTC streams')
          : t('PiP 切换失败，请先轻点视频画面并确认已开始播放', 'Failed to toggle PiP — tap video first and ensure playback started'));
      });
      return true;
    }
    return false;
  }
  const btnPipReturn = $('btn-viewer-pip-return');
  if (btnPipReturn) btnPipReturn.onclick = exitViewerPipIfActive;
  $('btn-viewer-pip').onclick = () => {
    const v = $('viewer-video');
    const stage = $('viewer-stage');
    if (document.pictureInPictureElement || isWebkitPipActive(v) || isWebkitPipActive(relayPipVideo)) {
      exitViewerPipIfActive();
      return;
    }
    if (stage?.classList.contains('mode-webrtc') && v && v.srcObject) {
      if (tryEnterPipSync(v, false)) return;
    } else if (stage?.classList.contains('mode-relay')) {
      warmRelayPip();
      pushRelayPipFrame();
      if (relayPipReady && relayPipVideo && tryEnterPipSync(relayPipVideo, true)) return;
      toast(t('当前为中继画布模式，iPadOS Safari 暂不支持对中继画布启用原生画中画', 'In relay canvas mode, iPadOS Safari does not support native PiP on canvas streams'));
      return;
    }
    toast(t('当前浏览器或播放状态暂不支持原生画中画 PiP', 'Picture-in-Picture is not supported for this stream/browser'));
  };

  /* ---------------- 4. KTP/1 Encrypted Voice / Intercom + PCM Jitter Player ---------------- */
  class PcmJitterPlayer {
    constructor(sampleRate = 16000) {
      this.sampleRate = sampleRate;
      this.ctx = null;
      this.gain = null;
      this.nextPlayTime = 0;
      this.muted = false;
      this.chunksPlayed = 0;
    }
    unlock() {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return;
      if (!this.ctx) {
        try {
          this.ctx = new AC();
          this.gain = this.ctx.createGain();
          this.gain.gain.value = this.muted ? 0 : 1;
          this.gain.connect(this.ctx.destination);
        } catch (_) { return; }
      }
      if (this.ctx.state === 'suspended') this.ctx.resume().catch(() => {});
    }
    setMuted(m) {
      this.muted = !!m;
      if (this.gain) this.gain.gain.value = this.muted ? 0 : 1;
    }
    enqueue(u8, sr) {
      if (!u8 || u8.byteLength < 2) return;
      this.unlock();
      if (!this.ctx || !this.gain) return;
      if (this.ctx.state === 'suspended') {
        this.ctx.resume().catch(() => {});
        return;
      }
      const rate = sr || this.sampleRate;
      const view = new Int16Array(u8.buffer, u8.byteOffset, Math.floor(u8.byteLength / 2));
      const f32 = new Float32Array(view.length);
      const fade = Math.min(32, Math.floor(view.length / 8));
      for (let i = 0; i < view.length; i++) {
        let s = view[i] / 32768;
        if (i < fade) s *= i / fade;
        else if (i >= view.length - fade) s *= (view.length - 1 - i) / fade;
        f32[i] = s;
      }
      const buf = this.ctx.createBuffer(1, f32.length, rate);
      buf.getChannelData(0).set(f32);
      const src = this.ctx.createBufferSource();
      src.buffer = buf;
      src.connect(this.gain);
      const now = this.ctx.currentTime;
      if (this.nextPlayTime < now + 0.012 || this.nextPlayTime > now + 0.45) {
        this.nextPlayTime = now + 0.12; // 120ms target jitter buffer
      }
      try {
        src.start(this.nextPlayTime);
        this.nextPlayTime += buf.duration;
        this.chunksPlayed++;
      } catch (_) {}
    }
    reset() {
      this.nextPlayTime = 0;
      if (this.ctx && this.gain) {
        try {
          this.gain.disconnect();
          this.gain = this.ctx.createGain();
          this.gain.gain.value = this.muted ? 0 : 1;
          this.gain.connect(this.ctx.destination);
        } catch (_) {}
      }
    }
  }
  const voicePcmPlayer = new PcmJitterPlayer(16000);
  const screenPcmPlayer = new PcmJitterPlayer(16000);
  const remoteAudioMap = new Map(); // peerId -> { audioEl, pcmPlayer }
  const getRemoteAudioEntry = (peerId) => {
    const key = peerId || '__default__';
    let entry = remoteAudioMap.get(key);
    if (!entry) {
      const el = new Audio();
      el.autoplay = true;
      el.playsInline = true;
      el.setAttribute('playsinline', '');
      entry = { audioEl: el, pcmPlayer: new PcmJitterPlayer(16000) };
      remoteAudioMap.set(key, entry);
    }
    return entry;
  };
  const cleanupAllRemoteAudio = () => {
    for (const entry of remoteAudioMap.values()) {
      try { entry.audioEl.pause(); entry.audioEl.srcObject = null; } catch (_) {}
      try { entry.pcmPlayer.reset(); } catch (_) {}
    }
    remoteAudioMap.clear();
  };
  window.kwikrAudioStats = () => {
    let total = voicePcmPlayer.chunksPlayed;
    for (const e of remoteAudioMap.values()) total += e.pcmPlayer.chunksPlayed;
    return { voiceChunksPlayed: total, screenChunksPlayed: screenPcmPlayer.chunksPlayed };
  };

  const voiceAudio = new Audio();
  voiceAudio.autoplay = true;
  voiceAudio.playsInline = true;
  voiceAudio.setAttribute('playsinline', '');
  const unlockActiveAudio = () => {
    if (client.voiceSession || client.incomingShare) {
      if (typeof client.unlockAudio === 'function') client.unlockAudio();
      voicePcmPlayer.unlock();
      screenPcmPlayer.unlock();
      if (voiceAudio.srcObject && voiceAudio.paused) voiceAudio.play().catch(() => {});
      for (const e of remoteAudioMap.values()) {
        e.pcmPlayer.unlock();
        if (e.audioEl.srcObject && e.audioEl.paused) e.audioEl.play().catch(() => {});
      }
    }
  };
  document.addEventListener('pointerdown', unlockActiveAudio, { passive: true });
  document.addEventListener('touchstart', unlockActiveAudio, { passive: true });
  /* ---------------- 4b. Video Call, A/V Effects (Denoise + Virtual BG) & Remote Control ---------------- */
  const lsRead = (k, d) => { try { const v = localStorage.getItem(k); return v !== null ? v : d; } catch (_) { return d; } };
  const lsWrite = (k, v) => { try { localStorage.setItem(k, v); } catch (_) {} };
  try { localStorage.removeItem('kwikr_vbg_blur'); } catch (_) {}
  let audioDnEnabled = lsRead('kwikr_audio_dn', '0') === '1';
  let videoDnEnabled = lsRead('kwikr_video_dn', '0') === '1';
  let allowRemoteAv = lsRead('kwikr_remote_av', '0') === '1';
  let callPanelMode = 'auto'; // 'auto' | 'open' | 'collapsed'
  let callLayout = ['pip', 'lr', 'tb'].includes(lsRead('kwikr_call_layout', 'pip')) ? lsRead('kwikr_call_layout', 'pip') : 'pip';
  let callFitCover = lsRead('kwikr_call_fit', 'contain') === 'cover';
  let callSwapped = false;
  let callPrimaryLocal = false;
  let callFloating = false;
  let callFloatClean = false;
  let callFloatTimer = 0;
  let callFloatResizing = false;
  let floatBox = { w: 300, h: 0, customAspect: false };
  try {
    const saved = JSON.parse(lsRead('kwikr_float_size', 'null'));
    if (saved && Number.isFinite(saved.w)) {
      floatBox = {
        w: Math.max(140, saved.w),
        h: Number.isFinite(saved.h) && saved.h >= 84 ? saved.h : 0,
        customAspect: !!saved.customAspect
      };
    }
  } catch (_) {}
  let audioProc = null;
  let videoProc = null;
  let rawMicStream = null;
  let pendingCtrlReq = null;

  const chkRemoteSettings = $('chk-allow-remote-av');
  const chkRemoteCall = $('chk-call-allow-remote');
  const syncAllowRemoteUi = (val) => {
    allowRemoteAv = !!val;
    lsWrite('kwikr_remote_av', allowRemoteAv ? '1' : '0');
    if (chkRemoteSettings) chkRemoteSettings.checked = allowRemoteAv;
    if (chkRemoteCall) chkRemoteCall.checked = allowRemoteAv;
    if (typeof client.setAllowRemoteAvControl === 'function') client.setAllowRemoteAvControl(allowRemoteAv);
  };
  syncAllowRemoteUi(allowRemoteAv);
  if (chkRemoteSettings) chkRemoteSettings.onchange = () => syncAllowRemoteUi(chkRemoteSettings.checked);
  if (chkRemoteCall) chkRemoteCall.onchange = () => syncAllowRemoteUi(chkRemoteCall.checked);

  const btnAudioDn = $('btn-call-audio-dn');
  const btnVideoDn = $('btn-call-video-dn');
  const btnCallFit = $('btn-call-fit');
  const btnCallRot = $('btn-call-rot');
  const btnCallFloat = $('btn-call-float');
  const callPeerOrient = new Map(); // peerId -> orient
  const callPeerManualRot = new Map(); // peerId -> 0|90|180|270

  function getPeerCallRotation(peerId, natW, natH) {
    const orient = peerId
      ? (callPeerOrient.get(peerId) || client.voiceSession?.participants?.get(peerId)?.remoteOrient || null)
      : null;
    const auto = computeAutoRotation(orient, natW, natH);
    const manual = peerId ? (((callPeerManualRot.get(peerId) || 0) % 360) + 360) % 360 : 0;
    return { auto, manual, total: (auto + manual) % 360 };
  }

  function updateCallRotBtnLabel() {
    if (!btnCallRot) return;
    const wrap = $('call-video-wrap');
    const isGroup = !!(wrap && wrap.classList.contains('group-mode'));
    let targetId = '';
    if (isGroup && callGroupLayoutMode === 'spotlight' && callSpotlightId && callSpotlightId !== 'local') {
      targetId = callSpotlightId;
    } else {
      targetId = client.voiceSession?.peerId || '';
    }
    let natW = 0, natH = 0;
    if (isGroup && targetId) {
      const tile = $('call-group-grid')?.querySelector(`.call-tile[data-tile-id="${targetId}"]`);
      if (tile) {
        if (tile.classList.contains('has-canvas')) {
          const c = tile.querySelector('canvas.tile-cvs');
          if (c) { natW = c.width; natH = c.height; }
        } else {
          const v = tile.querySelector('video.tile-vid');
          if (v) { natW = v.videoWidth; natH = v.videoHeight; }
        }
      }
    } else if (wrap && wrap.classList.contains('mode-relay')) {
      const c = $('call-remote-canvas');
      if (c) { natW = c.width; natH = c.height; }
    } else {
      const v = $('call-remote-video');
      if (v) { natW = v.videoWidth; natH = v.videoHeight; }
    }
    const { auto, manual, total } = getPeerCallRotation(targetId, natW, natH);
    if (manual === 0 && auto !== 0) {
      btnCallRot.textContent = `${t('自动', 'Auto')} ${total}°`;
    } else {
      btnCallRot.textContent = `${t('旋转', 'Rotate')} ${total}°`;
    }
  }

  function applyRotatedBox(el, total, boxW, boxH) {
    if (!el) return;
    if ((total % 180) === 90 && boxW > 0 && boxH > 0) {
      el.style.width = `${Math.round(boxH)}px`;
      el.style.height = `${Math.round(boxW)}px`;
      el.style.maxWidth = 'none';
      el.style.maxHeight = 'none';
      el.style.flexShrink = '0';
      el.style.justifySelf = 'center';
      el.style.alignSelf = 'center';
      el.style.transform = `rotate(${total}deg)`;
    } else {
      el.style.width = '';
      el.style.height = '';
      el.style.maxWidth = '';
      el.style.maxHeight = '';
      el.style.flexShrink = '';
      el.style.justifySelf = '';
      el.style.alignSelf = '';
      el.style.transform = total ? `rotate(${total}deg)` : '';
    }
  }

  function applyCallRemoteRotation() {
    const wrap = $('call-video-wrap');
    if (!wrap) return;
    const isGroup = wrap.classList.contains('group-mode');
    if (!isGroup) {
      const pid = client.voiceSession?.peerId || '';
      const rv = $('call-remote-video');
      const rc = $('call-remote-canvas');
      const wr = wrap.getBoundingClientRect();
      const isSwappedPip = (callLayout === 'pip' && callSwapped);
      let boxW = wr.width, boxH = wr.height;
      if (callLayout === 'lr' || callLayout === 'lr-rev') boxW = Math.max(0, (wr.width - 12) / 2);
      else if (callLayout === 'tb' || callLayout === 'tb-rev') boxH = Math.max(0, (wr.height - 12) / 2);
      if (rv) {
        const rot = getPeerCallRotation(pid, rv.videoWidth || 0, rv.videoHeight || 0).total;
        if (isSwappedPip) applyRotatedBox(rv, rot, 0, 0);
        else applyRotatedBox(rv, rot, boxW, boxH);
      }
      if (rc) {
        const rot = getPeerCallRotation(pid, rc.width || 0, rc.height || 0).total;
        if (isSwappedPip) applyRotatedBox(rc, rot, 0, 0);
        else applyRotatedBox(rc, rot, boxW, boxH);
      }
    } else {
      const grid = $('call-group-grid');
      if (grid) {
        grid.querySelectorAll('.call-tile[data-tile-id]').forEach((tile) => {
          const pid = tile.dataset.tileId;
          if (!pid || pid === 'local') return;
          const tr = tile.getBoundingClientRect();
          const tv = tile.querySelector('video.tile-vid');
          const tc = tile.querySelector('canvas.tile-cvs');
          if (tv) {
            const rot = getPeerCallRotation(pid, tv.videoWidth || 0, tv.videoHeight || 0).total;
            applyRotatedBox(tv, rot, tr.width, tr.height);
          }
          if (tc) {
            const rot = getPeerCallRotation(pid, tc.width || 0, tc.height || 0).total;
            applyRotatedBox(tc, rot, tr.width, tr.height);
          }
        });
      }
    }
    updateCallRotBtnLabel();
    if (callFloating && !floatBox.customAspect) layoutFloatingWindow();
  }
  const btnCallUnfloat = $('btn-call-unfloat');
  const btnCallFloatHangup = $('btn-call-float-hangup');
  const LOCK_SVG_WS = '<svg class="lock-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';

  // Free PiP coordinates stored as fraction of container [0..1]
  let callPipPos = null; // normalized { rx, ry }
  const applyCallPipPos = () => {
    const wrap = $('call-video-wrap');
    if (!wrap) return;
    const targets = [$('call-local-video'), $('call-remote-video'), $('call-remote-canvas')];
    targets.forEach((el) => {
      if (!el) return;
      el.style.left = ''; el.style.top = ''; el.style.right = ''; el.style.bottom = '';
    });
    if (callLayout !== 'pip' || !callPipPos) return;
    const pipEl = callSwapped
      ? (wrap.classList.contains('mode-relay') ? $('call-remote-canvas') : $('call-remote-video'))
      : $('call-local-video');
    if (!pipEl) return;
    const wr = wrap.getBoundingClientRect();
    if (!wr.width || !wr.height) return;
    const pw = pipEl.offsetWidth || Math.min(wr.width * 0.28, 180);
    const ph = pipEl.offsetHeight || Math.min(wr.height * 0.40, 120);
    const left = Math.max(6, Math.min(wr.width - pw - 6, callPipPos.rx * (wr.width - pw)));
    const top = Math.max(6, Math.min(wr.height - ph - 6, callPipPos.ry * (wr.height - ph)));
    pipEl.style.left = `${Math.round(left)}px`;
    pipEl.style.top = `${Math.round(top)}px`;
    pipEl.style.right = 'auto';
    pipEl.style.bottom = 'auto';
  };

  const syncFxUi = () => {
    if (btnAudioDn) btnAudioDn.classList.toggle('active', audioDnEnabled);
    if (btnVideoDn) btnVideoDn.classList.toggle('active', videoDnEnabled);
    const wrap = $('call-video-wrap');
    if (wrap) {
      wrap.classList.toggle('layout-lr', callLayout === 'lr');
      wrap.classList.toggle('layout-lr-rev', callLayout === 'lr-rev');
      wrap.classList.toggle('layout-tb', callLayout === 'tb');
      wrap.classList.toggle('layout-tb-rev', callLayout === 'tb-rev');
      wrap.classList.toggle('fit-cover', callFitCover);
      wrap.classList.toggle('swapped', callLayout === 'pip' && callSwapped);
      wrap.classList.toggle('float-primary-local', !!callPrimaryLocal);
    }
    if (btnCallFit) btnCallFit.textContent = callFitCover ? t('填满', 'Cover') : t('适应', 'Fit');
    const stEl = $('call-stage');
    if (stEl) {
      stEl.classList.toggle('floating', callFloating);
      stEl.classList.toggle('float-clean', callFloating && callFloatClean);
      if (!callFloating) {
        stEl.style.left = ''; stEl.style.top = ''; stEl.style.right = ''; stEl.style.bottom = '';
        stEl.style.width = ''; stEl.style.height = '';
        if (wrap) wrap.style.height = '';
      }
    }
    if (btnCallFloat) btnCallFloat.textContent = callFloating ? t('归位', 'Dock') : t('悬浮', 'Float');
    updateGroupFloatFocusTile();
    if (callFloating) layoutFloatingWindow();
    requestAnimationFrame(applyCallPipPos);
  };
  function updateGroupFloatFocusTile() {
    const grid = $('call-group-grid');
    if (!grid) return;
    const tiles = Array.from(grid.querySelectorAll('.call-tile'));
    if (!tiles.length) return;
    let targetId = callPrimaryLocal ? 'local' : (callSpotlightId && callSpotlightId !== 'local' ? callSpotlightId : '');
    if (!targetId) {
      const firstRemote = tiles.find((tl) => tl.dataset.tileId && tl.dataset.tileId !== 'local');
      targetId = firstRemote ? firstRemote.dataset.tileId : 'local';
    }
    for (const tl of tiles) {
      tl.classList.toggle('float-focus-tile', tl.dataset.tileId === targetId);
    }
  }
  function getActiveFloatVideoAspect() {
    const wrap = $('call-video-wrap');
    let el = null;
    let remotePid = '';
    if (wrap && wrap.classList.contains('group-mode')) {
      const focusTile = wrap.querySelector('.call-tile.float-focus-tile');
      if (focusTile) {
        if (focusTile.dataset.tileId && focusTile.dataset.tileId !== 'local') remotePid = focusTile.dataset.tileId;
        el = focusTile.classList.contains('has-canvas')
          ? focusTile.querySelector('canvas.tile-cvs')
          : focusTile.querySelector('video.tile-vid');
      }
    } else if (callPrimaryLocal || (wrap && wrap.classList.contains('local-only'))) {
      el = $('call-local-video');
    } else {
      remotePid = client.voiceSession?.peerId || '';
      el = (wrap && wrap.classList.contains('mode-relay')) ? $('call-remote-canvas') : $('call-remote-video');
    }
    if (el) {
      const nw = el.tagName === 'VIDEO' ? el.videoWidth : el.width;
      const nh = el.tagName === 'VIDEO' ? el.videoHeight : el.height;
      if (nw > 0 && nh > 0) {
        const swapped = !!(remotePid && (getPeerCallRotation(remotePid, nw, nh).total % 180) === 90);
        const ratio = swapped ? (nh / nw) : (nw / nh);
        return Math.max(0.45, Math.min(2.4, ratio));
      }
    }
    return 16 / 9;
  }
  function clampFloatPosToViewport() {
    const stEl = $('call-stage');
    if (!stEl || !callFloating || !stEl.style.left || stEl.style.left === 'auto') return;
    const r = stEl.getBoundingClientRect();
    const nx = Math.max(8, Math.min(window.innerWidth - r.width - 8, r.left));
    const ny = Math.max(8, Math.min(window.innerHeight - r.height - 8, r.top));
    stEl.style.left = `${Math.round(nx)}px`;
    stEl.style.top = `${Math.round(ny)}px`;
  }
  function layoutFloatingWindow() {
    const stEl = $('call-stage');
    const wrapEl = $('call-video-wrap');
    if (!stEl || !wrapEl || !callFloating) return;
    const maxW = Math.max(140, window.innerWidth - 16);
    const maxH = Math.max(84, window.innerHeight - 16);
    const vidW = Math.min(maxW, Math.max(140, Math.round(floatBox.w || 300)));
    const aspect = getActiveFloatVideoAspect();
    const vidH = (floatBox.customAspect && floatBox.h >= 84)
      ? Math.min(maxH, Math.round(floatBox.h))
      : Math.min(maxH, Math.max(84, Math.round(vidW / aspect)));
    if (callFloatClean) {
      stEl.style.width = `${vidW}px`;
      stEl.style.height = `${vidH}px`;
      wrapEl.style.height = '';
    } else {
      stEl.style.width = `${Math.min(maxW, Math.max(vidW, 276))}px`;
      stEl.style.height = 'auto';
      wrapEl.style.height = `${Math.min(Math.max(110, vidH), Math.max(120, maxH - 150))}px`;
    }
    requestAnimationFrame(clampFloatPosToViewport);
  }
  function setCallFloatClean(clean) {
    callFloatClean = !!clean;
    const stEl = $('call-stage');
    if (stEl) stEl.classList.toggle('float-clean', callFloating && callFloatClean);
    const wrap = $('call-video-wrap');
    if (wrap) wrap.classList.toggle('float-primary-local', !!callPrimaryLocal);
    updateGroupFloatFocusTile();
    if (callFloating) layoutFloatingWindow();
    requestAnimationFrame(applyCallPipPos);
  }
  function scheduleCallFloatAutoHide(delayMs = 3800) {
    clearTimeout(callFloatTimer);
    callFloatTimer = 0;
    if (!callFloating || callFloatResizing) return;
    callFloatTimer = setTimeout(() => {
      callFloatTimer = 0;
      if (callFloating && !callFloatResizing) setCallFloatClean(true);
    }, delayMs);
  }
  function applySavedFloatSize() {
    layoutFloatingWindow();
  }
  ['call-local-video', 'call-remote-video'].forEach((id) => {
    const vel = $(id);
    if (!vel) return;
    const onMeta = () => {
      if (id === 'call-remote-video') applyCallRemoteRotation();
      else if (callFloating && !floatBox.customAspect) layoutFloatingWindow();
    };
    vel.addEventListener('loadedmetadata', onMeta);
    vel.addEventListener('resize', onMeta);
  });
  if (typeof ResizeObserver === 'function' && $('call-video-wrap')) {
    let callRoRaf = 0;
    const callRo = new ResizeObserver(() => {
      if (callRoRaf || !$('call-stage')?.classList.contains('open')) return;
      callRoRaf = requestAnimationFrame(() => { callRoRaf = 0; applyCallRemoteRotation(); });
    });
    callRo.observe($('call-video-wrap'));
  }
  syncFxUi();
  window.addEventListener('resize', () => {
    if (callLayout === 'pip' && callPipPos) applyCallPipPos();
    if (callFloating) layoutFloatingWindow();
    if ($('call-stage')?.classList.contains('open')) applyCallRemoteRotation();
  });

  let callTileOrder = []; // ordered list of 'local' | peerId for group grid drag-to-reorder
  let callGroupLayoutMode = 'grid'; // 'grid' | 'spotlight'
  let callSpotlightId = '';
  const groupRemoteStreams = new Map(); // peerId -> MediaStream
  const btnViewerCallFloat = $('btn-viewer-call-float');
  const btnCallLayoutMode = $('btn-call-layout-mode');
  const btnCallInviteMore = $('btn-call-invite-more');

  function syncCallFloatBtn() {
    if (!btnViewerCallFloat) return;
    const hasCall = !!client.voiceSession;
    btnViewerCallFloat.style.display = hasCall ? 'inline-flex' : 'none';
    btnViewerCallFloat.textContent = callFloating ? t('收起小窗', 'Hide PiP') : t('视频小窗', 'Call PiP');
  }

  function setCallFloating(flag) {
    callFloating = !!flag;
    const viewerOpen = !!$('modal-viewer')?.classList.contains('open');
    if (callFloating) {
      callPanelMode = 'open';
      syncFxUi();
      applySavedFloatSize();
      scheduleCallFloatAutoHide(700);
    } else {
      clearTimeout(callFloatTimer);
      callFloatTimer = 0;
      callFloatClean = false;
      if (viewerOpen) {
        // Docked while viewer is open means hide the floating PiP (user can restore anytime via toolbar button!)
        callPanelMode = 'collapsed';
      } else if (callPanelMode === 'collapsed') {
        callPanelMode = 'auto';
      }
      syncFxUi();
    }
    syncCallFloatBtn();
    syncVoiceBanner(client.voiceSession);
  }
  function focusCallPanel() {
    callPanelMode = 'open';
    syncVoiceBanner(client.voiceSession);
    $('call-stage')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
  if (btnViewerCallFloat) {
    btnViewerCallFloat.onclick = () => setCallFloating(!callFloating);
  }
  if (btnCallFit) btnCallFit.onclick = () => {
    callFitCover = !callFitCover;
    lsWrite('kwikr_call_fit', callFitCover ? 'cover' : 'contain');
    syncFxUi();
    applyCallRemoteRotation();
    if (callFloating && !callFloatClean) scheduleCallFloatAutoHide(4000);
  };
  if (btnCallRot) btnCallRot.onclick = () => {
    const v = client.voiceSession;
    if (!v) return;
    const wrap = $('call-video-wrap');
    const isGroup = !!(wrap && wrap.classList.contains('group-mode'));
    if (isGroup && !(callGroupLayoutMode === 'spotlight' && callSpotlightId && callSpotlightId !== 'local')) {
      const pids = v.participants ? Array.from(v.participants.keys()) : [v.peerId];
      for (const pid of pids) {
        if (pid) callPeerManualRot.set(pid, ((callPeerManualRot.get(pid) || 0) + 90) % 360);
      }
    } else {
      const pid = (isGroup && callSpotlightId && callSpotlightId !== 'local') ? callSpotlightId : v.peerId;
      if (pid) callPeerManualRot.set(pid, ((callPeerManualRot.get(pid) || 0) + 90) % 360);
    }
    applyCallRemoteRotation();
    if (callFloating && !callFloatClean) scheduleCallFloatAutoHide(4000);
  };
  if (btnCallFloat) btnCallFloat.onclick = () => setCallFloating(!callFloating);
  if (btnCallUnfloat) btnCallUnfloat.onclick = () => setCallFloating(false);
  if (btnCallFloatHangup) btnCallFloatHangup.onclick = () => client.stopVoice('user');
  if (btnCallLayoutMode) {
    btnCallLayoutMode.onclick = () => {
      callGroupLayoutMode = callGroupLayoutMode === 'grid' ? 'spotlight' : 'grid';
      syncGroupCallGrid(client._voiceSummary ? client._voiceSummary() : client.voiceSession);
    };
  }
  if (btnCallInviteMore) {
    btnCallInviteMore.onclick = () => {
      const listEl = $('call-invite-list');
      if (!listEl) return;
      listEl.innerHTML = '';
      const v = client.voiceSession;
      const peers = client.getPeers().filter((p) => !v || !v.participants || !v.participants.has(p.id));
      if (!peers.length) {
        listEl.innerHTML = `<div style="font-size:12.5px;color:var(--muted);text-align:center;padding:12px;">${t('房间内其他设备均已在通话中或暂无可邀请设备', 'All online devices are already in the call')}</div>`;
      } else {
        for (const p of peers) {
          const row = document.createElement('div');
          row.className = 'row-wrap';
          row.style.cssText = 'justify-content:space-between;padding:8px 10px;border:1px solid var(--line);border-radius:10px;background:var(--surface);';
          row.innerHTML = `<span style="font-size:13px;font-weight:600;">${p.name} <small style="color:var(--muted);">(${p.os})</small></span><button type="button" class="btn primary" style="height:28px;font-size:11.5px;">${t('邀请', 'Invite')}</button>`;
          row.querySelector('button').onclick = () => {
            client.inviteToCall(p.id).then(() => {
              toast(`${t('已邀请加入通话', 'Invited')}: ${p.name}`);
              $('modal-call-invite-more')?.classList.remove('open');
            }).catch((err) => toast(fmtErr(err)));
          };
          listEl.appendChild(row);
        }
      }
      $('modal-call-invite-more')?.classList.add('open');
    };
  }

  // WeChat-style PiP tap-to-swap, free drag anywhere, and edge drag-to-snap (left/right -> side-by-side, top/bottom -> top-bottom)
  const localVidEl = $('call-local-video');
  const remoteVidEl = $('call-remote-video');
  const remoteCanvasEl = $('call-remote-canvas');
  const snapHintEl = $('call-snap-hint');

  const canSwapCallViews = () => {
    if (callSwapped) return true;
    const v = client.voiceSession;
    if (!v) return false;
    const hasLocal = !!v.videoEnabled;
    const hasRemote = !!(v.remoteVideoEnabled || (remoteVidEl && remoteVidEl.srcObject) || (v.route === 'relay' && remoteCanvasEl && remoteCanvasEl.width > 0));
    return hasLocal && hasRemote;
  };
  const showSnapZone = (zone) => {
    if (!snapHintEl) return;
    if (!zone) {
      snapHintEl.classList.remove('show');
      snapHintEl.removeAttribute('data-zone');
    } else {
      snapHintEl.dataset.zone = zone;
      snapHintEl.classList.add('show');
    }
  };
  const detectSnapZone = (cx, cy, wr) => {
    if (!wr || wr.width < 120 || wr.height < 90) return null;
    const nx = (cx - wr.left) / wr.width;
    const ny = (cy - wr.top) / wr.height;
    const edge = 0.18;
    const dl = nx, dr = 1 - nx, dt = ny, db = 1 - ny;
    const m = Math.min(dl, dr, dt, db);
    if (m > edge) return null;
    if (m === dl) return 'left';
    if (m === dr) return 'right';
    if (m === dt) return 'top';
    return 'bottom';
  };
  const bindCallTileDrag = (el, role) => {
    if (!el) return;
    let drag = null;
    let rafId = 0;
    const applyDragTransform = () => {
      rafId = 0;
      if (!drag || !drag.moved) return;
      const isMirrored = el.classList.contains('mirror');
      const flip = isMirrored ? ' scaleX(-1)' : '';
      el.style.transform = `translate3d(${drag.tx}px, ${drag.ty}px, 0) scale(0.96)${flip}`;
      showSnapZone(drag.zone);
    };
    el.addEventListener('pointerdown', (e) => {
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      const wrap = $('call-video-wrap');
      if (!wrap || !canSwapCallViews()) return;
      const isSplit = callLayout !== 'pip';
      const isPipTile = callLayout === 'pip' && ((role === 'local' && !callSwapped) || (role === 'remote' && callSwapped));
      if (!isSplit && !isPipTile) {
        // Single tap on main view swaps back/forth seamlessly
        e.stopPropagation();
        callSwapped = !callSwapped;
        callPrimaryLocal = callSwapped;
        floatBox.customAspect = false;
        callPipPos = null;
        syncFxUi();
        if (callFloating && !callFloatClean) scheduleCallFloatAutoHide(4000);
        return;
      }
      const wr = wrap.getBoundingClientRect();
      const er = el.getBoundingClientRect();
      drag = {
        pid: e.pointerId,
        sx: e.clientX, sy: e.clientY,
        ox: er.left - wr.left, oy: er.top - wr.top,
        ew: er.width, eh: er.height,
        tx: 0, ty: 0,
        moved: false, zone: null, isPipTile
      };
      try { el.setPointerCapture(e.pointerId); } catch (_) {}
      e.stopPropagation();
    });
    el.addEventListener('pointermove', (e) => {
      if (!drag || e.pointerId !== drag.pid) return;
      const dx = e.clientX - drag.sx;
      const dy = e.clientY - drag.sy;
      if (!drag.moved && Math.hypot(dx, dy) < 6) return;
      drag.moved = true;
      e.preventDefault();
      const wrap = $('call-video-wrap');
      if (!wrap) return;
      const wr = wrap.getBoundingClientRect();
      wrap.classList.add('pip-dragging');
      el.classList.add('pip-drag-active');
      if (drag.isPipTile) {
        // Softly clamp translation inside container bounds while keeping 1:1 GPU-composited finger tracking
        const minTx = 4 - drag.ox;
        const maxTx = wr.width - drag.ew - 4 - drag.ox;
        const minTy = 4 - drag.oy;
        const maxTy = wr.height - drag.eh - 4 - drag.oy;
        drag.tx = Math.max(minTx, Math.min(maxTx, dx));
        drag.ty = Math.max(minTy, Math.min(maxTy, dy));
      } else {
        // Split mode: tile visibly lifts and follows cursor/finger live across the entire call stage!
        drag.tx = dx;
        drag.ty = dy;
      }
      drag.zone = detectSnapZone(e.clientX, e.clientY, wr);
      if (!rafId) rafId = requestAnimationFrame(applyDragTransform);
    });
    const finishDrag = (e) => {
      if (!drag || (e && e.pointerId !== drag.pid)) return;
      if (rafId) { cancelAnimationFrame(rafId); rafId = 0; }
      const wrap = $('call-video-wrap');
      try { if (e && el.hasPointerCapture && el.hasPointerCapture(e.pointerId)) el.releasePointerCapture(e.pointerId); } catch (_) {}
      if (wrap) wrap.classList.remove('pip-dragging');
      el.classList.remove('pip-drag-active');
      const d = drag;
      drag = null;
      // Clear inline drag transform before committing final layout/position atomically
      el.style.transform = '';
      showSnapZone(null);
      if (!d.moved) {
        if (callLayout === 'pip') {
          callSwapped = !callSwapped;
          callPrimaryLocal = callSwapped;
          floatBox.customAspect = false;
          callPipPos = null;
          syncFxUi();
        } else {
          callPrimaryLocal = (role === 'local');
          floatBox.customAspect = false;
          syncFxUi();
          toast(callPrimaryLocal ? t('主视角已切换为：我方', 'Primary view: Me') : t('主视角已切换为：对方', 'Primary view: Peer'));
        }
        if (callFloating && !callFloatClean) scheduleCallFloatAutoHide(4000);
        return;
      }
      if (d.zone) {
        if (d.zone === 'left') callLayout = role === 'local' ? 'lr-rev' : 'lr';
        else if (d.zone === 'right') callLayout = role === 'local' ? 'lr' : 'lr-rev';
        else if (d.zone === 'top') callLayout = role === 'local' ? 'tb-rev' : 'tb';
        else if (d.zone === 'bottom') callLayout = role === 'local' ? 'tb' : 'tb-rev';
        callSwapped = false;
        callPipPos = null;
        lsWrite('kwikr_call_layout', callLayout);
        syncFxUi();
        return;
      }
      if (wrap) {
        const wr = wrap.getBoundingClientRect();
        if (d.isPipTile && wr.width > d.ew && wr.height > d.eh) {
          const finalLeft = Math.max(4, Math.min(wr.width - d.ew - 4, d.ox + d.tx));
          const finalTop = Math.max(4, Math.min(wr.height - d.eh - 4, d.oy + d.ty));
          callPipPos = {
            rx: Math.max(0, Math.min(1, finalLeft / (wr.width - d.ew))),
            ry: Math.max(0, Math.min(1, finalTop / (wr.height - d.eh)))
          };
        } else {
          callLayout = 'pip';
          callSwapped = role === 'remote';
          const rx = wr.width > 0 ? Math.max(0, Math.min(1, (e.clientX - wr.left) / wr.width)) : 1;
          const ry = wr.height > 0 ? Math.max(0, Math.min(1, (e.clientY - wr.top) / wr.height)) : 1;
          callPipPos = { rx, ry };
          lsWrite('kwikr_call_layout', callLayout);
        }
        syncFxUi();
      }
    };
    el.addEventListener('pointerup', finishDrag);
    el.addEventListener('pointercancel', finishDrag);
    el.addEventListener('lostpointercapture', finishDrag);
  };
  bindCallTileDrag(localVidEl, 'local');
  bindCallTileDrag(remoteVidEl, 'remote');
  bindCallTileDrag(remoteCanvasEl, 'remote');

  // Draggable floating call window
  const floatHead = $('call-float-head');
  if (floatHead) {
    let dragging = false, sx = 0, sy = 0, ox = 0, oy = 0;
    floatHead.addEventListener('pointerdown', (e) => {
      if (e.target.closest('button')) return;
      const box = $('call-stage');
      if (!box || !callFloating) return;
      dragging = true;
      const r = box.getBoundingClientRect();
      sx = e.clientX; sy = e.clientY; ox = r.left; oy = r.top;
      try { floatHead.setPointerCapture(e.pointerId); } catch (_) {}
      e.preventDefault();
    });
    floatHead.addEventListener('pointermove', (e) => {
      if (!dragging) return;
      const box = $('call-stage');
      if (!box) return;
      const nx = Math.max(8, Math.min(window.innerWidth - box.offsetWidth - 8, ox + (e.clientX - sx)));
      const ny = Math.max(8, Math.min(window.innerHeight - box.offsetHeight - 8, oy + (e.clientY - sy)));
      box.style.left = `${nx}px`; box.style.top = `${ny}px`;
      box.style.right = 'auto'; box.style.bottom = 'auto';
    });
    const endFloatDrag = () => {
      dragging = false;
      if (callFloating && !callFloatClean) scheduleCallFloatAutoHide(4000);
    };
    floatHead.addEventListener('pointerup', endFloatDrag);
    floatHead.addEventListener('pointercancel', endFloatDrag);
  }

  // Clean floating video-only drag-to-move & single-tap reveal (capture phase beats tile swap)
  const callWrapEl = $('call-video-wrap');
  const callStageEl = $('call-stage');
  if (callWrapEl && callStageEl) {
    let cfDrag = null;
    callWrapEl.addEventListener('pointerdown', (e) => {
      if (!callFloating || !callFloatClean) return;
      if (e.target.closest('.call-resize-handle')) return;
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      e.stopPropagation();
      const r = callStageEl.getBoundingClientRect();
      cfDrag = { pid: e.pointerId, sx: e.clientX, sy: e.clientY, ox: r.left, oy: r.top, moved: false };
      try { callWrapEl.setPointerCapture(e.pointerId); } catch (_) {}
    }, true);
    callWrapEl.addEventListener('pointermove', (e) => {
      if (!cfDrag || e.pointerId !== cfDrag.pid) return;
      const dx = e.clientX - cfDrag.sx;
      const dy = e.clientY - cfDrag.sy;
      if (!cfDrag.moved && Math.hypot(dx, dy) < 8) return;
      cfDrag.moved = true;
      e.stopPropagation();
      e.preventDefault();
      const nx = Math.max(8, Math.min(window.innerWidth - callStageEl.offsetWidth - 8, cfDrag.ox + dx));
      const ny = Math.max(8, Math.min(window.innerHeight - callStageEl.offsetHeight - 8, cfDrag.oy + dy));
      callStageEl.style.left = `${nx}px`;
      callStageEl.style.top = `${ny}px`;
      callStageEl.style.right = 'auto';
      callStageEl.style.bottom = 'auto';
    }, true);
    const endCleanDrag = (e) => {
      if (!cfDrag || (e && e.pointerId !== cfDrag.pid)) return;
      const wasMoved = cfDrag.moved;
      cfDrag = null;
      try { if (e && callWrapEl.hasPointerCapture?.(e.pointerId)) callWrapEl.releasePointerCapture(e.pointerId); } catch (_) {}
      if (!wasMoved) {
        e.stopPropagation();
        setCallFloatClean(false);
        scheduleCallFloatAutoHide(4000);
      }
    };
    callWrapEl.addEventListener('pointerup', endCleanDrag, true);
    callWrapEl.addEventListener('pointercancel', endCleanDrag, true);

    // Keep controls awake during interaction inside revealed floating window
    callStageEl.addEventListener('pointerdown', (e) => {
      if (callFloating && !callFloatClean && !e.target.closest('.call-resize-handle')) {
        scheduleCallFloatAutoHide(4000);
      }
    }, { passive: true });

    // Bulletproof 4-corner resize handles (window-level listeners work in BOTH clean & revealed modes)
    callStageEl.querySelectorAll('.call-resize-handle').forEach((handle) => {
      handle.addEventListener('pointerdown', (e) => {
        if (!callFloating) return;
        if (e.pointerType === 'mouse' && e.button !== 0) return;
        e.stopPropagation();
        e.preventDefault();
        callFloatResizing = true;
        clearTimeout(callFloatTimer);
        callFloatTimer = 0;
        const r = callStageEl.getBoundingClientRect();
        const wr = callWrapEl.getBoundingClientRect();
        const chromeH = callFloatClean ? 0 : Math.max(0, r.height - wr.height);
        callStageEl.style.left = `${Math.round(r.left)}px`;
        callStageEl.style.top = `${Math.round(r.top)}px`;
        callStageEl.style.right = 'auto';
        callStageEl.style.bottom = 'auto';
        const rs = {
          pid: e.pointerId,
          dir: handle.dataset.dir || 'se',
          sx: e.clientX, sy: e.clientY,
          sl: r.left, st: r.top, sw: r.width, sh: r.height,
          chromeH
        };
        const onMove = (ev) => {
          if (ev.pointerId !== rs.pid) return;
          ev.preventDefault();
          const dx = ev.clientX - rs.sx;
          const dy = ev.clientY - rs.sy;
          const minW = 140;
          const minH = callFloatClean ? 84 : 110 + rs.chromeH;
          const maxW = Math.max(minW, window.innerWidth - 16);
          const maxH = Math.max(minH, window.innerHeight - 16);
          let left = rs.sl, top = rs.st, w = rs.sw, h = rs.sh;
          if (rs.dir.includes('e')) w = Math.max(minW, Math.min(maxW, rs.sw + dx));
          if (rs.dir.includes('s')) h = Math.max(minH, Math.min(maxH, rs.sh + dy));
          if (rs.dir.includes('w')) {
            const nw = Math.max(minW, Math.min(maxW, rs.sw - dx));
            left = Math.max(8, rs.sl + (rs.sw - nw));
            w = nw;
          }
          if (rs.dir.includes('n')) {
            const nh = Math.max(minH, Math.min(maxH, rs.sh - dy));
            top = Math.max(8, rs.st + (rs.sh - nh));
            h = nh;
          }
          if (left + w > window.innerWidth - 8) left = Math.max(8, window.innerWidth - 8 - w);
          if (top + h > window.innerHeight - 8) top = Math.max(8, window.innerHeight - 8 - h);
          callStageEl.style.left = `${Math.round(left)}px`;
          callStageEl.style.top = `${Math.round(top)}px`;
          callStageEl.style.width = `${Math.round(w)}px`;
          if (callFloatClean) {
            callStageEl.style.height = `${Math.round(h)}px`;
            callWrapEl.style.height = '';
          } else {
            callStageEl.style.height = 'auto';
            callWrapEl.style.height = `${Math.max(84, Math.round(h - rs.chromeH))}px`;
          }
        };
        const onUp = (ev) => {
          if (ev.pointerId !== rs.pid) return;
          window.removeEventListener('pointermove', onMove);
          window.removeEventListener('pointerup', onUp);
          window.removeEventListener('pointercancel', onUp);
          callFloatResizing = false;
          const cr = callStageEl.getBoundingClientRect();
          const wwr = callWrapEl.getBoundingClientRect();
          const saveW = Math.round(cr.width);
          const saveH = Math.round(callFloatClean ? cr.height : wwr.height);
          if (saveW >= 140 && saveH >= 84) {
            floatBox = { w: saveW, h: saveH, customAspect: true };
            lsWrite('kwikr_float_size', JSON.stringify(floatBox));
          }
          if (!callFloatClean) scheduleCallFloatAutoHide(3800);
        };
        window.addEventListener('pointermove', onMove, { passive: false });
        window.addEventListener('pointerup', onUp);
        window.addEventListener('pointercancel', onUp);
      });
    });

    // Two-finger pinch-to-resize for mobile/tablet touchscreens
    let pinch = null;
    callStageEl.addEventListener('touchstart', (e) => {
      if (!callFloating || e.touches.length !== 2) return;
      const dx = e.touches[0].clientX - e.touches[1].clientX;
      const dy = e.touches[0].clientY - e.touches[1].clientY;
      const r = callStageEl.getBoundingClientRect();
      const wr = callWrapEl.getBoundingClientRect();
      pinch = {
        d0: Math.max(10, Math.hypot(dx, dy)),
        w0: r.width,
        h0: callFloatClean ? r.height : wr.height,
        cx: r.left + r.width / 2,
        cy: r.top + r.height / 2
      };
      callFloatResizing = true;
      clearTimeout(callFloatTimer);
      callFloatTimer = 0;
    }, { passive: true });
    callStageEl.addEventListener('touchmove', (e) => {
      if (!pinch || !callFloating || e.touches.length !== 2) return;
      e.preventDefault();
      const dx = e.touches[0].clientX - e.touches[1].clientX;
      const dy = e.touches[0].clientY - e.touches[1].clientY;
      const ratio = Math.hypot(dx, dy) / pinch.d0;
      const maxW = Math.max(140, window.innerWidth - 16);
      const maxH = Math.max(84, window.innerHeight - 16);
      const nw = Math.max(140, Math.min(maxW, Math.round(pinch.w0 * ratio)));
      const nh = Math.max(84, Math.min(maxH, Math.round(pinch.h0 * ratio)));
      callStageEl.style.width = `${nw}px`;
      if (callFloatClean) {
        callStageEl.style.height = `${nh}px`;
        callWrapEl.style.height = '';
      } else {
        callStageEl.style.height = 'auto';
        callWrapEl.style.height = `${Math.min(nh, Math.max(120, maxH - 150))}px`;
      }
      callStageEl.style.right = 'auto';
      callStageEl.style.bottom = 'auto';
      callStageEl.style.left = `${Math.round(Math.max(8, Math.min(window.innerWidth - nw - 8, pinch.cx - nw / 2)))}px`;
      callStageEl.style.top = `${Math.round(Math.max(8, Math.min(window.innerHeight - nh - 8, pinch.cy - nh / 2)))}px`;
    }, { passive: false });
    const endPinch = () => {
      if (!pinch) return;
      pinch = null;
      callFloatResizing = false;
      const cr = callStageEl.getBoundingClientRect();
      const wr = callWrapEl.getBoundingClientRect();
      floatBox = { w: Math.round(cr.width), h: Math.round(callFloatClean ? cr.height : wr.height), customAspect: true };
      lsWrite('kwikr_float_size', JSON.stringify(floatBox));
      if (!callFloatClean) scheduleCallFloatAutoHide(3800);
    };
    callStageEl.addEventListener('touchend', endPinch);
    callStageEl.addEventListener('touchcancel', endPinch);
  }

  const cleanupAvProcs = () => {
    if (audioProc) { try { audioProc.destroy(); } catch (_) {} audioProc = null; }
    if (videoProc) { try { videoProc.destroy(); } catch (_) {} videoProc = null; }
    if (rawMicStream) {
      for (const tr of rawMicStream.getTracks()) { try { tr.stop(); } catch (_) {} }
      rawMicStream = null;
    }
    syncFxUi();
  };

  function hasActiveCallVideo(v = client.voiceSession) {
    if (!v) return false;
    if (v.videoEnabled || v.remoteVideoEnabled || v.anyRemoteVideo) return true;
    const parts = Array.isArray(v.participants)
      ? v.participants
      : (v.participants instanceof Map ? Array.from(v.participants.values()) : []);
    return parts.some((p) => p && p.remoteVideoEnabled);
  }
  function autoFloatCallIfViewing() {
    if ($('modal-viewer')?.classList.contains('open') && client.voiceSession && hasActiveCallVideo(client.voiceSession)) {
      setCallFloating(true);
    }
  }

  async function ensureVideoEffectPipeline() {
    const v = client.voiceSession;
    if (!v || !v.videoEnabled) return;
    const rawStream = v.rawVideoStream;
    if (!rawStream) return;
    if (videoDnEnabled && window.KwikrAv) {
      if (!videoProc) {
        videoProc = KwikrAv.createVideoProcessor(rawStream, { denoise: true });
        await client.replaceVoiceVideoTrack(videoProc.track, true);
      } else {
        videoProc.setOptions({ denoise: true });
      }
    } else if (!videoDnEnabled && videoProc) {
      const rawTrack = rawStream.getVideoTracks()[0];
      if (rawTrack) await client.replaceVoiceVideoTrack(rawTrack, true);
      videoProc.destroy();
      videoProc = null;
    }
    syncFxUi();
  }

  async function toggleLocalCallCamera(forceState) {
    const v = client.voiceSession;
    if (!v) return;
    const target = typeof forceState === 'boolean' ? forceState : !v.videoEnabled;
    if (!target) {
      if (videoProc) { try { videoProc.destroy(); } catch (_) {} videoProc = null; }
      await client.setVoiceVideo(false);
      syncFxUi();
      return;
    }
    try {
      const rawStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: v.facingMode || 'user' }, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24 } },
        audio: false
      });
      let outTrack = rawStream.getVideoTracks()[0];
      if (videoDnEnabled && window.KwikrAv) {
        if (videoProc) { try { videoProc.destroy(); } catch (_) {} }
        videoProc = KwikrAv.createVideoProcessor(rawStream, { denoise: true });
        outTrack = videoProc.track;
      }
      await client.setVoiceVideo(true, { rawVideoStream: rawStream, videoTrack: outTrack });
      if (callPanelMode === 'collapsed') callPanelMode = 'auto';
      autoFloatCallIfViewing();
      syncFxUi();
    } catch (err) {
      toast(err && err.name === 'NotAllowedError' ? t('已拒绝摄像头权限', 'Camera permission denied') : fmtErr(err));
    }
  }

  async function startCallWithEffects(peerId, withVideo = false) {
    voicePcmPlayer.unlock();
    if (typeof client.unlockAudio === 'function') client.unlockAudio();
    let audioTrack = null;
    let rawVideoStream = null;
    let videoTrack = null;
    try {
      rawMicStream = await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
        video: false
      });
      if (audioDnEnabled && window.KwikrAv) {
        if (audioProc) { try { audioProc.destroy(); } catch (_) {} }
        audioProc = KwikrAv.createAudioProcessor(rawMicStream, { enabled: true });
        audioTrack = audioProc.track;
      } else {
        audioTrack = rawMicStream.getAudioTracks()[0] || null;
      }
    } catch (err) {
      toast(fmtErr(err));
      return;
    }
    if (withVideo && navigator.mediaDevices?.getUserMedia) {
      try {
        rawVideoStream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: 'user' }, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24 } },
          audio: false
        });
        videoTrack = rawVideoStream.getVideoTracks()[0] || null;
        if (videoDnEnabled && window.KwikrAv) {
          if (videoProc) { try { videoProc.destroy(); } catch (_) {} }
          videoProc = KwikrAv.createVideoProcessor(rawVideoStream, { denoise: true });
          videoTrack = videoProc.track;
        }
        callPanelMode = 'open';
      } catch (_) {}
    }
    await client.startVoice(peerId, { video: !!videoTrack, audioTrack, rawVideoStream, videoTrack });
    autoFloatCallIfViewing();
    syncFxUi();
  }

  async function acceptVoiceWithEffects(withVideo) {
    voicePcmPlayer.unlock();
    if (typeof client.unlockAudio === 'function') client.unlockAudio();
    $('modal-voice-invite').classList.remove('open');
    let audioTrack = null;
    let rawVideoStream = null;
    let videoTrack = null;
    try {
      rawMicStream = await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
        video: false
      });
      if (audioDnEnabled && window.KwikrAv) {
        audioProc = KwikrAv.createAudioProcessor(rawMicStream, { enabled: true });
        audioTrack = audioProc.track;
      } else {
        audioTrack = rawMicStream.getAudioTracks()[0] || null;
      }
    } catch (_) {}
    if (withVideo && navigator.mediaDevices?.getUserMedia) {
      try {
        rawVideoStream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: 'user' }, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24 } },
          audio: false
        });
        videoTrack = rawVideoStream.getVideoTracks()[0] || null;
        if (videoDnEnabled && window.KwikrAv) {
          videoProc = KwikrAv.createVideoProcessor(rawVideoStream, { denoise: true });
          videoTrack = videoProc.track;
        }
        callPanelMode = 'open';
      } catch (err) {
        toast(fmtErr(err));
      }
    }
    await client.acceptVoice(null, { video: !!videoTrack, audioTrack, rawVideoStream, videoTrack }).catch((err) => toast(err?.message || String(err)));
    autoFloatCallIfViewing();
    syncFxUi();
  }

  client.on('voice-invite', (v) => {
    $('voice-inv-from').textContent = v.peerName;
    const kindTxt = v.remoteVideoEnabled ? t('KTP/1 视频通话', 'KTP/1 Video Call') : t('KTP/1 语音通话', 'KTP/1 Voice Call');
    $('voice-inv-meta').innerHTML = `${kindTxt} · <span style="display:inline-flex;align-items:center;gap:3px;vertical-align:middle;">${LOCK_SVG_WS}${v.peerSas}</span>`;
    $('modal-voice-invite').classList.add('open');
  });
  $('btn-voice-accept').onclick = () => acceptVoiceWithEffects(false);
  const btnVoiceAcceptVideo = $('btn-voice-accept-video');
  if (btnVoiceAcceptVideo) btnVoiceAcceptVideo.onclick = () => acceptVoiceWithEffects(true);
  $('btn-voice-reject').onclick = () => {
    $('modal-voice-invite').classList.remove('open');
    client.rejectVoice();
  };
  $('btn-voice-hangup').onclick = () => client.stopVoice('user');
  $('btn-voice-mute').onclick = () => {
    if (!client.voiceSession) return;
    client.setVoiceMuted(!client.voiceSession.muted);
  };
  const btnVoiceCam = $('btn-voice-cam');
  const btnCallCam = $('btn-call-cam');
  const btnCallFlip = $('btn-call-flip');
  const btnVoicePanel = $('btn-voice-panel');
  if (btnVoiceCam) btnVoiceCam.onclick = () => toggleLocalCallCamera();
  if (btnCallCam) btnCallCam.onclick = () => toggleLocalCallCamera();
  if (btnVoicePanel) btnVoicePanel.onclick = () => {
    const v = client.voiceSession;
    const stage = $('call-stage');
    const currentlyOpen = !!(stage && stage.classList.contains('open'));
    callPanelMode = currentlyOpen ? 'collapsed' : 'open';
    syncVoiceBanner(v);
  };
  if (btnCallFlip) btnCallFlip.onclick = () => client.flipVoiceCamera().catch((err) => toast(fmtErr(err)));
  client.on('voice-camera-flipped', ({ rawStream }) => {
    if (videoProc && rawStream) {
      videoProc.destroy();
      videoProc = KwikrAv.createVideoProcessor(rawStream, { denoise: videoDnEnabled });
      client.replaceVoiceVideoTrack(videoProc.track, true);
    }
    const lv = $('call-local-video');
    if (lv && client.voiceSession) lv.classList.toggle('mirror', client.voiceSession.facingMode !== 'environment');
  });
  if (btnAudioDn) btnAudioDn.onclick = async () => {
    audioDnEnabled = !audioDnEnabled;
    lsWrite('kwikr_audio_dn', audioDnEnabled ? '1' : '0');
    if (client.voiceSession) {
      if (audioDnEnabled && rawMicStream && window.KwikrAv) {
        if (!audioProc) {
          audioProc = KwikrAv.createAudioProcessor(rawMicStream, { enabled: true });
          await client.replaceVoiceAudioTrack(audioProc.track);
        } else {
          audioProc.setEnabled(true);
        }
      } else if (!audioDnEnabled && audioProc) {
        const rawTr = rawMicStream && rawMicStream.getAudioTracks()[0];
        if (rawTr) await client.replaceVoiceAudioTrack(rawTr);
        audioProc.destroy();
        audioProc = null;
      }
    }
    syncFxUi();
    toast(audioDnEnabled ? t('已开启音频降噪', 'Audio denoise enabled') : t('已关闭音频降噪', 'Audio denoise disabled'));
  };
  if (btnVideoDn) btnVideoDn.onclick = () => {
    videoDnEnabled = !videoDnEnabled;
    lsWrite('kwikr_video_dn', videoDnEnabled ? '1' : '0');
    syncFxUi();
    ensureVideoEffectPipeline();
    toast(videoDnEnabled ? t('已开启视频降噪', 'Video denoise enabled') : t('已关闭视频降噪', 'Video denoise disabled'));
  };

  const btnRemoteMute = $('btn-remote-mute');
  const btnRemoteCam = $('btn-remote-cam');
  if (btnRemoteMute) btnRemoteMute.onclick = () => {
    const v = client.voiceSession;
    if (!v) return;
    const act = v.remoteMuted ? 'unmute' : 'mute';
    client.sendVoiceControl(act);
    toast(act === 'mute' ? t('已静音对方麦克风', 'Muted peer mic') : t('已发送开麦请求', 'Requested peer unmute'));
  };
  if (btnRemoteCam) btnRemoteCam.onclick = () => {
    const v = client.voiceSession;
    if (!v) return;
    const act = v.remoteVideoEnabled ? 'cam-off' : 'cam-on';
    client.sendVoiceControl(act);
    toast(act === 'cam-off' ? t('已关闭对方摄像头', 'Turned off peer camera') : t('已发送开摄像头请求', 'Requested peer camera on'));
  };
  client.on('voice-control-applied', ({ action, peerName }) => {
    const map = {
      mute: t(`${peerName} 已将你的麦克风静音`, `${peerName} muted your microphone`),
      unmute: t(`${peerName} 已开启你的麦克风`, `${peerName} unmuted your microphone`),
      'cam-off': t(`${peerName} 已关闭你的摄像头`, `${peerName} turned off your camera`),
      'cam-on': t(`${peerName} 已开启你的摄像头`, `${peerName} turned on your camera`)
    };
    toast(map[action] || '');
  });
  client.on('voice-control-request', (req) => {
    pendingCtrlReq = req;
    const desc = req.action === 'unmute'
      ? t(`${req.peerName} 请求开启你的麦克风，是否允许？`, `${req.peerName} asks to unmute your microphone. Allow?`)
      : t(`${req.peerName} 请求开启你的摄像头，是否允许？`, `${req.peerName} asks to turn on your camera. Allow?`);
    const msgEl = $('av-ctrl-msg');
    if (msgEl) msgEl.textContent = desc;
    const m = $('modal-av-ctrl');
    if (m) m.classList.add('open');
  });
  const btnCtrlDeny = $('btn-av-ctrl-deny');
  const btnCtrlAllow = $('btn-av-ctrl-allow');
  if (btnCtrlDeny) btnCtrlDeny.onclick = () => {
    pendingCtrlReq = null;
    $('modal-av-ctrl')?.classList.remove('open');
  };
  if (btnCtrlAllow) btnCtrlAllow.onclick = async () => {
    const req = pendingCtrlReq;
    pendingCtrlReq = null;
    $('modal-av-ctrl')?.classList.remove('open');
    if (!req) return;
    if (req.action === 'unmute') client.setVoiceMuted(false);
    else if (req.action === 'cam-on') await toggleLocalCallCamera(true);
  };

  const voiceRouteBtn = $('btn-voice-route-toggle');
  if (voiceRouteBtn) {
    voiceRouteBtn.onclick = () => {
      const v = client.voiceSession;
      if (!v) return;
      const next = v.route === 'relay' ? 'webrtc' : 'relay';
      client.forceMediaRoute('voice', next);
      toast(next === 'relay' ? t('已切至加密中继模式', 'Switched to E2EE Relay') : t('正在重试直连 P2P…', 'Retrying direct P2P…'));
    };
  }
  function syncGroupCallGrid(v) {
    const wrap = $('call-video-wrap');
    const grid = $('call-group-grid');
    if (!wrap || !grid) return;
    const live = client.voiceSession;
    const fallbackLocalTrack = $('call-local-video')?.srcObject?.getVideoTracks?.()?.[0] || null;
    const rawLocalTrack = (v && v.localVideoTrack) || (live && live.localVideoTrack) || fallbackLocalTrack || null;
    const localTrack = (rawLocalTrack && rawLocalTrack.readyState !== 'ended') ? rawLocalTrack : null;
    const localVideoOn = !!(v && ('videoEnabled' in v) ? v.videoEnabled : live?.videoEnabled);
    const localFacing = (v && v.facingMode) || (live && live.facingMode) || 'user';
    const localMuted = !!(v && ('muted' in v) ? v.muted : live?.muted);
    const rawParts = (v && Array.isArray(v.participants))
      ? v.participants
      : (v && v.participants instanceof Map ? Array.from(v.participants.values()) : []);
    // Defensive dedup by persistent deviceId so reconnecting peers can NEVER create duplicate video tiles
    const seenDev = new Set();
    const parts = [];
    for (const p of rawParts) {
      if (!p || !p.peerId) continue;
      const dk = p.peerDeviceId || p.peerId;
      if (seenDev.has(dk)) continue;
      seenDev.add(dk);
      parts.push(p);
    }
    const isGroup = !!(v && parts.length >= 2);
    wrap.classList.toggle('group-mode', isGroup);
    if (btnCallLayoutMode) {
      btnCallLayoutMode.style.display = isGroup ? 'inline-flex' : 'none';
      btnCallLayoutMode.textContent = callGroupLayoutMode === 'spotlight' ? t('网格', 'Grid') : t('聚焦', 'Spotlight');
    }
    if (!isGroup) {
      wrap.classList.remove('group-spotlight');
      return;
    }
    const desiredIds = ['local', ...parts.map((p) => p.peerId)];
    const desiredSet = new Set(desiredIds);
    callTileOrder = callTileOrder.filter((id) => desiredSet.has(id));
    for (const id of desiredIds) {
      if (!callTileOrder.includes(id)) callTileOrder.push(id);
    }
    if (callGroupLayoutMode === 'spotlight' && !desiredSet.has(callSpotlightId)) {
      callSpotlightId = callTileOrder[0] || 'local';
    }
    const partMap = new Map(parts.map((p) => [p.peerId, p]));
    const ensureTile = (id) => {
      let tile = grid.querySelector(`.call-tile[data-tile-id="${id}"]`);
      if (!tile) {
        tile = document.createElement('div');
        tile.className = 'call-tile';
        tile.dataset.tileId = id;
        const isLocal = id === 'local';
        if (isLocal) tile.classList.add('mirror');
        tile.innerHTML = `
          <video class="tile-vid" playsinline autoplay muted></video>
          <canvas class="tile-cvs"></canvas>
          <div class="call-tile-empty"><strong class="tile-ename"></strong><span class="tile-esub" style="font-size:10.5px;color:#94A3B8;"></span></div>
          <div class="call-tile-bar">
            <span class="call-tile-tag"></span>
            <div class="call-tile-acts">
              ${isLocal ? '' : `<button type="button" class="call-tile-btn" data-act="mute" title="Mute">${ICO_MIC}</button><button type="button" class="call-tile-btn" data-act="cam" title="Cam">${ICO_CAM}</button><button type="button" class="call-tile-btn" data-act="rot" title="Rotate">${ICO_ROTATE}</button>`}
              <button type="button" class="call-tile-btn" data-act="pin" title="Spotlight">${ICO_STAR}</button>
            </div>
          </div>`;
        const pinBtn = tile.querySelector('[data-act="pin"]');
        if (pinBtn) {
          pinBtn.onclick = (e) => {
            e.stopPropagation();
            if (callGroupLayoutMode === 'spotlight' && callSpotlightId === id) {
              callGroupLayoutMode = 'grid';
            } else {
              callGroupLayoutMode = 'spotlight';
              callSpotlightId = id;
            }
            syncGroupCallGrid(client._voiceSummary ? client._voiceSummary() : client.voiceSession);
          };
        }
        if (!isLocal) {
          const mBtn = tile.querySelector('[data-act="mute"]');
          const cBtn = tile.querySelector('[data-act="cam"]');
          if (mBtn) mBtn.onclick = (e) => {
            e.stopPropagation();
            const cur = (client.voiceSession?.participants?.get(id));
            client.sendVoiceControl(cur?.remoteMuted ? 'unmute' : 'mute', id);
          };
          if (cBtn) cBtn.onclick = (e) => {
            e.stopPropagation();
            const cur = (client.voiceSession?.participants?.get(id));
            client.sendVoiceControl(cur?.remoteVideoEnabled ? 'cam-off' : 'cam-on', id);
          };
          const rBtn = tile.querySelector('[data-act="rot"]');
          if (rBtn) rBtn.onclick = (e) => {
            e.stopPropagation();
            callPeerManualRot.set(id, ((callPeerManualRot.get(id) || 0) + 90) % 360);
            applyCallRemoteRotation();
          };
          const tvEl = tile.querySelector('video.tile-vid');
          if (tvEl) {
            const onTileMeta = () => applyCallRemoteRotation();
            tvEl.addEventListener('loadedmetadata', onTileMeta);
            tvEl.addEventListener('resize', onTileMeta);
          }
        }
        // 60fps GPU-composited drag-to-reorder across group call tiles
        let dState = null;
        let dRaf = 0;
        let dropTargetId = '';
        const applyTileDrag = () => {
          dRaf = 0;
          if (!dState || !dState.moved) return;
          tile.style.transform = `translate3d(${dState.dx}px, ${dState.dy}px, 0) scale(0.95)`;
        };
        tile.addEventListener('pointerdown', (e) => {
          if (e.target.closest('button') || (e.pointerType === 'mouse' && e.button !== 0)) return;
          dState = { pid: e.pointerId, sx: e.clientX, sy: e.clientY, dx: 0, dy: 0, moved: false };
          try { tile.setPointerCapture(e.pointerId); } catch (_) {}
        });
        tile.addEventListener('pointermove', (e) => {
          if (!dState || e.pointerId !== dState.pid) return;
          const dx = e.clientX - dState.sx;
          const dy = e.clientY - dState.sy;
          if (!dState.moved && Math.hypot(dx, dy) < 8) return;
          dState.moved = true;
          dState.dx = dx;
          dState.dy = dy;
          tile.classList.add('tile-dragging');
          if (!dRaf) dRaf = requestAnimationFrame(applyTileDrag);
          grid.querySelectorAll('.call-tile').forEach((other) => {
            if (other === tile) return;
            const r = other.getBoundingClientRect();
            const hit = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
            other.classList.toggle('tile-drop-target', hit);
            if (hit) dropTargetId = other.dataset.tileId;
          });
        });
        const endTileDrag = (e) => {
          if (!dState || (e && e.pointerId !== dState.pid)) return;
          if (dRaf) { cancelAnimationFrame(dRaf); dRaf = 0; }
          try { if (e && tile.hasPointerCapture?.(e.pointerId)) tile.releasePointerCapture(e.pointerId); } catch (_) {}
          tile.classList.remove('tile-dragging');
          tile.style.transform = '';
          grid.querySelectorAll('.tile-drop-target').forEach((el) => el.classList.remove('tile-drop-target'));
          const wasMoved = dState.moved;
          const target = dropTargetId;
          dState = null;
          dropTargetId = '';
          if (wasMoved && target && target !== id) {
            const i1 = callTileOrder.indexOf(id);
            const i2 = callTileOrder.indexOf(target);
            if (i1 >= 0 && i2 >= 0) {
              const tmp = callTileOrder[i1];
              callTileOrder[i1] = callTileOrder[i2];
              callTileOrder[i2] = tmp;
              syncGroupCallGrid(client._voiceSummary ? client._voiceSummary() : client.voiceSession);
            }
          }
        };
        tile.addEventListener('pointerup', endTileDrag);
        tile.addEventListener('pointercancel', endTileDrag);
        tile.addEventListener('lostpointercapture', endTileDrag);
        tile.addEventListener('dblclick', () => {
          if (callGroupLayoutMode === 'spotlight' && callSpotlightId === id) {
            callGroupLayoutMode = 'grid';
          } else {
            callGroupLayoutMode = 'spotlight';
            callSpotlightId = id;
          }
          syncGroupCallGrid(client._voiceSummary ? client._voiceSummary() : client.voiceSession);
        });
      }
      const isLocal = id === 'local';
      const p = isLocal ? null : partMap.get(id);
      const displayName = isLocal ? t('我', 'Me') : (p?.peerName || id);
      const muted = isLocal ? localMuted : !!p?.remoteMuted;
      const vid = tile.querySelector('video.tile-vid');
      const eName = tile.querySelector('.tile-ename');
      const eSub = tile.querySelector('.tile-esub');
      const tag = tile.querySelector('.call-tile-tag');
      if (eName) eName.textContent = displayName;
      if (eSub) eSub.textContent = (isLocal ? localVideoOn : p?.remoteVideoEnabled) ? t('视频连接中…', 'Connecting video…') : t('摄像头关闭', 'Cam off');
      if (tag) {
        const routeTxt = (!isLocal && p?.route) ? (p.route === 'webrtc' ? 'P2P' : 'Relay') : '';
        tag.innerHTML = '<span class="tag-name"></span>'
          + (muted ? `<span class="tag-muted">${ICO_MIC_OFF}</span>` : '')
          + (routeTxt ? '<span class="tag-route"></span>' : '');
        const nameSpan = tag.querySelector('.tag-name');
        if (nameSpan) nameSpan.textContent = displayName;
        if (routeTxt) {
          const routeSpan = tag.querySelector('.tag-route');
          if (routeSpan) routeSpan.textContent = `· ${routeTxt}`;
        }
      }
      const pinBtn = tile.querySelector('[data-act="pin"]');
      if (pinBtn) {
        const isPinned = callGroupLayoutMode === 'spotlight' && callSpotlightId === id;
        pinBtn.innerHTML = isPinned ? ICO_STAR_FILL : ICO_STAR;
        pinBtn.classList.toggle('active', isPinned);
      }
      if (!isLocal) {
        const mBtn = tile.querySelector('[data-act="mute"]');
        if (mBtn) {
          mBtn.innerHTML = p?.remoteMuted ? ICO_MIC_OFF : ICO_MIC;
          mBtn.classList.toggle('warn', !!p?.remoteMuted);
        }
        const cBtn = tile.querySelector('[data-act="cam"]');
        if (cBtn) {
          cBtn.innerHTML = p?.remoteVideoEnabled ? ICO_CAM : ICO_CAM_OFF;
          cBtn.classList.toggle('warn', !p?.remoteVideoEnabled);
        }
      }
      if (isLocal) {
        tile.classList.toggle('mirror', localFacing !== 'environment');
        if (localVideoOn && localTrack && vid) {
          vid.muted = true;
          vid.playsInline = true;
          if (!vid.srcObject || vid.srcObject.getVideoTracks()[0] !== localTrack) {
            vid.srcObject = new MediaStream([localTrack]);
          }
          if (vid.paused) vid.play().catch(() => {});
          tile.classList.add('has-video');
          tile.classList.remove('has-canvas');
        } else {
          if (vid && vid.srcObject) { try { vid.pause(); } catch (_) {} vid.srcObject = null; }
          tile.classList.remove('has-video', 'has-canvas');
        }
      } else {
        const rs = groupRemoteStreams.get(id) || live?.participants?.get(id)?.remoteVideoStream;
        if (rs && vid && p?.remoteVideoEnabled) {
          vid.muted = true;
          vid.playsInline = true;
          if (vid.srcObject !== rs) vid.srcObject = rs;
          if (vid.paused) vid.play().catch(() => {});
          tile.classList.add('has-video');
          tile.classList.remove('has-canvas');
        } else if (!p?.remoteVideoEnabled) {
          if (vid && vid.srcObject) { try { vid.pause(); } catch (_) {} vid.srcObject = null; }
          tile.classList.remove('has-video', 'has-canvas');
        }
      }
      return tile;
    };

    const existingTiles = new Map();
    grid.querySelectorAll('.call-tile').forEach((el) => {
      if (!desiredSet.has(el.dataset.tileId)) el.remove();
      else existingTiles.set(el.dataset.tileId, el);
    });
    const tiles = callTileOrder.map((id) => ensureTile(id));
    grid.dataset.count = String(tiles.length);
    wrap.classList.toggle('group-spotlight', callGroupLayoutMode === 'spotlight');
    if (callGroupLayoutMode === 'spotlight') {
      let mainBox = grid.querySelector('.call-spotlight-main');
      let strip = grid.querySelector('.call-filmstrip');
      if (!mainBox) {
        mainBox = document.createElement('div');
        mainBox.className = 'call-spotlight-main';
        strip = document.createElement('div');
        strip.className = 'call-filmstrip';
        grid.appendChild(mainBox);
        grid.appendChild(strip);
      }
      for (const tl of tiles) {
        const target = tl.dataset.tileId === callSpotlightId ? mainBox : strip;
        if (tl.parentNode !== target) target.appendChild(tl);
      }
    } else {
      grid.querySelectorAll('.call-spotlight-main, .call-filmstrip').forEach((c) => {
        while (c.firstChild) grid.appendChild(c.firstChild);
        c.remove();
      });
      for (let i = 0; i < tiles.length; i++) {
        if (grid.children[i] !== tiles[i]) grid.insertBefore(tiles[i], grid.children[i] || null);
      }
    }
    // Safari/iOS/Chrome may pause <video> elements after DOM reparenting or reordering
    for (const tl of tiles) {
      if (!tl.classList.contains('has-video')) continue;
      const tv = tl.querySelector('video.tile-vid');
      if (tv && tv.srcObject) {
        tv.muted = true;
        tv.playsInline = true;
        if (tv.paused) tv.play().catch(() => {});
      }
    }
  }

  function syncVoiceBanner(v) {
    const b = $('voice-banner');
    const stage = $('call-stage');
    if (!v) {
      b.classList.remove('active');
      if (stage) stage.classList.remove('open');
      syncCallFloatBtn();
      syncGroupCallGrid(null);
      return;
    }
    b.classList.add('active');
    const rttTxt = client.rttMs ? ` · ${client.rttMs}ms` : '';
    const count = v.participantCount || ((v.participants ? v.participants.length : 0) + 1);
    const anyVideo = hasActiveCallVideo(v);
    const kind = anyVideo
      ? (count >= 3 ? t(`多人视频通话 (${count} 人) ·`, `Group Video (${count}) ·`) : t('视频通话中 ·', 'Video call ·'))
      : (count >= 3 ? t(`多人语音通话 (${count} 人) ·`, `Group Voice (${count}) ·`) : t('通话中 ·', 'On call ·'));
    if (v.status === 'reconnecting') {
      $('voice-banner-title').textContent = `${t('正在重连 ·', 'Reconnecting ·')} ${v.peerName}`;
    } else if (v.status === 'inviting') {
      $('voice-banner-title').textContent = `${t('正在呼叫', 'Calling')} ${v.peerName}…`;
    } else {
      $('voice-banner-title').textContent = `${kind} ${v.peerName}`;
    }
    const routeEl = $('voice-banner-route');
    if (v.status === 'reconnecting') {
      routeEl.className = 'tag probing';
      routeEl.textContent = t('重连中', 'Reconnecting');
    } else if (v.route === 'webrtc') {
      routeEl.className = 'tag p2p';
      routeEl.textContent = `WebRTC${rttTxt}`;
    } else {
      routeEl.className = 'tag relay';
      routeEl.textContent = `E2EE Relay${rttTxt}`;
    }
    if (voiceRouteBtn) {
      voiceRouteBtn.textContent = v.route === 'relay' ? t('重试 P2P', 'Retry P2P') : t('切中继', 'Use Relay');
    }
    $('btn-voice-mute').textContent = v.muted ? t('取消静音', 'Unmute') : t('静音', 'Mute');
    if (btnVoiceCam) btnVoiceCam.textContent = v.videoEnabled ? t('关摄像头', 'Cam Off') : t('开摄像头', 'Camera');
    if (btnCallCam) btnCallCam.textContent = v.videoEnabled ? t('关摄像头', 'Cam Off') : t('开摄像头', 'Cam On');
    if (btnCallFlip) btnCallFlip.style.display = v.videoEnabled ? 'inline-flex' : 'none';
    if (btnRemoteMute) btnRemoteMute.textContent = v.remoteMuted ? t('请对方开麦', 'Ask Unmute') : t('静音对方', 'Mute Peer');
    if (btnRemoteCam) btnRemoteCam.textContent = v.remoteVideoEnabled ? t('关对方摄', 'Peer Cam Off') : t('开对方摄', 'Peer Cam On');

    const micBadge = $('call-badge-remote-mic');
    if (micBadge) {
      micBadge.textContent = v.remoteMuted ? t('对方已静音', 'Peer Muted') : t('对方麦克风正常', 'Peer Mic On');
      micBadge.classList.toggle('warn', !!v.remoteMuted);
    }
    const camBadge = $('call-badge-remote-cam');
    if (camBadge) {
      camBadge.textContent = v.remoteVideoEnabled ? t('对方摄像头开启', 'Peer Cam On') : t('对方摄像头关闭', 'Peer Cam Off');
    }
    const emptyName = $('call-remote-name');
    if (emptyName) emptyName.textContent = v.peerName;
    const emptyHint = $('call-remote-hint');
    if (emptyHint) emptyHint.textContent = v.remoteVideoEnabled ? t('正在连接对方画面…', 'Connecting peer video…') : t('对方未开启摄像头', 'Peer camera is off');
    const emptyBox = $('call-remote-empty');
    const wrap = $('call-video-wrap');
    if (wrap) {
      wrap.classList.toggle('local-only', !!(v.videoEnabled && !v.remoteVideoEnabled && count < 3));
      if (!v.remoteVideoEnabled && count < 3) {
        wrap.classList.remove('mode-webrtc', 'mode-relay', 'swapped');
        if (emptyBox) emptyBox.style.display = v.videoEnabled ? 'none' : 'flex';
      } else if (v.remoteVideoEnabled && count < 3) {
        const rs = groupRemoteStreams.get(v.peerId) || client.voiceSession?.participants?.get(v.peerId)?.remoteVideoStream;
        const rv = $('call-remote-video');
        if (rs && rv) {
          rv.muted = true;
          rv.playsInline = true;
          if (rv.srcObject !== rs) rv.srcObject = rs;
          if (rv.paused) rv.play().catch(() => {});
          wrap.classList.remove('mode-relay');
          wrap.classList.add('mode-webrtc');
          if (emptyBox) emptyBox.style.display = 'none';
        }
      }
    }
    const floatTitle = $('call-float-title');
    if (floatTitle) floatTitle.textContent = `${kind} ${v.peerName}`;
    if (btnCallUnfloat) {
      btnCallUnfloat.textContent = $('modal-viewer')?.classList.contains('open') ? t('收起', 'Hide') : t('还原', 'Dock');
    }
    const viewerOpenNow = !!$('modal-viewer')?.classList.contains('open');
    const showStage = (viewerOpenNow && !callFloating && !anyVideo)
      ? false
      : (callPanelMode === 'collapsed'
        ? false
        : (callPanelMode === 'open' || !!(anyVideo || count >= 3)));
    if (stage) stage.classList.toggle('open', !!showStage);
    if (btnVoicePanel) btnVoicePanel.textContent = showStage ? t('收起面板', 'Hide Video') : t('视频面板', 'Video Panel');
    syncCallFloatBtn();
    if (Array.isArray(v.participants)) {
      for (const p of v.participants) {
        if (p && p.peerId) {
          if (p.remoteOrient) callPeerOrient.set(p.peerId, p.remoteOrient);
          else if (!p.remoteVideoEnabled) callPeerOrient.delete(p.peerId);
        }
      }
    }
    syncGroupCallGrid(v);
    if (callFloating) updateGroupFloatFocusTile();
    applyCallRemoteRotation();
  }
  client.on('voice-state', syncVoiceBanner);
  client.on('voice-orient', ({ peerId, orient }) => {
    if (peerId && orient) callPeerOrient.set(peerId, orient);
    applyCallRemoteRotation();
  });
  client.on('voice-stream', (payload) => {
    const entry = getRemoteAudioEntry(payload.peerId);
    entry.pcmPlayer.reset();
    syncVoiceBanner(payload);
    entry.audioEl.srcObject = payload.stream;
    entry.audioEl.play().catch(() => {});
  });
  client.on('voice-local-video', ({ stream }) => {
    const lv = $('call-local-video');
    if (lv) {
      if (stream) {
        lv.srcObject = stream;
        lv.classList.add('show');
        lv.classList.toggle('mirror', !client.voiceSession || client.voiceSession.facingMode !== 'environment');
        lv.play().catch(() => {});
      } else {
        try { lv.pause(); } catch (_) {}
        lv.srcObject = null;
        lv.classList.remove('show');
      }
    }
    if (client.voiceSession) syncGroupCallGrid(client._voiceSummary ? client._voiceSummary() : client.voiceSession);
  });
  client.on('voice-video-stream', (payload) => {
    if (payload.peerId && payload.stream) groupRemoteStreams.set(payload.peerId, payload.stream);
    const wrap = $('call-video-wrap');
    const rv = $('call-remote-video');
    const empty = $('call-remote-empty');
    if (rv && wrap && (payload.participantCount || 2) < 3) {
      rv.srcObject = payload.stream;
      rv.play().catch(() => {});
      wrap.classList.remove('mode-relay');
      wrap.classList.add('mode-webrtc');
      if (empty) empty.style.display = 'none';
    }
    syncVoiceBanner(payload);
  });
  let callFrameBusy = false;
  client.on('voice-video-frame', async ({ peerId, blob }) => {
    if (!blob || !client.voiceSession) return;
    const isGroup = client.voiceSession.participants && client.voiceSession.participants.size >= 2;
    if (isGroup && peerId) {
      const tile = $('call-group-grid')?.querySelector(`.call-tile[data-tile-id="${peerId}"]`);
      const c = tile?.querySelector('canvas.tile-cvs');
      if (!c) return;
      let bmp = null;
      try {
        bmp = await createImageBitmap(blob);
        if (c.width !== bmp.width || c.height !== bmp.height) {
          c.width = bmp.width; c.height = bmp.height;
          applyCallRemoteRotation();
        }
        c.getContext('2d', { alpha: false }).drawImage(bmp, 0, 0);
        tile.classList.add('has-canvas');
        tile.classList.remove('has-video');
      } catch (_) {}
      finally { if (bmp && typeof bmp.close === 'function') try { bmp.close(); } catch (_) {} }
      return;
    }
    if (callFrameBusy) return;
    callFrameBusy = true;
    let bmp = null;
    try {
      const c = $('call-remote-canvas');
      const wrap = $('call-video-wrap');
      const empty = $('call-remote-empty');
      if (!c || !wrap) return;
      bmp = await createImageBitmap(blob);
      if (c.width !== bmp.width || c.height !== bmp.height) {
        c.width = bmp.width; c.height = bmp.height;
        applyCallRemoteRotation();
      }
      c.getContext('2d', { alpha: false }).drawImage(bmp, 0, 0);
      wrap.classList.remove('mode-webrtc');
      wrap.classList.add('mode-relay');
      if (empty) empty.style.display = 'none';
      if (callFloating && !floatBox.customAspect) layoutFloatingWindow();
    } catch (_) {}
    finally {
      if (bmp && typeof bmp.close === 'function') { try { bmp.close(); } catch (_) {} }
      callFrameBusy = false;
    }
  });
  client.on('voice-audio-chunk', (payload) => {
    const entry = getRemoteAudioEntry(payload.peerId);
    entry.pcmPlayer.enqueue(payload.bytes, payload.sampleRate);
  });
  client.on('media-audio-chunk', (payload) => {
    const appState = window.kwikrApp?.state;
    screenPcmPlayer.setMuted(!!appState?.viewerMuted);
    screenPcmPlayer.enqueue(payload.bytes, payload.sampleRate);
  });
  client.on('voice-peer-rebound', ({ oldPeerId, peerId }) => {
    if (!oldPeerId || !peerId || oldPeerId === peerId) return;
    if (groupRemoteStreams.has(oldPeerId)) {
      groupRemoteStreams.set(peerId, groupRemoteStreams.get(oldPeerId));
      groupRemoteStreams.delete(oldPeerId);
    }
    if (remoteAudioMap.has(oldPeerId)) {
      remoteAudioMap.set(peerId, remoteAudioMap.get(oldPeerId));
      remoteAudioMap.delete(oldPeerId);
    }
    if (callPeerOrient.has(oldPeerId)) {
      callPeerOrient.set(peerId, callPeerOrient.get(oldPeerId));
      callPeerOrient.delete(oldPeerId);
    }
    if (callPeerManualRot.has(oldPeerId)) {
      callPeerManualRot.set(peerId, callPeerManualRot.get(oldPeerId));
      callPeerManualRot.delete(oldPeerId);
    }
    callTileOrder = callTileOrder.map((id) => (id === oldPeerId ? peerId : id));
    if (callSpotlightId === oldPeerId) callSpotlightId = peerId;
    if (client.voiceSession) syncGroupCallGrid(client._voiceSummary ? client._voiceSummary() : client.voiceSession);
  });
  client.on('voice-peer-left', ({ peerId, peerName }) => {
    groupRemoteStreams.delete(peerId);
    const e = remoteAudioMap.get(peerId);
    if (e) {
      try { e.audioEl.pause(); e.audioEl.srcObject = null; } catch (_) {}
      try { e.pcmPlayer.reset(); } catch (_) {}
      remoteAudioMap.delete(peerId);
    }
    if (client.voiceSession) toast(`${peerName || peerId} ${t('已离开通话', 'left the call')}`);
  });
  client.on('voice-ended', (ev) => {
    $('modal-voice-invite').classList.remove('open');
    $('modal-av-ctrl')?.classList.remove('open');
    $('modal-call-invite-more')?.classList.remove('open');
    callPanelMode = 'auto';
    callSwapped = false;
    callPrimaryLocal = false;
    callFloating = false;
    callFloatClean = false;
    clearTimeout(callFloatTimer); callFloatTimer = 0;
    callTileOrder = [];
    callSpotlightId = '';
    groupRemoteStreams.clear();
    callPeerOrient.clear();
    callPeerManualRot.clear();
    pendingCtrlReq = null;
    voiceAudio.srcObject = null;
    voicePcmPlayer.reset();
    cleanupAllRemoteAudio();
    cleanupAvProcs();
    const lv = $('call-local-video');
    if (lv) { try { lv.pause(); } catch (_) {} lv.srcObject = null; lv.classList.remove('show'); }
    const rv = $('call-remote-video');
    if (rv) { try { rv.pause(); } catch (_) {} rv.srcObject = null; applyRotatedBox(rv, 0, 0, 0); }
    const rc = $('call-remote-canvas');
    if (rc) applyRotatedBox(rc, 0, 0, 0);
    updateCallRotBtnLabel();
    $('call-video-wrap')?.classList.remove('mode-webrtc', 'mode-relay', 'local-only', 'swapped', 'group-mode', 'group-spotlight');
    syncVoiceBanner(null);
    if (ev && ev.reason === 'busy') toast(t('对方正在通话中', 'Peer is busy on another call'));
    else if (ev && ev.reason === 'rejected') toast(t('对方已拒绝通话', 'Call declined'));
  });

  /* Room Active Call & Room Screen Share + Takeover Banners */
  client.on('room-calls', (calls) => {
    const banner = $('room-call-banner');
    if (!banner) return;
    const active = Array.isArray(calls) && calls.find((c) => !client.voiceSession || client.voiceSession.sessionId !== c.sessionId);
    if (!active || client.voiceSession) {
      banner.classList.remove('active');
      return;
    }
    $('room-call-title').textContent = `${active.hostName} ${t('正在通话中', 'is on a call')}`;
    $('room-call-count').textContent = `${active.count || 1}${t(' 人', '')}`;
    banner.dataset.callId = active.sessionId;
    banner.classList.add('active');
  });
  const btnRoomCallJoin = $('btn-room-call-join');
  const btnRoomCallJoinVid = $('btn-room-call-join-video');
  const doJoinRoomCall = async (withVideo) => {
    const cid = $('room-call-banner')?.dataset.callId;
    if (!cid) return;
    voicePcmPlayer.unlock();
    let audioTrack = null;
    let rawVideoStream = null;
    let videoTrack = null;
    try {
      rawMicStream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true }, video: false });
      audioTrack = rawMicStream.getAudioTracks()[0] || null;
    } catch (_) {}
    if (withVideo && navigator.mediaDevices?.getUserMedia) {
      try {
        rawVideoStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'user' }, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24 } }, audio: false });
        videoTrack = rawVideoStream.getVideoTracks()[0] || null;
      } catch (_) {}
    }
    await client.joinRoomCall(cid, { video: !!videoTrack, audioTrack, rawVideoStream, videoTrack }).catch((err) => toast(fmtErr(err)));
    autoFloatCallIfViewing();
    $('room-call-banner')?.classList.remove('active');
  };
  if (btnRoomCallJoin) btnRoomCallJoin.onclick = () => doJoinRoomCall(false);
  if (btnRoomCallJoinVid) btnRoomCallJoinVid.onclick = () => doJoinRoomCall(true);

  client.on('room-presenter', (rp) => {
    const banner = $('room-share-banner');
    if (!banner) return;
    if (!rp || client.outgoingShare || (client.incomingShare && client.incomingShare.sessionId === rp.sessionId)) {
      banner.classList.remove('active');
      return;
    }
    $('room-share-title').textContent = `${rp.peerName} ${t('正在共享屏幕', 'is sharing screen')}`;
    banner.classList.add('active');
  });
  const btnRoomWatch = $('btn-room-share-watch');
  const btnRoomTakeover = $('btn-room-share-takeover');
  const btnViewerTakeover = $('btn-viewer-takeover');
  if (btnRoomWatch) btnRoomWatch.onclick = () => client.watchRoomShare().catch((err) => toast(fmtErr(err)));
  const startTakeoverUi = () => {
    if (window.kwikrApp?.openShareModal) {
      window.kwikrApp.openShareModal(null, { takeover: true });
    }
  };
  if (btnRoomTakeover) btnRoomTakeover.onclick = startTakeoverUi;
  if (btnViewerTakeover) btnViewerTakeover.onclick = startTakeoverUi;

  let pendingTakeoverReq = null;
  client.on('media-takeover-request', (req) => {
    pendingTakeoverReq = req;
    const msg = $('takeover-req-msg');
    if (msg) msg.textContent = t(`${req.peerName} 申请接替当前的屏幕共享，同意后将把全部观看者平滑切换给对方。`, `${req.peerName} wants to take over screen sharing. Approve to hand over all viewers seamlessly?`);
    $('modal-takeover-req')?.classList.add('open');
  });
  const btnToDeny = $('btn-takeover-deny');
  const btnToAllow = $('btn-takeover-allow');
  if (btnToDeny) btnToDeny.onclick = () => {
    const req = pendingTakeoverReq;
    pendingTakeoverReq = null;
    $('modal-takeover-req')?.classList.remove('open');
    if (req) client.respondScreenTakeover(req.reqId, false, req.peerId);
  };
  if (btnToAllow) btnToAllow.onclick = () => {
    const req = pendingTakeoverReq;
    pendingTakeoverReq = null;
    $('modal-takeover-req')?.classList.remove('open');
    if (req) client.respondScreenTakeover(req.reqId, true, req.peerId);
  };
  client.on('media-takeover-denied', ({ reason }) => {
    toast(reason === 'timeout' ? t('接替投屏请求超时未响应', 'Takeover request timed out') : t('对方暂未同意接替投屏', 'Takeover request declined'));
  });
  client.on('media-ended', (ev) => {
    if (ev && ev.direction === 'in') screenPcmPlayer.reset();
  });
  const shareRouteBtn = $('btn-share-route-toggle');
  if (shareRouteBtn) {
    shareRouteBtn.onclick = () => {
      const s = client.outgoingShare;
      if (!s) return;
      const next = s.route === 'relay' ? 'webrtc' : 'relay';
      client.forceMediaRoute('screen', next);
      toast(next === 'relay' ? t('投屏已切至加密中继', 'Screen share switched to E2EE Relay') : t('投屏正在重试直连…', 'Retrying direct WebRTC…'));
    };
  }
  client.on('media-out-state', (s) => {
    if (shareRouteBtn && s) {
      shareRouteBtn.textContent = s.route === 'relay' ? t('重试 P2P', 'Retry P2P') : t('切中继', 'Use Relay');
    }
  });

  /* ---------------- 4c. Silky Catmull-Rom Tapered Ribbon Laser Overlays + Floating PiP HUD + OS Desktop Laser Bridge ---------------- */
  function createLaserOverlay(canvas, color = '56, 189, 248') {
    if (!canvas) return { push() {}, pushBatch() {}, clear() {} };
    const ctx = canvas.getContext('2d');
    const points = [];
    const ripples = [];
    let rafId = 0;
    let cw = 1, ch = 1, cdpr = 1;
    const TRAIL_MS = 920;

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      cdpr = Math.min(2, window.devicePixelRatio || 1);
      cw = Math.max(1, Math.round(rect.width * cdpr));
      ch = Math.max(1, Math.round(rect.height * cdpr));
      if (canvas.width !== cw || canvas.height !== ch) {
        canvas.width = cw;
        canvas.height = ch;
      }
      return { w: cw, h: ch };
    };
    resize();
    if (typeof ResizeObserver === 'function') {
      try { new ResizeObserver(resize).observe(canvas); } catch (_) {}
    } else {
      window.addEventListener('resize', resize);
    }

    // Centripetal-like Catmull-Rom spline sampling for silky continuous curve
    const sampleStroke = (stroke, w, h) => {
      const n = stroke.length;
      if (n < 2) return [];
      const out = [];
      const STEPS = 5;
      for (let i = 0; i < n - 1; i++) {
        const p0 = stroke[Math.max(0, i - 1)];
        const p1 = stroke[i];
        const p2 = stroke[i + 1];
        const p3 = stroke[Math.min(n - 1, i + 2)];
        for (let s = 0; s < STEPS; s++) {
          const t = s / STEPS;
          const t2 = t * t;
          const t3 = t2 * t;
          const x = 0.5 * (
            (2 * p1.x) +
            (-p0.x + p2.x) * t +
            (2 * p0.x - 5 * p1.x + 4 * p2.x - p3.x) * t2 +
            (-p0.x + 3 * p1.x - 3 * p2.x + p3.x) * t3
          );
          const y = 0.5 * (
            (2 * p1.y) +
            (-p0.y + p2.y) * t +
            (2 * p0.y - 5 * p1.y + 4 * p2.y - p3.y) * t2 +
            (-p0.y + 3 * p1.y - 3 * p2.y + p3.y) * t3
          );
          out.push({ x: x * w, y: y * h, t: p1.t + (p2.t - p1.t) * t });
        }
      }
      const last = stroke[n - 1];
      out.push({ x: last.x * w, y: last.y * h, t: last.t });
      return out;
    };

    const drawRibbon = (samples, now, dpr, maxHalfW, fillStyleFn) => {
      const m = samples.length;
      if (m < 2) return;
      const left = [];
      const right = [];
      for (let i = 0; i < m; i++) {
        const prev = samples[Math.max(0, i - 1)];
        const next = samples[Math.min(m - 1, i + 1)];
        let tx = next.x - prev.x;
        let ty = next.y - prev.y;
        const len = Math.hypot(tx, ty) || 1;
        const nx = -ty / len;
        const ny = tx / len;
        const age = Math.max(0, Math.min(1, (now - samples[i].t) / TRAIL_MS));
        const taper = Math.pow(1 - age, 0.85);
        const hw = maxHalfW * dpr * taper;
        left.push({ x: samples[i].x + nx * hw, y: samples[i].y + ny * hw });
        right.push({ x: samples[i].x - nx * hw, y: samples[i].y - ny * hw });
      }
      ctx.beginPath();
      ctx.moveTo(left[0].x, left[0].y);
      for (let i = 1; i < m; i++) ctx.lineTo(left[i].x, left[i].y);
      for (let i = m - 1; i >= 0; i--) ctx.lineTo(right[i].x, right[i].y);
      ctx.closePath();
      ctx.fillStyle = fillStyleFn(samples[0], samples[m - 1]);
      ctx.fill();
    };

    const draw = () => {
      rafId = 0;
      const now = performance.now();
      if (cw <= 1 || ch <= 1) resize();
      const w = cw, h = ch, dpr = cdpr;
      ctx.clearRect(0, 0, w, h);
      while (points.length && now - points[0].t > TRAIL_MS) points.shift();
      while (ripples.length && now - ripples[0].t > 650) ripples.shift();

      if (points.length >= 2) {
        ctx.save();
        let startIdx = 0;
        for (let i = 1; i <= points.length; i++) {
          const isBreak = i === points.length || points[i].phase === 'down' || (points[i].t - points[i - 1].t > 450);
          if (!isBreak) continue;
          const stroke = points.slice(startIdx, i);
          if (stroke.length >= 2) {
            const samples = sampleStroke(stroke, w, h);
            const makeGrad = (alphaMax, rgb) => (pStart, pEnd) => {
              const g = ctx.createLinearGradient(pStart.x, pStart.y, pEnd.x, pEnd.y);
              const aTail = Math.max(0, 1 - (now - pStart.t) / TRAIL_MS);
              const aHead = Math.max(0, 1 - (now - pEnd.t) / TRAIL_MS);
              g.addColorStop(0, `rgba(${rgb}, ${aTail * alphaMax * 0.12})`);
              g.addColorStop(1, `rgba(${rgb}, ${aHead * alphaMax})`);
              return g;
            };
            // Seamless outer neon glow ribbon + inner bright white core ribbon (zero segment joints!)
            drawRibbon(samples, now, dpr, 5.2, makeGrad(0.55, color));
            drawRibbon(samples, now, dpr, 2.0, makeGrad(0.95, '255, 255, 255'));
          }
          startIdx = i;
        }
        ctx.restore();
      }

      // Draw click ripples
      for (const r of ripples) {
        const k = (now - r.t) / 650;
        const rad = (8 + k * 34) * dpr;
        ctx.save();
        ctx.beginPath();
        ctx.arc(r.x * w, r.y * h, rad, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(${color}, ${Math.max(0, 1 - k) * 0.85})`;
        ctx.lineWidth = 2.5 * dpr;
        ctx.stroke();
        ctx.restore();
      }

      // Draw active laser head + peer tag
      const last = points[points.length - 1];
      if (last && now - last.t < 820) {
        const alpha = Math.max(0, 1 - (now - last.t) / 820);
        const px = last.x * w;
        const py = last.y * h;
        ctx.save();
        const rg = ctx.createRadialGradient(px, py, 1, px, py, 16 * dpr);
        rg.addColorStop(0, `rgba(255,255,255,${alpha})`);
        rg.addColorStop(0.35, `rgba(${color},${alpha * 0.95})`);
        rg.addColorStop(1, `rgba(${color},0)`);
        ctx.fillStyle = rg;
        ctx.beginPath();
        ctx.arc(px, py, 16 * dpr, 0, Math.PI * 2);
        ctx.fill();

        if (last.label) {
          ctx.font = `600 ${11 * dpr}px system-ui, -apple-system, sans-serif`;
          const tw = ctx.measureText(last.label).width;
          const bx = Math.min(w - tw - 14 * dpr, px + 12 * dpr);
          const by = Math.max(20 * dpr, py - 10 * dpr);
          ctx.fillStyle = `rgba(15, 23, 42, ${alpha * 0.86})`;
          ctx.beginPath();
          ctx.roundRect ? ctx.roundRect(bx - 5 * dpr, by - 12 * dpr, tw + 10 * dpr, 18 * dpr, 6 * dpr) : ctx.rect(bx - 5 * dpr, by - 12 * dpr, tw + 10 * dpr, 18 * dpr);
          ctx.fill();
          ctx.fillStyle = `rgba(248, 250, 252, ${alpha})`;
          ctx.fillText(last.label, bx, by + 1 * dpr);
        }
        ctx.restore();
      }

      if (points.length || ripples.length) {
        rafId = requestAnimationFrame(draw);
      }
    };

    const schedule = () => {
      if (!rafId) rafId = requestAnimationFrame(draw);
    };

    return {
      push(x, y, phase = 'move', label = '') {
        const now = performance.now();
        points.push({ x, y, t: now, phase, label });
        if (points.length > 180) points.shift();
        if (phase === 'down') ripples.push({ x, y, t: now });
        schedule();
      },
      pushBatch(batch) {
        if (!Array.isArray(batch) || !batch.length) return;
        const now = performance.now();
        for (let i = 0; i < batch.length; i++) {
          const p = batch[i];
          const ts = now - (batch.length - 1 - i) * 4;
          points.push({ x: p.x, y: p.y, t: ts, phase: p.phase || 'move', label: p.label || '' });
          if (p.phase === 'down') ripples.push({ x: p.x, y: p.y, t: ts });
        }
        if (points.length > 180) points.splice(0, points.length - 180);
        schedule();
      },
      clear() {
        points.length = 0;
        ripples.length = 0;
        const { w, h } = resize();
        ctx.clearRect(0, 0, w, h);
      }
    };
  }

  const presenterLaser = createLaserOverlay($('presenter-laser-canvas'), '244, 63, 94');
  const viewerLaser = createLaserOverlay($('viewer-laser-canvas'), '56, 189, 248');

  let pipWin = null;
  let pipLaser = null;
  const closeLaserPip = () => {
    pipLaser = null;
    if (pipWin) {
      try { pipWin.close(); } catch (_) {}
      pipWin = null;
    }
  };
  async function openLaserPip() {
    const share = client.outgoingShare;
    if (!share || !share.stream) {
      toast(t('请先开始屏幕共享', 'Start screen share first'));
      return;
    }
    closeLaserPip();
    try {
      if (window.documentPictureInPicture && typeof window.documentPictureInPicture.requestWindow === 'function') {
        pipWin = await window.documentPictureInPicture.requestWindow({ width: 380, height: 240 });
      } else {
        pipWin = window.open('', 'kwikr-laser-hud', 'popup,width=380,height=240');
      }
    } catch (_) {
      pipWin = window.open('', 'kwikr-laser-hud', 'popup,width=380,height=240');
    }
    if (!pipWin) {
      toast(t('浏览器拦截了悬浮窗', 'Popup blocked by browser'));
      return;
    }
    const d = pipWin.document;
    const vTrack = share.stream.getVideoTracks ? share.stream.getVideoTracks()[0] : null;
    const dispSurface = vTrack && typeof vTrack.getSettings === 'function' ? (vTrack.getSettings().displaySurface || '') : '';
    const visTip = (dispSurface === 'window' || dispSurface === 'browser')
      ? `<span style="display:inline-flex;align-items:center;gap:4px;">${ICO_CHECK}${t('仅本机可见', 'Local only')}</span>`
      : t('整屏共享建议拖至副屏或用桌面激光', 'Full screen: drag to 2nd screen or use OS Laser');
    d.head.innerHTML = '<title>Kwikr Laser HUD</title><style>body{margin:0;background:#090D14;overflow:hidden;font-family:system-ui,sans-serif;}#wrap{position:relative;width:100vw;height:100vh;}video{width:100%;height:100%;object-fit:contain;display:block;}canvas{position:absolute;inset:0;width:100%;height:100%;pointer-events:none;}#bar{position:absolute;left:8px;right:8px;bottom:8px;display:flex;justify-content:space-between;align-items:center;gap:6px;pointer-events:auto;}button{border:1px solid rgba(255,255,255,.25);background:rgba(15,23,42,.82);color:#F8FAFC;border-radius:8px;padding:4px 10px;font-size:11.5px;font-weight:600;cursor:pointer;white-space:nowrap;}span{font-size:10.5px;color:#E2E8F0;background:rgba(15,23,42,.72);padding:3px 8px;border-radius:999px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}svg{width:11px;height:11px;flex-shrink:0;}</style>';
    d.body.innerHTML = `<div id="wrap"><video id="pv" playsinline autoplay muted></video><canvas id="pl"></canvas><div id="bar"><span>${visTip}</span><button id="pstop">${t('停止共享', 'Stop')}</button></div></div>`;
    const pv = d.getElementById('pv');
    pv.srcObject = share.stream;
    pv.play().catch(() => {});
    d.getElementById('pstop').onclick = () => { client.stopScreenShare('pip-stop'); closeLaserPip(); };
    pipLaser = createLaserOverlay(d.getElementById('pl'), '244, 63, 94');
    pipWin.addEventListener('pagehide', () => { pipLaser = null; pipWin = null; });
    toast(t('已弹出置顶悬浮激光窗', 'Opened floating Laser HUD'));
  }
  const btnSharePip = $('btn-share-pip');
  if (btnSharePip) btnSharePip.onclick = openLaserPip;

  let osLaserWs = null;
  const btnOsLaser = $('btn-share-os-laser');
  const syncOsLaserBtn = () => {
    if (!btnOsLaser) return;
    const on = !!(osLaserWs && osLaserWs.readyState === WebSocket.OPEN);
    btnOsLaser.textContent = on ? t('桌面激光:开', 'OS Laser: ON') : t('桌面激光', 'OS Laser');
    btnOsLaser.classList.toggle('primary', on);
  };
  if (btnOsLaser) {
    btnOsLaser.onclick = () => {
      if (osLaserWs) {
        try { osLaserWs.close(); } catch (_) {}
        osLaserWs = null;
        syncOsLaserBtn();
        toast(t('已断开桌面激光伴侣', 'Disconnected OS laser companion'));
        return;
      }
      try {
        const ws = new WebSocket('ws://127.0.0.1:5908/laser');
        osLaserWs = ws;
        ws.onopen = () => {
          syncOsLaserBtn();
          toast(t('已连接本机桌面激光（跨应用置顶）', 'Connected OS-level laser overlay'));
        };
        ws.onerror = () => {
          toast(t('未检测到 kwikr-companion.py（端口 5908）', 'kwikr-companion.py not running on port 5908'));
        };
        ws.onclose = () => {
          if (osLaserWs === ws) osLaserWs = null;
          syncOsLaserBtn();
        };
      } catch (_) {
        toast(t('无法连接本机伴侣服务', 'Failed to connect local companion'));
      }
    };
  }

  function handlePresenterPointer(pt) {
    if (!pt || !client.outgoingShare || client.outgoingShare.mode !== 'assist') return;
    presenterLaser.push(pt.x, pt.y, pt.phase || 'move', pt.peerName || '');
    if (pipLaser) pipLaser.push(pt.x, pt.y, pt.phase || 'move', pt.peerName || '');
    if (osLaserWs && osLaserWs.readyState === WebSocket.OPEN) {
      try {
        osLaserWs.send(JSON.stringify({ x: pt.x, y: pt.y, phase: pt.phase || 'move', name: pt.peerName || '' }));
      } catch (_) {}
    }
  }
  function drawViewerLaser(x, y, phase, label) {
    viewerLaser.push(x, y, phase, label);
  }
  function drawViewerLaserBatch(pts) {
    if (viewerLaser.pushBatch) viewerLaser.pushBatch(pts);
  }
  client.on('media-pointer-batch', ({ peerName, points }) => {
    if (!client.outgoingShare || client.outgoingShare.mode !== 'assist' || !Array.isArray(points)) return;
    const mapped = points.map((pt) => ({ x: pt.x, y: pt.y, phase: pt.phase || 'move', label: peerName || pt.peerName || '' }));
    if (presenterLaser.pushBatch) presenterLaser.pushBatch(mapped);
    if (pipLaser && pipLaser.pushBatch) pipLaser.pushBatch(mapped);
    if (osLaserWs && osLaserWs.readyState === WebSocket.OPEN) {
      const last = mapped[mapped.length - 1];
      if (last) {
        try { osLaserWs.send(JSON.stringify({ x: last.x, y: last.y, phase: last.phase, name: last.label })); } catch (_) {}
      }
    }
  });
  client.on('media-ended', (ev) => {
    if (ev && ev.direction === 'out') {
      presenterLaser.clear();
      closeLaserPip();
    } else if (ev && ev.direction === 'in') {
      viewerLaser.clear();
    }
  });

  /* ---------------- 5. Ephemeral Dead-Drop (#d=XXXXXX) ---------------- */
  let dropHost = null;
  let dropPullClient = null;
  function openDropModal(tab = 'create') {
    document.querySelectorAll('[data-drop-tab]').forEach((b) => b.classList.toggle('active', b.dataset.dropTab === tab));
    $('drop-pane-create').style.display = tab === 'create' ? 'flex' : 'none';
    $('drop-pane-pickup').style.display = tab === 'pickup' ? 'flex' : 'none';
    $('modal-drop').classList.add('open');
  }
  $('btn-open-drop-create').onclick = () => openDropModal('create');
  $('btn-open-drop-pick').onclick = () => openDropModal('pickup');
  document.querySelectorAll('[data-drop-tab]').forEach((b) => { b.onclick = () => openDropModal(b.dataset.dropTab); });

  async function createDrop({ files, text, burnAfterRead = true, code = '' }) {
    if (dropHost) { dropHost.disconnect(); dropHost = null; }
    const dropCode = code || genCode();
    const list = Array.from(files || []);
    const host = new KwikrProtocol.KwikrClient({
      name: `Drop #${dropCode}`,
      os: 'Web',
      browser: 'Kwikr',
      space: `DROP${dropCode}`,
      simIp: new URLSearchParams(location.search).get('simIp') || '',
      relayUrl: state.relayUrl,
      transportMode: 'relay'
    });
    dropHost = host;
    host._dropMeta = { code: dropCode, burned: false, downloads: 0, burnAfterRead };
    const served = new Set();

    host.on('drop-pull', async ({ peerId }) => {
      if (host._dropMeta.burned || served.has(peerId)) return;
      served.add(peerId);
      $('drop-status').textContent = t('对方已连入，正在加密投送…', 'Recipient connected, sending encrypted…');
      if (text && text.trim()) {
        await host.sendText(peerId, text.trim(), { dropCode }).catch(() => {});
      }
      if (list.length) {
        await host.sendFiles(peerId, list, { dropCode }).catch(() => {});
      } else if (burnAfterRead) {
        host._dropMeta.burned = true;
        host._dropMeta.downloads++;
        $('drop-status').textContent = t('已取件并销毁', 'Picked up & destroyed');
        setTimeout(() => { host.disconnect(); if (dropHost === host) dropHost = null; }, 500);
      }
    });
    host.on('tx-complete', (tx) => {
      if (tx.direction === 'out' && tx.verified) {
        host._dropMeta.downloads++;
        if (burnAfterRead) {
          host._dropMeta.burned = true;
          $('drop-status').textContent = t('校验完成，取件码已阅后即焚', 'Verified & drop code destroyed');
          setTimeout(() => { host.disconnect(); if (dropHost === host) dropHost = null; }, 400);
        } else {
          $('drop-status').textContent = t(`已完成 ${host._dropMeta.downloads} 次取件`, `Completed ${host._dropMeta.downloads} pickup(s)`);
        }
      }
    });
    await host.connect();
    $('drop-code-show').textContent = `${dropCode.slice(0, 3)} ${dropCode.slice(3)}`;
    const link = `${location.origin}${location.pathname}#d=${dropCode}`;
    try { $('drop-qr').innerHTML = KwikrQR.toSvg(link, { margin: 2 }); } catch (_) { $('drop-qr').textContent = link; }
    $('drop-result').style.display = 'flex';
    $('drop-status').textContent = t('等待对方扫码或输入取件码…', 'Waiting for recipient to scan or enter code…');
    return dropCode;
  }

  $('btn-drop-create').onclick = () => {
    const files = Array.from($('drop-file-input').files || []);
    const text = $('drop-text-input').value;
    if ((!files || !files.length) && !text.trim()) {
      toast(t('请选择文件或输入要分享的文本', 'Choose a file or enter text to share'));
      return;
    }
    createDrop({ files, text, burnAfterRead: $('drop-burn').checked }).catch((e) => toast(e.message));
  };
  $('btn-drop-stop').onclick = () => {
    if (dropHost) { dropHost.disconnect(); dropHost = null; }
    $('drop-result').style.display = 'none';
  };

  async function pullDrop(code) {
    const clean = String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (clean.length < 6) { toast(t('请输入有效取件码', 'Enter a valid pickup code')); return null; }
    if (dropPullClient) { dropPullClient.disconnect(); dropPullClient = null; }
    $('drop-pull-status').textContent = t(`正在提取 #${clean}…`, `Picking up #${clean}…`);
    return new Promise((resolve) => {
      const result = { code: clean, files: [], texts: [] };
      const c = new KwikrProtocol.KwikrClient({
        name: state.name,
        os: 'Web',
        browser: 'Kwikr',
        space: `DROP${clean}`,
        simIp: new URLSearchParams(location.search).get('simIp') || '',
        relayUrl: state.relayUrl,
        transportMode: 'relay',
        autoAcceptAll: true
      });
      dropPullClient = c;
      let pulled = false;
      const timer = setTimeout(() => {
        $('drop-pull-status').textContent = t('未找到在线取件通道（可能已销毁或过期）', 'Drop not found (may have expired or burned)');
        resolve(result);
      }, 9000);
      const tryPull = (p) => {
        if (pulled || !p.e2eeReady) return;
        pulled = true;
        c._sendSignal(p.id, 'ktp-drop-pull', { code: clean });
      };
      c.on('peer-update', tryPull);
      c.on('text-msg', (m) => {
        result.texts.push(m.text);
        state.msgs.push(m);
        renderMsgs();
        $('drop-pull-status').textContent = t(`已提取文本：${m.text.slice(0, 40)}`, `Picked up text: ${m.text.slice(0, 40)}`);
        clearTimeout(timer);
        setTimeout(() => resolve(result), 300);
      });
      c.on('tx-update', (tx) => {
        state.txs.set(tx.txId, tx);
        renderTxs();
      });
      c.on('tx-complete', (tx) => {
        if (tx.direction === 'in' && tx.verified) {
          result.files.push(tx);
          $('drop-pull-status').textContent = t(`已提取并校验：${tx.name}`, `Picked up & verified: ${tx.name}`);
          toast(t(`取件成功：${tx.name}`, `Picked up: ${tx.name}`));
          clearTimeout(timer);
          if (tx.blobUrl && state.autoDownload) {
            const a = document.createElement('a'); a.href = tx.blobUrl; a.download = tx.name; a.click();
          }
          resolve(result);
        }
      });
      c.connect();
    });
  }
  $('btn-drop-pull').onclick = () => pullDrop($('drop-code-inp').value);

  // Auto-open pickup when URL hash is #d=XXXXXX
  const dropHashMatch = (location.hash || '').match(/d=([A-Za-z0-9]{6,32})/);
  if (dropHashMatch) {
    $('drop-code-inp').value = dropHashMatch[1].toUpperCase();
    openDropModal('pickup');
    setTimeout(() => pullDrop(dropHashMatch[1]), 500);
  }

  /* ---------------- 6. Virtual Shared Folder (LAN Drive) + Controlled Write ---------------- */
  let activeDrivePeerId = null;
  let activeDriveDir = '';
  let lastDriveEntries = [];
  let allowDriveWrite = lsRead('kwikr_drive_write', '0') === '1';
  let pendingDriveWriteReq = null;

  const chkDriveWriteSettings = $('chk-allow-drive-write');
  const chkDriveWritePanel = $('chk-drive-allow-write');
  const syncAllowDriveWriteUi = (val) => {
    allowDriveWrite = !!val;
    lsWrite('kwikr_drive_write', allowDriveWrite ? '1' : '0');
    if (chkDriveWriteSettings) chkDriveWriteSettings.checked = allowDriveWrite;
    if (chkDriveWritePanel) chkDriveWritePanel.checked = allowDriveWrite;
    if (typeof client.setAllowDriveWrite === 'function') client.setAllowDriveWrite(allowDriveWrite);
  };
  syncAllowDriveWriteUi(allowDriveWrite);
  if (chkDriveWriteSettings) chkDriveWriteSettings.onchange = () => syncAllowDriveWriteUi(chkDriveWriteSettings.checked);
  if (chkDriveWritePanel) chkDriveWritePanel.onchange = () => syncAllowDriveWriteUi(chkDriveWritePanel.checked);
  client.on('drive-write-policy-changed', (val) => syncAllowDriveWriteUi(val));
  client.on('drive-write-request', (req) => {
    pendingDriveWriteReq = req;
    const loc = req.dirPath ? `${req.dirPath}/${req.name}` : req.name;
    const msg = req.op === 'mkdir'
      ? t(`${req.peerName} 请求在你的共享盘新建目录「${loc}」，是否允许？`, `${req.peerName} wants to create folder "${loc}" in your LAN Drive. Allow?`)
      : t(`${req.peerName} 请求向你的共享盘写入文件「${loc}」（${fmtBytes(req.size || 0)}），是否允许？`, `${req.peerName} wants to write file "${loc}" (${fmtBytes(req.size || 0)}) to your LAN Drive. Allow?`);
    const el = $('drive-write-req-msg');
    if (el) el.textContent = msg;
    $('modal-drive-write-req')?.classList.add('open');
  });
  const handleDriveWriteDecision = (decision) => {
    const req = pendingDriveWriteReq;
    pendingDriveWriteReq = null;
    $('modal-drive-write-req')?.classList.remove('open');
    if (req) client.respondDriveWriteRequest(req.reqId, decision);
  };
  if ($('btn-drive-write-deny')) $('btn-drive-write-deny').onclick = () => handleDriveWriteDecision('deny');
  if ($('btn-drive-write-once')) $('btn-drive-write-once').onclick = () => handleDriveWriteDecision('once');
  if ($('btn-drive-write-always')) $('btn-drive-write-always').onclick = () => handleDriveWriteDecision('always');
  client.on('drive-file-written', ({ peerName, path }) => {
    toast(t(`${peerName} 已写入：${path}`, `${peerName} wrote: ${path}`));
  });

  async function pickLocalFolderToShare() {
    if (typeof window.showDirectoryPicker === 'function') {
      let dirHandle = null;
      let writable = false;
      try {
        dirHandle = await window.showDirectoryPicker({ mode: 'readwrite' });
        writable = true;
      } catch (err) {
        if (err && err.name === 'AbortError') return;
        try {
          dirHandle = await window.showDirectoryPicker();
          writable = false;
        } catch (err2) {
          if (err2 && err2.name === 'AbortError') return;
        }
      }
      if (dirHandle) {
        const entries = [];
        const fileMap = new Map();
        const walk = async (handle, prefix) => {
          for await (const [name, child] of handle.entries()) {
            const rel = prefix ? `${prefix}/${name}` : name;
            if (child.kind === 'directory') {
              entries.push({ path: rel, name, isDir: true, size: 0, type: 'dir', mtime: 0 });
              await walk(child, rel);
            } else {
              const f = await child.getFile();
              entries.push({ path: rel, name, isDir: false, size: f.size, type: f.type, mtime: f.lastModified });
              fileMap.set(rel, child);
            }
          }
        };
        await walk(dirHandle, '');
        client.setSharedDrive(dirHandle.name, entries, fileMap, { rootHandle: dirHandle, writable });
        return;
      }
    }
    $('drive-dir-fallback').click();
  }
  $('btn-drive-share').onclick = pickLocalFolderToShare;
  $('btn-drive-unshare').onclick = () => client.setSharedDrive('', [], new Map());
  $('drive-dir-fallback').onchange = (e) => {
    const files = Array.from(e.target.files || []);
    e.target.value = '';
    if (!files.length) return;
    const rootName = (files[0].webkitRelativePath || 'Shared').split('/')[0];
    const entries = [];
    const fileMap = new Map();
    for (const f of files) {
      const full = f.webkitRelativePath || f.name;
      const rel = full.includes('/') ? full.slice(full.indexOf('/') + 1) : full;
      entries.push({ path: rel, name: f.name, isDir: false, size: f.size, type: f.type, mtime: f.lastModified });
      fileMap.set(rel, f);
    }
    client.setSharedDrive(rootName, entries, fileMap, { writable: false });
  };

  function updateDriveLocalStatus(info) {
    if (info) {
      const modeTag = info.writable
        ? (info.allowDirectWrite ? t('可写 · 直接允许', 'Writable · Direct') : t('可写 · 需确认', 'Writable · Ask'))
        : t('只读', 'Read-only');
      $('drive-local-status').textContent = t(`正在共享「${info.rootName}」· ${info.fileCount} 个文件（${modeTag}）`, `Sharing "${info.rootName}" · ${info.fileCount} files (${modeTag})`);
      $('btn-drive-unshare').style.display = 'inline-flex';
    } else {
      $('drive-local-status').textContent = t('未共享本机目录', 'No local folder shared');
      $('btn-drive-unshare').style.display = 'none';
    }
  }
  client.on('local-drive-change', updateDriveLocalStatus);
  client.on('drive-peers', () => { renderPeers(); renderDrivePeers(); });

  function renderDrivePeers() {
    const wrap = $('drive-peer-list');
    const drives = client.getSharedDrives();
    if (!drives.length) {
      wrap.innerHTML = `<span style="font-size:12px;color:var(--muted);">${t('暂无其他设备共享文件夹', 'No shared folders yet')}</span>`;
      return;
    }
    wrap.innerHTML = '';
    for (const d of drives) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `btn ${activeDrivePeerId === d.peerId ? 'primary' : ''}`;
      b.style.height = '32px'; b.style.fontSize = '12px';
      const rw = d.writable ? t('可写', 'RW') : t('只读', 'RO');
      b.innerHTML = `${ICO_FOLDER}<span></span>`;
      b.querySelector('span').textContent = `${d.peerName} · ${d.rootName} (${d.fileCount} · ${rw})`;
      b.onclick = () => openPeerDrive(d.peerId);
      wrap.appendChild(b);
    }
  }

  async function openPeerDrive(peerId, dirPath = '') {
    switchTab('drive');
    activeDrivePeerId = peerId;
    activeDriveDir = dirPath;
    renderDrivePeers();
    const driveInfo = client.peerDrives && client.peerDrives.get(peerId);
    const canWrite = !!(driveInfo && driveInfo.writable);
    if ($('btn-drive-upload')) $('btn-drive-upload').style.display = canWrite ? 'inline-flex' : 'none';
    if ($('btn-drive-mkdir')) $('btn-drive-mkdir').style.display = canWrite ? 'inline-flex' : 'none';
    $('drive-browser').style.display = 'flex';
    $('drive-files').innerHTML = `<span style="font-size:12px;color:var(--muted);">${t('正在加密读取目录…', 'Reading encrypted directory…')}</span>`;
    try {
      const res = await client.listRemoteDrive(peerId, dirPath);
      lastDriveEntries = res.entries || [];
      renderDriveBreadcrumb(res.rootName || 'Shared', dirPath);
      renderDriveEntries();
    } catch (err) {
      $('drive-files').innerHTML = `<span style="font-size:12px;color:var(--danger);">${err?.message || err}</span>`;
    }
  }

  if ($('btn-drive-upload')) $('btn-drive-upload').onclick = () => {
    if (!activeDrivePeerId) return;
    $('drive-upload-input')?.click();
  };
  if ($('drive-upload-input')) $('drive-upload-input').onchange = async (e) => {
    const files = Array.from(e.target.files || []);
    e.target.value = '';
    if (!files.length || !activeDrivePeerId) return;
    for (const f of files) {
      toast(t(`正在请求对方允许写入：${f.name}…`, `Requesting write permission for ${f.name}…`));
      try {
        await client.uploadToRemoteDrive(activeDrivePeerId, activeDriveDir, f);
        toast(t(`写入成功：${f.name}`, `Uploaded: ${f.name}`));
      } catch (err) {
        toast(err && err.message === 'denied'
          ? t('对方已拒绝写入', 'Write declined by host')
          : `${t('写入失败', 'Upload failed')}: ${err?.message || err}`);
      }
    }
    openPeerDrive(activeDrivePeerId, activeDriveDir);
  };
  if ($('btn-drive-mkdir')) $('btn-drive-mkdir').onclick = async () => {
    if (!activeDrivePeerId) return;
    const name = prompt(t('输入新建文件夹名称：', 'New folder name:'));
    if (!name || !name.trim()) return;
    toast(t('正在请求对方允许新建目录…', 'Requesting permission to create folder…'));
    try {
      await client.createRemoteDriveDir(activeDrivePeerId, activeDriveDir, name.trim());
      toast(t(`已新建目录：${name.trim()}`, `Folder created: ${name.trim()}`));
      openPeerDrive(activeDrivePeerId, activeDriveDir);
    } catch (err) {
      toast(err && err.message === 'denied'
        ? t('对方已拒绝新建目录', 'Declined by host')
        : `${t('新建目录失败', 'Failed')}: ${err?.message || err}`);
    }
  };

  function renderDriveBreadcrumb(rootName, dirPath) {
    const bc = $('drive-breadcrumb');
    bc.innerHTML = '';
    const rootBtn = document.createElement('button');
    rootBtn.textContent = rootName;
    rootBtn.onclick = () => openPeerDrive(activeDrivePeerId, '');
    bc.appendChild(rootBtn);
    const parts = String(dirPath || '').split('/').filter(Boolean);
    let acc = '';
    for (const p of parts) {
      acc = acc ? `${acc}/${p}` : p;
      const target = acc;
      const sep = document.createElement('span'); sep.textContent = '/';
      const btn = document.createElement('button'); btn.textContent = p;
      btn.onclick = () => openPeerDrive(activeDrivePeerId, target);
      bc.appendChild(sep); bc.appendChild(btn);
    }
  }

  function renderDriveEntries() {
    const q = ($('drive-search').value || '').trim().toLowerCase();
    const wrap = $('drive-files');
    const items = lastDriveEntries.filter((e) => !q || e.name.toLowerCase().includes(q));
    if (!items.length) {
      wrap.innerHTML = `<span style="font-size:12px;color:var(--muted);">${t('此目录为空', 'Empty directory')}</span>`;
      return;
    }
    wrap.innerHTML = '';
    for (const e of items) {
      const row = document.createElement('div');
      row.className = 'file-row';
      row.innerHTML = `<div class="file-row-main"><span class="file-row-ico ${e.isDir ? 'dir' : ''}">${e.isDir ? ICO_FOLDER : ICO_FILE}</span><span class="file-row-name"></span><span class="file-row-meta">${e.isDir ? t('目录', 'Folder') : fmtBytes(e.size)}</span></div><div class="file-row-acts"></div>`;
      row.querySelector('.file-row-name').textContent = e.name;
      const acts = row.querySelector('.file-row-acts');
      if (e.isDir) {
        row.querySelector('.file-row-main').onclick = () => openPeerDrive(activeDrivePeerId, e.path);
      } else {
        const pv = document.createElement('button'); pv.className = 'btn'; pv.textContent = t('预览', 'Preview');
        pv.onclick = () => client.fetchRemoteDriveFile(activeDrivePeerId, e.path, { preview: true });
        const dl = document.createElement('button'); dl.className = 'btn primary'; dl.textContent = t('下载', 'Download');
        dl.onclick = () => client.fetchRemoteDriveFile(activeDrivePeerId, e.path, { preview: false });
        acts.appendChild(pv); acts.appendChild(dl);
      }
      wrap.appendChild(row);
    }
  }
  $('drive-search').oninput = renderDriveEntries;

  async function openPreviewModal(name, mime, blobUrl) {
    $('preview-title').textContent = name;
    const body = $('preview-body');
    body.innerHTML = '';
    if ((mime || '').startsWith('image/')) {
      const img = document.createElement('img');
      img.src = blobUrl; img.style.maxWidth = '100%'; img.style.maxHeight = '65dvh'; img.style.borderRadius = '10px';
      body.appendChild(img);
    } else if ((mime || '').startsWith('video/')) {
      const v = document.createElement('video');
      v.src = blobUrl; v.controls = true; v.style.maxWidth = '100%'; v.style.maxHeight = '65dvh';
      body.appendChild(v);
    } else if ((mime || '').startsWith('audio/')) {
      const a = document.createElement('audio');
      a.src = blobUrl; a.controls = true; body.appendChild(a);
    } else if ((mime || '').includes('pdf')) {
      const ifr = document.createElement('iframe');
      ifr.src = blobUrl; ifr.style.width = '100%'; ifr.style.height = '65dvh'; ifr.style.border = 'none';
      body.appendChild(ifr);
    } else {
      const text = await (await fetch(blobUrl)).text().catch(() => '');
      const pre = document.createElement('pre');
      pre.style.cssText = 'width:100%;max-height:60dvh;overflow:auto;background:var(--surface);padding:12px;border-radius:10px;font-family:var(--mono);font-size:12px;white-space:pre-wrap;word-break:break-all;margin:0;';
      pre.textContent = text.slice(0, 65536);
      body.appendChild(pre);
    }
    const dl = document.createElement('a');
    dl.className = 'btn primary'; dl.href = blobUrl; dl.download = name; dl.textContent = t('下载原文件', 'Download File');
    body.appendChild(dl);
    $('modal-preview').classList.add('open');
  }

  /* ---------------- 7. Cloud Mount (WebDAV / S3) ---------------- */
  let cloudProfiles = KwikrCloud.loadProfiles();
  let activeCloud = null;
  let activeCloudPath = '';
  let modalCloudType = 'webdav';

  document.querySelectorAll('#cloud-type-seg button').forEach((b) => {
    b.onclick = () => {
      modalCloudType = b.dataset.ct;
      document.querySelectorAll('#cloud-type-seg button').forEach((x) => x.classList.toggle('active', x === b));
      $('cp-dav-fields').style.display = modalCloudType === 'webdav' ? 'flex' : 'none';
      $('cp-s3-fields').style.display = modalCloudType === 's3' ? 'flex' : 'none';
    };
  });
  $('btn-cloud-add').onclick = () => $('modal-cloud').classList.add('open');
  $('btn-cp-save').onclick = () => {
    const p = {
      id: Math.random().toString(36).slice(2, 10),
      type: modalCloudType,
      name: $('cp-name').value.trim() || (modalCloudType === 's3' ? 'S3' : 'WebDAV'),
      url: $('cp-url').value.trim(),
      username: $('cp-user').value.trim(),
      password: $('cp-pass').value,
      bucket: $('cp-bucket').value.trim(),
      region: $('cp-region').value.trim() || 'auto',
      accessKey: $('cp-ak').value.trim(),
      secretKey: $('cp-sk').value,
      useProxy: $('cp-proxy').checked,
      pathStyle: true
    };
    if (!p.url) { toast(t('请填写服务地址', 'Enter endpoint URL')); return; }
    cloudProfiles.push(p);
    KwikrCloud.saveProfiles(cloudProfiles);
    $('modal-cloud').classList.remove('open');
    renderCloudProfiles();
    openCloudProfile(p, '');
  };

  function renderCloudProfiles() {
    const bar = $('cloud-profiles-bar');
    if (!cloudProfiles.length) {
      bar.innerHTML = `<span style="font-size:12px;color:var(--muted);">${t('尚未挂载云盘 · 支持 WebDAV 与 S3 兼容存储', 'No cloud mounted · WebDAV & S3 compatible')}</span>`;
      return;
    }
    bar.innerHTML = '';
    for (const p of cloudProfiles) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `btn ${activeCloud && activeCloud.id === p.id ? 'primary' : ''}`;
      b.style.height = '30px'; b.style.fontSize = '12px';
      b.innerHTML = `${p.type === 's3' ? ICO_DATABASE : ICO_CLOUD}<span></span>`;
      b.querySelector('span').textContent = p.name;
      b.onclick = () => openCloudProfile(p, '');
      bar.appendChild(b);
    }
  }

  async function openCloudProfile(profile, dirPath = '') {
    activeCloud = profile;
    activeCloudPath = dirPath;
    renderCloudProfiles();
    $('btn-cloud-upload').style.display = 'inline-flex';
    $('btn-cloud-mkdir').style.display = 'inline-flex';
    $('btn-cloud-refresh').style.display = 'inline-flex';
    $('cloud-browser').style.display = 'flex';
    renderCloudBreadcrumb(profile.name, dirPath);
    $('cloud-files').innerHTML = `<span style="font-size:12px;color:var(--muted);">${t('加载中…', 'Loading…')}</span>`;
    try {
      const entries = await KwikrCloud.list(profile, dirPath);
      renderCloudEntries(entries);
    } catch (err) {
      $('cloud-files').innerHTML = `<span style="font-size:12px;color:var(--danger);">${err?.message || err}</span>`;
    }
  }

  function renderCloudBreadcrumb(rootName, dirPath) {
    const bc = $('cloud-breadcrumb');
    bc.innerHTML = '';
    const r = document.createElement('button'); r.textContent = rootName;
    r.onclick = () => openCloudProfile(activeCloud, '');
    bc.appendChild(r);
    const parts = String(dirPath || '').split('/').filter(Boolean);
    let acc = '';
    for (const seg of parts) {
      acc = acc ? `${acc}/${seg}` : seg;
      const target = acc;
      const sp = document.createElement('span'); sp.textContent = '/';
      const b = document.createElement('button'); b.textContent = seg;
      b.onclick = () => openCloudProfile(activeCloud, target);
      bc.appendChild(sp); bc.appendChild(b);
    }
  }

  function renderCloudEntries(entries) {
    const wrap = $('cloud-files');
    if (!entries.length) {
      wrap.innerHTML = `<span style="font-size:12px;color:var(--muted);">${t('空目录', 'Empty folder')}</span>`;
      return;
    }
    wrap.innerHTML = '';
    for (const e of entries) {
      const row = document.createElement('div');
      row.className = 'file-row';
      row.innerHTML = `<div class="file-row-main"><span class="file-row-ico ${e.isDir ? 'dir' : ''}">${e.isDir ? ICO_FOLDER : ICO_FILE}</span><span class="file-row-name"></span><span class="file-row-meta">${e.isDir ? t('目录', 'Folder') : fmtBytes(e.size)}</span></div><div class="file-row-acts"></div>`;
      row.querySelector('.file-row-name').textContent = e.name;
      const acts = row.querySelector('.file-row-acts');
      if (e.isDir) {
        row.querySelector('.file-row-main').onclick = () => openCloudProfile(activeCloud, e.path);
      } else {
        const dl = document.createElement('button'); dl.className = 'btn'; dl.textContent = t('下载', 'Download');
        dl.onclick = async () => {
          try {
            const blob = await KwikrCloud.get(activeCloud, e.path);
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a'); a.href = url; a.download = e.name; a.click();
            setTimeout(() => URL.revokeObjectURL(url), 5000);
          } catch (err) { toast(err.message); }
        };
        const snd = document.createElement('button'); snd.className = 'btn primary'; snd.textContent = t('发给设备', 'Send');
        snd.onclick = async () => {
          const peers = client.getPeers();
          if (!peers.length) { toast(t('当前没有在线 Kwikr 设备', 'No online Kwikr devices')); return; }
          try {
            const blob = await KwikrCloud.get(activeCloud, e.path);
            await client.sendFiles(peers[0].id, [new File([blob], e.name, { type: blob.type || 'application/octet-stream' })]);
            toast(t(`已转发 ${e.name} 给 ${peers[0].name}`, `Sent ${e.name} to ${peers[0].name}`));
            switchTab('transfer');
          } catch (err) { toast(err.message); }
        };
        const del = document.createElement('button'); del.className = 'btn danger'; del.textContent = t('删', 'Del');
        del.onclick = async () => {
          try { await KwikrCloud.remove(activeCloud, e.path); openCloudProfile(activeCloud, activeCloudPath); }
          catch (err) { toast(err.message); }
        };
        acts.appendChild(dl); acts.appendChild(snd); acts.appendChild(del);
      }
      wrap.appendChild(row);
    }
  }
  $('btn-cloud-refresh').onclick = () => activeCloud && openCloudProfile(activeCloud, activeCloudPath);
  $('btn-cloud-upload').onclick = () => $('cloud-file-input').click();
  $('cloud-file-input').onchange = async (e) => {
    const files = Array.from(e.target.files || []);
    e.target.value = '';
    if (!files.length || !activeCloud) return;
    for (const f of files) {
      const target = activeCloudPath ? `${activeCloudPath}/${f.name}` : f.name;
      await KwikrCloud.put(activeCloud, target, f).catch((err) => toast(err.message));
    }
    openCloudProfile(activeCloud, activeCloudPath);
  };
  $('btn-cloud-mkdir').onclick = async () => {
    if (!activeCloud) return;
    const name = prompt(t('新建文件夹名称：', 'New folder name:'));
    if (!name || !name.trim()) return;
    const target = activeCloudPath ? `${activeCloudPath}/${name.trim()}` : name.trim();
    await KwikrCloud.mkdir(activeCloud, target).catch((err) => toast(err.message));
    openCloudProfile(activeCloud, activeCloudPath);
  };

  /* ---------------- 8. WebSSH Terminal + SFTP ---------------- */
  let term = null;
  let fitAddon = null;
  let sshClient = null;
  let sftpRef = null;
  let sftpCurDir = '.';

  function ensureSshTerminal() {
    if (term) return;
    if (typeof window.Terminal !== 'function') return;
    term = new window.Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: 'ui-monospace, "SF Mono", Menlo, Consolas, monospace',
      theme: { background: '#0B0E14', foreground: '#E2E8F0', cursor: '#38BDF8' }
    });
    if (window.FitAddon && typeof window.FitAddon.FitAddon === 'function') {
      fitAddon = new window.FitAddon.FitAddon();
      term.loadAddon(fitAddon);
    }
    term.open($('ssh-term'));
    if (fitAddon) fitAddon.fit();
    term.writeln('\x1b[38;5;39mKwikr SSH\x1b[0m · SSH-2.0 (E2EE)');
    term.onData((d) => { if (sshClient) sshClient.sendInput(d); });
    window.addEventListener('resize', () => {
      if (activeTab !== 'ssh' || !fitAddon) return;
      try {
        fitAddon.fit();
        if (sshClient) sshClient.resize(term.cols, term.rows);
      } catch (_) {}
    });
  }

  let sshAuthMode = 'password';
  let termBcActive = false;
  let termBcSession = '';
  let termBcAllowInput = true;
  let watchPeerId = null;
  let watchSessionId = null;
  let sshBookmarks = (() => { try { return JSON.parse(localStorage.getItem('kwikr_ssh_hosts') || '[]'); } catch (_) { return []; } })();

  document.querySelectorAll('#ssh-auth-seg button').forEach((b) => {
    b.onclick = () => {
      sshAuthMode = b.dataset.auth;
      document.querySelectorAll('#ssh-auth-seg button').forEach((x) => x.classList.toggle('active', x === b));
      $('ssh-key-wrap').style.display = sshAuthMode === 'publickey' ? 'flex' : 'none';
      $('ssh-pass').placeholder = sshAuthMode === 'publickey' ? t('可选回退密码', 'Optional fallback password') : t('SSH 密码', 'SSH password');
    };
  });
  $('btn-ssh-key-file').onclick = () => $('ssh-key-input').click();
  $('ssh-key-input').onchange = async (e) => {
    const f = e.target.files?.[0]; e.target.value = '';
    if (f) $('ssh-privkey').value = await f.text();
  };

  function renderSshBookmarks() {
    const wrap = $('ssh-bookmarks');
    if (!wrap) return;
    wrap.innerHTML = '';
    for (const bm of sshBookmarks) {
      const b = document.createElement('button');
      b.type = 'button'; b.className = 'btn'; b.style.height = '26px'; b.style.fontSize = '11px';
      b.textContent = `${bm.user}@${bm.host}:${bm.port}`;
      b.onclick = () => {
        $('ssh-host').value = bm.host;
        $('ssh-port').value = bm.port;
        $('ssh-user').value = bm.user;
        if (bm.privateKey) $('ssh-privkey').value = bm.privateKey;
      };
      wrap.appendChild(b);
    }
  }
  renderSshBookmarks();

  $('btn-ssh-save-bm').onclick = async () => {
    const host = $('ssh-host').value.trim();
    if (!host) { toast(t('请先输入主机地址', 'Enter a host first')); return; }
    const entry = {
      host,
      port: Number($('ssh-port').value || 22),
      user: $('ssh-user').value.trim() || 'root',
      privateKey: sshAuthMode === 'publickey' ? $('ssh-privkey').value : ''
    };
    sshBookmarks.push(entry);
    try { localStorage.setItem('kwikr_ssh_hosts', JSON.stringify(sshBookmarks)); } catch (_) {}
    renderSshBookmarks();
    toast(t('已保存 SSH 主机书签', 'Saved SSH host bookmark'));
  };
  let lastSshCfg = null;
  $('btn-ssh-clear').onclick = () => { if (term) term.clear(); };
  $('btn-ssh-copy').onclick = async () => {
    const txt = window.kwikrDebug?.getTermText ? window.kwikrDebug.getTermText() : '';
    try { await navigator.clipboard.writeText(txt); toast(t('已复制终端输出', 'Copied terminal output')); } catch (_) { toast(t('复制失败', 'Copy failed')); }
  };
  $('btn-ssh-reconnect').onclick = () => {
    if (lastSshCfg) connectSsh(lastSshCfg);
    else toast(t('暂无历史 SSH 连接', 'No previous SSH connection'));
  };
  const sshUseLocalBtn = $('btn-ssh-use-local');
  if (sshUseLocalBtn) {
    sshUseLocalBtn.onclick = () => {
      const h = ($('ssh-host').value || '127.0.0.1').trim();
      const p = Number($('ssh-port').value || 22);
      $('ssh-ws').value = `ws://127.0.0.1:5908/tcp?host=${encodeURIComponent(h)}&port=${encodeURIComponent(p)}`;
      toast(t('已填入本地伴侣 /tcp 网关地址', 'Filled local companion /tcp gateway URL'));
    };
  }
  const sshProbeBtn = $('btn-ssh-probe');
  if (sshProbeBtn) {
    sshProbeBtn.onclick = async () => {
      ensureSshTerminal();
      const host = $('ssh-host').value.trim();
      const port = Number($('ssh-port').value || 22);
      const wsUrl = $('ssh-ws').value.trim();
      if (!host && !wsUrl) { toast(t('请输入主机或网关地址', 'Enter a host or gateway URL')); return; }
      $('ssh-status').dataset.live = '1';
      $('ssh-status').textContent = t('正在探测 TCP 连通性…', 'Probing TCP connectivity…');
      if (term) term.writeln(`\r\n\x1b[90mProbing ${wsUrl || `${host}:${port}`}…\x1b[0m`);
      const res = await KwikrSsh.probeSshTarget({ wsUrl, host, port });
      if (res.ok) {
        const msg = t(`可达 · ${res.banner} (${res.rttMs} ms)`, `Reachable · ${res.banner} (${res.rttMs} ms)`);
        $('ssh-status').textContent = msg;
        if (term) term.writeln(`\x1b[32m✓ ${msg}\x1b[0m`);
        toast(msg);
      } else {
        const hint = res.code === 'LAN_BLOCKED'
          ? t('内网 IP 无法走公网网关，请运行 kwikr-companion.py 并点击「填入本地网关」', 'LAN hosts are blocked on public gateway. Run kwikr-companion.py and click Use Local Gateway.')
          : (res.error || 'Unreachable');
        $('ssh-status').textContent = hint;
        if (term) term.writeln(`\x1b[31m✕ ${hint}\x1b[0m`);
        toast(hint, 3200);
      }
    };
  }

  function startTermBroadcast(allowInput = true) {
    termBcActive = true;
    termBcAllowInput = !!allowInput;
    termBcSession = Math.random().toString(36).slice(2, 10);
    $('btn-ssh-bc').textContent = t('停止广播', 'Stop Cast');
    $('btn-ssh-bc').classList.add('danger');
    client.sendTermBroadcast({ op: 'start', sessionId: termBcSession, label: $('ssh-host').value.trim() || 'SSH', allowInput: termBcAllowInput });
    toast(t('已开启 SSH 终端加密广播', 'Started encrypted SSH broadcast'));
  }
  function stopTermBroadcast() {
    if (!termBcActive) return;
    termBcActive = false;
    $('btn-ssh-bc').textContent = t('广播终端', 'Broadcast');
    $('btn-ssh-bc').classList.remove('danger');
    client.sendTermBroadcast({ op: 'stop', sessionId: termBcSession });
  }
  $('btn-ssh-bc').onclick = () => (termBcActive ? stopTermBroadcast() : startTermBroadcast(true));

  client.on('term-bc', ({ peerId, peerName, msg }) => {
    if (!msg) return;
    if (msg.op === 'start') {
      watchPeerId = peerId; watchSessionId = msg.sessionId;
      $('tw-title').textContent = `${peerName} · ${t('终端广播', 'Terminal Cast')} (${msg.label || 'SSH'})`;
      $('tw-out').textContent = '';
      $('tw-input-row').style.display = msg.allowInput ? 'flex' : 'none';
      $('modal-term-watch').classList.add('open');
    } else if (msg.op === 'data' && msg.sessionId === watchSessionId) {
      const el = $('tw-out');
      el.textContent += String(msg.text || '').replace(/\x1b\[[0-9;]*[A-Za-z]/g, '');
      el.scrollTop = el.scrollHeight;
    } else if (msg.op === 'input' && termBcActive && msg.sessionId === termBcSession && termBcAllowInput) {
      if (sshClient) sshClient.sendInput(String(msg.text || ''));
    } else if (msg.op === 'stop' && msg.sessionId === watchSessionId) {
      $('modal-term-watch').classList.remove('open');
      toast(t('终端广播已结束', 'Terminal broadcast ended'));
    }
  });
  $('btn-tw-close').onclick = () => $('modal-term-watch').classList.remove('open');
  const sendWatchCmd = () => {
    const val = $('tw-cmd').value;
    if (!val || !watchPeerId) return;
    client.sendTermBroadcast({ op: 'input', sessionId: watchSessionId, text: val + '\r' }, watchPeerId);
    $('tw-cmd').value = '';
  };
  $('btn-tw-send').onclick = sendWatchCmd;
  $('tw-cmd').addEventListener('keydown', (e) => { if (e.key === 'Enter') sendWatchCmd(); });

  function connectSsh(cfg) {
    ensureSshTerminal();
    if (!sshClient) {
      sshClient = new KwikrSsh.KwikrSshClient({
        onData: (txt) => {
          if (term) term.write(txt);
          if (termBcActive) client.sendTermBroadcast({ op: 'data', sessionId: termBcSession, text: txt });
        },
        onFingerprint: (fp) => { if (term) term.writeln(`\r\n\x1b[90mHost Key ${fp}\x1b[0m`); },
        onState: (s) => {
          $('ssh-status').dataset.live = '1';
          let displayMsg = s.msg || s.status;
          if (s.code === 'LAN_BLOCKED') {
            displayMsg = t(
              `内网地址 (${s.host}:${s.port}) 无法通过公网边缘网关直连，请在本地运行 kwikr-companion.py 并点击「填入本地网关」`,
              `LAN host (${s.host}:${s.port}) cannot be reached via the public edge gateway. Run kwikr-companion.py locally and click Use Local Gateway.`
            );
            if (term) term.writeln(`\r\n\x1b[33m! ${displayMsg}\x1b[0m`);
          }
          $('ssh-status').textContent = displayMsg;
          const live = s.status === 'connected';
          $('btn-ssh-connect').style.display = live ? 'none' : 'inline-flex';
          $('btn-ssh-disconnect').style.display = live ? 'inline-flex' : 'none';
        }
      });
    }
    sftpRef = null;
    lastSshCfg = cfg;
    sshClient.connect({
      wsUrl: cfg.wsUrl,
      host: cfg.host,
      port: Number(cfg.port || 22),
      username: cfg.username || 'root',
      password: cfg.password || '',
      privateKey: cfg.privateKey || '',
      authType: cfg.authType || (cfg.privateKey ? 'publickey' : 'password'),
      cols: term ? term.cols : 80,
      rows: term ? term.rows : 24
    });
  }

  $('btn-ssh-connect').onclick = () => {
    const host = $('ssh-host').value.trim();
    const wsUrl = $('ssh-ws').value.trim();
    if (!host && !wsUrl) { toast(t('请输入主机或网关地址', 'Enter host or gateway URL')); return; }
    connectSsh({
      host, port: $('ssh-port').value, username: $('ssh-user').value, password: $('ssh-pass').value,
      privateKey: sshAuthMode === 'publickey' ? $('ssh-privkey').value : '', authType: sshAuthMode, wsUrl
    });
  };
  $('btn-ssh-disconnect').onclick = () => {
    if (sshClient) sshClient.disconnect();
    $('btn-ssh-connect').style.display = 'inline-flex';
    $('btn-ssh-disconnect').style.display = 'none';
  };
  document.querySelectorAll('#ssh-keys button').forEach((b) => {
    b.onclick = () => {
      if (!sshClient) return;
      const raw = b.dataset.key.replace(/\\x1b/g, '\x1b').replace(/\\x03/g, '\x03').replace(/\\x04/g, '\x04').replace(/\\t/g, '\t');
      sshClient.sendInput(raw);
    };
  });

  async function openSftpDir(dirPath) {
    if (!sshClient) { toast(t('请先连接 SSH', 'Connect SSH first')); return; }
    if (!sftpRef) sftpRef = await sshClient.openSftp();
    $('sftp-panel').style.display = 'flex';
    const resolved = await sftpRef.realpath(dirPath || '.');
    sftpCurDir = resolved;
    $('sftp-path').value = resolved;
    const entries = await sftpRef.listDir(resolved);
    const wrap = $('sftp-files');
    wrap.innerHTML = '';
    for (const e of entries) {
      const row = document.createElement('div');
      row.className = 'file-row';
      row.innerHTML = `<div class="file-row-main"><span class="file-row-ico ${e.isDir ? 'dir' : ''}">${e.isDir ? ICO_FOLDER : ICO_FILE}</span><span class="file-row-name"></span><span class="file-row-meta">${e.isDir ? t('目录', 'Folder') : fmtBytes(e.size)}</span></div><div class="file-row-acts"></div>`;
      row.querySelector('.file-row-name').textContent = e.name;
      const acts = row.querySelector('.file-row-acts');
      if (e.isDir) {
        row.querySelector('.file-row-main').onclick = () => openSftpDir(e.path);
      } else {
        const dl = document.createElement('button'); dl.className = 'btn primary'; dl.textContent = t('下载', 'Download');
        dl.onclick = async () => {
          const blob = await sftpRef.readFile(e.path);
          const u = URL.createObjectURL(blob);
          const a = document.createElement('a'); a.href = u; a.download = e.name; a.click();
          setTimeout(() => URL.revokeObjectURL(u), 5000);
        };
        acts.appendChild(dl);
      }
      wrap.appendChild(row);
    }
    return entries;
  }
  $('btn-ssh-sftp').onclick = () => openSftpDir($('sftp-path').value || '.').catch((err) => toast(err.message));
  $('btn-sftp-go').onclick = () => openSftpDir($('sftp-path').value || '.').catch((err) => toast(err.message));
  $('btn-sftp-up').onclick = () => $('sftp-file-input').click();
  $('sftp-file-input').onchange = async (e) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    if (!f || !sftpRef) return;
    await sftpRef.writeFile(`${sftpCurDir.replace(/\/+$/, '')}/${f.name}`, f);
    openSftpDir(sftpCurDir);
  };
  $('btn-sftp-mkdir').onclick = async () => {
    if (!sftpRef) return;
    const n = prompt(t('新建远程目录名：', 'New remote directory name:'));
    if (n && n.trim()) {
      await sftpRef.mkdir(`${sftpCurDir.replace(/\/+$/, '')}/${n.trim()}`);
      openSftpDir(sftpCurDir);
    }
  };

  /* ---------------- 9. Remote Assistance (Solution A: Live Assist + Solution B: VNC) ---------------- */
  function renderAssistPeers() {
    const sel = $('assist-peer-select');
    if (!sel) return;
    const prev = sel.value;
    const peers = client.getPeers();
    const sig = peers.map((p) => `${p.id}|${p.name}|${p.os}|${p.e2eeReady ? 1 : 0}`).join('\n');
    if (sel.dataset.sig === sig && sel.options.length > 0) return;
    sel.dataset.sig = sig;
    sel.innerHTML = '';
    if (!peers.length) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = t('暂无在线设备（可点右侧协助码配对）', 'No online devices (use Assist Code)');
      sel.appendChild(opt);
      return;
    }
    for (const p of peers) {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = `${p.name} (${p.os})${p.e2eeReady ? '' : ' …'}`;
      sel.appendChild(opt);
    }
    if (prev && peers.some((p) => p.id === prev)) sel.value = prev;
  }
  const assistCodeBtn = $('btn-assist-code');
  if (assistCodeBtn) assistCodeBtn.onclick = () => app.openPairModal('create');
  const getAssistTargetId = () => {
    const sel = $('assist-peer-select');
    const id = sel && sel.value;
    if (!id) { toast(t('请先配对并选择一台在线设备', 'Pair and select an online device first')); return ''; }
    return id;
  };
  const assistStartBtn = $('btn-assist-start');
  if (assistStartBtn) assistStartBtn.onclick = async () => {
    const pid = getAssistTargetId();
    if (!pid) return;
    if (client.outgoingShare) {
      toast(t(`当前正在向 ${client.outgoingShare.peerName} 共享，请先停止`, `Already sharing with ${client.outgoingShare.peerName}`));
      return;
    }
    try {
      await client.startScreenShare(pid, { source: 'screen', mode: 'assist', audio: false, quality: state.shareQuality });
      if ($('chk-assist-voice')?.checked && !client.voiceSession) {
        await startCallWithEffects(pid, false).catch(() => {});
      }
      toast(t('已发起实时协助邀请', 'Live assist invite sent'));
    } catch (err) {
      toast(fmtErr(err));
    }
  };
  const assistCamBtn = $('btn-assist-cam');
  if (assistCamBtn) assistCamBtn.onclick = async () => {
    const pid = getAssistTargetId();
    if (!pid) return;
    if (client.outgoingShare) {
      toast(t(`当前正在向 ${client.outgoingShare.peerName} 共享，请先停止`, `Already sharing with ${client.outgoingShare.peerName}`));
      return;
    }
    try {
      await client.startScreenShare(pid, { source: 'camera', mode: 'assist', audio: false, facingMode: 'environment', quality: state.shareQuality });
      if ($('chk-assist-voice')?.checked && !client.voiceSession) await startCallWithEffects(pid, false).catch(() => {});
      toast(t('已发起摄像头实拍协助', 'Camera assist invite sent'));
    } catch (err) {
      toast(fmtErr(err));
    }
  };
  const assistVoiceBtn = $('btn-assist-voice');
  if (assistVoiceBtn) assistVoiceBtn.onclick = () => {
    const pid = getAssistTargetId();
    if (!pid) return;
    if (client.voiceSession) {
      toast(t(`当前正在与 ${client.voiceSession.peerName} 通话中`, `Already on a call with ${client.voiceSession.peerName}`));
      focusCallPanel();
      return;
    }
    startCallWithEffects(pid, false).catch((err) => toast(fmtErr(err)));
  };
  const toggleVoiceForPeer = (peerId) => {
    if (client.voiceSession) {
      const inCall = (client.voiceSession.participants && peerId && client.voiceSession.participants.has(peerId)) ||
        client.voiceSession.peerId === peerId;
      if (!peerId || inCall) {
        if ($('modal-viewer')?.classList.contains('open')) setCallFloating(true);
        else focusCallPanel();
        return;
      }
      client.inviteToCall(peerId).then(() => {
        autoFloatCallIfViewing();
        toast(t('已邀请对方加入当前通话', 'Invited peer to current call'));
      }).catch((err) => toast(fmtErr(err)));
      return;
    }
    if (!peerId) { toast(t('未找到对方设备', 'No active peer')); return; }
    startCallWithEffects(peerId, false).catch((err) => toast(fmtErr(err)));
  };
  const viewerVoiceBtn = $('btn-viewer-voice');
  if (viewerVoiceBtn) viewerVoiceBtn.onclick = () => toggleVoiceForPeer(client.incomingShare?.peerId);
  const shareVoiceBtn = $('btn-share-voice');
  if (shareVoiceBtn) shareVoiceBtn.onclick = () => toggleVoiceForPeer(client.outgoingShare?.peerId);

  const vncFillBtn = $('btn-vnc-fill-local');
  if (vncFillBtn) vncFillBtn.onclick = () => {
    $('vnc-host').value = '127.0.0.1';
    $('vnc-port').value = '5908';
    $('vnc-ws').value = 'ws://127.0.0.1:5908';
    toast(t('已填入本机伴侣 VNC 地址', 'Filled local companion VNC address'));
  };
  const vncCopyCmdBtn = $('btn-vnc-copy-cmd');
  if (vncCopyCmdBtn) vncCopyCmdBtn.onclick = async () => {
    const cmd = ($('vnc-cmd-text')?.textContent || '').trim();
    try { await navigator.clipboard.writeText(cmd); toast(t('已复制启动命令', 'Copied command')); }
    catch (_) { toast(cmd); }
  };

  const vncClient = new KwikrVnc.KwikrVncClient($('vnc-canvas'), {
    onState: (s) => {
      $('vnc-status').dataset.live = '1';
      $('vnc-status').textContent = s.status === 'connected'
        ? `${s.name || 'VNC'} · ${s.width}×${s.height} · ${s.frameCount} frames`
        : (s.msg || s.status);
      const live = s.status === 'connected';
      $('btn-vnc-connect').style.display = live ? 'none' : 'inline-flex';
      $('btn-vnc-disconnect').style.display = live ? 'inline-flex' : 'none';
    },
    onClipboard: (txt) => { toast(t('收到远程 VNC 剪贴板', 'Received remote VNC clipboard')); try { navigator.clipboard.writeText(txt); } catch (_) {} }
  });
  $('btn-vnc-connect').onclick = () => {
    const host = $('vnc-host').value.trim();
    const wsUrl = $('vnc-ws').value.trim();
    if (!host && !wsUrl) { toast(t('请输入 VNC 主机或 WebSocket 地址', 'Enter VNC host or WebSocket URL')); return; }
    vncClient.connect({ host, port: Number($('vnc-port').value || 5900), password: $('vnc-pass').value, wsUrl });
  };
  $('btn-vnc-disconnect').onclick = () => {
    vncClient.disconnect();
    $('btn-vnc-connect').style.display = 'inline-flex';
    $('btn-vnc-disconnect').style.display = 'none';
  };
  $('btn-vnc-cad').onclick = () => vncClient.sendCtrlAltDel();
  $('btn-vnc-clip').onclick = async () => {
    const txt = prompt(t('发送文本到远程 VNC 剪贴板：', 'Send text to remote VNC clipboard:'));
    if (txt !== null) vncClient.sendCutText(txt);
  };
  $('btn-vnc-scale').onclick = () => {
    const st = $('vnc-stage');
    const actual = st.classList.toggle('actual');
    $('btn-vnc-scale').textContent = actual ? t('适应窗口', 'Fit Window') : t('1:1 比例', '1:1 Scale');
  };
  $('btn-vnc-fs').onclick = () => {
    const st = $('vnc-stage');
    if (!document.fullscreenElement && st.requestFullscreen) st.requestFullscreen().catch(() => {});
    else if (document.fullscreenElement && document.exitFullscreen) document.exitFullscreen().catch(() => {});
  };

  /* ---------------- 10. Kwikr-Native Polish: Audio Cues, Global Drop, Broadcast, Batch ZIP ---------------- */
  const KwikrSound = (() => {
    let ctx = null;
    let ringbackTimer = 0;
    let ringtoneTimer = 0;
    const isEnabled = () => {
      try { return localStorage.getItem('kwikr_sound') !== '0'; } catch (_) { return true; }
    };
    const ensureCtx = () => {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return null;
      if (!ctx) {
        try { ctx = new AC(); } catch (_) { return null; }
      }
      if (ctx.state === 'suspended') {
        try { ctx.resume().catch(() => {}); } catch (_) {}
      }
      return ctx;
    };
    const unlock = () => { ensureCtx(); };
    document.addEventListener('pointerdown', unlock, { passive: true });
    document.addEventListener('touchstart', unlock, { passive: true });
    document.addEventListener('keydown', unlock, { passive: true });

    const playNotes = (notes) => {
      if (!isEnabled()) return;
      const ac = ensureCtx();
      if (!ac) return;
      try {
        const now = ac.currentTime;
        for (const n of notes) {
          const osc = ac.createOscillator();
          const gain = ac.createGain();
          const start = now + (n.t || 0);
          const dur = Math.max(0.04, n.d || 0.16);
          const peak = n.g || 0.05;
          osc.type = n.type || 'sine';
          osc.frequency.setValueAtTime(n.f, start);
          gain.gain.setValueAtTime(0.0001, start);
          gain.gain.linearRampToValueAtTime(peak, start + 0.012);
          gain.gain.exponentialRampToValueAtTime(0.0001, start + dur);
          osc.connect(gain);
          gain.connect(ac.destination);
          osc.start(start);
          osc.stop(start + dur + 0.02);
        }
      } catch (_) {}
    };

    const stopRingback = () => {
      if (ringbackTimer) { clearInterval(ringbackTimer); ringbackTimer = 0; }
    };
    const stopRingtone = () => {
      if (ringtoneTimer) { clearInterval(ringtoneTimer); ringtoneTimer = 0; }
    };
    const stopAll = () => {
      stopRingback();
      stopRingtone();
    };

    const startRingback = () => {
      stopRingback();
      if (!isEnabled()) return;
      const pulse = () => playNotes([
        { f: 440, t: 0, d: 0.35, g: 0.032, type: 'sine' },
        { f: 480, t: 0, d: 0.35, g: 0.032, type: 'sine' }
      ]);
      pulse();
      ringbackTimer = setInterval(() => {
        if (!isEnabled()) { stopRingback(); return; }
        pulse();
      }, 2800);
    };

    const startRingtone = (kind = 'voice') => {
      stopRingtone();
      if (!isEnabled()) return;
      const pattern = kind === 'media'
        ? [
            { f: 659.3, t: 0, d: 0.22, g: 0.055, type: 'sine' },
            { f: 880.0, t: 0.14, d: 0.28, g: 0.055, type: 'sine' }
          ]
        : [
            { f: 587.3, t: 0, d: 0.18, g: 0.065, type: 'sine' },
            { f: 784.0, t: 0.13, d: 0.18, g: 0.065, type: 'sine' },
            { f: 987.8, t: 0.26, d: 0.28, g: 0.06, type: 'sine' }
          ];
      const intervalMs = kind === 'media' ? 2500 : 2200;
      playNotes(pattern);
      ringtoneTimer = setInterval(() => {
        if (!isEnabled()) { stopRingtone(); return; }
        playNotes(pattern);
      }, intervalMs);
    };

    const play = (kind) => {
      if (kind === 'connect') {
        playNotes([
          { f: 523.3, t: 0, d: 0.12, g: 0.055, type: 'sine' },
          { f: 784.0, t: 0.09, d: 0.18, g: 0.055, type: 'sine' }
        ]);
      } else if (kind === 'end') {
        playNotes([
          { f: 523.3, t: 0, d: 0.14, g: 0.045, type: 'sine' },
          { f: 349.2, t: 0.1, d: 0.22, g: 0.04, type: 'sine' }
        ]);
      } else if (kind === 'offer') {
        playNotes([
          { f: 698.5, t: 0, d: 0.14, g: 0.05, type: 'sine' },
          { f: 880.0, t: 0.1, d: 0.22, g: 0.05, type: 'sine' }
        ]);
      } else if (kind === 'message') {
        playNotes([{ f: 784.0, t: 0, d: 0.14, g: 0.045, type: 'sine' }]);
      } else if (kind === 'done') {
        playNotes([
          { f: 660.0, t: 0, d: 0.18, g: 0.055, type: 'sine' },
          { f: 880.0, t: 0.09, d: 0.2, g: 0.055, type: 'sine' }
        ]);
      }
    };

    return { unlock, play, startRingback, stopRingback, startRingtone, stopRingtone, stopAll };
  })();
  window.kwikrSound = KwikrSound;

  const soundChk = $('chk-sound');
  if (soundChk) {
    soundChk.checked = localStorage.getItem('kwikr_sound') !== '0';
    soundChk.onchange = () => {
      try { localStorage.setItem('kwikr_sound', soundChk.checked ? '1' : '0'); } catch (_) {}
      if (!soundChk.checked) KwikrSound.stopAll();
    };
  }

  let voiceConnectedId = '';
  let outShareConnectedId = '';
  let inShareConnectedId = '';
  let voiceWasRinging = false;
  let mediaWasRinging = false;
  let voiceHadLive = false;
  let outShareHadLive = false;
  let inShareHadLive = false;

  client.on('voice-invite', () => {
    voiceWasRinging = true;
    KwikrSound.startRingtone('voice');
  });
  client.on('voice-state', (v) => {
    const st = v ? v.status : '';
    if (st === 'inviting') {
      KwikrSound.startRingback();
    } else {
      KwikrSound.stopRingback();
    }
    if (st === 'live' && v && v.sessionId !== voiceConnectedId) {
      voiceConnectedId = v.sessionId;
      voiceHadLive = true;
      voiceWasRinging = false;
      KwikrSound.stopRingtone();
      KwikrSound.stopRingback();
      KwikrSound.play('connect');
    }
  });
  client.on('voice-ended', () => {
    const hadSession = !!(voiceHadLive || voiceWasRinging || voiceConnectedId);
    voiceWasRinging = false;
    voiceHadLive = false;
    voiceConnectedId = '';
    KwikrSound.stopRingtone();
    KwikrSound.stopRingback();
    if (hadSession) KwikrSound.play('end');
  });

  client.on('media-invite', () => {
    mediaWasRinging = true;
    KwikrSound.startRingtone('media');
  });
  client.on('media-out-state', (s) => {
    const st = s ? s.status : '';
    if (st === 'inviting') {
      KwikrSound.startRingback();
    } else {
      KwikrSound.stopRingback();
    }
    if (st === 'live' && s && s.sessionId !== outShareConnectedId) {
      outShareConnectedId = s.sessionId;
      outShareHadLive = true;
      KwikrSound.stopRingback();
      KwikrSound.play('connect');
    }
  });
  client.on('media-in-state', (inc) => {
    const st = inc ? inc.status : '';
    if (st === 'live' && inc && inc.sessionId !== inShareConnectedId) {
      inShareConnectedId = inc.sessionId;
      inShareHadLive = true;
      mediaWasRinging = false;
      KwikrSound.stopRingtone();
      KwikrSound.play('connect');
    }
  });
  client.on('media-ended', (ev) => {
    const dir = ev && ev.direction;
    const hadSession = dir === 'out'
      ? !!(outShareHadLive || outShareConnectedId)
      : (dir === 'in' ? !!(inShareHadLive || inShareConnectedId || mediaWasRinging) : !!(outShareHadLive || inShareHadLive || mediaWasRinging));
    if (dir === 'out') { outShareHadLive = false; outShareConnectedId = ''; }
    else if (dir === 'in') { inShareHadLive = false; inShareConnectedId = ''; mediaWasRinging = false; }
    else { outShareHadLive = false; outShareConnectedId = ''; inShareHadLive = false; inShareConnectedId = ''; mediaWasRinging = false; }
    KwikrSound.stopRingtone();
    KwikrSound.stopRingback();
    if (hadSession) KwikrSound.play('end');
  });

  ['btn-voice-accept', 'btn-voice-reject', 'btn-voice-hangup', 'btn-media-accept', 'btn-media-reject', 'btn-stop-share', 'btn-viewer-stop'].forEach((id) => {
    const el = $(id);
    if (el) el.addEventListener('click', () => {
      KwikrSound.stopRingtone();
      KwikrSound.stopRingback();
    });
  });

  client.on('tx-offer', () => KwikrSound.play('offer'));
  client.on('text-msg', () => KwikrSound.play('message'));
  client.on('handoff-recv', () => KwikrSound.play('message'));

  async function broadcastFilesToAll(files, extraMeta = {}) {
    const peers = client.getPeers().filter((p) => p.e2eeReady);
    if (!peers.length) { toast(t('当前没有在线设备', 'No online devices')); return 0; }
    for (const p of peers) {
      await client.sendFiles(p.id, files, extraMeta).catch((err) => toast(fmtErr(err)));
    }
    toast(t(`已群发给 ${peers.length} 台设备`, `Broadcast to ${peers.length} devices`));
    return peers.length;
  }
  $('btn-broadcast-file').onclick = () => $('broadcast-picker').click();
  $('broadcast-picker').onchange = async (e) => {
    const files = Array.from(e.target.files || []);
    e.target.value = '';
    if (files.length) await broadcastFilesToAll(files);
  };

  // Batch Download All Verified Received Files as ZIP
  function syncBatchZipBtn() {
    const btn = $('btn-zip-all-rx');
    if (!btn) return;
    const rx = Array.from(state.txs.values()).filter((x) => x.direction === 'in' && x.status === 'done' && x.verified && x.blobUrl);
    btn.style.display = rx.length >= 2 ? 'inline-flex' : 'none';
  }
  client.on('tx-complete', (tx) => {
    if (tx.verified) KwikrSound.play('done');
    if (tx.direction === 'in' && tx.verified) syncBatchZipBtn();
  });
  client.on('tx-update', syncBatchZipBtn);
  $('btn-zip-all-rx').onclick = async () => {
    const rx = Array.from(state.txs.values()).filter((x) => x.direction === 'in' && x.status === 'done' && x.verified && x.blobUrl);
    if (!rx.length) return;
    const entries = [];
    for (const item of rx) {
      const b = await (await fetch(item.blobUrl)).arrayBuffer();
      entries.push({ path: item.name, bytes: new Uint8Array(b) });
    }
    const zipBlob = await KwikrZip.buildZipBlob(entries);
    const u = URL.createObjectURL(zipBlob);
    const a = document.createElement('a'); a.href = u; a.download = 'kwikr-received.zip'; a.click();
    setTimeout(() => URL.revokeObjectURL(u), 5000);
    toast(t(`已打包 ${entries.length} 个文件为 ZIP`, `Packed ${entries.length} files into ZIP`));
  };

  // Global Full-Page Drag & Drop Overlay
  let dragDepth = 0;
  window.addEventListener('dragenter', (e) => {
    if (!e.dataTransfer?.types?.includes('Files')) return;
    dragDepth++;
    $('drop-overlay').classList.add('show');
  });
  window.addEventListener('dragover', (e) => {
    if (e.dataTransfer?.types?.includes('Files')) e.preventDefault();
  });
  window.addEventListener('dragleave', () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) $('drop-overlay').classList.remove('show');
  });
  window.addEventListener('drop', async (e) => {
    dragDepth = 0;
    $('drop-overlay').classList.remove('show');
    if (e.target && e.target.closest && e.target.closest('.peer-card')) return;
    if (!e.dataTransfer?.files?.length && !e.dataTransfer?.items?.length) return;
    e.preventDefault();
    let filesToSend = Array.from(e.dataTransfer.files || []);
    let isFolder = false;
    if (e.dataTransfer.items?.length && window.KwikrZip) {
      const { entries, hasDirectories } = await KwikrZip.collectDroppedEntries(e.dataTransfer.items);
      if (hasDirectories && entries.length) {
        const root = entries[0].path.split('/')[0] || 'folder';
        const zb = await KwikrZip.buildZipBlob(entries);
        filesToSend = [new File([zb], `${root}.zip`, { type: 'application/zip' })];
        isFolder = true;
      }
    }
    if (!filesToSend.length) return;
    const peers = client.getPeers().filter((p) => p.e2eeReady);
    if (!peers.length) { toast(t('当前没有在线设备', 'No online devices')); return; }
    if (peers.length === 1) {
      await client.sendFiles(peers[0].id, filesToSend, { isFolder });
      return;
    }
    const list = $('drop-target-list');
    list.innerHTML = '';
    const allBtn = document.createElement('button');
    allBtn.className = 'btn primary';
    allBtn.textContent = t(`群发给全部 ${peers.length} 台在线设备`, `Broadcast to all ${peers.length} devices`);
    allBtn.onclick = () => { $('modal-drop-target').classList.remove('open'); broadcastFilesToAll(filesToSend, { isFolder }); };
    list.appendChild(allBtn);
    for (const p of peers) {
      const b = document.createElement('button');
      b.className = 'btn';
      b.textContent = `${p.name} (${p.os})`;
      b.onclick = () => { $('modal-drop-target').classList.remove('open'); client.sendFiles(p.id, filesToSend, { isFolder }); };
      list.appendChild(b);
    }
    $('modal-drop-target').classList.add('open');
  });

  /* ---------------- 11. Cross-Device Handoff, History & Bundled Recorder ---------------- */
  const TX_HIST_KEY = 'kwikr_tx_history_v1';
  const TX_HIST_MAX = 40;
  const recentOutgoingFiles = new Map(); // name:size -> File (capped 15 files <= 50MB)
  const _origSendFiles = client.sendFiles.bind(client);
  client.sendFiles = (peerId, fileList, extraMeta) => {
    try {
      for (const f of Array.from(fileList || [])) {
        if (f && f.size <= 50 * 1024 * 1024) {
          const k = `${f.name}:${f.size}`;
          recentOutgoingFiles.set(k, f);
          if (recentOutgoingFiles.size > 15) {
            const firstKey = recentOutgoingFiles.keys().next().value;
            recentOutgoingFiles.delete(firstKey);
          }
        }
      }
    } catch (_) {}
    return _origSendFiles(peerId, fileList, extraMeta);
  };

  function loadTxHistory() {
    try {
      const arr = JSON.parse(localStorage.getItem(TX_HIST_KEY) || '[]');
      return Array.isArray(arr) ? arr : [];
    } catch (_) { return []; }
  }
  function saveTxHistory(arr) {
    try { localStorage.setItem(TX_HIST_KEY, JSON.stringify(arr.slice(0, TX_HIST_MAX))); } catch (_) {}
  }
  function recordTxHistory(tx) {
    if (!tx || tx.isDriveWrite || !tx.txId) return;
    if (!['done', 'rejected', 'cancelled', 'error'].includes(tx.status)) return;
    const arr = loadTxHistory().filter((x) => x.txId !== tx.txId);
    arr.unshift({
      txId: tx.txId,
      direction: tx.direction,
      name: tx.name,
      size: tx.size || 0,
      peerId: tx.peerId || '',
      peerName: tx.peerName || '',
      route: tx.route || 'relay',
      status: tx.status,
      verified: !!tx.verified,
      ts: tx.ts || Date.now()
    });
    saveTxHistory(arr);
  }
  client.on('tx-update', recordTxHistory);
  client.on('tx-complete', recordTxHistory);

  function resendTransfer(tx) {
    if (!tx) return;
    const peers = client.getPeers();
    const target = peers.find((p) => p.id === tx.peerId) || peers.find((p) => p.name === tx.peerName) || (peers.length === 1 ? peers[0] : null);
    const cachedFile = recentOutgoingFiles.get(`${tx.name}:${tx.size}`);
    if (cachedFile && target) {
      client.sendFiles(target.id, [cachedFile]).catch((err) => toast(fmtErr(err)));
      toast(`${t('正在重发', 'Resending')}: ${tx.name}`);
      $('modal-tx-history')?.classList.remove('open');
      return;
    }
    const inp = document.createElement('input');
    inp.type = 'file';
    inp.onchange = () => {
      const f = inp.files && inp.files[0];
      if (!f) return;
      const livePeers = client.getPeers();
      const dest = livePeers.find((p) => p.id === tx.peerId) || livePeers.find((p) => p.name === tx.peerName) || livePeers[0];
      if (!dest) { toast(t('当前没有在线设备', 'No online devices')); return; }
      client.sendFiles(dest.id, [f]).catch((err) => toast(fmtErr(err)));
      $('modal-tx-history')?.classList.remove('open');
    };
    inp.click();
  }

  function renderTxHistory() {
    const listEl = $('tx-history-list');
    if (!listEl) return;
    const arr = loadTxHistory();
    listEl.innerHTML = '';
    if (!arr.length) {
      const empty = document.createElement('div');
      empty.style.cssText = 'font-size:12.5px;color:var(--muted);padding:16px 0;text-align:center;';
      empty.textContent = t('暂无历史传输记录', 'No transfer history yet');
      listEl.appendChild(empty);
      return;
    }
    for (const item of arr) {
      const row = document.createElement('div');
      row.className = 'hist-row';
      const main = document.createElement('div');
      main.className = 'hist-main';
      const nm = document.createElement('div');
      nm.className = 'hist-name';
      nm.textContent = `${item.direction === 'out' ? '↑ ' : '↓ '}${item.name}`;
      const meta = document.createElement('div');
      meta.className = 'hist-meta';
      const stTxt = item.status === 'done'
        ? (item.verified ? t('已完成 · SHA-256', 'Done · SHA-256') : t('已完成', 'Done'))
        : (item.status === 'rejected' ? t('已拒绝', 'Declined') : (item.status === 'cancelled' ? t('已取消', 'Cancelled') : t('失败', 'Error')));
      const timeStr = new Date(item.ts || Date.now()).toLocaleString();
      meta.textContent = `${item.peerName || '-'} · ${fmtBytes(item.size || 0)} · ${item.route === 'p2p' ? 'P2P' : 'Relay'} · ${stTxt} · ${timeStr}`;
      main.append(nm, meta);
      row.appendChild(main);
      if (item.direction === 'out') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn primary';
        btn.style.cssText = 'height:28px;font-size:11.5px;flex-shrink:0;';
        btn.textContent = t('重发', 'Resend');
        btn.onclick = () => resendTransfer(item);
        row.appendChild(btn);
      }
      listEl.appendChild(row);
    }
  }
  if ($('btn-open-tx-history')) $('btn-open-tx-history').onclick = () => {
    renderTxHistory();
    $('modal-tx-history')?.classList.add('open');
  };
  if ($('btn-clear-tx-history')) $('btn-clear-tx-history').onclick = () => {
    saveTxHistory([]);
    renderTxHistory();
    toast(t('已清空传输历史', 'Transfer history cleared'));
  };

  let clipPreviewUrls = [];
  state.clipFiles = [];
  function clearClipFiles() {
    state.clipFiles = [];
    for (const u of clipPreviewUrls) {
      try { URL.revokeObjectURL(u); } catch (_) {}
    }
    clipPreviewUrls = [];
    const wrap = $('text-clip-files-wrap');
    if (wrap) { wrap.style.display = 'none'; wrap.innerHTML = ''; }
  }
  function renderClipFilesPreview() {
    for (const u of clipPreviewUrls) {
      try { URL.revokeObjectURL(u); } catch (_) {}
    }
    clipPreviewUrls = [];
    const wrap = $('text-clip-files-wrap');
    if (!wrap) return;
    if (!state.clipFiles.length) {
      wrap.style.display = 'none';
      wrap.innerHTML = '';
      return;
    }
    wrap.style.display = 'flex';
    wrap.innerHTML = '';
    state.clipFiles.forEach((file, idx) => {
      const row = document.createElement('div');
      row.style.cssText = 'display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:10px;background:var(--surface);border:1px solid var(--line);';
      if ((file.type || '').startsWith('image/')) {
        const u = URL.createObjectURL(file);
        clipPreviewUrls.push(u);
        const img = document.createElement('img');
        img.src = u;
        img.alt = file.name;
        img.style.cssText = 'width:46px;height:46px;object-fit:cover;border-radius:8px;border:1px solid var(--line);flex-shrink:0;';
        row.appendChild(img);
      } else {
        const badge = document.createElement('div');
        badge.textContent = clipFileBadge(file.name, file.type);
        badge.style.cssText = 'min-width:46px;height:38px;padding:0 6px;border-radius:8px;background:var(--accent-soft);color:var(--accent);font-family:var(--mono);font-size:11px;font-weight:700;display:flex;align-items:center;justify-content:center;flex-shrink:0;';
        row.appendChild(badge);
      }
      const info = document.createElement('div');
      info.style.cssText = 'flex:1;min-width:0;';
      const nm = document.createElement('div');
      nm.textContent = file.name;
      nm.style.cssText = 'font-size:12px;font-weight:600;color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;';
      const sub = document.createElement('div');
      sub.textContent = `${fmtBytes(file.size)} · ${t('将作为加密剪贴板文件发送', 'Will send as encrypted clipboard file')}`;
      sub.style.cssText = 'font-size:11px;color:var(--muted);';
      info.appendChild(nm);
      info.appendChild(sub);
      const rm = document.createElement('button');
      rm.type = 'button';
      rm.className = 'pill-btn';
      rm.style.cssText = 'height:26px;font-size:11px;flex-shrink:0;';
      rm.textContent = t('移除', 'Remove');
      rm.onclick = () => {
        state.clipFiles.splice(idx, 1);
        renderClipFilesPreview();
      };
      row.appendChild(info);
      row.appendChild(rm);
      wrap.appendChild(row);
    });
  }
  function addClipFiles(files) {
    for (const f of files) {
      if (!f) continue;
      state.clipFiles.push(f);
    }
    renderClipFilesPreview();
  }
  window.kwikrClearClipFiles = clearClipFiles;
  window.kwikrClearClipImage = clearClipFiles;
  document.querySelectorAll('[data-close="modal-text"]').forEach((btn) => {
    btn.addEventListener('click', clearClipFiles);
  });
  if ($('modal-text')) {
    $('modal-text').addEventListener('paste', (e) => {
      const files = extractClipboardFiles(e.clipboardData);
      if (!files.length) return;
      e.preventDefault();
      addClipFiles(files);
      toast(files.length === 1
        ? t(`已识别剪贴板文件: ${files[0].name}`, `Attached clipboard file: ${files[0].name}`)
        : t(`已识别 ${files.length} 个剪贴板文件`, `Attached ${files.length} clipboard files`));
    });
  }

  if ($('btn-quick-clip')) $('btn-quick-clip').onclick = async () => {
    const peers = client.getPeers();
    if (!peers.length) { toast(t('当前没有在线设备', 'No online devices')); return; }
    let prefs = {};
    try { prefs = JSON.parse(localStorage.getItem('kwikr_peer_prefs') || '{}'); } catch (_) {}
    const targetPeer = peers.find((p) => prefs[p.name]?.pinned) || peers[0];
    clearClipFiles();
    let clipTxt = '';
    const foundFiles = [];
    try {
      if (navigator.clipboard && typeof navigator.clipboard.read === 'function') {
        const items = await navigator.clipboard.read();
        for (const item of items) {
          const types = item.types || [];
          const fileTypes = types.filter((tp) => {
            if (tp === 'text/plain' || tp === 'text/html' || tp === 'text/uri-list') return false;
            return tp.startsWith('image/') || tp.startsWith('audio/') || tp.startsWith('video/') ||
              tp === 'application/pdf' || tp.startsWith('application/') || tp.startsWith('web application/');
          });
          // Prefer non-generic binary types (e.g. application/pdf) or image/*
          for (const rawType of fileTypes) {
            const cleanMime = rawType.startsWith('web ') ? rawType.slice(4) : rawType;
            try {
              const blob = await item.getType(rawType);
              if (blob && blob.size > 0) {
                const ext = extFromMime(cleanMime);
                foundFiles.push(new File([blob], `clipboard-${Date.now()}-${foundFiles.length + 1}.${ext}`, { type: cleanMime }));
                break; // avoid duplicate representations for the same clipboard item
              }
            } catch (_) {}
          }
          if (!clipTxt && types.includes('text/plain')) {
            const txtBlob = await item.getType('text/plain');
            clipTxt = (await txtBlob.text()) || '';
          }
        }
      }
    } catch (_) {}
    if (foundFiles.length) addClipFiles(foundFiles);
    if (!clipTxt && !foundFiles.length) {
      try {
        if (navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
          clipTxt = (await navigator.clipboard.readText()) || '';
        }
      } catch (_) {}
    }
    state.textTargetPeerId = targetPeer.id;
    state.textReplyTo = null;
    const rp = $('text-reply-preview');
    if (rp) { rp.style.display = 'none'; rp.textContent = ''; }
    $('modal-text-title').textContent = `${t('发送给', 'Send to')} ${targetPeer.name}`;
    $('inp-text-body').value = clipTxt;
    if ($('chk-text-burn')) $('chk-text-burn').checked = true;
    $('modal-text').classList.add('open');
    setTimeout(() => $('inp-text-body').focus(), 40);
  };

  function parseSmartHandoffMeta(rawUrl) {
    const out = { tsStr: '', page: '' };
    const s = String(rawUrl || '').trim();
    if (!s) return out;
    try {
      const u = new URL(s);
      const tVal = u.searchParams.get('t') || u.searchParams.get('start') || '';
      if (tVal) {
        if (/^\d+$/.test(tVal)) {
          const secs = Number(tVal);
          const m = Math.floor(secs / 60);
          const sc = secs % 60;
          out.tsStr = `${String(m).padStart(2, '0')}:${String(sc).padStart(2, '0')}`;
        } else {
          out.tsStr = tVal;
        }
      }
      const pm = (u.hash || '').match(/page=(\d+)/i) || (u.searchParams.get('page') ? [null, u.searchParams.get('page')] : null);
      if (pm && pm[1]) out.page = pm[1];
    } catch (_) {}
    return out;
  }

  function normalizeHandoffUrl(rawUrl, tsStr, pageStr) {
    let url = String(rawUrl || '').trim();
    if (!url) return '';
    try {
      const u = new URL(url);
      if (tsStr) {
        const parts = String(tsStr).trim().split(':').map(Number);
        const secs = parts.length === 2 ? parts[0] * 60 + parts[1] : (parts.length === 3 ? parts[0] * 3600 + parts[1] * 60 + parts[2] : Number(parts[0] || 0));
        if (secs > 0) u.searchParams.set('t', String(secs));
      }
      if (pageStr && /^\d+$/.test(String(pageStr).trim())) u.hash = `page=${String(pageStr).trim()}`;
      url = u.toString();
    } catch (_) {}
    return url;
  }
  if ($('ho-url')) {
    const autoFillHo = () => {
      const meta = parseSmartHandoffMeta($('ho-url').value);
      if (meta.tsStr && $('ho-ts') && !$('ho-ts').value.trim()) $('ho-ts').value = meta.tsStr;
      if (meta.page && $('ho-page') && !$('ho-page').value.trim()) $('ho-page').value = meta.page;
    };
    $('ho-url').addEventListener('input', autoFillHo);
    $('ho-url').addEventListener('paste', () => setTimeout(autoFillHo, 0));
  }
  $('btn-open-handoff').onclick = () => $('modal-handoff').classList.add('open');
  $('btn-ho-send').onclick = async () => {
    const raw = $('ho-url').value.trim();
    if (!raw) { toast(t('请填写链接', 'Enter a URL')); return; }
    const url = normalizeHandoffUrl(raw, $('ho-ts').value, $('ho-page').value);
    const title = $('ho-title').value.trim() || raw;
    await client.sendHandoff({ kind: 'url', title, url, tsStr: $('ho-ts').value.trim(), page: $('ho-page').value.trim() });
    $('modal-handoff').classList.remove('open');
    toast(t('已发送跨设备接力', 'Handoff sent'));
  };
  $('handoff-dismiss').onclick = () => $('handoff-banner').classList.remove('active');
  client.on('handoff-recv', ({ peerName, item }) => {
    if (!item || !item.url) return;
    $('handoff-title').textContent = `${peerName}: ${item.title || t('接力链接', 'Handoff Link')}`;
    $('handoff-detail').textContent = item.url;
    const openBtn = $('handoff-open');
    openBtn.href = item.url;
    openBtn.textContent = t('打开续看', 'Open');
    $('handoff-banner').classList.add('active');
    toast(t(`收到来自 ${peerName} 的接力链接`, `Handoff link from ${peerName}`));
  });

  /* ---- Zero-Idle-Overhead Bundled Local Recorder (Audio + Video + Screen Share) ---- */
  function pickRecorderMime(hasVideo) {
    if (typeof MediaRecorder === 'undefined' || typeof MediaRecorder.isTypeSupported !== 'function') return '';
    const candidates = hasVideo
      ? ['video/webm;codecs=vp9,opus', 'video/webm;codecs=vp8,opus', 'video/webm', 'video/mp4']
      : ['audio/webm;codecs=opus', 'audio/mp4', 'audio/webm'];
    return candidates.find((m) => MediaRecorder.isTypeSupported(m)) || '';
  }

  let recState = null; // null when idle -> 0% CPU/RAM
  function syncRecButtons() {
    const active = !!recState;
    const secs = active ? Math.max(0, Math.floor((Date.now() - recState.startedAt) / 1000)) : 0;
    const txt = active ? `${String(Math.floor(secs / 60)).padStart(2, '0')}:${String(secs % 60).padStart(2, '0')}` : t('录制', 'Rec');
    ['btn-rec-voice', 'btn-rec-call', 'btn-rec-share', 'btn-rec-viewer'].forEach((id) => {
      const btn = $(id);
      if (!btn) return;
      btn.classList.toggle('recording', active);
      btn.querySelectorAll('.rec-lbl').forEach((sp) => { sp.textContent = txt; });
    });
  }

  function stopLocalRecording() {
    if (!recState) return;
    const st = recState;
    recState = null;
    if (st.drawTimer) { clearInterval(st.drawTimer); st.drawTimer = 0; }
    if (st.uiTimer) { clearInterval(st.uiTimer); st.uiTimer = 0; }
    try { if (st.recorder && st.recorder.state !== 'inactive') st.recorder.stop(); } catch (_) {}
    if (st.outVideoEl) { try { st.outVideoEl.pause(); st.outVideoEl.srcObject = null; } catch (_) {} }
    if (st.canvasStream) { st.canvasStream.getTracks().forEach((tr) => { try { tr.stop(); } catch (_) {} }); }
    if (st.audioCtx) { try { st.audioCtx.close(); } catch (_) {} }
    syncRecButtons();
  }

  function drawContainOn(ctx, src, dx, dy, dw, dh, rotDeg = 0) {
    if (!src) return;
    const sw = src.tagName === 'VIDEO' ? src.videoWidth : src.width;
    const sh = src.tagName === 'VIDEO' ? src.videoHeight : src.height;
    if (!sw || !sh) return;
    const swapped = (rotDeg % 180) === 90;
    const effW = swapped ? sh : sw;
    const effH = swapped ? sw : sh;
    const scale = Math.min(dw / effW, dh / effH);
    const rw = sw * scale;
    const rh = sh * scale;
    ctx.save();
    ctx.translate(dx + dw / 2, dy + dh / 2);
    if (rotDeg) ctx.rotate((rotDeg * Math.PI) / 180);
    ctx.drawImage(src, -rw / 2, -rh / 2, rw, rh);
    ctx.restore();
  }

  function toggleLocalRecording() {
    if (recState) {
      stopLocalRecording();
      toast(t('录制已停止，正在保存文件…', 'Recording stopped, saving…'));
      return;
    }
    if (typeof MediaRecorder === 'undefined') {
      toast(t('当前浏览器不支持本地录制', 'MediaRecorder is not supported'));
      return;
    }
    const hasCall = !!client.voiceSession;
    const hasOutShare = !!client.outgoingShare;
    const hasInShare = !!client.incomingShare;
    if (!hasCall && !hasOutShare && !hasInShare) {
      toast(t('请先开始通话或共享屏幕', 'Start a call or screen share first'));
      return;
    }
    const hasVideo = hasOutShare || hasInShare || hasActiveCallVideo(client.voiceSession);
    const mimeType = pickRecorderMime(hasVideo);
    const tracks = [];

    // Mix all active audio streams safely
    let audioCtx = null;
    try {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (AC) {
        audioCtx = new AC();
        const dest = audioCtx.createMediaStreamDestination();
        const attachAudio = (stream) => {
          if (!stream || !stream.getAudioTracks || !stream.getAudioTracks().length) return;
          try { audioCtx.createMediaStreamSource(stream).connect(dest); } catch (_) {}
        };
        if (client.voiceSession && !client.voiceSession.muted && client.voiceSession.localStream) {
          attachAudio(client.voiceSession.localStream);
        }
        if (voiceAudio && voiceAudio.srcObject) attachAudio(voiceAudio.srcObject);
        for (const e of remoteAudioMap.values()) {
          if (e && e.audioEl && e.audioEl.srcObject) attachAudio(e.audioEl.srcObject);
        }
        if (client.outgoingShare && client.outgoingShare.stream) attachAudio(client.outgoingShare.stream);
        if (client.incomingShare && client.incomingShare.stream) attachAudio(client.incomingShare.stream);
        dest.stream.getAudioTracks().forEach((tr) => tracks.push(tr));
      }
    } catch (_) {}

    let canvasStream = null;
    let drawTimer = 0;
    let outVideoEl = null;
    if (hasVideo) {
      const cvs = document.createElement('canvas');
      cvs.width = 1280;
      cvs.height = 720;
      const ctx = cvs.getContext('2d', { alpha: false });
      if (hasOutShare && client.outgoingShare?.stream) {
        outVideoEl = document.createElement('video');
        outVideoEl.muted = true;
        outVideoEl.playsInline = true;
        outVideoEl.srcObject = client.outgoingShare.stream;
        outVideoEl.play().catch(() => {});
      }
      const renderFrame = () => {
        ctx.fillStyle = '#06080D';
        ctx.fillRect(0, 0, cvs.width, cvs.height);
        const vWrap = $('viewer-stage');
        const inShareSrc = client.incomingShare
          ? (vWrap?.classList.contains('mode-relay') ? $('viewer-canvas') : $('viewer-video'))
          : null;
        const screenSrc = (outVideoEl && outVideoEl.videoWidth > 0) ? outVideoEl : inShareSrc;
        const screenRot = screenSrc === inShareSrc ? viewerRotation : 0;

        // Collect active call camera tiles
        const camSrcs = [];
        const cWrap = $('call-video-wrap');
        if (client.voiceSession && hasActiveCallVideo(client.voiceSession)) {
          if (cWrap && cWrap.classList.contains('group-mode')) {
            $('call-group-grid')?.querySelectorAll('.call-tile').forEach((tl) => {
              const el = tl.classList.contains('has-canvas') ? tl.querySelector('canvas.tile-cvs') : tl.querySelector('video.tile-vid');
              if (el && (tl.classList.contains('has-video') || tl.classList.contains('has-canvas'))) {
                const pid = tl.dataset.tileId;
                const nw = el.tagName === 'VIDEO' ? el.videoWidth : el.width;
                const nh = el.tagName === 'VIDEO' ? el.videoHeight : el.height;
                const rot = pid && pid !== 'local' ? getPeerCallRotation(pid, nw, nh).total : 0;
                camSrcs.push({ el, rot });
              }
            });
          } else {
            const rv = cWrap?.classList.contains('mode-relay') ? $('call-remote-canvas') : $('call-remote-video');
            const lv = $('call-local-video');
            if (client.voiceSession.remoteVideoEnabled && rv) {
              const nw = rv.tagName === 'VIDEO' ? rv.videoWidth : rv.width;
              const nh = rv.tagName === 'VIDEO' ? rv.videoHeight : rv.height;
              camSrcs.push({ el: rv, rot: getPeerCallRotation(client.voiceSession.peerId, nw, nh).total });
            }
            if (client.voiceSession.videoEnabled && lv && lv.videoWidth > 0) {
              camSrcs.push({ el: lv, rot: 0 });
            }
          }
        }

        if (screenSrc) {
          drawContainOn(ctx, screenSrc, 0, 0, 1280, 720, screenRot);
          if (camSrcs.length) {
            const pw = 300, ph = 180, px = 1280 - pw - 18, py = 720 - ph - 18;
            ctx.fillStyle = 'rgba(11,17,27,0.88)';
            ctx.fillRect(px - 2, py - 2, pw + 4, ph + 4);
            drawContainOn(ctx, camSrcs[0].el, px, py, pw, ph, camSrcs[0].rot);
          }
        } else if (camSrcs.length === 1) {
          drawContainOn(ctx, camSrcs[0].el, 0, 0, 1280, 720, camSrcs[0].rot);
        } else if (camSrcs.length === 2) {
          drawContainOn(ctx, camSrcs[0].el, 0, 0, 636, 720, camSrcs[0].rot);
          drawContainOn(ctx, camSrcs[1].el, 644, 0, 636, 720, camSrcs[1].rot);
        } else if (camSrcs.length >= 3) {
          const cols = 2, rows = Math.ceil(Math.min(4, camSrcs.length) / 2);
          const cw = 1280 / cols, ch = 720 / rows;
          camSrcs.slice(0, 4).forEach((c, i) => {
            drawContainOn(ctx, c.el, (i % cols) * cw + 2, Math.floor(i / cols) * ch + 2, cw - 4, ch - 4, c.rot);
          });
        }
      };
      renderFrame();
      drawTimer = setInterval(renderFrame, Math.round(1000 / 24));
      canvasStream = cvs.captureStream(24);
      canvasStream.getVideoTracks().forEach((tr) => tracks.push(tr));
    }

    if (!tracks.length) {
      if (audioCtx) try { audioCtx.close(); } catch (_) {}
      toast(t('没有可录制的音视频轨道', 'No active audio/video tracks to record'));
      return;
    }
    const stream = new MediaStream(tracks);
    const chunks = [];
    let recorder;
    try {
      recorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
    } catch (_) {
      recorder = new MediaRecorder(stream);
    }
    recorder.ondataavailable = (ev) => { if (ev.data && ev.data.size > 0) chunks.push(ev.data); };
    recorder.onstop = () => {
      if (!chunks.length) return;
      const finalMime = recorder.mimeType || mimeType || (hasVideo ? 'video/webm' : 'audio/webm');
      const ext = finalMime.includes('mp4') ? 'mp4' : 'webm';
      const ts = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19);
      const blob = new Blob(chunks, { type: finalMime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `kwikr-rec-${ts}.${ext}`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      toast(`${t('录制已保存', 'Recording saved')}: kwikr-rec-${ts}.${ext}`);
    };
    recorder.start(1000);
    recState = {
      recorder,
      audioCtx,
      canvasStream,
      outVideoEl,
      drawTimer,
      startedAt: Date.now(),
      uiTimer: setInterval(() => {
        if (!client.voiceSession && !client.outgoingShare && !client.incomingShare) {
          stopLocalRecording();
          return;
        }
        syncRecButtons();
      }, 1000)
    };
    syncRecButtons();
    toast(hasVideo ? t('开始本地合成录制（音视频/投屏）', 'Recording started (audio + video/screen)') : t('开始本地录音', 'Audio recording started'));
  }
  ['btn-rec-voice', 'btn-rec-call', 'btn-rec-share', 'btn-rec-viewer'].forEach((id) => {
    if ($(id)) $(id).onclick = toggleLocalRecording;
  });

  /* ---------------- 12. Public Hooks & Extended kwikrDebug ---------------- */
  function refreshLang() {
    updateDriveLocalStatus(client.sharedDrive ? {
      rootName: client.sharedDrive.rootName,
      fileCount: client.sharedDrive.entries.filter((e) => !e.isDir).length,
      writable: !!client.sharedDrive.writable,
      allowDirectWrite: !!client.opts.allowDriveWrite
    } : null);
    renderDrivePeers();
    renderCloudProfiles();
    renderAssistPeers();
    refreshQualityOptionLabels();
    syncFxUi();
    syncOsLaserBtn();
    if (client.voiceSession) syncVoiceBanner(client.voiceSession);
    if (btnViewerFs) btnViewerFs.textContent = isViewerFullscreen() ? t('退出全屏', 'Exit FS') : t('全屏', 'Fullscreen');
    $('btn-viewer-rot').textContent = `${t('旋转', 'Rotate')} ${viewerRotation}°`;
    const bcBtn = $('btn-ssh-bc');
    if (bcBtn) bcBtn.textContent = termBcActive ? t('停止广播', 'Stop Cast') : t('广播终端', 'Broadcast');
    const scBtn = $('btn-vnc-scale');
    if (scBtn) scBtn.textContent = $('vnc-stage').classList.contains('actual') ? t('适应窗口', 'Fit Window') : t('1:1 比例', '1:1 Scale');
    const sshPass = $('ssh-pass');
    if (sshPass) sshPass.placeholder = sshAuthMode === 'publickey' ? t('可选回退密码', 'Optional fallback password') : t('SSH 密码', 'SSH password');
  }
  window.kwikrWorkspace = {
    switchTab, openPeerDrive, openCloudProfile, openSftpDir, connectSsh, vncClient,
    startTermBroadcast, stopTermBroadcast, broadcastFilesToAll, renderAssistPeers, refreshLang,
    handlePresenterPointer, drawViewerLaser, drawViewerLaserBatch, startCallWithEffects,
    focusCallPanel, setCallFloating, setCallFloatClean, hasActiveCallVideo, syncCallFloatBtn, applyViewerTransform, resetViewerTransform,
    syncViewerOrientation, computeAutoRotation, toggleViewerFullscreen, exitViewerFullscreen,
    warmRelayPip, pushRelayPipFrame, exitViewerPipIfActive,
    resendTransfer, toggleLocalRecording, parseSmartHandoffMeta, pickRecorderMime,
    getViewerRotation: () => viewerRotation
  };
  if (window.kwikrDebug) {
    Object.assign(window.kwikrDebug, {
      switchTab,
      openPeerDrive,
      warmRelayPip,
      createDrop,
      pullDrop,
      getDropMeta: () => (dropHost ? dropHost._dropMeta : null),
      vncClient,
      connectSsh,
      openSftpDir,
      startTermBroadcast,
      stopTermBroadcast,
      broadcastFilesToAll,
      normalizeHandoffUrl,
      getTermText: () => {
        if (!term) return '';
        const buf = term.buffer.active;
        const lines = [];
        for (let i = 0; i < buf.length; i++) {
          const l = buf.getLine(i);
          if (l) lines.push(l.translateToString(true));
        }
        return lines.join('\n');
      },
      mockShareDrive: (rootName, fileSpecs) => {
        const entries = [];
        const fileMap = new Map();
        for (const f of fileSpecs) {
          const file = new File([f.content], f.path.split('/').pop(), { type: f.type || 'text/plain' });
          entries.push({ path: f.path, name: file.name, isDir: false, size: file.size, type: file.type, mtime: Date.now() });
          fileMap.set(f.path, file);
        }
        client.setSharedDrive(rootName, entries, fileMap);
      },
      cloudOpen: openCloudProfile,
      cloudList: (p, dir) => KwikrCloud.list(p, dir),
      cloudPut: (p, key, bytes) => KwikrCloud.put(p, key, new Blob([bytes], { type: 'application/octet-stream' })),
      cloudGet: async (p, key) => new Uint8Array(await (await KwikrCloud.get(p, key)).arrayBuffer()),
      buildTestZip: async (specs) => {
        const blob = await KwikrZip.buildZipBlob(specs.map((s) => ({ path: s.path, bytes: new TextEncoder().encode(s.content) })));
        return new Uint8Array(await blob.arrayBuffer());
      }
    });
  }

  /* ---------------- Edge Services Tab (KTP/1) ---------------- */
  let edgeInited = false;
  function escEdge(v) {
    return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function edgeBase() {
    const inp = $('edge-url-inp');
    return ((inp && inp.value.trim()) || 'http://127.0.0.1:8787').replace(/\/+$/, '');
  }
  function edgeToken() {
    const inp = $('edge-tok-inp');
    return (inp && inp.value.trim()) || '';
  }
  function edgeHeaders(extra) {
    const h = Object.assign({}, extra || {});
    const tok = edgeToken();
    if (tok) h['X-Kwikr-Token'] = tok;
    return h;
  }
  function initEdgeTab() {
    if (!edgeInited) {
      edgeInited = true;
      const savedUrl = sessionStorage.getItem('kwikr_edge_url') || 'http://127.0.0.1:8787';
      const savedTok = sessionStorage.getItem('kwikr_edge_tok') || '';
      if ($('edge-url-inp')) $('edge-url-inp').value = savedUrl;
      if ($('edge-tok-inp')) $('edge-tok-inp').value = savedTok;
      if ($('btn-edge-refresh')) $('btn-edge-refresh').onclick = () => refreshEdgeServices();
    }
    refreshEdgeServices();
  }
  async function refreshEdgeServices() {
    const base = edgeBase();
    const tok = edgeToken();
    sessionStorage.setItem('kwikr_edge_url', base);
    sessionStorage.setItem('kwikr_edge_tok', tok);
    const statusEl = $('edge-node-status');
    const capsEl = $('edge-caps-row');
    const grantsEl = $('edge-grants-list');
    const svcEl = $('edge-services-list');
    const wolEl = $('edge-wol-list');
    if (!statusEl) return;
    statusEl.textContent = t('查询中…', 'Loading…');
    try {
      const hRes = await fetch(base + '/api/health', { headers: edgeHeaders() });
      const h = await hRes.json();
      if (!hRes.ok || !h.ok) throw new Error(h.error || ('HTTP ' + hRes.status));
      statusEl.textContent = `${h.nodeName || 'Edge'} · v${h.version || '1.0'} · ${h.uptimeSec || 0}s`;
      const caps = h.capabilities || {};
      capsEl.innerHTML = Object.entries(caps).map(([k, v]) =>
        `<span class="pill-btn" style="height:26px;font-size:11px;cursor:default;color:${v ? 'var(--ok)' : 'var(--muted)'};">${escEdge(k)}: ${v ? 'ON' : 'OFF'}</span>`
      ).join('') + (h.directUpgraded ? `<span class="pill-btn" style="height:26px;font-size:11px;cursor:default;">direct: ${h.directUpgraded}</span>` : '');

      // Grants (masked, never includes secret)
      try {
        const gRes = await fetch(base + '/api/grants', { headers: edgeHeaders() });
        if (gRes.ok) {
          const gData = await gRes.json();
          const list = gData.grants || [];
          grantsEl.innerHTML = list.length ? list.map((g) =>
            `<div class="identity-card" style="padding:12px 14px;gap:8px;">
              <div><strong>${escEdge(g.id)}</strong> <span style="font-size:12px;color:var(--muted);">${escEdge((g.scopes || []).join(', '))}</span></div>
              <div style="font-size:11.5px;color:var(--muted);">${g.expired ? t('已过期', 'Expired') : (g.expiresAt ? escEdge(g.expiresAt.slice(0, 10)) : t('长期有效', 'No expiry'))}</div>
            </div>`
          ).join('') : `<div style="font-size:12.5px;color:var(--muted);">${t('未配置细粒度 Grant 令牌', 'No scoped grant tokens configured')}</div>`;
        } else {
          grantsEl.innerHTML = `<div style="font-size:12.5px;color:var(--muted);">${t('需管理员 Token 查看 Grants', 'Admin token required for Grants')}</div>`;
        }
      } catch (_) {
        grantsEl.innerHTML = `<div style="font-size:12.5px;color:var(--muted);">${t('无法读取 Grants', 'Grants unavailable')}</div>`;
      }

      // Funnels & SSH targets
      const funnels = (h.funnels || []).map((name) => {
        const u = `${base}/ktp-funnel/${encodeURIComponent(name)}/`;
        return `<div class="identity-card" style="padding:12px 14px;gap:8px;">
          <div><strong>Funnel · ${escEdge(name)}</strong><div style="font-size:11.5px;color:var(--muted);font-family:var(--mono);">${escEdge(u)}</div></div>
          <div class="row-wrap" style="gap:6px;">
            <a class="pill-btn" href="${escEdge(u)}" target="_blank" rel="noopener noreferrer" style="height:28px;text-decoration:none;">${t('打开', 'Open')}</a>
            <button type="button" class="pill-btn" data-edge-copy="${escEdge(u)}" style="height:28px;">${t('复制', 'Copy')}</button>
          </div>
        </div>`;
      });
      const sshs = (h.sshTargets || []).map((name) => {
        const cmd = `ssh -o ProxyCommand="edge-ssh-proxy -server ${base.replace(/^https?:\/\//, '')} -target ${name}" user@local`;
        return `<div class="identity-card" style="padding:12px 14px;gap:8px;">
          <div><strong>KTP Shell · ${escEdge(name)}</strong><div style="font-size:11.5px;color:var(--muted);font-family:var(--mono);">/ktp-ssh → ${escEdge(name)}</div></div>
          <button type="button" class="pill-btn" data-edge-copy="${escEdge(cmd)}" style="height:28px;">${t('复制命令', 'Copy')}</button>
        </div>`;
      });
      svcEl.innerHTML = [...funnels, ...sshs].join('') || `<div style="font-size:12.5px;color:var(--muted);">${t('无 Funnel 或 Shell 目标', 'No Funnel or Shell targets exposed')}</div>`;
      svcEl.querySelectorAll('[data-edge-copy]').forEach((b) => {
        b.onclick = () => { navigator.clipboard?.writeText(b.dataset.edgeCopy); toast(t('已复制', 'Copied')); };
      });

      // WOL buttons
      const wols = h.wolHosts || [];
      wolEl.innerHTML = wols.length ? wols.map((name) =>
        `<button type="button" class="btn" data-wol="${escEdge(name)}" style="height:32px;">WOL · ${escEdge(name)}</button>`
      ).join('') : `<span style="font-size:12.5px;color:var(--muted);">${t('无 WOL 主机', 'No WOL hosts configured')}</span>`;
      wolEl.querySelectorAll('[data-wol]').forEach((b) => {
        b.onclick = async () => {
          try {
            const res = await fetch(base + '/api/wol', {
              method: 'POST',
              headers: edgeHeaders({ 'Content-Type': 'application/json' }),
              body: JSON.stringify({ name: b.dataset.wol }),
            });
            if (!res.ok) throw new Error('HTTP ' + res.status);
            toast(`${t('已发送唤醒包', 'WOL sent')}: ${b.dataset.wol}`);
          } catch (e) { toast(fmtErr(e)); }
        };
      });
    } catch (err) {
      statusEl.textContent = t('未连接', 'Offline');
      capsEl.innerHTML = `<span style="font-size:12px;color:var(--danger);">${escEdge(err?.message || String(err))}</span>`;
    }
  }
})();
