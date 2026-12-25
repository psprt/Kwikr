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
  const { $, state, client, t, toast, fmtBytes, genCode, renderPeers, renderMsgs, renderTxs } = app;

  let activeTab = 'transfer';
  let shareQuality = 'smooth';
  let viewerRotation = 0;

  /* ---------------- 1. Workspace Tab Switcher ---------------- */
  function switchTab(tab) {
    activeTab = tab;
    document.querySelectorAll('#ws-tabs .ws-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === tab);
    });
    document.querySelectorAll('.ws-view').forEach((v) => {
      v.classList.toggle('active', v.id === `view-${tab}`);
    });
    if (tab === 'wb' && wb) wb.resize();
    if (tab === 'ssh') {
      ensureSshTerminal();
      setTimeout(() => { try { fitAddon && fitAddon.fit(); } catch (_) {} }, 60);
    }
    if (tab === 'drive') renderDrivePeers();
    if (tab === 'cloud') renderCloudProfiles();
    if (tab === 'notes') renderNotePreview();
    if (tab === 'tools') { renderLanServices(); syncVaultTag(); }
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

  window.addEventListener('paste', async (e) => {
    if (activeTab !== 'transfer') return;
    const tag = (document.activeElement?.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea') return;
    const peers = client.getPeers();
    if (!peers.length) return;
    const targetPeer = peers[0];
    const items = Array.from(e.clipboardData?.items || []);
    const imgItem = items.find((it) => it.kind === 'file' && it.type.startsWith('image/'));
    if (imgItem) {
      const blob = imgItem.getAsFile();
      if (blob) {
        e.preventDefault();
        const ext = (blob.type.split('/')[1] || 'png').replace('jpeg', 'jpg');
        const file = new File([blob], `clipboard-${Date.now()}.${ext}`, { type: blob.type || 'image/png' });
        await client.sendFiles(targetPeer.id, [file], { isClipboard: true }).catch(() => {});
        toast(`${t('已发送剪贴板图片给', 'Sent clipboard image to')} ${targetPeer.name}`);
      }
      return;
    }
    const text = e.clipboardData?.getData('text/plain');
    if (text && text.trim()) {
      e.preventDefault();
      await client.sendText(targetPeer.id, text, { isClipboard: true }).catch(() => {});
      toast(`${t('已发送剪贴板文本给', 'Sent clipboard text to')} ${targetPeer.name}`);
    }
  });

  // Render received clipboard image thumbnails cleanly inside message list
  client.on('tx-complete', (tx) => {
    if (tx.direction === 'in' && tx.verified && tx.blobUrl && tx.isClipboard && (tx.mime || '').startsWith('image/')) {
      state.msgs.push({
        peerId: tx.peerId,
        peerName: tx.peerName,
        sas: client.peers.get(tx.peerId)?.sas || '',
        text: `[图片] ${tx.name}`,
        imgUrl: tx.blobUrl,
        name: tx.name,
        ts: Date.now()
      });
      renderClipGallery();
    } else if (tx.direction === 'in' && tx.verified && tx.blobUrl && tx.drivePath && tx.isPreview) {
      openPreviewModal(tx.name, tx.mime, tx.blobUrl);
    }
  });

  function renderClipGallery() {
    const listEl = $('msg-list');
    const sec = $('sec-msgs');
    if (!state.msgs.length) return;
    sec.style.display = 'flex';
    const imgMsgs = state.msgs.filter((m) => m.imgUrl);
    for (const m of imgMsgs) {
      if (listEl.querySelector(`[data-clip="${m.imgUrl}"]`)) continue;
      const card = document.createElement('div');
      card.className = 'msg-card';
      card.dataset.clip = m.imgUrl;
      card.innerHTML = `<div class="tx-top"><div class="tx-sub" style="margin:0;"><strong>${m.peerName}</strong><span>剪贴板图片</span></div><a class="btn primary" style="height:26px;font-size:11px;" download="${m.name}">保存</a></div><img class="clip-img" alt="" />`;
      card.querySelector('a').href = m.imgUrl;
      card.querySelector('img').src = m.imgUrl;
      listEl.prepend(card);
    }
  }

  /* ---------------- 3. Screen Share Pro Controls ---------------- */
  document.querySelectorAll('#share-quality-seg button').forEach((b) => {
    b.onclick = () => {
      shareQuality = b.dataset.q || 'smooth';
      document.querySelectorAll('#share-quality-seg button').forEach((x) => x.classList.toggle('active', x === b));
      if (client.outgoingShare) client.setShareQuality(shareQuality);
    };
  });
  $('btn-share-flip').onclick = () => client.flipShareCamera().catch((err) => toast(err?.message || String(err)));
  client.on('media-out-state', (s) => {
    $('btn-share-flip').style.display = s && s.source === 'camera' ? 'inline-flex' : 'none';
  });
  $('btn-viewer-rot').onclick = () => {
    viewerRotation = (viewerRotation + 90) % 360;
    $('btn-viewer-rot').textContent = `旋转 ${viewerRotation}°`;
    const tr = viewerRotation ? `rotate(${viewerRotation}deg)` : '';
    $('viewer-video').style.transform = tr;
    $('viewer-canvas').style.transform = tr;
  };
  $('btn-viewer-pip').onclick = async () => {
    const v = $('viewer-video');
    try {
      if (document.pictureInPictureElement) await document.exitPictureInPicture();
      else if (v.srcObject && v.requestPictureInPicture) await v.requestPictureInPicture();
      else toast('当前为加密帧中继模式，或浏览器不支持 PiP');
    } catch (_) {
      toast('PiP 切换失败');
    }
  };

  /* ---------------- 4. KTP/1 Encrypted Voice / Intercom ---------------- */
  const voiceAudio = new Audio();
  voiceAudio.autoplay = true;
  client.on('voice-invite', (v) => {
    $('voice-inv-from').textContent = v.peerName;
    $('voice-inv-meta').textContent = `KTP/1 Voice · 🔒 ${v.peerSas}`;
    $('modal-voice-invite').classList.add('open');
  });
  $('btn-voice-accept').onclick = async () => {
    $('modal-voice-invite').classList.remove('open');
    await client.acceptVoice().catch((err) => toast(err?.message || String(err)));
  };
  $('btn-voice-reject').onclick = () => {
    $('modal-voice-invite').classList.remove('open');
    client.rejectVoice();
  };
  $('btn-voice-hangup').onclick = () => client.stopVoice('user');
  $('btn-voice-mute').onclick = () => {
    if (!client.voiceSession) return;
    client.setVoiceMuted(!client.voiceSession.muted);
  };
  function syncVoiceBanner(v) {
    const b = $('voice-banner');
    if (!v) { b.classList.remove('active'); return; }
    b.classList.add('active');
    $('voice-banner-title').textContent = v.status === 'inviting'
      ? `正在呼叫 ${v.peerName}…`
      : `与 ${v.peerName} 加密通话中`;
    $('voice-banner-route').textContent = v.route === 'webrtc' ? 'WebRTC 音频' : 'E2EE 音频中继';
    $('btn-voice-mute').textContent = v.muted ? '取消静音' : '静音';
  }
  client.on('voice-state', syncVoiceBanner);
  client.on('voice-stream', (payload) => {
    syncVoiceBanner(payload);
    voiceAudio.srcObject = payload.stream;
    voiceAudio.play().catch(() => {});
  });
  client.on('voice-ended', () => {
    $('modal-voice-invite').classList.remove('open');
    voiceAudio.srcObject = null;
    syncVoiceBanner(null);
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
      $('drop-status').textContent = '对方已连入，正在加密投送…';
      if (text && text.trim()) {
        await host.sendText(peerId, text.trim(), { dropCode }).catch(() => {});
      }
      if (list.length) {
        await host.sendFiles(peerId, list, { dropCode }).catch(() => {});
      } else if (burnAfterRead) {
        host._dropMeta.burned = true;
        host._dropMeta.downloads++;
        $('drop-status').textContent = '已取件并销毁 🔥';
        setTimeout(() => { host.disconnect(); if (dropHost === host) dropHost = null; }, 500);
      }
    });
    host.on('tx-complete', (tx) => {
      if (tx.direction === 'out' && tx.verified) {
        host._dropMeta.downloads++;
        if (burnAfterRead) {
          host._dropMeta.burned = true;
          $('drop-status').textContent = '校验完成，取件码已阅后即焚 🔥';
          setTimeout(() => { host.disconnect(); if (dropHost === host) dropHost = null; }, 400);
        } else {
          $('drop-status').textContent = `已完成 ${host._dropMeta.downloads} 次取件`;
        }
      }
    });
    await host.connect();
    $('drop-code-show').textContent = `${dropCode.slice(0, 3)} ${dropCode.slice(3)}`;
    const link = `${location.origin}${location.pathname}#d=${dropCode}`;
    try { $('drop-qr').innerHTML = KwikrQR.toSvg(link, { margin: 2 }); } catch (_) { $('drop-qr').textContent = link; }
    $('drop-result').style.display = 'flex';
    $('drop-status').textContent = '等待对方扫码或输入取件码…';
    return dropCode;
  }

  $('btn-drop-create').onclick = () => {
    const files = $('drop-file-input').files;
    const text = $('drop-text-input').value;
    if ((!files || !files.length) && !text.trim()) {
      toast('请选择文件或输入要分享的文本');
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
    if (clean.length < 6) { toast('请输入有效取件码'); return null; }
    if (dropPullClient) { dropPullClient.disconnect(); dropPullClient = null; }
    $('drop-pull-status').textContent = `正在提取 #${clean}…`;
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
        $('drop-pull-status').textContent = '未找到在线取件通道（可能已销毁或过期）';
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
        $('drop-pull-status').textContent = `已提取文本：${m.text.slice(0, 40)}`;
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
          $('drop-pull-status').textContent = `已提取并校验：${tx.name}`;
          toast(`取件成功：${tx.name}`);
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

  /* ---------------- 6. Virtual Shared Folder (LAN Drive) ---------------- */
  let activeDrivePeerId = null;
  let activeDriveDir = '';
  let lastDriveEntries = [];

  async function pickLocalFolderToShare() {
    if (typeof window.showDirectoryPicker === 'function') {
      try {
        const dirHandle = await window.showDirectoryPicker();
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
        client.setSharedDrive(dirHandle.name, entries, fileMap);
        return;
      } catch (err) {
        if (err && err.name === 'AbortError') return;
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
    client.setSharedDrive(rootName, entries, fileMap);
  };

  client.on('local-drive-change', (info) => {
    if (info) {
      $('drive-local-status').textContent = `正在共享「${info.rootName}」· 共 ${info.fileCount} 个文件（E2EE 按需读取）`;
      $('btn-drive-unshare').style.display = 'inline-flex';
    } else {
      $('drive-local-status').textContent = '未共享本机目录 · 选择文件夹后，同空间设备可加密浏览目录树与按需下载';
      $('btn-drive-unshare').style.display = 'none';
    }
  });
  client.on('drive-peers', () => { renderPeers(); renderDrivePeers(); });

  function renderDrivePeers() {
    const wrap = $('drive-peer-list');
    const drives = client.getSharedDrives();
    if (!drives.length) {
      wrap.innerHTML = '<span style="font-size:12px;color:var(--muted);">暂无其他设备共享文件夹</span>';
      return;
    }
    wrap.innerHTML = '';
    for (const d of drives) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `btn ${activeDrivePeerId === d.peerId ? 'primary' : ''}`;
      b.style.height = '32px'; b.style.fontSize = '12px';
      b.textContent = `📁 ${d.peerName} · ${d.rootName} (${d.fileCount})`;
      b.onclick = () => openPeerDrive(d.peerId);
      wrap.appendChild(b);
    }
  }

  async function openPeerDrive(peerId, dirPath = '') {
    switchTab('drive');
    activeDrivePeerId = peerId;
    activeDriveDir = dirPath;
    renderDrivePeers();
    $('drive-browser').style.display = 'flex';
    $('drive-files').innerHTML = '<span style="font-size:12px;color:var(--muted);">正在加密读取目录…</span>';
    try {
      const res = await client.listRemoteDrive(peerId, dirPath);
      lastDriveEntries = res.entries || [];
      renderDriveBreadcrumb(res.rootName || 'Shared', dirPath);
      renderDriveEntries();
    } catch (err) {
      $('drive-files').innerHTML = `<span style="font-size:12px;color:var(--danger);">${err?.message || err}</span>`;
    }
  }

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
      wrap.innerHTML = '<span style="font-size:12px;color:var(--muted);">此目录为空</span>';
      return;
    }
    wrap.innerHTML = '';
    for (const e of items) {
      const row = document.createElement('div');
      row.className = 'file-row';
      row.innerHTML = `<div class="file-row-main"><span>${e.isDir ? '📁' : '📄'}</span><span class="file-row-name"></span><span class="file-row-meta">${e.isDir ? '目录' : fmtBytes(e.size)}</span></div><div class="file-row-acts"></div>`;
      row.querySelector('.file-row-name').textContent = e.name;
      const acts = row.querySelector('.file-row-acts');
      if (e.isDir) {
        row.querySelector('.file-row-main').onclick = () => openPeerDrive(activeDrivePeerId, e.path);
      } else {
        const pv = document.createElement('button'); pv.className = 'btn'; pv.textContent = '预览';
        pv.onclick = () => client.fetchRemoteDriveFile(activeDrivePeerId, e.path, { preview: true });
        const dl = document.createElement('button'); dl.className = 'btn primary'; dl.textContent = '下载';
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
    dl.className = 'btn primary'; dl.href = blobUrl; dl.download = name; dl.textContent = '下载原文件';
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
    if (!p.url) { toast('请填写服务地址'); return; }
    cloudProfiles.push(p);
    KwikrCloud.saveProfiles(cloudProfiles);
    $('modal-cloud').classList.remove('open');
    renderCloudProfiles();
    openCloudProfile(p, '');
  };

  function renderCloudProfiles() {
    const bar = $('cloud-profiles-bar');
    if (!cloudProfiles.length) {
      bar.innerHTML = '<span style="font-size:12px;color:var(--muted);">尚未挂载云盘 · 支持群晖/威联通/Alist WebDAV 与 R2/MinIO/S3 兼容存储</span>';
      return;
    }
    bar.innerHTML = '';
    for (const p of cloudProfiles) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `btn ${activeCloud && activeCloud.id === p.id ? 'primary' : ''}`;
      b.style.height = '30px'; b.style.fontSize = '12px';
      b.textContent = `${p.type === 's3' ? '🪣' : '☁️'} ${p.name}`;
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
    $('cloud-files').innerHTML = '<span style="font-size:12px;color:var(--muted);">加载中…</span>';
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
      wrap.innerHTML = '<span style="font-size:12px;color:var(--muted);">空目录</span>';
      return;
    }
    wrap.innerHTML = '';
    for (const e of entries) {
      const row = document.createElement('div');
      row.className = 'file-row';
      row.innerHTML = `<div class="file-row-main"><span>${e.isDir ? '📁' : '📄'}</span><span class="file-row-name"></span><span class="file-row-meta">${e.isDir ? '目录' : fmtBytes(e.size)}</span></div><div class="file-row-acts"></div>`;
      row.querySelector('.file-row-name').textContent = e.name;
      const acts = row.querySelector('.file-row-acts');
      if (e.isDir) {
        row.querySelector('.file-row-main').onclick = () => openCloudProfile(activeCloud, e.path);
      } else {
        const dl = document.createElement('button'); dl.className = 'btn'; dl.textContent = '下载';
        dl.onclick = async () => {
          try {
            const blob = await KwikrCloud.get(activeCloud, e.path);
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a'); a.href = url; a.download = e.name; a.click();
            setTimeout(() => URL.revokeObjectURL(url), 5000);
          } catch (err) { toast(err.message); }
        };
        const snd = document.createElement('button'); snd.className = 'btn primary'; snd.textContent = '发给设备';
        snd.onclick = async () => {
          const peers = client.getPeers();
          if (!peers.length) { toast('当前没有在线 Kwikr 设备'); return; }
          try {
            const blob = await KwikrCloud.get(activeCloud, e.path);
            await client.sendFiles(peers[0].id, [new File([blob], e.name, { type: blob.type || 'application/octet-stream' })]);
            toast(`已转发 ${e.name} 给 ${peers[0].name}`);
            switchTab('transfer');
          } catch (err) { toast(err.message); }
        };
        const del = document.createElement('button'); del.className = 'btn danger'; del.textContent = '删';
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
    const name = prompt('新建文件夹名称：');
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
    term.writeln('\x1b[38;5;39mKwikr WebSSH v2.0\x1b[0m — ECDH P-256 + AES-256-GCM (client-side E2EE)');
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
      $('ssh-pass').placeholder = sshAuthMode === 'publickey' ? '可选回退密码' : 'SSH 密码';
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
    if (!host) { toast('请先输入主机地址'); return; }
    const entry = {
      host,
      port: Number($('ssh-port').value || 22),
      user: $('ssh-user').value.trim() || 'root',
      privateKey: sshAuthMode === 'publickey' ? $('ssh-privkey').value : ''
    };
    sshBookmarks.push(entry);
    try { localStorage.setItem('kwikr_ssh_hosts', JSON.stringify(sshBookmarks.map((x) => ({ host: x.host, port: x.port, user: x.user })))); } catch (_) {}
    if (KwikrVault.isUnlocked()) {
      const d = KwikrVault.getData() || { sshHosts: [], cloudProfiles: [], lanServices: [] };
      d.sshHosts = sshBookmarks;
      await KwikrVault.save('', d).catch(() => {});
    }
    renderSshBookmarks();
    toast('已保存 SSH 主机书签');
  };

  function startTermBroadcast(allowInput = true) {
    termBcActive = true;
    termBcAllowInput = !!allowInput;
    termBcSession = Math.random().toString(36).slice(2, 10);
    $('btn-ssh-bc').textContent = '停止广播';
    $('btn-ssh-bc').classList.add('danger');
    client.sendTermBroadcast({ op: 'start', sessionId: termBcSession, label: $('ssh-host').value.trim() || 'SSH', allowInput: termBcAllowInput });
    toast('已开启 SSH 终端加密广播');
  }
  function stopTermBroadcast() {
    if (!termBcActive) return;
    termBcActive = false;
    $('btn-ssh-bc').textContent = '广播终端';
    $('btn-ssh-bc').classList.remove('danger');
    client.sendTermBroadcast({ op: 'stop', sessionId: termBcSession });
  }
  $('btn-ssh-bc').onclick = () => (termBcActive ? stopTermBroadcast() : startTermBroadcast(true));

  client.on('term-bc', ({ peerId, peerName, msg }) => {
    if (!msg) return;
    if (msg.op === 'start') {
      watchPeerId = peerId; watchSessionId = msg.sessionId;
      $('tw-title').textContent = `${peerName} · 终端广播 (${msg.label || 'SSH'})`;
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
      toast('终端广播已结束');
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
          $('ssh-status').textContent = s.msg || s.status;
          const live = s.status === 'connected';
          $('btn-ssh-connect').style.display = live ? 'none' : 'inline-flex';
          $('btn-ssh-disconnect').style.display = live ? 'inline-flex' : 'none';
        }
      });
    }
    sftpRef = null;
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
    if (!host && !wsUrl) { toast('请输入主机或网关地址'); return; }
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
    if (!sshClient) { toast('请先连接 SSH'); return; }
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
      row.innerHTML = `<div class="file-row-main"><span>${e.isDir ? '📁' : '📄'}</span><span class="file-row-name"></span><span class="file-row-meta">${e.isDir ? '目录' : fmtBytes(e.size)}</span></div><div class="file-row-acts"></div>`;
      row.querySelector('.file-row-name').textContent = e.name;
      const acts = row.querySelector('.file-row-acts');
      if (e.isDir) {
        row.querySelector('.file-row-main').onclick = () => openSftpDir(e.path);
      } else {
        const dl = document.createElement('button'); dl.className = 'btn primary'; dl.textContent = '下载';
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
    const n = prompt('新建远程目录名：');
    if (n && n.trim()) {
      await sftpRef.mkdir(`${sftpCurDir.replace(/\/+$/, '')}/${n.trim()}`);
      openSftpDir(sftpCurDir);
    }
  };

  /* ---------------- 9. VNC Remote Desktop ---------------- */
  const vncClient = new KwikrVnc.KwikrVncClient($('vnc-canvas'), {
    onState: (s) => {
      $('vnc-status').textContent = s.status === 'connected'
        ? `${s.name || 'VNC'} · ${s.width}×${s.height} · ${s.frameCount} frames`
        : (s.msg || s.status);
      const live = s.status === 'connected';
      $('btn-vnc-connect').style.display = live ? 'none' : 'inline-flex';
      $('btn-vnc-disconnect').style.display = live ? 'inline-flex' : 'none';
    },
    onClipboard: (txt) => { toast('收到远程 VNC 剪贴板'); try { navigator.clipboard.writeText(txt); } catch (_) {} }
  });
  $('btn-vnc-connect').onclick = () => {
    const host = $('vnc-host').value.trim();
    const wsUrl = $('vnc-ws').value.trim();
    if (!host && !wsUrl) { toast('请输入 VNC 主机或 WebSocket 地址'); return; }
    vncClient.connect({ host, port: Number($('vnc-port').value || 5900), password: $('vnc-pass').value, wsUrl });
  };
  $('btn-vnc-disconnect').onclick = () => {
    vncClient.disconnect();
    $('btn-vnc-connect').style.display = 'inline-flex';
    $('btn-vnc-disconnect').style.display = 'none';
  };
  $('btn-vnc-cad').onclick = () => vncClient.sendCtrlAltDel();
  $('btn-vnc-clip').onclick = async () => {
    const txt = prompt('发送文本到远程 VNC 剪贴板：');
    if (txt !== null) vncClient.sendCutText(txt);
  };
  $('btn-vnc-scale').onclick = () => {
    const st = $('vnc-stage');
    const actual = st.classList.toggle('actual');
    $('btn-vnc-scale').textContent = actual ? '适应窗口' : '1:1 比例';
  };
  $('btn-vnc-fs').onclick = () => {
    const st = $('vnc-stage');
    if (!document.fullscreenElement && st.requestFullscreen) st.requestFullscreen().catch(() => {});
    else if (document.fullscreenElement && document.exitFullscreen) document.exitFullscreen().catch(() => {});
  };

  /* ---------------- 10. E2EE Collaborative Whiteboard ---------------- */
  const wb = new KwikrWhiteboard($('wb-canvas'), {
    onEmit: (evt) => client.sendWhiteboardEvent(evt),
    onCount: (n) => { $('wb-count').textContent = `${n} strokes · E2EE`; }
  });
  client.on('wb-event', ({ evt }) => wb.applyRemoteEvent(evt));
  document.querySelectorAll('#wb-tool-seg button').forEach((b) => {
    b.onclick = () => {
      wb.setTool(b.dataset.wbTool);
      document.querySelectorAll('#wb-tool-seg button').forEach((x) => x.classList.toggle('active', x === b));
    };
  });
  document.querySelectorAll('#wb-colors .wb-swatch').forEach((b) => {
    b.onclick = () => {
      wb.setColor(b.dataset.color);
      document.querySelectorAll('#wb-colors .wb-swatch').forEach((x) => x.classList.toggle('active', x === b));
    };
  });
  $('wb-width').onchange = (e) => wb.setWidth(Number(e.target.value));
  $('wb-paper').onchange = (e) => {
    wb.setPaper(e.target.value);
    client.sendWhiteboardEvent({ op: 'paper', paper: e.target.value });
  };
  $('btn-wb-undo').onclick = () => wb.undo();
  $('btn-wb-clear').onclick = () => wb.clear();
  $('btn-wb-png').onclick = () => {
    const a = document.createElement('a'); a.href = wb.exportPng(); a.download = 'kwikr-board.png'; a.click();
  };
  $('btn-wb-svg').onclick = () => {
    const blob = new Blob([wb.exportSvg()], { type: 'image/svg+xml' });
    const u = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = u; a.download = 'kwikr-board.svg'; a.click();
    setTimeout(() => URL.revokeObjectURL(u), 3000);
  };

  /* ---------------- 11. Cross-Device Handoff ---------------- */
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
  $('btn-open-handoff').onclick = () => $('modal-handoff').classList.add('open');
  $('btn-ho-send').onclick = async () => {
    const raw = $('ho-url').value.trim();
    if (!raw) { toast('请填写链接'); return; }
    const url = normalizeHandoffUrl(raw, $('ho-ts').value, $('ho-page').value);
    const title = $('ho-title').value.trim() || raw;
    await client.sendHandoff({ kind: 'url', title, url, tsStr: $('ho-ts').value.trim(), page: $('ho-page').value.trim() });
    $('modal-handoff').classList.remove('open');
    toast('已发送跨设备接力');
  };
  $('handoff-dismiss').onclick = () => $('handoff-banner').classList.remove('active');
  client.on('handoff-recv', ({ peerName, item }) => {
    if (!item || !item.url) return;
    $('handoff-title').textContent = `${peerName}: ${item.title || '接力链接'}`;
    $('handoff-detail').textContent = item.url;
    $('handoff-open').href = item.url;
    $('handoff-banner').classList.add('active');
    toast(`收到来自 ${peerName} 的接力链接`);
  });

  /* ---------------- 12. E2EE Markdown + LaTeX Notes ---------------- */
  let noteRev = 0;
  let noteTimer = 0;
  function renderNotePreview() {
    $('note-preview').innerHTML = KwikrNotes.renderMarkdownMath($('note-editor').value);
  }
  renderNotePreview();
  const scheduleNoteSync = () => {
    renderNotePreview();
    clearTimeout(noteTimer);
    noteTimer = setTimeout(() => {
      noteRev++;
      client.sendNoteSync({ rev: noteRev, title: $('note-title').value, content: $('note-editor').value });
      $('note-sync-status').textContent = `已同步 rev.${noteRev}`;
    }, 280);
  };
  $('note-editor').addEventListener('input', scheduleNoteSync);
  $('note-title').addEventListener('input', scheduleNoteSync);
  client.on('note-sync', ({ peerName, note }) => {
    if (!note) return;
    noteRev = Math.max(noteRev, Number(note.rev || 0));
    $('note-title').value = note.title || '未命名演算笔记';
    $('note-editor').value = note.content || '';
    renderNotePreview();
    $('note-sync-status').textContent = `来自 ${peerName} · rev.${noteRev}`;
  });
  $('btn-note-md').onclick = () => {
    const b = new Blob([$('note-editor').value], { type: 'text/markdown;charset=utf-8' });
    const u = URL.createObjectURL(b);
    const a = document.createElement('a'); a.href = u; a.download = `${$('note-title').value.trim() || 'note'}.md`; a.click();
    setTimeout(() => URL.revokeObjectURL(u), 3000);
  };
  $('btn-note-html').onclick = () => {
    const html = KwikrNotes.exportStandaloneHtml($('note-title').value.trim() || 'Note', $('note-editor').value);
    const b = new Blob([html], { type: 'text/html;charset=utf-8' });
    const u = URL.createObjectURL(b);
    const a = document.createElement('a'); a.href = u; a.download = `${$('note-title').value.trim() || 'note'}.html`; a.click();
    setTimeout(() => URL.revokeObjectURL(u), 3000);
  };

  /* ---------------- 13. Tools: Privacy Media/PDF, LAN Probe & Vault ---------------- */
  $('btn-img-scrub').onclick = () => $('tool-img-input').click();
  $('tool-img-input').onchange = async (e) => {
    const f = e.target.files?.[0]; e.target.value = '';
    if (!f) return;
    try {
      const r = await KwikrTools.processImage(f, {
        format: $('img-fmt').value,
        quality: Number($('img-qual').value || 0.82),
        maxWidth: Number($('img-maxw').value || 0)
      });
      const ext = r.format.split('/')[1] || 'webp';
      const outName = f.name.replace(/\.[^.]+$/, '') + `-clean.${ext}`;
      const url = URL.createObjectURL(r.blob);
      const box = $('tool-result');
      box.innerHTML = `<div>✓ 已完成本地转换：${fmtBytes(r.origSize)} → <strong>${fmtBytes(r.newSize)}</strong> (${r.width}×${r.height}) · EXIF: ${r.hadExif ? '已检测到 → 已彻底抹除' : '无'} </div>`;
      const a = document.createElement('a'); a.className = 'btn primary'; a.style.cssText = 'height:28px;font-size:11.5px;margin-top:6px;'; a.href = url; a.download = outName; a.textContent = '保存文件';
      box.appendChild(a);
    } catch (err) { toast(err.message); }
  };
  $('btn-imgs-pdf').onclick = () => $('tool-pdf-imgs-input').click();
  $('tool-pdf-imgs-input').onchange = async (e) => {
    const files = Array.from(e.target.files || []); e.target.value = '';
    if (!files.length) return;
    try {
      const pdf = await KwikrTools.imagesToPdf(files);
      const url = URL.createObjectURL(pdf);
      const box = $('tool-result');
      box.innerHTML = `<div>✓ 已合并 ${files.length} 张图片为 PDF (${fmtBytes(pdf.size)})</div>`;
      const a = document.createElement('a'); a.className = 'btn primary'; a.style.cssText = 'height:28px;font-size:11.5px;margin-top:6px;'; a.href = url; a.download = 'kwikr-merged.pdf'; a.textContent = '下载 PDF';
      box.appendChild(a);
    } catch (err) { toast(err.message); }
  };
  $('btn-pdf-split').onclick = () => $('tool-pdf-split-input').click();
  $('tool-pdf-split-input').onchange = async (e) => {
    const f = e.target.files?.[0]; e.target.value = '';
    if (!f) return;
    try {
      const u8 = new Uint8Array(await f.arrayBuffer());
      const info = KwikrTools.inspectPdf(u8);
      const pages = KwikrTools.parsePageRange($('pdf-range').value, info.pageCount);
      if (!pages.length) { toast(`页码无效（共 ${info.pageCount} 页）`); return; }
      const out = KwikrTools.splitPdfPages(u8, pages);
      const url = URL.createObjectURL(out);
      const box = $('tool-result');
      box.innerHTML = `<div>✓ 已提取第 ${pages.join(',')} 页 / 共 ${info.pageCount} 页 (${fmtBytes(out.size)})</div>`;
      const a = document.createElement('a'); a.className = 'btn primary'; a.style.cssText = 'height:28px;font-size:11.5px;margin-top:6px;'; a.href = url; a.download = `split-${f.name}`; a.textContent = '下载拆分 PDF';
      box.appendChild(a);
    } catch (err) { toast(err.message); }
  };

  /* LAN Service Dashboard & TCP Probe */
  let lanServices = KwikrLan.loadServices();
  function renderLanServices(resultsMap = {}) {
    const grid = $('lan-grid');
    if (!grid) return;
    grid.innerHTML = '';
    for (const s of lanServices) {
      const res = resultsMap[s.id];
      const badge = !res ? '<span class="tag">待探测</span>'
        : res.ok ? `<span class="tag p2p">在线 ${res.rttMs}ms</span>`
        : res.edgeBlocked ? '<span class="tag probing">需本地网关</span>'
        : '<span class="tag">离线</span>';
      const card = document.createElement('div');
      card.className = 'lan-card';
      card.innerHTML = `<div class="row-wrap" style="justify-content:space-between;"><strong style="font-size:13px;">${s.name}</strong>${badge}</div><div style="font-family:var(--mono);font-size:11.5px;color:var(--muted);">${s.host}:${s.port}</div><div class="row-wrap" data-slot="acts"></div>`;
      const acts = card.querySelector('[data-slot="acts"]');
      const pb = document.createElement('button'); pb.className = 'btn'; pb.style.cssText = 'height:26px;font-size:11px;padding:0 8px;'; pb.textContent = '探测';
      pb.onclick = async () => { const r = await KwikrLan.probeService(s.host, s.port); resultsMap[s.id] = r; renderLanServices(resultsMap); };
      acts.appendChild(pb);
      if (s.kind === 'ssh' || s.port === 22) {
        const go = document.createElement('button'); go.className = 'btn primary'; go.style.cssText = 'height:26px;font-size:11px;padding:0 8px;'; go.textContent = '连 SSH';
        go.onclick = () => { $('ssh-host').value = s.host; $('ssh-port').value = s.port; switchTab('ssh'); };
        acts.appendChild(go);
      } else {
        const go = document.createElement('a'); go.className = 'btn'; go.style.cssText = 'height:26px;font-size:11px;padding:0 8px;'; go.href = `http://${s.host}:${s.port}`; go.target = '_blank'; go.rel = 'noopener noreferrer'; go.textContent = '打开';
        acts.appendChild(go);
      }
      grid.appendChild(card);
    }
  }
  $('btn-lan-add').onclick = () => {
    const name = prompt('服务名称（如 NAS / Jupyter）：');
    if (!name) return;
    const host = prompt('主机 IP 或域名：', '192.168.1.1');
    if (!host) return;
    const port = Number(prompt('端口：', '80') || '80');
    lanServices.push({ id: Math.random().toString(36).slice(2, 8), name, host, port, kind: port === 22 ? 'ssh' : 'http' });
    KwikrLan.saveServices(lanServices);
    renderLanServices();
  };
  $('btn-lan-probe-all').onclick = async () => {
    const map = {};
    await Promise.all(lanServices.map(async (s) => { map[s.id] = await KwikrLan.probeService(s.host, s.port); }));
    renderLanServices(map);
  };

  /* Encrypted Vault */
  function syncVaultTag() {
    const el = $('vault-state-tag');
    if (!el) return;
    if (KwikrVault.isUnlocked()) { el.className = 'tag p2p'; el.textContent = '已解锁'; }
    else if (KwikrVault.hasVault()) { el.className = 'tag probing'; el.textContent = '已锁定'; }
    else { el.className = 'tag'; el.textContent = '未初始化'; }
  }
  $('btn-vault-unlock').onclick = async () => {
    const pw = $('vault-pass').value;
    if (!pw) { toast('请输入主口令'); return; }
    try {
      const data = await KwikrVault.unlock(pw);
      if (Array.isArray(data.sshHosts) && data.sshHosts.length) { sshBookmarks = data.sshHosts; renderSshBookmarks(); }
      syncVaultTag();
      toast('加密密钥库已解锁');
    } catch (_) { toast('口令错误或密钥库损坏'); }
  };
  $('btn-vault-lock').onclick = () => { KwikrVault.lock(); $('vault-pass').value = ''; syncVaultTag(); toast('已锁定'); };
  $('btn-vault-export').onclick = () => {
    const txt = KwikrVault.exportEncryptedJson();
    if (!txt) { toast('请先初始化并解锁密钥库'); return; }
    const b = new Blob([txt], { type: 'application/json' });
    const u = URL.createObjectURL(b);
    const a = document.createElement('a'); a.href = u; a.download = 'kwikr-vault.enc.json'; a.click();
    setTimeout(() => URL.revokeObjectURL(u), 3000);
  };
  $('btn-vault-import').onclick = () => $('vault-file-input').click();
  $('vault-file-input').onchange = async (e) => {
    const f = e.target.files?.[0]; e.target.value = '';
    if (!f) return;
    const pw = $('vault-pass').value || prompt('输入该加密备份的主口令：');
    if (!pw) return;
    try {
      await KwikrVault.importEncryptedJson(await f.text(), pw);
      syncVaultTag();
      toast('已导入并解密密钥库');
    } catch (_) { toast('解密失败：口令错误或文件无效'); }
  };

  /* ---------------- 14. Public Hooks & Extended kwikrDebug ---------------- */
  window.kwikrWorkspace = { switchTab, openPeerDrive, openCloudProfile, openSftpDir, connectSsh, vncClient, wb, startTermBroadcast, stopTermBroadcast };
  if (window.kwikrDebug) {
    Object.assign(window.kwikrDebug, {
      switchTab,
      openPeerDrive,
      createDrop,
      pullDrop,
      getDropMeta: () => (dropHost ? dropHost._dropMeta : null),
      wb,
      vncClient,
      connectSsh,
      openSftpDir,
      startTermBroadcast,
      stopTermBroadcast,
      vault: KwikrVault,
      tools: KwikrTools,
      notes: KwikrNotes,
      lan: KwikrLan,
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
})();
