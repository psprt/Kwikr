const CACHE = 'kwikr-shell-v5';
const SHELL = [
  './',
  './index.html',
  './vendor/xterm.css',
  './vendor/xterm.js',
  './vendor/addon-fit.js',
  './jsqr.min.js',
  './kwikr-qr.js',
  './kwikr-zip.js',
  './kwikr-protocol.js',
  './kwikr-cloud.js',
  './kwikr-ssh.js',
  './kwikr-vnc.js',
  './kwikr-whiteboard.js',
  './kwikr-vault.js',
  './kwikr-tools.js',
  './kwikr-notes.js',
  './kwikr-lan.js',
  './kwikr-workspace.js',
  './manifest.webmanifest',
  './icon.svg',
  './icon-192.png'
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL).catch(() => {})).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((ks) => Promise.all(ks.filter((k) => k.startsWith('kwikr-') && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET') return;
  const u = new URL(e.request.url);
  if (
    u.origin !== location.origin ||
    u.pathname.startsWith('/ws') ||
    u.pathname.startsWith('/tcp') ||
    u.pathname.startsWith('/api/')
  ) {
    return;
  }
  e.respondWith(
    caches.open(CACHE).then((cache) =>
      cache.match(e.request).then((cached) => {
        const net = fetch(e.request).then((res) => {
          if (res && res.ok) cache.put(e.request, res.clone()).catch(() => {});
          return res;
        }).catch(() => cached);
        return cached || net;
      })
    )
  );
});
