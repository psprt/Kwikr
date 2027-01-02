const CACHE = 'kwikr-shell-v54';
const SHELL = [
  './',
  './index.html',
  './board.html',
  './vendor/xterm.css',
  './vendor/xterm.js',
  './vendor/addon-fit.js',
  './jsqr.min.js',
  './kwikr-qr.js',
  './kwikr-zip.js',
  './kwikr-protocol.js',
  './kwikr-av.js',
  './kwikr-cloud.js',
  './kwikr-ssh.js',
  './kwikr-vnc.js',
  './kwikr-workspace.js',
  './kwikr-board.js',
  './kwikr-companion.py',
  './manifest.webmanifest',
  './icon.svg',
  './favicon-32.png',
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
  if (
    e.request.mode === 'navigate' ||
    u.pathname === '/' ||
    u.pathname.endsWith('/index.html') ||
    u.pathname.endsWith('/board.html') ||
    u.pathname.endsWith('.js')
  ) {
    e.respondWith(
      caches.open(CACHE).then((cache) =>
        fetch(e.request).then((res) => {
          if (res && res.ok) cache.put(e.request, res.clone()).catch(() => {});
          return res;
        }).catch(() => cache.match(e.request).then((c) => c || cache.match('./index.html') || cache.match('./')))
      )
    );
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
