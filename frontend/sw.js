// Offline-first PWA service worker. Never caches API calls (auth, analysis, report, account).
// Network-first for shell assets with cache fallback, plus offline navigation fallback to index.html.
const CACHE = 'ss-v7';
const SHELL = [
  './',
  'index.html',
  'login.html',
  'style.css',
  'db.js',
  'i18n.js',
  'analyzers.js',
  'apex.js',
  'app.js',
  'login.js',
  'manifest.webmanifest',
  'privacy.html',
  'data/scams.json',
  'data/faq.json',
  'data/quiz.json',
  'data/respond.json',
  'data/rules.json',
  'data/signals.json',
  'data/translations.json',
  'data/content_i18n.json',
  'vendor/jsQR.min.js',
  'vendor/tesseract/tesseract.min.js',
  'vendor/tesseract/worker.min.js',
  'vendor/tesseract/tesseract-core.wasm.js',
  'vendor/tesseract/tesseract-core.wasm',
  'vendor/tessdata/eng.traineddata.gz',
  'icons/icon-192.png',
];

self.addEventListener('install', e => {
  e.waitUntil(
    caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys()
      .then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  if (u.pathname === '/health' || u.pathname.startsWith('/auth/') || u.pathname.startsWith('/config/')) return;

  const save = r => {
    if (r.ok) {
      const cp = r.clone();
      caches.open(CACHE).then(c => c.put(e.request, cp));
    }
    return r;
  };

  e.respondWith(
    fetch(e.request)
      .then(save)
      .catch(() => caches.match(e.request).then(m => m || (e.request.mode === 'navigate' ? caches.match('index.html') : undefined)))
  );
});
