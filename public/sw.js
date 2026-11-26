const CACHE = 'dokke-v10-2-0';
const ASSETS = ['/', '/index.html', '/manifest.json', '/icon-192.png', '/icon-512.png'];
self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET') return;
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/pay/') || url.pathname.startsWith('/uploads/')) return;
  if (url.search.indexOf('result=') > -1 || url.search.indexOf('Authority') > -1 || url.search.indexOf('Status') > -1) return;
  const isAsset = ASSETS.indexOf(url.pathname) > -1 || url.pathname === '/';
  if (!isAsset) return;
  e.respondWith(
    caches.match(e.request).then(function(hit) {
      return hit || fetch(e.request).then(function(res) {
        const copy = res.clone();
        caches.open(CACHE).then(function(c) { c.put(e.request, copy); }).catch(function(){});
        return res;
      }).catch(function() { return caches.match('/index.html'); });
    })
  );
});
