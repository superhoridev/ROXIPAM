/*
 * The ROXIPAM service worker, served at /sw.js by App\Support\Pwa::serviceWorker(), which fills in
 * CACHE (a stamp of this file, the shell files' versions, the offline page and the host's branding)
 * and SHELL (the offline page and the static shell files, all public and the same for every user).
 *
 * What it does, and why:
 * - /api/*, the console relay, other origins and anything but GET are never touched: they go to the
 *   network as if there were no worker, and nothing they answer is stored.
 * - Page loads go to the network. Pages are signed-in and tenant-specific, so they are never stored;
 *   only when the network fails does the worker answer, with the offline page.
 * - /assets/ files with a ?v= version are answered from the cache, then refreshed in the
 *   background. A new version is a new URL, so a stale copy is never served for a newer page.
 * - A new worker takes over at once and deletes every older cache: pages always come from the
 *   network and name their own asset versions, so nothing is left running on an old bundle.
 * - A logout message deletes every cache, then stores only SHELL again (fetched without cookies).
 * - A background refresh never recreates a cache that a newer worker or a logout has deleted.
 * Cache Storage belongs to one origin, so one host's copies are never seen on another host.
 */
const CACHE = '__CACHE__';
const SHELL = '__SHELL__';
const OFFLINE = '/offline';

const fill = (cache) => cache.addAll(SHELL.map((url) => new Request(url, { cache: 'reload', credentials: 'omit' })));

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then(fill).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  const data = event.data || {};
  if (data.type !== 'logout') return;
  const reply = event.ports && event.ports[0];
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.map((key) => caches.delete(key))))
      .then(() => caches.open(CACHE).then(fill).catch(() => {}))
      .then(() => { if (reply) reply.postMessage({ cleared: true }); })
  );
});

const storable = (response) => response && response.ok && response.type === 'basic'
  && !/no-store|private/i.test(response.headers.get('Cache-Control') || '');

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/console-relay')) return;

  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request).catch(() => caches.match(OFFLINE, { cacheName: CACHE })
        .then((page) => page || new Response('You are offline.', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } })))
    );
    return;
  }

  if (url.pathname.startsWith('/assets/') && url.searchParams.has('v')) {
    event.respondWith(caches.match(request, { cacheName: CACHE }).then((hit) => {
      const refresh = fetch(request).then((response) => {
        if (!storable(response)) return response;
        const copy = response.clone();
        return caches.has(CACHE)
          .then((live) => live && caches.open(CACHE).then((cache) => cache.put(request, copy)))
          .then(() => response, () => response);
      });
      if (hit) {
        event.waitUntil(refresh.catch(() => {}));
        return hit;
      }
      return refresh;
    }));
  }
});
