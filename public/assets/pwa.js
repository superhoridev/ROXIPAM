/* The installable app, on every page: registers the service worker (/sw.js, whole-site scope),
   clears its caches at logout (window.RoxPwa.clearCaches) and says plainly when the device is
   offline. No install prompt of its own: browsers offer installing, iOS uses Add to Home Screen. */
(function () {
  'use strict';
  var canWork = 'serviceWorker' in navigator && window.isSecureContext;

  if (canWork) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('/sw.js', { scope: '/', updateViaCache: 'none' }).catch(function (err) {
        console.warn('The service worker was not registered:', err && err.message);
      });
    });
  }

  function dropAll() {
    if (!window.caches) return Promise.resolve();
    return caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (key) { return caches.delete(key); }));
    }).catch(function () {});
  }

  /* The worker deletes every cache and stores only the public offline shell again; without a
     worker (or if it does not answer in 3 s) the page deletes them itself. */
  function clearCaches() {
    var worker = canWork && navigator.serviceWorker.controller;
    if (!worker) return dropAll();
    return new Promise(function (resolve) {
      var done = false;
      var channel = new MessageChannel();
      var finish = function () { if (!done) { done = true; resolve(); } };
      channel.port1.onmessage = finish;
      worker.postMessage({ type: 'logout' }, [channel.port2]);
      setTimeout(function () { if (!done) dropAll().then(finish); }, 3000);
    });
  }
  window.RoxPwa = { clearCaches: clearCaches };

  var banner = null;
  function offline() {
    if (banner || !document.body) return;
    banner = document.createElement('div');
    banner.className = 'pwa-offline';
    banner.setAttribute('role', 'status');
    banner.textContent = 'You are offline. Nothing on this page updates until the connection is back.';
    document.body.appendChild(banner);
  }
  function online() {
    if (banner) { banner.remove(); banner = null; }
  }
  window.addEventListener('offline', offline);
  window.addEventListener('online', online);
  if (navigator.onLine === false) {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', offline);
    else offline();
  }
})();
