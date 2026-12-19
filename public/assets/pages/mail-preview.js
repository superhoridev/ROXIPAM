'use strict';
/* Email preview: each frame as tall as its message, and the desktop / phone width switch. */
(function () {
  const frames = () => document.querySelectorAll('.mail-frame');
  const fit = (f) => { try { f.style.height = (f.contentDocument.documentElement.scrollHeight + 4) + 'px'; } catch (e) { f.style.height = '900px'; } };
  frames().forEach(f => {
    f.addEventListener('load', () => fit(f));
    try { if (f.contentDocument && f.contentDocument.readyState === 'complete' && f.contentDocument.URL !== 'about:blank') fit(f); } catch (e) { /* not loaded yet */ }
  });
  document.querySelectorAll('[data-width]').forEach(b => b.addEventListener('click', () => {
    document.querySelectorAll('[data-width]').forEach(x => { x.classList.toggle('is-on', x === b); x.setAttribute('aria-pressed', x === b ? 'true' : 'false'); });
    frames().forEach(f => { f.style.width = b.dataset.width + 'px'; setTimeout(() => fit(f), 50); });
  }));
})();
