// The installable app in Chromium, against the app tests/pwa.php started (two tenants on
// alpha.localhost and beta.localhost, both secure contexts): the service worker registers with the
// whole site as its scope and controls the pages; Chromium finds the manifest installable; the
// cache holds only the offline page and versioned /assets/ files, never an /api/ answer or a page;
// versioned assets come from the cache, /api/ never does; offline, a page load shows the host's
// offline page and an open page says it is offline; logout deletes every cache and stores only the
// public shell again; a branding change ships a new worker that takes over and drops the old cache
// without stranding the page; the two hosts never see each other's caches or offline page; safe-area
// insets pad the top bar, content and console page on a phone and change nothing on a desktop; and no
// console errors anywhere. Run by scripts/check-pwa.sh:
//
//   NODE_PATH=scripts/docs/node_modules node tests/pwa-render-check.mjs <render-state.json> [shots-dir]

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const state = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const shots = process.argv[3] || null;
if (shots) mkdirSync(shots, { recursive: true });
const origin = (k) => `http://${state.hosts[k]}:${state.port}`;
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } return cond; };
const step = (s) => console.log(`== ${s}`);
const STUBBED_SRI = /^Failed to find a valid digest in the 'integrity' attribute for resource 'https:\/\/cdnjs\.cloudflare\.com\//;
const shot = async (page, name) => { if (shots) await page.screenshot({ path: `${shots}/${name}.png` }); };

const errors = [];
const watch = (page, label) => {
  page.on('console', (m) => { if (m.type() === 'error' && !page.__quiet && !STUBBED_SRI.test(m.text())) errors.push(`${label}: ${m.text()}`); });
  page.on('pageerror', (e) => errors.push(`${label}: ${e}`));
  return page;
};

const swInfo = (page) => page.evaluate(async () => {
  const reg = await navigator.serviceWorker.ready;
  return { scope: reg.scope, script: reg.active && reg.active.scriptURL };
});
const controlled = (page) => page.waitForFunction(() => !!navigator.serviceWorker.controller, null, { timeout: 10000 }).then(() => true, () => false);
const cacheDump = (page) => page.evaluate(async () => {
  const out = {};
  for (const name of await caches.keys()) {
    const cache = await caches.open(name);
    out[name] = [];
    for (const req of await cache.keys()) {
      const res = await cache.match(req);
      out[name].push({ url: req.url, type: res.headers.get('content-type') || '' });
    }
  }
  return out;
});
const login = async (page, key) => {
  await page.goto(`${origin(key)}/login`);
  await page.fill('#username', state.users[key]);
  await page.fill('#password', state.password);
  await Promise.all([page.waitForURL(`${origin(key)}/`), page.click('#login-form button[type="submit"]')]);
};
const showsOfflinePage = (page) => page.evaluate(() => !!document.body && /You are offline/.test(document.body.textContent) && !document.querySelector('.sidebar')).catch(() => false);
// Going back online, a page showing the offline page reloads itself; wait for that so the next
// navigation is not aborted by it, and check it happened.
const offline = async (context, pages, on) => {
  const waiting = on ? [] : (await Promise.all(pages.map(async (p) => ((await showsOfflinePage(p)) ? p : null)))).filter(Boolean);
  await context.setOffline(on);
  for (const p of waiting) {
    const back = await p.waitForFunction(() => !!document.body && !/You are offline/.test(document.body.textContent), null, { timeout: 15000 }).then(() => true, () => false);
    await p.waitForLoadState('load').catch(() => null);
    ok(back, `back online, the offline page reloads itself (${p.url()})`);
  }
  for (const p of pages) p.__quiet = on;
};

const browser = await chromium.launch({ args: ['--host-resolver-rules=MAP *.localhost 127.0.0.1'] });
try {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  // The pages load fonts and icons from Google Fonts and cdnjs; answer those empty so the check
  // needs no internet and their absence logs nothing (but the integrity mismatch of the empty Font
  // Awesome stylesheet, which is the stub's doing; see STUBBED_SRI).
  await context.route((url) => !url.hostname.endsWith('.localhost'), (route) => route.fulfill({
    status: 200, body: '', contentType: route.request().resourceType() === 'stylesheet' ? 'text/css' : 'text/plain',
  }));

  // ------------------------------------------------------------------------------------------
  step('alpha: the worker registers from the login page');
  const a = watch(await context.newPage(), 'alpha');
  await a.goto(`${origin('alpha')}/login`);
  const info = await swInfo(a);
  ok(info.scope === `${origin('alpha')}/` && info.script === `${origin('alpha')}/sw.js`, `scope is the whole site and the script /sw.js: ${JSON.stringify(info)}`);
  ok(await controlled(a), 'the worker controls the page at once (clients.claim)');
  let dump = await cacheDump(a);
  let names = Object.keys(dump);
  ok(names.length === 1 && /^roxipam-shell-[0-9a-f]{16}$/.test(names[0]), `one versioned cache: ${JSON.stringify(names)}`);
  const alphaCache = names[0];
  const precached = (dump[alphaCache] || []).map((e) => new URL(e.url).pathname).sort();
  ok(JSON.stringify(precached) === JSON.stringify(['/offline', ...state.shell.map((f) => `/assets/${f}`)].sort()), `precached: the offline page and the shell files: ${JSON.stringify(precached)}`);

  const cdp = await context.newCDPSession(a);
  const manifest = await cdp.send('Page.getAppManifest');
  ok(manifest.url === `${origin('alpha')}/manifest.webmanifest` && manifest.errors.length === 0, `Chromium parses the manifest with no errors: ${JSON.stringify(manifest.errors)}`);
  const inst = await cdp.send('Page.getInstallabilityErrors');
  ok(inst.installabilityErrors.length === 0, `Chromium finds the app installable: ${JSON.stringify(inst.installabilityErrors)}`);
  const icons = await a.evaluate(async () => Promise.all(['/pwa/icon-192.png', '/pwa/icon-512.png', '/pwa/maskable-512.png', '/apple-touch-icon.png'].map((src) => new Promise((resolve) => {
    const img = new Image();
    img.onload = () => resolve([src, img.naturalWidth, img.naturalHeight]);
    img.onerror = () => resolve([src, 0, 0]);
    img.src = src;
  }))));
  ok(JSON.stringify(icons.map((i) => i[1])) === JSON.stringify([192, 512, 512, 180]) && icons.every((i) => i[1] === i[2]), `Chromium decodes every icon at its size: ${JSON.stringify(icons)}`);

  // ------------------------------------------------------------------------------------------
  step('alpha: signed in, pages and API calls never enter the cache');
  await login(a, 'alpha');
  for (const path of ['/', '/subnets', '/settings', '/branding', '/help']) {
    await a.goto(`${origin('alpha')}${path}`);
    await a.waitForLoadState('networkidle');
  }
  const api = await a.evaluate(async () => {
    const r = await Promise.all(['/api/auth/me', '/api/dashboard', '/api/branding', '/api/subnets'].map((u) => fetch(u, { headers: { 'X-Requested-With': 'XMLHttpRequest' } }).then((x) => x.status)));
    return r;
  });
  ok(api.every((s) => s === 200), `the API answers while signed in: ${api}`);
  dump = await cacheDump(a);
  const entries = Object.values(dump).flat();
  ok(entries.every((e) => !new URL(e.url).pathname.startsWith('/api/')), `no /api/ answer in any cache (${entries.length} entries)`);
  ok(entries.every((e) => { const u = new URL(e.url); return u.pathname === '/offline' || (u.pathname.startsWith('/assets/') && u.searchParams.has('v')); }),
    `only the offline page and versioned /assets/ files are cached: ${JSON.stringify(entries.map((e) => e.url.replace(origin('alpha'), '')))}`);
  ok(entries.filter((e) => e.type.startsWith('text/html')).every((e) => new URL(e.url).pathname === '/offline'), 'no signed-in page (HTML) is cached');
  ok(entries.some((e) => new URL(e.url).pathname.startsWith('/assets/pages/')), 'page scripts the app loaded are cached on first use (cache-first runtime caching)');
  const appCss = entries.find((e) => new URL(e.url).pathname === '/assets/app.css').url;

  // ------------------------------------------------------------------------------------------
  step('alpha: offline');
  await a.goto(`${origin('alpha')}/`);
  await a.waitForLoadState('networkidle');
  await offline(context, [a], true);
  await a.waitForSelector('.pwa-offline', { timeout: 5000 }).catch(() => null);
  const banner = await a.$eval('.pwa-offline', (e) => e.textContent).catch(() => null);
  ok(banner !== null && /offline/i.test(banner), `an open page says it is offline: ${banner}`);
  await shot(a, 'alpha-offline-banner');
  const offlineFetch = await a.evaluate(async (css) => {
    const asset = await fetch(css).then((r) => r.status, () => 'failed');
    const apiCall = await fetch('/api/auth/me').then((r) => r.status, () => 'failed');
    return { asset, apiCall };
  }, appCss);
  ok(offlineFetch.asset === 200, `a versioned asset comes from the cache offline (${offlineFetch.asset})`);
  ok(offlineFetch.apiCall === 'failed', `an API call fails offline instead of answering from a cache (${offlineFetch.apiCall})`);
  await a.goto(`${origin('alpha')}/subnets`).catch(() => null);
  const offlineText = await a.textContent('body').catch(() => '');
  ok(/You are offline/.test(offlineText) && offlineText.includes(state.names.alpha) && !offlineText.includes(state.names.beta), 'a page load offline shows alpha\'s offline page');
  ok(a.url() === `${origin('alpha')}/subnets`, `at the address that was asked for (${a.url()})`);
  ok(!(await a.$('table, .sidebar')), 'and no data screen');
  await shot(a, 'alpha-offline-page');
  await offline(context, [a], false);
  await a.goto(`${origin('alpha')}/`);
  ok(!(await a.$('.pwa-offline')) && (await a.$('.sidebar')) !== null, 'back online the app loads normally');

  // ------------------------------------------------------------------------------------------
  step('alpha: logout clears the caches');
  await a.evaluate(async () => {
    const name = (await caches.keys())[0];
    await (await caches.open(name)).put('/assets/pwa-check-marker.js?v=1', new Response('x', { headers: { 'Content-Type': 'application/javascript' } }));
    await (await caches.open('pwa-check-stray')).put('/assets/stray.js?v=1', new Response('x'));
  });
  await Promise.all([a.waitForURL(`${origin('alpha')}/login`), a.click('.user-logout[title="Log out"]')]);
  dump = await cacheDump(a);
  names = Object.keys(dump);
  const after = Object.values(dump).flat().map((e) => new URL(e.url).pathname).sort();
  ok(!names.includes('pwa-check-stray'), `every cache was deleted (${JSON.stringify(names)})`);
  ok(JSON.stringify(after) === JSON.stringify(precached), `only the public shell was stored again: ${JSON.stringify(after)}`);
  a.__quiet = true;
  ok((await a.evaluate(() => fetch('/api/auth/me').then((r) => r.status))) === 401, 'and the session is gone');
  a.__quiet = false;

  // ------------------------------------------------------------------------------------------
  step('beta: its own worker, caches and offline page');
  const b = watch(await context.newPage(), 'beta');
  await b.goto(`${origin('beta')}/login`);
  const binfo = await swInfo(b);
  ok(binfo.scope === `${origin('beta')}/`, `beta registers its own worker: ${JSON.stringify(binfo)}`);
  await controlled(b);
  await login(b, 'beta');
  await b.waitForLoadState('networkidle');
  dump = await cacheDump(b);
  const bnames = Object.keys(dump);
  ok(bnames.length === 1 && bnames[0] !== alphaCache, `beta has one cache, not alpha's: ${JSON.stringify(bnames)}`);
  ok(Object.values(dump).flat().every((e) => e.url.startsWith(origin('beta'))), 'every entry beta can see is from beta');
  ok((await a.evaluate(async (n) => caches.has(n), bnames[0])) === false, 'alpha cannot see beta\'s cache');
  await offline(context, [a, b], true);
  await b.goto(`${origin('beta')}/`).catch(() => null);
  const btext = await b.textContent('body').catch(() => '');
  ok(btext.includes(state.names.beta) && !btext.includes(state.names.alpha), 'offline, beta shows beta\'s offline page');
  await a.goto(`${origin('alpha')}/`).catch(() => null);
  const atext = await a.textContent('body').catch(() => '');
  ok(atext.includes(state.names.alpha) && !atext.includes(state.names.beta), 'and alpha still shows alpha\'s');
  await shot(b, 'beta-offline-page');
  await offline(context, [a, b], false);

  // ------------------------------------------------------------------------------------------
  step('beta: an update takes over');
  await b.goto(`${origin('beta')}/`);
  await b.waitForLoadState('networkidle');
  const saved = await b.evaluate(async () => {
    const fd = new FormData();
    fd.append('site_name', 'Beta Grid Renamed');
    return fetch('/api/branding/save', { method: 'POST', headers: { 'X-Requested-With': 'XMLHttpRequest' }, body: fd }).then((r) => r.status);
  });
  ok(saved === 200, `beta's admin renames the site (${saved})`);
  const swap = await b.evaluate(async () => {
    const before = (await caches.keys()).join(',');
    const reg = await navigator.serviceWorker.getRegistration();
    const changed = new Promise((resolve) => navigator.serviceWorker.addEventListener('controllerchange', () => resolve(true), { once: true }));
    await reg.update();
    const took = await Promise.race([changed, new Promise((resolve) => setTimeout(() => resolve(false), 10000))]);
    const active = (await navigator.serviceWorker.getRegistration()).active;
    if (active.state !== 'activated') {
      await new Promise((resolve) => { active.addEventListener('statechange', () => { if (active.state === 'activated') resolve(); }); setTimeout(resolve, 10000); });
    }
    return { before, took, after: (await caches.keys()).join(',') };
  });
  ok(swap.took, 'the new worker takes control of the open page without a reload (skipWaiting)');
  ok(swap.after !== swap.before && !swap.after.includes(swap.before) && swap.after.split(',').length === 1, `once it is activated the old cache is gone: ${swap.before} -> ${swap.after}`);
  await b.reload();
  await b.waitForLoadState('networkidle');
  ok((await b.$('.sidebar')) !== null && (await b.textContent('.bname')).includes('Beta Grid Renamed'), 'after the update the page loads the current app');
  await offline(context, [b], true);
  await b.goto(`${origin('beta')}/subnets`).catch(() => null);
  ok(((await b.textContent('body').catch(() => '')) || '').includes('Beta Grid Renamed'), 'and the new worker\'s offline page has the new name');
  await offline(context, [b], false);

  // ------------------------------------------------------------------------------------------
  step('Safe areas: phone in a standalone window, and the desktop unchanged');
  const measure = (page) => page.evaluate(() => {
    const px = (el, prop) => el ? parseFloat(getComputedStyle(el)[prop]) : null;
    const q = (s) => document.querySelector(s);
    return {
      topbarH: q('.topbar') ? q('.topbar').getBoundingClientRect().height : null,
      topbarPadT: px(q('.topbar'), 'paddingTop'), topbarPadL: px(q('.topbar'), 'paddingLeft'), topbarPadR: px(q('.topbar'), 'paddingRight'),
      contentPadB: px(q('.content'), 'paddingBottom'), contentPadL: px(q('.content'), 'paddingLeft'),
      sidebarTop: q('.sidebar') ? q('.sidebar').getBoundingClientRect().top : null,
      conBarPadT: px(q('.con-bar'), 'paddingTop'), conBarPadL: px(q('.con-bar'), 'paddingLeft'),
      conScreenML: px(q('.con-screen'), 'marginLeft'), conScreenMB: px(q('.con-screen'), 'marginBottom'),
      loginPadT: px(q('.login-page'), 'paddingTop'),
    };
  });
  const deskContext = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  await deskContext.route((url) => !url.hostname.endsWith('.localhost'), (route) => route.fulfill({ status: 200, body: '', contentType: route.request().resourceType() === 'stylesheet' ? 'text/css' : 'text/plain' }));
  const desk = watch(await deskContext.newPage(), 'desktop');
  await login(desk, 'beta');
  const d = await measure(desk);
  ok(d.topbarH === 64 && d.topbarPadT === 0 && d.topbarPadL === 26 && d.topbarPadR === 26 && d.contentPadB === 60 && d.contentPadL === 26 && d.sidebarTop === 0,
    `desktop: the top bar, sidebar and content keep their sizes: ${JSON.stringify(d)}`);
  await shot(desk, 'desktop-dashboard');
  await deskContext.close();

  const phone = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2 });
  await phone.route((url) => !url.hostname.endsWith('.localhost'), (route) => route.fulfill({ status: 200, body: '', contentType: route.request().resourceType() === 'stylesheet' ? 'text/css' : 'text/plain' }));
  const p = watch(await phone.newPage(), 'phone');
  const pcdp = await phone.newCDPSession(p);
  let insetsOk = true;
  const insets = (top, right, bottom, left) => pcdp.send('Emulation.setSafeAreaInsetsOverride', { insets: { top, right, bottom, left } }).catch((e) => { insetsOk = false; console.log(`  (safe-area emulation unavailable: ${e.message})`); });
  await insets(47, 0, 34, 0);
  await p.goto(`${origin('beta')}/login`);
  if (ok(insetsOk, 'Chromium emulates safe-area insets (Emulation.setSafeAreaInsetsOverride)')) {
    let m = await measure(p);
    ok(m.loginPadT === 47, `phone login: the form clears the status bar (${m.loginPadT})`);
    await login(p, 'beta');
    m = await measure(p);
    ok(m.topbarPadT === 47 && m.topbarH === 64 + 47 && m.sidebarTop === 64 + 47 && m.contentPadB === 60 + 34,
      `phone portrait: the top bar pads under the status bar, the drawer opens below it, the content clears the home indicator: ${JSON.stringify(m)}`);
    await shot(p, 'phone-dashboard');
    const sa = await phone.newPage();
    const sacdp = await phone.newCDPSession(sa);
    await sacdp.send('Emulation.setSafeAreaInsetsOverride', { insets: { top: 47, right: 0, bottom: 34, left: 0 } });
    await login(sa, 'alpha');
    const switched = await sa.evaluate(async () => {
      const h = { 'X-Requested-With': 'XMLHttpRequest', 'Content-Type': 'application/json' };
      const list = await fetch('/api/tenants', { headers: h }).then((r) => r.json());
      const rows = Array.isArray(list) ? list : (list.tenants || []);
      const other = rows.find((t) => !t.is_default && t.id !== (window.APP.tenant || {}).id);
      return other ? fetch('/api/tenants/switch', { method: 'POST', headers: h, body: JSON.stringify({ tenant_id: other.id }) }).then((r) => r.status) : 0;
    });
    await sa.reload();
    const strip = await sa.$eval('.tenant-strip', (e) => parseFloat(getComputedStyle(e).top)).catch(() => null);
    ok(switched === 200 && strip === 64 + 47, `phone: a super-admin's tenant strip sticks below the taller top bar (switch ${switched}, top ${strip})`);
    await sa.close();
    await p.goto(`${origin('beta')}/console/proxmox/999999`);
    m = await measure(p);
    ok(m.conBarPadT === 47 && m.conScreenMB === 34, `phone console: the bar clears the status bar, the screen the home indicator: ${JSON.stringify(m)}`);
    await shot(p, 'phone-console');
    await p.setViewportSize({ width: 844, height: 390 });
    await insets(0, 47, 21, 47);
    await p.reload();
    m = await measure(p);
    ok(m.conBarPadL === 47 && m.conScreenML === 47, `phone landscape console: bar and screen clear the notch: ${JSON.stringify(m)}`);
    await shot(p, 'phone-console-landscape');
    await p.goto(`${origin('beta')}/`);
    m = await measure(p);
    ok(m.topbarPadL === 12 + 47 && m.topbarPadR === 12 + 47 && m.contentPadL === 26 + 47, `phone landscape dashboard: the top bar and content clear the notch: ${JSON.stringify(m)}`);
    await shot(p, 'phone-dashboard-landscape');
  }
  await phone.close();

  ok(errors.length === 0, `no console errors on any page: ${JSON.stringify(errors.slice(0, 10))}`);
} finally {
  await browser.close();
}

console.log(failures.length === 0 ? `OK: ${checks} render checks` : `FAILED: ${failures.length} of ${checks} render checks`);
writeFileSync(process.argv[2], '');
process.exit(failures.length === 0 ? 0 : 1);
