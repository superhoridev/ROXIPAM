// Drives Chromium through the state tests/browser-security.php leaves: the demo install with a
// markup or script payload in every free-text column (each payload calls _x(<column number>)), the
// app on php -S and an "attacker" server on another port of the same host (same site, other origin)
// that is also reached as localhost (another site).
//
//  - stored XSS: every page of state.pages (both tenants for the list pages), with its Edit buttons,
//    detail rows and tabs opened, and the global search: no payload runs (_x is never called), no
//    payload becomes an element (img[src=x], b[x]), no inline handler attribute would call _x when
//    fired (each is run in a sandbox where every other name is inert), no javascript: URL;
//  - reflected XSS: hostile next=, token=, tab=, filter=, id= and path values, the same way;
//  - the Content-Security-Policy breaks nothing: no violation report and no page error on any page;
//  - no page contacts another host, and every vendored font face and icon font loads;
//  - forged requests from the attacker's pages (auto-submitted text/plain and urlencoded forms,
//    no-cors fetches, fetches with X-Requested-With, a logout form) change nothing and sign nobody
//    out, from the same site and from another site;
//  - framing: the app does not render inside the attacker's frame;
//  - the service worker: after browsing pages and the API it holds only the offline page and
//    versioned shell assets, nothing signed-in, and logout leaves no page or API answer behind;
//    the offline page with hostile branding runs nothing;
//  - the emails' HTML (hostile branding, user names, addresses): nothing runs, no element, handler
//    or javascript: link is injected.
//
//   NODE_PATH=scripts/docs/node_modules node tests/browser-security-render-check.mjs <render-state.json> [shots-dir]

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const state = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const shots = process.argv[3] || null;
if (shots) mkdirSync(shots, { recursive: true });
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };
const step = (s) => console.log(`== ${s}`);
const name = (id) => state.map[id] || String(id);
const cookieOf = (c, url) => { const [n, ...rest] = c.split('='); return { name: n, value: rest.join('='), url }; };

const browser = await chromium.launch();
const sandbox = await (await browser.newContext({ javaScriptEnabled: true })).newPage();

/** Runs each inline handler's code where every name but _x is inert; returns, per handler, the ids _x was called with. */
async function fires(codes) {
  return sandbox.evaluate((list) => list.map((src) => {
    const out = [];
    const inert = new Proxy(function () {}, { get: (t, k) => (k === Symbol.toPrimitive ? () => '' : inert), apply: () => inert, construct: () => inert, set: () => true });
    const scope = new Proxy({}, { has: () => true, get: (t, k) => (k === '_x' ? (id) => out.push(String(id)) : (k === Symbol.unscopables ? undefined : inert)) });
    try { new Function('s', 'with (s) { ' + src + '\n}')(scope); } catch (e) { /* a payload that only breaks the handler runs nothing */ }
    return out;
  }), codes);
}

const hooks = () => {
  window._x = (id) => console.log('XSS-RAN ' + id);
  document.addEventListener('securitypolicyviolation', (e) => console.log('CSP-VIOLATION ' + e.violatedDirective + ' ' + e.blockedURI));
};

/** Everything a payload could have become on the current page. */
async function inspect(page, where) {
  const r = await page.evaluate(() => {
    const markup = [...document.querySelectorAll('img[src="x"], b[x], svg[onload], script:not([src])')]
      .filter((e) => e.tagName !== 'SCRIPT' || /^\s*_x\(/.test(e.textContent))
      .map((e) => e.outerHTML.slice(0, 120));
    const handlers = [];
    const urls = [];
    for (const el of document.querySelectorAll('*')) {
      for (const a of el.attributes) {
        if (/^on/i.test(a.name) && a.value.includes('_x(')) handlers.push(a.value);
        if (/^(href|src|action|formaction|xlink:href)$/i.test(a.name) && /^\s*javascript:/i.test(a.value)) urls.push(a.value);
      }
    }
    return { markup, handlers, urls };
  });
  ok(r.markup.length === 0, `${where}: a payload became an element: ${r.markup.slice(0, 3).join(' | ')}`);
  ok(r.urls.length === 0, `${where}: javascript: URL: ${r.urls.slice(0, 2).join(' | ')}`);
  const unique = [...new Set(r.handlers)];
  const results = unique.length ? await fires(unique) : [];
  unique.forEach((h, i) => ok(results[i].length === 0, `${where}: an inline handler would run the payload of ${results[i].map(name).join(', ')}: ${h.slice(0, 140)}`));
}

async function openContext(opts = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1360, height: 900 }, ...opts });
  await ctx.addCookies([cookieOf(state.cookie, state.base)]);
  await ctx.addInitScript(hooks);
  const page = await ctx.newPage();
  const ran = [];
  const csp = [];
  const errors = [];
  const outside = [];
  let where = '';
  page.on('console', (m) => {
    const t = m.text();
    if (t.startsWith('XSS-RAN ')) ran.push(`${name(t.slice(8))} @ ${where}`);
    if (t.startsWith('CSP-VIOLATION ')) csp.push(`${t.slice(14)} @ ${where}`);
  });
  page.on('request', (r) => { if (/^(https?|wss?):/.test(r.url()) && new URL(r.url()).origin !== new URL(state.base).origin) outside.push(`${r.url().slice(0, 120)} @ ${where}`); });
  page.on('pageerror', (e) => errors.push(`${where}: ${e.message.slice(0, 160)}`));
  page.on('dialog', (d) => d.dismiss().catch(() => {}));
  return { ctx, page, ran, csp, errors, outside, at: (w) => { where = w; } };
}

const started = Date.now();
async function visit(s, path, label = path) {
  if (process.env.RENDER_TIMING) console.log(`  ${((Date.now() - started) / 1000).toFixed(1)}s ${label}`);
  s.at(label);
  const res = await s.page.goto(state.base + path, { waitUntil: 'networkidle', timeout: 20000 }).catch((e) => { ok(false, `${label}: ${e.message.slice(0, 120)}`); return null; });
  await s.page.waitForTimeout(300);
  return res;
}

let shot = 0;
async function sweep(s, label) {
  for (const path of state.pages) {
    const res = await visit(s, path, `${label} ${path}`);
    if (!res) continue;
    ok(res.status() < 500, `${label} ${path}: answered ${res.status()}`);
    await inspect(s.page, `${label} ${path}`);
    for (const sel of ['[title="Edit"]', '[data-edit]', '[data-detail]', '.ngroup-head', '.tabs .tab', '.gd-toggle']) {
      const els = await s.page.$$(sel);
      for (const el of els.slice(0, 2)) {
        try {
          await el.click({ timeout: 1000 });
          await s.page.waitForTimeout(350);
          if (new URL(s.page.url()).pathname + new URL(s.page.url()).search !== path && !s.page.url().startsWith(state.base)) break;
          await inspect(s.page, `${label} ${path} after clicking ${sel}`);
          await s.page.keyboard.press('Escape');
        } catch { /* hidden or detached: nothing to open */ }
      }
    }
    if (shots && shot < 12 && ['/subnets', '/users', '/tags', '/groups', '/alerts', '/offline'].includes(path)) {
      await s.page.screenshot({ path: `${shots}/${label}-${path.replace(/\W+/g, '_')}.png`, fullPage: false });
      shot++;
    }
  }
}

try {
  step('Stored and reflected payloads on every page, in Chromium');
  const s = await openContext();
  await sweep(s, 'tenant-' + state.tenants[0]);
  if (state.tenants.length > 1) {
    s.at('switch');
    await s.page.goto(state.base + '/', { waitUntil: 'networkidle' });
    const sw = await s.page.evaluate(async (id) => (await fetch('/api/tenants/switch', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, body: JSON.stringify({ tenant_id: id }) })).status, state.tenants[1]);
    ok(sw === 200, `the super-admin switches to tenant ${state.tenants[1]} (${sw})`);
    for (const path of ['/', '/subnets', '/groups', '/tags', '/users', '/alerts', '/history', '/audit', '/exposure', '/inventory', '/inventory?tab=software', '/certificates', '/scanners', '/settings', '/virtualizor', '/branding']) {
      if (!(await visit(s, path, `tenant-${state.tenants[1]} ${path}`))) continue;
      await inspect(s.page, `tenant-${state.tenants[1]} ${path}`);
    }
    await s.page.evaluate(async (id) => fetch('/api/tenants/switch', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, body: JSON.stringify({ tenant_id: id }) }), state.tenants[0]);
  }

  step('The global search with payload-bearing results');
  await visit(s, '/', 'search');
  for (const q of ['img', 'onerror', 'x(', 'edge', '"><', '10.']) {
    await s.page.fill('#global-search', q);
    await s.page.waitForTimeout(900);
    await inspect(s.page, `search ${q}`);
  }

  ok(s.ran.length === 0, `no payload ran (${s.ran.length}): ${[...new Set(s.ran)].slice(0, 12).join('; ')}`);
  ok(s.csp.length === 0, `the Content-Security-Policy blocked nothing the app needs: ${[...new Set(s.csp)].slice(0, 8).join('; ')}`);
  ok(s.outside.length === 0, `no page contacts another host (fonts and icons are vendored): ${[...new Set(s.outside)].slice(0, 8).join('; ')}`);
  const faces = await s.page.evaluate(async () => {
    const want = ['400 16px "Michroma"', '500 16px "Rajdhani"', '600 16px "Rajdhani"', '700 16px "Rajdhani"', '400 16px "Share Tech Mono"', '300 16px "Titillium Web"', '400 16px "Titillium Web"', '600 16px "Titillium Web"'];
    const icons = [['900 16px "Font Awesome 6 Free"', '\uf015'], ['400 16px "Font Awesome 6 Free"', '\uf0f3'], ['400 16px "Font Awesome 6 Brands"', '\uf17c']];
    const missing = [];
    for (const [font, text] of [...want.map((f) => [f, 'A']), ...want.filter((f) => !f.includes('Share Tech Mono')).map((f) => [f, '\u0151']), ...icons]) {
      const got = await document.fonts.load(font, text).catch(() => []);
      if (!got.length || got.some((f) => f.status !== 'loaded')) missing.push(`${font} ${text}`);
    }
    return missing;
  });
  ok(faces.length === 0, `every web font and icon font loads from this origin: ${faces.join('; ')}`);
  ok(s.errors.length === 0, `no page errors: ${[...new Set(s.errors)].slice(0, 8).join('; ')}`);

  step('Forged requests from an attacker page, same site and another site');
  const forms = (target) => `<!doctype html><meta charset="utf-8"><body>
<iframe name="sink" style="display:none"></iframe>
<form id="a" method="POST" action="${target}/api/tags" enctype="text/plain" target="sink"><input name='{"name":"csrf-text","color":"#000000","x":"' value='"}'></form>
<form id="b" method="POST" action="${target}/api/tags" target="sink"><input name="name" value="csrf-form"></form>
<form id="c" method="POST" action="${target}/api/auth/logout" target="sink"></form>
<form id="d" method="POST" action="${target}/api/users" enctype="text/plain" target="sink"><input name='{"username":"csrf-user","password":"csrf-pass-1","role":"admin","x":"' value='"}'></form>
<script>
for (const id of ['a', 'b', 'd', 'c']) document.getElementById(id).submit();
fetch('${target}/api/tags', { method: 'POST', mode: 'no-cors', credentials: 'include', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify({ name: 'csrf-fetch' }) }).catch(() => {});
fetch('${target}/api/tags', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, body: JSON.stringify({ name: 'csrf-xhr' }) }).catch(() => {});
fetch('${target}/api/auth/me', { credentials: 'include' }).then((r) => r.text()).then((t) => { document.title = 'READ:' + t.slice(0, 40); }).catch(() => { document.title = 'READ-BLOCKED'; });
</script></body>`;
  writeFileSync(`${state.evilDir}/csrf.html`, forms(state.base));
  writeFileSync(`${state.evilDir}/frame.html`, `<!doctype html><iframe id="f" src="${state.base}/" width="800" height="600"></iframe>`);
  for (const [label, origin] of [['same site, other origin', state.evil], ['another site', state.evilCrossSite]]) {
    const a = await openContext();
    a.at(label);
    await a.page.goto(`${origin}/csrf.html`, { waitUntil: 'load' });
    await a.page.waitForTimeout(2500);
    const title = await a.page.title().catch(() => '');
    ok(!title.startsWith('READ:'), `${label}: the attacker cannot read a signed-in answer (${title})`);
    const check = await (await browser.newContext()).request;
    const api = (p) => check.get(state.base + p, { headers: { Cookie: state.cookie, 'X-Requested-With': 'XMLHttpRequest' } });
    const tags = await (await api('/api/tags')).json();
    const forged = (Array.isArray(tags) ? tags : []).filter((t) => /^csrf-/.test(t.name));
    ok(forged.length === 0, `${label}: no forged tag was created: ${forged.map((t) => t.name).join(', ')}`);
    const users = await (await api('/api/users')).json();
    ok(!(Array.isArray(users) ? users : []).some((u) => u.username === 'csrf-user'), `${label}: no forged admin was created`);
    ok((await api('/api/auth/me')).status() === 200, `${label}: the admin was not signed out by the forged logout`);
    await a.ctx.close();
  }

  step('Framing');
  const f = await openContext();
  await f.page.goto(`${state.evilCrossSite}/frame.html`, { waitUntil: 'load' });
  await f.page.waitForTimeout(1500);
  const child = f.page.frames().find((fr) => fr !== f.page.mainFrame());
  const rendered = child ? await child.evaluate(() => !!document.querySelector('.sidebar')).catch(() => false) : false;
  ok(!rendered, 'the app does not render inside another site\'s frame');
  await f.ctx.close();

  step('The service worker\'s caches hold nothing signed-in, before and after logout');
  const w = await openContext();
  await visit(w, '/', 'pwa /');
  const ready = await w.page.evaluate(async () => { if (!('serviceWorker' in navigator)) return false; await navigator.serviceWorker.ready; return !!navigator.serviceWorker.controller || true; });
  ok(ready, 'the service worker is installed');
  for (const p of ['/subnets', '/users', '/security', '/alerts']) await visit(w, p, 'pwa ' + p);
  await w.page.evaluate(async () => { await fetch('/api/users', { headers: { 'X-Requested-With': 'XMLHttpRequest' } }); await fetch('/api/auth/me', { headers: { 'X-Requested-With': 'XMLHttpRequest' } }); });
  await w.page.waitForTimeout(800);
  const cached = async () => w.page.evaluate(async (user) => {
    const out = [];
    for (const key of await caches.keys()) {
      const cache = await caches.open(key);
      for (const req of await cache.keys()) {
        const res = await cache.match(req);
        const body = res ? await res.clone().text() : '';
        out.push({ url: new URL(req.url).pathname + new URL(req.url).search, signedIn: body.includes(user) });
      }
    }
    return out;
  }, state.user);
  const shellOnly = (list) => list.every((e) => e.url === '/offline' || /^\/assets\/[\w./-]+\?v=\d+$/.test(e.url));
  let list = await cached();
  ok(list.length > 0 && shellOnly(list), `only the offline page and versioned assets are cached: ${list.map((e) => e.url).join(', ')}`);
  ok(!list.some((e) => e.signedIn), 'no cached response carries the signed-in user');
  await w.page.evaluate(async () => { if (window.RoxPwa) await window.RoxPwa.clearCaches(); });
  list = await cached();
  ok(shellOnly(list) && !list.some((e) => e.signedIn), `after logout's cache clear: ${list.map((e) => e.url).join(', ')}`);
  await w.ctx.setOffline(true);
  await w.page.goto(state.base + '/users').catch(() => {});
  await w.page.waitForTimeout(500);
  const offlineText = await w.page.evaluate(() => document.body ? document.body.innerText : '').catch(() => '');
  ok(/offline/i.test(offlineText) && !/demo-admin/.test(offlineText), 'offline, a page answers with the offline page, not a stored copy');
  await inspect(w.page, 'offline page (service worker copy)');
  await w.ctx.setOffline(false);
  ok(w.ran.length === 0, `no payload ran in the PWA pass: ${w.ran.join('; ')}`);
  await w.ctx.close();

  step('Emails with hostile branding, names and addresses');
  const m = await openContext({ javaScriptEnabled: true });
  for (const [tpl, file] of Object.entries(state.mail || {})) {
    m.at('mail ' + tpl);
    await m.page.setContent(readFileSync(file, 'utf8'), { waitUntil: 'load' });
    await m.page.waitForTimeout(300);
    await inspect(m.page, `email ${tpl}`);
    const live = await m.page.evaluate(() => document.querySelectorAll('script, iframe, object, embed, form, [onerror], [onload], [onclick]').length);
    ok(live === 0, `email ${tpl}: no script, frame, form or handler (${live})`);
    if (shots) await m.page.screenshot({ path: `${shots}/mail-${tpl}.png`, fullPage: true });
  }
  ok(Object.keys(state.mail || {}).length >= 3, `every template was rendered (${Object.keys(state.mail || {}).join(', ')})`);
  ok(m.ran.length === 0, `no payload ran in an email: ${m.ran.join('; ')}`);
  await m.ctx.close();
  await s.ctx.close();
} finally {
  await browser.close();
}

if (failures.length) {
  console.log(`\nFAIL: ${failures.length} of ${checks} render checks failed`);
  process.exit(1);
}
console.log(`\nOK: ${checks} render checks`);
