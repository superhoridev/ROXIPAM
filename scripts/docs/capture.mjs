// Captures the documentation screenshots (docs/assets/*.png) and the frames for the GIFs
// (scripts/docs/.out/frames/<name>/ + gifs.json, turned into GIFs by make-gifs.sh) from a running,
// seeded demo install. See README.md; regenerate.sh runs everything in order.
//
//   node capture.mjs                 everything
//   node capture.mjs dashboard gif-  only names containing one of the arguments

import { chromium } from 'playwright';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const BASE = (process.env.DEMO_URL || 'http://127.0.0.1:8080').replace(/\/$/, '');
const SETUP_BASE = (process.env.DEMO_SETUP_URL || '').replace(/\/$/, '');
const USER = process.env.DEMO_USER || 'demo-admin';
const PASS = process.env.DEMO_PASSWORD || 'demo-password';
const ASSETS = path.resolve(process.env.DOCS_ASSETS || path.join(here, '../../docs/assets'));
const OUT = path.join(here, '.out');
const FRAMES = path.join(OUT, 'frames');
const filters = process.argv.slice(2);
const wanted = (name) => filters.length === 0 || filters.some((f) => name.includes(f));

const DESKTOP = { width: 1440, height: 900 };
const PHONE = { width: 390, height: 844 };
const GIF_VIEW = { width: 1200, height: 750 };

fs.mkdirSync(ASSETS, { recursive: true });
fs.mkdirSync(FRAMES, { recursive: true });

const problems = [];
const log = (...a) => console.log('[capture]', ...a);

// A visible pointer for recordings: headless Chromium draws none.
const CURSOR_SCRIPT = () => {
  const install = () => {
    if (document.getElementById('__demo_cursor')) return;
    const c = document.createElement('div');
    c.id = '__demo_cursor';
    c.style.cssText = 'position:fixed;left:-50px;top:-50px;width:22px;height:22px;z-index:2147483647;pointer-events:none;transition:transform .08s;'
      + 'background:url("data:image/svg+xml;utf8,<svg xmlns=\'http://www.w3.org/2000/svg\' viewBox=\'0 0 24 24\'><path d=\'M3 2l7 19 2.5-7.5L20 11z\' fill=\'white\' stroke=\'black\' stroke-width=\'1.5\' stroke-linejoin=\'round\'/></svg>") no-repeat;';
    document.documentElement.appendChild(c);
    document.addEventListener('mousemove', (e) => { c.style.left = e.clientX + 'px'; c.style.top = e.clientY + 'px'; }, true);
    document.addEventListener('mousedown', () => { c.style.transform = 'scale(.8)'; }, true);
    document.addEventListener('mouseup', () => { c.style.transform = ''; }, true);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', install); else install();
  const still = document.createElement('style');
  still.textContent = '.bg-grid{animation:none!important}';
  (document.head || document.documentElement).appendChild(still);
};

async function settle(page, ms = 700) {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.evaluate(() => document.fonts && document.fonts.ready).catch(() => {});
  await page.waitForFunction(() => !document.querySelector('.loading .spinner, .spinner:not([hidden])') || true);
  await page.waitForTimeout(ms);
}

async function hideToasts(page) {
  await page.evaluate(() => document.querySelectorAll('.toast, .toast-wrap > *, #toasts > *').forEach((t) => t.remove())).catch(() => {});
}

async function check(page, name) {
  const text = await page.evaluate(() => document.body.innerText);
  for (const bad of ['undefined', 'NaN', 'Fatal error', 'Warning:', 'Stack trace']) {
    if (text.includes(bad)) problems.push(`${name}: page text contains "${bad}"`);
  }
  const toast = await page.$('.toast.err, .toast-err, .toast.error');
  if (toast) problems.push(`${name}: error toast visible`);
}

async function shot(page, name, opts = {}) {
  await hideToasts(page);
  await check(page, name);
  const file = path.join(ASSETS, `${name}.png`);
  await page.screenshot({ path: file, fullPage: false, ...opts });
  log('png', name);
}

async function login(browser) {
  const ctx = await browser.newContext({ viewport: DESKTOP });
  const page = await ctx.newPage();
  await page.goto(BASE + '/login');
  await page.fill('#username', USER);
  await page.fill('#password', PASS);
  await Promise.all([page.waitForURL((u) => !u.pathname.startsWith('/login')), page.click('#login-btn')]);
  const state = await ctx.storageState();
  await ctx.close();
  return state;
}

async function api(page, method, url, data) {
  const res = await page.request.fetch(BASE + url, {
    method, data, headers: { 'X-Requested-With': 'XMLHttpRequest', 'Content-Type': 'application/json' },
  });
  if (!res.ok()) throw new Error(`${method} ${url}: ${res.status()} ${await res.text()}`);
  return res.json();
}

async function switchTenant(page, slug) {
  const t = await api(page, 'GET', '/api/tenants');
  const target = (t.tenants || []).find((x) => x.slug === slug);
  if (target && +t.acting_tenant_id === +target.id) return;
  await api(page, 'POST', '/api/tenants/switch', { slug });
}

async function ids(page) {
  const subnets = (await api(page, 'GET', '/api/subnets')).subnets ?? (await api(page, 'GET', '/api/subnets'));
  const list = Array.isArray(subnets) ? subnets : subnets.data || [];
  const byCidr = Object.fromEntries(list.map((s) => [s.cidr, s.id]));
  const ipId = async (subnetId, ip) => {
    const r = await api(page, 'GET', `/api/subnets/${subnetId}/ips?search=${encodeURIComponent(ip)}&limit=500`);
    const rows = Array.isArray(r) ? r : r.ips || r.data || [];
    return (rows.find((x) => x.ip === ip) || {}).id;
  };
  const scans = await api(page, 'GET', '/api/scans');
  const scanList = Array.isArray(scans) ? scans : scans.scans || scans.data || [];
  return { byCidr, ipId, scanList };
}

async function smoothClick(page, target, { delay = 250 } = {}) {
  const loc = typeof target === 'string' ? page.locator(target).first() : target;
  await loc.scrollIntoViewIfNeeded();
  const box = await loc.boundingBox();
  if (!box) throw new Error('no box for ' + target);
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 18 });
  await page.waitForTimeout(delay);
  await page.mouse.down();
  await page.waitForTimeout(60);
  await page.mouse.up();
}

async function slowType(page, selector, text) {
  await smoothClick(page, selector, { delay: 120 });
  await page.locator(selector).first().fill('');
  await page.locator(selector).first().pressSequentially(text, { delay: 55 });
}

async function exists(page, url) {
  const res = await page.request.get(BASE + url, { maxRedirects: 0 }).catch(() => null);
  return res && res.status() === 200;
}

// ------------------------------------------------------------------ static desktop shots
async function desktopShots(browser, state) {
  const ctx = await browser.newContext({ viewport: DESKTOP, storageState: state });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push('page error: ' + e.message));
  await page.goto(BASE + '/');
  await switchTenant(page, 'acme');
  const { byCidr, ipId, scanList } = await ids(page);
  const dmz = byCidr['192.0.2.0/24'];
  const vps = byCidr['198.51.100.0/24'];
  const dbLegacy = await ipId(vps, '198.51.100.23');
  const dmzScan = scanList.find((s) => s.target === '192.0.2.0/24');

  const go = async (url, ms) => { await page.goto(BASE + url); await settle(page, ms); };
  const simple = [
    ['dashboard', '/'], ['subnets', '/subnets'], ['scan', '/scan'], ['groups', '/groups'], ['history', '/history'],
    ['alerts', '/alerts'], ['settings', '/settings'], ['users', '/users'], ['permissions', '/permissions'], ['tags', '/tags'],
    ['audit', '/audit'], ['scanners', '/scanners'], ['virtualizor', '/virtualizor'], ['branding', '/branding'],
    ['tenants', '/tenants'], ['domains', '/domains'], ['super-admins', '/super-admins'], ['system', '/system'], ['exposure', '/exposure'],
  ];
  for (const [name, url] of simple) {
    if (!wanted(name)) continue;
    await go(url);
    await shot(page, name);
  }

  if (wanted('subnet-detail')) {
    await go(`/subnets/detail?id=${dmz}`);
    await shot(page, 'subnet-detail');
  }
  if (wanted('ip-detail')) {
    await go(`/ip/detail?id=${dbLegacy}`, 1500);
    await shot(page, 'ip-detail');
  }
  if (wanted('scan-custom')) {
    await go('/scan');
    await page.selectOption('#scan-type', 'custom');
    await page.waitForTimeout(500);
    await page.evaluate(() => window.scrollTo(0, 120));
    await shot(page, 'scan-custom');
  }
  if (wanted('scan-details') || wanted('scan-comparison')) {
    await go('/scan');
    await page.evaluate((id) => window.scanDetails(id, 'res'), dmzScan.id);
    await page.waitForSelector('#app-modal');
    await settle(page, 900);
    if (wanted('scan-details')) await shot(page, 'scan-details');
    await page.evaluate(() => document.querySelector('#app-modal .tab[data-tab="cmp"]').click());
    await settle(page, 1200);
    if (wanted('scan-comparison')) await shot(page, 'scan-comparison');
  }
  if (wanted('scanner-add-node')) {
    await go('/scanners');
    await page.evaluate(() => window.newScanner());
    await page.waitForSelector('#app-modal');
    await page.fill('#sn-name', 'edge-fra-1');
    await page.waitForTimeout(400);
    await shot(page, 'scanner-add-node');
  }
  if (wanted('scanner-deploy')) {
    await go('/scanners');
    const nodes = await api(page, 'GET', '/api/scanners');
    const list = Array.isArray(nodes) ? nodes : nodes.nodes || nodes.data || [];
    const nyc = list.find((n) => n.name === 'edge-nyc-1');
    await page.evaluate((id) => window.deployScanner(id), nyc.id);
    await page.waitForSelector('#app-modal');
    await page.waitForTimeout(600);
    await shot(page, 'scanner-deploy');
  }
  if (wanted('exposure-finding')) {
    await go('/exposure');
    const f = await api(page, 'GET', '/api/exposure/findings');
    const rows = Array.isArray(f) ? f : f.findings || f.data || [];
    const mysql = rows.find((r) => r.ip === '198.51.100.23' && +r.port === 3306);
    await page.evaluate((id) => window.openFinding(id), mysql.id);
    await page.waitForSelector('#app-modal');
    await settle(page, 800);
    await shot(page, 'exposure-finding');
  }
  if (wanted('exposure-policy')) {
    await go('/exposure');
    await page.locator('.tab', { hasText: 'Policy' }).first().click();
    await settle(page, 900);
    await shot(page, 'exposure-policy');
  }
  if (wanted('exposure-coverage')) {
    await go('/exposure');
    await page.locator('.tab', { hasText: 'Coverage' }).first().click();
    await settle(page, 900);
    await shot(page, 'exposure-coverage');
  }
  if (wanted('tenant-switcher')) {
    await go('/');
    await page.click('#tenant-pill');
    await page.waitForTimeout(600);
    await shot(page, 'tenant-switcher');
    await page.keyboard.press('Escape');
  }
  if (wanted('notifications-bell')) {
    await go('/');
    await page.click('#notif-bell');
    await page.waitForTimeout(800);
    await shot(page, 'notifications-bell');
  }
  if (wanted('tenants-move')) {
    await go('/tenants#move');
    await page.locator('.tab[data-tab="move"]').click();
    await settle(page, 800);
    const opts = await page.$$eval('#mv-from option', (o) => o.map((x) => ({ v: x.value, t: x.textContent })));
    const acme = opts.find((o) => o.t.includes('Acme'));
    const globex = opts.find((o) => o.t.includes('Globex'));
    await page.selectOption('#mv-from', acme.v);
    await page.waitForTimeout(800);
    await page.selectOption('#mv-to', globex.v);
    await page.waitForTimeout(800);
    await page.locator('#mv-picks label.pick-row', { hasText: 'Lab' }).first().locator('input').check();
    await page.evaluate(() => { document.getElementById('mv-options').open = true; });
    await page.locator('#mv-options-list input[data-option="drop_cross_group_members"]').check();
    await page.click('#mv-preview');
    await page.waitForSelector('#mv-result .manifest', { timeout: 15000 });
    await page.waitForTimeout(500);
    await page.evaluate(() => { const r = document.getElementById('mv-preview').getBoundingClientRect(); window.scrollBy(0, r.top - 330); });
    await page.waitForTimeout(300);
    await shot(page, 'tenants-move');
  }
  if (wanted('globex-dashboard') || wanted('branding-globex')) {
    await switchTenant(page, 'globex');
    await go('/');
    if (wanted('globex-dashboard')) await shot(page, 'globex-dashboard');
    await go('/branding');
    if (wanted('branding-globex')) await shot(page, 'branding-globex');
    await switchTenant(page, 'acme');
  }
  if (wanted('help')) {
    if (await exists(page, '/help')) { await go('/help'); await shot(page, 'help'); } else log('skip help: /help is not there yet');
  }
  await ctx.close();
}

async function loggedOutShots(browser) {
  const ctx = await browser.newContext({ viewport: DESKTOP });
  const page = await ctx.newPage();
  if (wanted('login')) {
    await page.goto(BASE + '/login');
    await settle(page, 1200);
    await shot(page, 'login');
  }
  if (wanted('setup')) {
    if (!SETUP_BASE) {
      log('skip setup: set DEMO_SETUP_URL to a server on an empty database');
    } else {
      await page.goto(SETUP_BASE + '/setup');
      await settle(page, 1200);
      await shot(page, 'setup');
    }
  }
  await ctx.close();
}

// ------------------------------------------------------------------ phone shots
async function phoneShots(browser, state) {
  const ctx = await browser.newContext({ viewport: PHONE, deviceScaleFactor: 2, isMobile: true, hasTouch: true, storageState: state });
  const page = await ctx.newPage();
  await page.goto(BASE + '/');
  await switchTenant(page, 'acme');
  const { byCidr } = await ids(page);
  const go = async (url, ms) => { await page.goto(BASE + url); await settle(page, ms); };
  if (wanted('phone-dashboard')) { await go('/'); await shot(page, 'phone-dashboard'); }
  if (wanted('phone-sidebar')) {
    await go('/');
    await page.click('#menu-toggle');
    await page.waitForTimeout(700);
    await shot(page, 'phone-sidebar');
  }
  if (wanted('phone-subnet-detail')) { await go(`/subnets/detail?id=${byCidr['192.0.2.0/24']}`); await shot(page, 'phone-subnet-detail'); }
  if (wanted('phone-exposure')) {
    await go('/exposure');
    await page.evaluate(() => { const t = document.querySelector('.tabs'); if (t) window.scrollBy(0, t.getBoundingClientRect().top - 80); });
    await page.waitForTimeout(300);
    await shot(page, 'phone-exposure');
  }
  if (wanted('phone-help')) {
    if (await exists(page, '/help')) { await go('/help'); await shot(page, 'phone-help'); } else log('skip phone-help: /help is not there yet');
  }
  await ctx.close();
}

// ------------------------------------------------------------------ GIF recordings
// Records a flow as lossless PNG frames from Chromium's screencast (a frame only when the page
// changes) and writes an ffmpeg concat list with each frame's real duration, from mark('start') on.
async function record(browser, state, name, fn) {
  if (!wanted(name)) return null;
  const dir = path.join(FRAMES, name);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const ctx = await browser.newContext({ viewport: GIF_VIEW, storageState: state });
  await ctx.addInitScript(CURSOR_SCRIPT);
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  const frames = [];
  const pending = [];
  cdp.on('Page.screencastFrame', (f) => {
    const file = path.join(dir, String(frames.length).padStart(5, '0') + '.png');
    frames.push({ file, t: f.metadata.timestamp });
    pending.push(fs.promises.writeFile(file, Buffer.from(f.data, 'base64')));
    cdp.send('Page.screencastFrameAck', { sessionId: f.sessionId }).catch(() => {});
  });
  await cdp.send('Page.startScreencast', { format: 'png', everyNthFrame: 1, maxWidth: GIF_VIEW.width, maxHeight: GIF_VIEW.height });
  const marks = {};
  const mark = (k) => { marks[k] = Date.now() / 1000; };
  await fn(page, mark);
  await page.waitForTimeout(400);
  mark('end');
  await cdp.send('Page.stopScreencast').catch(() => {});
  await Promise.all(pending);
  await ctx.close();
  const start = marks.start ?? frames[0].t;
  let first = 0;
  for (let i = 0; i < frames.length; i++) if (frames[i].t <= start) first = i;
  const used = frames.slice(first);
  const lines = ['ffconcat version 1.0'];
  used.forEach((f, i) => {
    const from = Math.max(f.t, start);
    const to = i + 1 < used.length ? used[i + 1].t : marks.end;
    lines.push(`file '${path.basename(f.file)}'`, `duration ${Math.max(0.02, to - from).toFixed(3)}`);
  });
  lines.push(`file '${path.basename(used[used.length - 1].file)}'`);
  fs.writeFileSync(path.join(dir, 'frames.ffconcat'), lines.join('\n') + '\n');
  log('frames', name, `${used.length} frames, ${(marks.end - start).toFixed(1)}s`);
  return { name, frames: path.relative(here, path.join(dir, 'frames.ffconcat')), seconds: +(marks.end - start).toFixed(2) };
}

async function gifs(browser, state) {
  const out = [];
  const prep = async (page, url) => {
    await page.goto(BASE + '/');
    await switchTenant(page, 'acme');
    await page.goto(BASE + url);
    await settle(page, 900);
    await page.mouse.move(GIF_VIEW.width * 0.6, GIF_VIEW.height * 0.55);
  };

  out.push(await record(browser, state, 'gif-run-scan', async (page, mark) => {
    await prep(page, '/scan');
    const dmz = await page.$$eval('#subnet-select option', (o) => (o.find((x) => x.textContent.includes('Frontend DMZ')) || {}).value);
    mark('start');
    await page.waitForTimeout(500);
    await smoothClick(page, '#subnet-select');
    await page.selectOption('#subnet-select', dmz);
    await page.waitForTimeout(400);
    for (const node of ['EDGE-AMS-1', 'EDGE-NYC-1']) {
      const label = page.locator('#node-picks label', { hasText: new RegExp(node, 'i') }).first();
      await smoothClick(page, label.locator('input'));
      await page.waitForTimeout(250);
    }
    await smoothClick(page, '#start-scan');
    await page.waitForTimeout(800);
    await page.evaluate(() => document.querySelector('.panel:has(#scans-table), #recent-scans, .panel:last-of-type')?.scrollIntoView({ behavior: 'smooth' }));
    const jobs = await api(page, 'GET', '/api/scans');
    const list = Array.isArray(jobs) ? jobs : jobs.scans || jobs.data || [];
    const job = list.sort((a, b) => b.id - a.id)[0];
    for (let i = 0; i < 60; i++) {
      const j = await api(page, 'GET', `/api/scans/${job.id}`);
      if (['completed', 'failed'].includes((j.scan || j).status)) break;
      await page.waitForTimeout(500);
    }
    await page.waitForTimeout(1800);
    await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'smooth' }));
    await page.waitForTimeout(400);
    const info = page.locator(`button[data-action="scanDetails"][data-args="[${job.id}]"]`).first();
    await smoothClick(page, info);
    await page.waitForSelector('#app-modal');
    await page.waitForTimeout(1500);
    await smoothClick(page, '#app-modal .tab[data-tab="cmp"]');
    await page.waitForTimeout(2500);
  }));

  out.push(await record(browser, state, 'gif-exposure-accept', async (page, mark) => {
    await prep(page, '/exposure');
    mark('start');
    await page.waitForTimeout(600);
    const row = page.locator('#ex-findings tr', { hasText: '198.51.100.23' }).first();
    await smoothClick(page, row.locator('button').last());
    await page.waitForSelector('#app-modal');
    await page.waitForTimeout(1200);
    await slowType(page, '#fx-text', 'Legacy billing DB, firewalled to the office; migration ticket 5120');
    await page.waitForTimeout(500);
    await smoothClick(page, '#fx-accept');
    await page.waitForTimeout(2500);
  }));

  out.push(await record(browser, state, 'gif-tenant-switch', async (page, mark) => {
    await prep(page, '/');
    mark('start');
    await page.waitForTimeout(800);
    await smoothClick(page, '#tenant-pill');
    await page.waitForTimeout(900);
    const globex = page.locator('#tenant-menu [data-tenant-switch], #tenant-menu button, #tenant-menu a', { hasText: 'Globex' }).first();
    await smoothClick(page, globex);
    await page.waitForLoadState('load');
    await settle(page, 1800);
    await page.mouse.move(GIF_VIEW.width * 0.55, GIF_VIEW.height * 0.5, { steps: 12 });
    await page.waitForTimeout(800);
    await smoothClick(page, '#tenant-pill');
    await page.waitForTimeout(1500);
  }));

  out.push(await record(browser, state, 'gif-add-node', async (page, mark) => {
    await prep(page, '/scanners');
    mark('start');
    await page.waitForTimeout(600);
    await smoothClick(page, page.locator('button', { hasText: /add node/i }).first());
    await page.waitForSelector('#app-modal');
    await page.waitForTimeout(700);
    await slowType(page, '#sn-name', 'edge-fra-1');
    await page.waitForTimeout(300);
    const kind = page.locator('#sn-kind');
    if (await kind.count()) { await smoothClick(page, kind); await kind.selectOption('external'); await page.waitForTimeout(500); }
    await smoothClick(page, '#sn-save');
    await page.waitForTimeout(1500);
    await page.mouse.move(GIF_VIEW.width * 0.5, GIF_VIEW.height * 0.6, { steps: 10 });
    await page.waitForTimeout(3000);
  }));

  const manifest = out.filter(Boolean);
  if (manifest.length) fs.writeFileSync(path.join(OUT, 'gifs.json'), JSON.stringify(manifest, null, 2));
}

const browser = await chromium.launch();
try {
  const state = await login(browser);
  await loggedOutShots(browser);
  await desktopShots(browser, state);
  await phoneShots(browser, state);
  await gifs(browser, state);
} finally {
  await browser.close();
}
if (problems.length) {
  console.error('[capture] problems:\n  ' + [...new Set(problems)].join('\n  '));
  process.exitCode = 1;
}
