// Renders the pages that show scan details, in Chromium, with the hostile values tests/scan-depth.php
// left in the database (an HTTP title, TLS subject, product, version, MAC vendor, OS match, host
// script output and a manual OS carrying <script>, <img onerror> and <svg onload>), and asserts that
// none of it becomes markup: window.__xss stays unset, no injected element exists, and the hostile
// text is visible as text. It also renders the badge of every OS key and checks that its icon is a
// Font Awesome 6.7.2 Free icon (the class is in the core or brands part of the vendored all.min.css, the
// glyph resolves in the Brands or Free font) and that the badge carries a title and aria-label.
// Run by scripts/check-scan-depth.sh:
//
//   NODE_PATH=scripts/docs/node_modules node tests/scan-depth-render-check.mjs <render-state.json>
//
// Playwright comes from scripts/docs (cd scripts/docs && npm ci && npx playwright install chromium).

import { readFileSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const state = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const shots = process.env.SCAN_DEPTH_SCREENSHOTS || '';
const [cookieName, ...rest] = state.cookie.split('=');
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };

const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
await context.addCookies([{ name: cookieName, value: rest.join('='), url: state.base }]);
const page = await context.newPage();
const dialogs = [];
page.on('dialog', d => { dialogs.push(d.message()); d.dismiss(); });
const pageErrors = [];
page.on('pageerror', e => pageErrors.push(String(e)));

async function inspect(label) {
  await page.waitForTimeout(500);
  const r = await page.evaluate(() => ({
    xss: window.__xss,
    injected: document.querySelectorAll('img[src="x"], svg[onload], [onerror], [onmouseover]').length + [...document.querySelectorAll('b, i')].filter(e => /^(lab|MariaDB|title)$/.test(e.textContent)).length,
    scripts: [...document.scripts].filter(s => s.textContent.includes('__xss')).length,
    text: document.body.innerText + '\n' + [...document.querySelectorAll('[title]')].map(e => e.getAttribute('title')).join('\n'),
  }));
  ok(r.xss === undefined, `${label}: no injected script ran (window.__xss = ${r.xss})`);
  ok(r.injected === 0, `${label}: no injected element in the DOM (${r.injected})`);
  ok(r.scripts === 0, `${label}: no injected <script> in the DOM`);
  return r.text;
}

const visit = async (path, label, expect, before) => {
  const resp = await page.goto(state.base + path, { waitUntil: 'networkidle' });
  ok(resp && resp.status() === 200, `${label}: ${path} answers 200 (${resp && resp.status()})`);
  await page.waitForTimeout(400);
  if (before) await before();
  const text = await inspect(label);
  for (const e of expect) ok(text.toLowerCase().includes(e.toLowerCase()), `${label}: shows the hostile value as text: ${e}`);
  return text;
};
const shot = async name => { if (shots) { mkdirSync(shots, { recursive: true }); await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true }); } };

console.log('== Render check: scan details in Chromium');
const ipText = await visit(`/ip/detail?id=${state.ip}`, 'IP detail', [
  '<script>window.__xss=13</script>', 'commonName=<svg onload=window.__xss=15>.example.com', 'Evil <img src=x onerror=window.__xss=11> Corp',
  'Linux 5.0 - 5.14 <img src=x onerror=window.__xss=19>', '02:00:5E:10:00:01', 'PostgreSQL DB', 'ntpd 4.2.8p15<script>',
], async () => {
  const n = await page.$$eval('.port-toggle', bs => { bs.forEach(b => b.click()); return bs.length; });
  ok(n >= 3, `IP detail: expandable port rows (${n})`);
  const open = await page.$$eval('.port-extra', rs => rs.filter(r => !r.hidden).length);
  ok(open === n, `IP detail: every port row expands (${open} of ${n})`);
  const exp = await page.$$eval('.port-toggle', bs => bs.every(b => b.getAttribute('aria-expanded') === 'true'));
  ok(exp, 'IP detail: the toggles say aria-expanded="true"');
});
ok(/Ubuntu/.test(ipText) && /scan/i.test(ipText), 'IP detail: the OS badge reads Ubuntu and names its source');
ok(ipText.includes('SHA256:AAAAexamplekeyfingerprint') || ipText.includes('ssl-cert'), 'IP detail: script output is shown in the expanded rows');
const inline = await page.$$eval('[onclick], [onload], [onmouseover]', es => es.length);
ok(inline === 0, `IP detail: no inline event handlers (${inline})`);
await shot('ip-detail-ports');
await visit(`/ip/detail?id=${state.ip_manual}`, 'IP detail (manual hostile OS)', ['<img src=x onerror=window.__xss=30>', 'Microsoft Terminal Services']);
await visit(`/subnets/detail?id=${state.subnet}`, 'Subnet detail', ['TEST-NET-1 <b>lab</b>', 'ssh', '<img src=x onerror=window.__xss=30>']);
await shot('subnet-detail');
const dash = await visit('/', 'Dashboard', ['Services Found', 'ssh', 'OpenSSH']);
ok(/open ports \(\d+ UDP\) on \d+ hosts/.test(dash), 'Dashboard: the services summary is filled in');
await shot('dashboard');
await visit('/history', 'History', ['opened 5432/tcp postgresql PostgreSQL DB 16.1']);

console.log('== Render check: OS badges and Font Awesome 6.7.2 Free icons');
const sheetText = await (await fetch(state.base + '/assets/vendor/fontawesome/css/all.min.css')).text().catch(() => '');
const brandsAt = sheetText.indexOf(':host,:root{--fa-style-family-brands');
const css = brandsAt > 0 ? { solid: sheetText.slice(0, brandsAt), brands: sheetText.slice(brandsAt) } : null;
ok(css && /Font Awesome Free 6\.7\.2 /.test(sheetText) && css.solid.length > 10000 && css.brands.length > 10000, 'the panel serves the Font Awesome 6.7.2 stylesheet');
await page.goto(state.base + '/', { waitUntil: 'networkidle' });
const badges = await page.evaluate(keys => {
  const host = document.createElement('div');
  host.id = 'os-badge-gallery';
  host.style.cssText = 'display:flex;flex-wrap:wrap;gap:8px;padding:16px;background:var(--void, #000);position:fixed;left:0;top:0;right:0;z-index:9999';
  document.body.prepend(host);
  return keys.map(k => {
    host.insertAdjacentHTML('beforeend', osBadge(k));
    const b = host.lastElementChild;
    const i = b.querySelector('i');
    const before = getComputedStyle(i, '::before');
    return { key: k, cls: i.className, title: b.getAttribute('title'), aria: b.getAttribute('aria-label'), dataOs: b.dataset.os,
      content: before.content, font: before.fontFamily || getComputedStyle(i).fontFamily, weight: getComputedStyle(i).fontWeight, width: i.getBoundingClientRect().width, color: getComputedStyle(b).color };
  });
}, state.icons.map(i => i.key));
await page.evaluate(() => document.fonts.ready);
for (const b of badges) {
  const want = state.icons.find(i => i.key === b.key);
  ok(b.cls === `fa-${want.style} fa-${want.icon}`, `${b.key}: the badge uses fa-${want.style} fa-${want.icon} (${b.cls})`);
  ok(b.title && b.aria && b.aria.startsWith('Operating system: ') && b.dataOs === b.key, `${b.key}: the badge has a title and an aria-label (${b.title} / ${b.aria})`);
  ok(b.content && b.content !== 'none' && b.content !== 'normal' && b.content !== '""', `${b.key}: fa-${want.icon} has a glyph (${JSON.stringify(b.content)})`);
  ok(want.style === 'brands' ? /Font Awesome 6 Brands/.test(b.font) : /Font Awesome 6 Free/.test(b.font) && Number(b.weight) === 900, `${b.key}: the glyph comes from the ${want.style === 'brands' ? 'Brands' : 'Free Solid'} font (${b.font}, ${b.weight})`);
  if (css) {
    const sheet = want.style === 'brands' ? css.brands : css.solid;
    ok(new RegExp(`\\.fa-${want.icon}[,{]`).test(sheet), `${b.key}: .fa-${want.icon} is defined in Font Awesome 6.7.2 ${want.style === 'brands' ? '(brands part)' : '(core part)'}`);
    if (want.style === 'solid') ok(!new RegExp(`\\.fa-${want.icon}[,{]`).test(css.brands), `${b.key}: fa-${want.icon} is not a brands-only icon`);
  }
}
ok(new Set(badges.map(b => b.cls)).size >= badges.length - 2, 'the OS keys use distinct icons (at most two shared)');
const hostile = await page.evaluate(() => {
  const d = document.createElement('div');
  d.innerHTML = osBadge('<img src=x onerror=window.__xss=50>') + osBadge('constructor') + osBadge('__proto__');
  document.body.append(d);
  return { imgs: d.querySelectorAll('img').length, text: d.textContent };
});
await page.waitForTimeout(200);
ok(hostile.imgs === 0 && hostile.text.includes('<img src=x onerror=window.__xss=50>') && hostile.text.includes('constructor'), 'osBadge() escapes an unknown OS and ignores prototype keys');
ok(await page.evaluate(() => window.__xss) === undefined, 'no injected script ran from a hostile OS badge');
if (shots) { const g = await page.$('#os-badge-gallery'); if (g) await g.screenshot({ path: `${shots}/os-badges.png` }); }

ok(dialogs.length === 0, `no alert() or other dialog opened (${dialogs.length})`);
ok(pageErrors.length === 0, `no page script errors (${pageErrors.slice(0, 3).join(' | ')})`);
await browser.close();
if (failures.length) {
  console.log(`\nFAIL: render check, ${failures.length} of ${checks} checks failed`);
  process.exit(1);
}
console.log(`\nPASS: render check, ${checks} checks`);
