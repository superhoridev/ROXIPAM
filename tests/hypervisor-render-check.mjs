// Renders the pages that show hypervisor-supplied strings, in Chromium, with the hostile values
// tests/hypervisor-security.php left in the database (guest, node, tag, pool, OS, hostname and
// e-mail fields, a server name, error messages and warnings carrying <img onerror>, <svg onload> and
// <script>; a Proxmox server whose token lacks VM.Audit and a Virtualizor server that answered an
// empty list, so the permission message, its fix, the guard and the stored counters render too),
// and asserts that none of it becomes markup: window.__xss stays unset, no injected element
// exists, and the hostile text is visible as text. Run by scripts/check-hypervisor-security.sh:
//
//   NODE_PATH=scripts/docs/node_modules node tests/hypervisor-render-check.mjs <render-state.json>
//
// Playwright comes from scripts/docs (cd scripts/docs && npm ci && npx playwright install chromium).

import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const state = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const [cookieName, ...rest] = state.cookie.split('=');
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };

const browser = await chromium.launch();
const context = await browser.newContext();
await context.addCookies([{ name: cookieName, value: rest.join('='), url: state.base }]);
const page = await context.newPage();
const dialogs = [];
page.on('dialog', d => { dialogs.push(d.message()); d.dismiss(); });

async function inspect(label) {
  await page.waitForTimeout(400);
  const r = await page.evaluate(() => ({
    xss: window.__xss,
    injected: document.querySelectorAll('img[src="x"], svg[onload], [onerror]').length,
    scripts: [...document.scripts].filter(s => s.textContent.includes('__xss')).length,
    text: document.body.innerText + '\n' + [...document.querySelectorAll('textarea, input')].map(e => e.value).join('\n'),
  }));
  ok(r.xss === undefined, `${label}: no injected script ran (window.__xss = ${r.xss})`);
  ok(r.injected === 0, `${label}: no injected element in the DOM (${r.injected})`);
  ok(r.scripts === 0, `${label}: no injected <script> in the DOM`);
  return r.text;
}

const visit = async (path, label, expect) => {
  const resp = await page.goto(state.base + path, { waitUntil: 'networkidle' });
  ok(resp && resp.status() === 200, `${label}: ${path} answers 200 (${resp && resp.status()})`);
  const text = await inspect(label);
  for (const e of expect) ok(text.includes(e), `${label}: shows the hostile value as text: ${e}`);
};

const openLinks = async (label, provider, kinds) => {
  const links = await page.$$eval('a[data-open-provider]', as => as.map(a => ({ kind: a.dataset.openProvider, href: a.getAttribute('href'), rel: a.rel, target: a.target, text: (a.textContent + ' ' + (a.title || '')).trim() })));
  for (const kind of kinds) ok(links.some(l => l.kind === kind), `${label}: has an Open in ${provider} link on a ${kind} row (found: ${links.map(l => l.kind).join(",")})`);
  ok(links.length > 0 && links.every(l => /^https:\/\//.test(l.href) && /noopener/.test(l.rel) && /noreferrer/.test(l.rel) && l.target === '_blank'),
    `${label}: every Open in ${provider} link is https, a new tab, noopener noreferrer`);
  ok(links.every(l => !/ticket|PVEVNC|PVEAuthCookie|apikey|adminapikey/i.test(l.href)), `${label}: no Open in ${provider} link carries a ticket or credential`);
  ok(links.every(l => l.text.includes(`Open in ${provider}`)), `${label}: each link says Open in ${provider}`);
};

console.log('== Render check: hypervisor strings in Chromium');
await visit('/proxmox', 'Proxmox page', ['web<img src=x onerror=', 'pve9<img src=x onerror=', 'perm<img src=x onerror=',
  'lacks VM.Audit on /vms', "pveum acl modify /vms --tokens 'narrow@pve!agent' --roles PVEAuditor"]);
const permRow = await page.evaluate(() => {
  const tr = [...document.querySelectorAll('#servers-list tr')].find(r => r.innerText.includes('perm<img'));
  return tr ? [...tr.cells].map(c => c.innerText.trim()) : null;
});
ok(permRow && /^[1-9]\d*$/.test(permRow[2]), `Proxmox page: the server without VM.Audit still shows its stored guest count (${permRow && permRow[2]})`);
ok(permRow && /no permission/i.test(permRow[5]), `Proxmox page: its sync badge reads No permission`);
ok(permRow && /[1-9]\d* VMs, [1-9]\d* CTs/.test(permRow[5]), `Proxmox page: and its stored VMs and CTs (${permRow && permRow[5].split('\n').slice(0, 3).join(' / ')})`);
await openLinks('Proxmox page', 'Proxmox', ['server', 'guest']);
for (const id of state.guest_ids) {
  await page.evaluate(gid => window.pveIps && window.pveIps(gid), id);
  await inspect(`Proxmox IP editor of guest record ${id}`);
  await page.evaluate(() => window.Modal && window.Modal.close());
}
for (const [provider, id] of state.details || []) {
  await page.goto(state.base + '/' + provider, { waitUntil: 'networkidle' });
  await page.evaluate(([p, gid]) => window.GuestPanel && window.GuestPanel.open(p, gid), [provider, id]);
  await page.waitForSelector('.gd-drawer .gd-body', { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(300);
  const box = await page.$('.gd-drawer svg');
  if (box) { const b = await box.boundingBox(); if (b) await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2); }
  const text = await inspect(`Guest detail drawer, ${provider} record ${id}`);
  ok(/Usage over time/.test(text), `Guest detail drawer, ${provider} record ${id}: rendered`);
  const out = await page.$$eval('.gd-drawer a[data-open-provider="guest"]', as => as.map(a => ({ href: a.getAttribute('href'), rel: a.rel })));
  ok(out.length === 1 && /^https:\/\//.test(out[0].href) && /noopener/.test(out[0].rel), `Guest detail drawer, ${provider} record ${id}: one Open in link, https and noopener`);
  if (provider === 'proxmox' && id === state.details[0][1]) {
    ok(text.includes('note <img src=x onerror=') && text.includes("it's <script>"), 'Proxmox drawer: the hostile description shows as text');
    ok(text.includes('web<img src=x onerror='), 'Proxmox drawer: the hostile guest name shows as text');
  }
  if (provider === 'virtualizor' && id === state.details[2][1]) {
    ok(text.includes('Rack 4 <img src=x onerror=') && text.includes(`it's "quoted"`), 'Virtualizor drawer: the hostile note shows as text');
  }
  await page.evaluate(() => window.GuestPanel.close());
}
{
  const [[, ga], [, gb]] = state.details;
  await page.goto(state.base + '/proxmox', { waitUntil: 'networkidle' });
  await page.evaluate(id => window.GuestPanel.open('proxmox', id), ga);
  await page.waitForSelector('.gd-drawer #gd-notes', { timeout: 15000 }).catch(() => {});
  const hasEditors = await page.$('.gd-drawer #gd-notes') && await page.$('.gd-drawer #gd-tags');
  ok(!!hasEditors, 'Drafts: the Proxmox drawer has note and tag editors');
  if (hasEditors) {
    await page.fill('.gd-drawer #gd-notes', 'draft note A');
    await page.fill('.gd-drawer #gd-tags', 'draft-a');
    await page.click('.gd-drawer [data-metric="mem"]');
    await page.click('.gd-drawer [data-tf="day"]');
    await page.waitForTimeout(800);
    const kept = await page.evaluate(() => [document.querySelector('#gd-notes').value, document.querySelector('#gd-tags').value]);
    ok(kept[0] === 'draft note A' && kept[1] === 'draft-a', `Drafts: unsaved notes and tags survive a metric and timeframe change (${JSON.stringify(kept)})`);
    let release;
    const held = new Promise(r => { release = r; });
    await page.route('**/api/proxmox/guests/*/notes', async route => { await held; await route.continue(); });
    await page.click('.gd-drawer [data-save="notes"]');
    await page.evaluate(id => window.GuestPanel.open('proxmox', id), gb);
    await page.waitForSelector('.gd-drawer #gd-notes', { timeout: 15000 }).catch(() => {});
    const before = await page.evaluate(() => document.querySelector('#gd-notes') && document.querySelector('#gd-notes').value);
    release();
    await page.waitForTimeout(1500);
    const after = await page.evaluate(() => [document.querySelector('#gd-notes') && document.querySelector('#gd-notes').value, document.querySelector('.gd-meta').textContent]);
    ok(after[0] === before && after[0] !== 'draft note A', `Stale save: a save of guest A that completes while guest B is open does not change B's panel (${JSON.stringify(after[0]).slice(0, 60)})`);
    await page.unroute('**/api/proxmox/guests/*/notes');
  }
  await page.evaluate(() => window.GuestPanel.close());
}
await visit('/virtualizor', 'Virtualizor page', ['host<img src=x onerror=', 'Virtualizor returned an empty VPS list', 'Nothing was reconciled']);
await openLinks('Virtualizor page', 'Virtualizor', ['server', 'guest']);
await page.evaluate(() => document.querySelectorAll('.tab, [data-tab]').forEach(t => t.click()));
await inspect('Virtualizor page, every tab');
await openLinks('Virtualizor page, every tab', 'Virtualizor', ['server']);
await visit(`/ip/detail?id=${state.ip_id}`, 'IP detail (Virtualizor VPS)', ['<img src=x onerror=']);
await visit(`/ip/detail?id=${state.pve_ip_id}`, 'IP detail (Proxmox guest)', ['web<img src=x onerror=']);
await visit('/audit', 'Audit log', []);
await visit('/alerts', 'Alerts', []);
await visit('/history', 'History', []);
await visit('/', 'Dashboard', []);
ok(dialogs.length === 0, `no alert() or other dialog opened (${dialogs.length})`);

await browser.close();
console.log(`\n${checks} render checks, ${failures.length} failed.`);
process.exit(failures.length ? 1 : 0);
