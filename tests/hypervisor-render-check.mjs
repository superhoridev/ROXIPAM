// Renders the pages that show hypervisor-supplied strings, in Chromium, with the hostile values
// tests/hypervisor-security.php left in the database (guest, node, tag, pool, OS, hostname and
// e-mail fields, a server name, error messages and warnings carrying <img onerror>, <svg onload> and
// <script>; a Proxmox server whose token lacks VM.Audit and a Virtualizor server that answered an
// empty list, so the permission message, its fix, the guard and the stored counters render too),
// and asserts that none of it becomes markup: window.__xss stays unset, no injected element
// exists, and the hostile text is visible as text. Run by scripts/check-hypervisor-security.sh:
//
//   NODE_PATH=scripts/docs/node_modules node tests/hypervisor-render-check.mjs <render-state.json> [screenshot-dir]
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
{
  const panel = 'https://127.0.0.1:4085/';
  await context.route(panel + '**', route => route.fulfill({ contentType: 'text/html', body: '<p>panel</p>' }));
  const login = async label => {
    await page.evaluate(() => document.querySelectorAll('.toast').forEach(t => t.remove()));
    const [tab] = await Promise.all([context.waitForEvent('page'), page.click('#servers-list [data-server-login]')]);
    await tab.waitForURL(panel + '**', { timeout: 15000 }).catch(() => {});
    const r = { url: tab.url(), opener: await tab.evaluate(() => window.opener === null), toast: await page.locator('.toast').first().innerText() };
    await tab.close();
    ok(r.opener, `${label}: the tab has no link back to ROXIPAM`);
    return r;
  };
  const rows = await page.$$eval('#servers-list tbody tr', trs => trs.map(tr => [tr.querySelectorAll('[data-server-login]').length, tr.querySelectorAll('a[data-open-provider="server"]').length]));
  ok(rows.length > 0 && rows.every(([a, b]) => a === 1 && b === 1), `Virtualizor page: every server row has Login next to Open in Virtualizor (${JSON.stringify(rows)})`);
  if (process.argv[3]) await page.locator('#servers-list').screenshot({ path: `${process.argv[3]}/virtualizor-servers.png` });
  const signedIn = await login('Server Login');
  ok(signedIn.url === panel + 'stubtoken/index.php?as=stubsid' && /Opening Virtualizor session/.test(signedIn.toast), `Server Login: opens the panel's SSO session in a new tab (${JSON.stringify(signedIn)})`);
  await page.route('**/api/virtualizor/servers/*/sso', route => route.fulfill({ json: { url: panel, sso: false, reason: 'no <img src=x onerror="window.__xss=1"> session' } }));
  const fallback = await login('Server Login without a session');
  ok(fallback.url === panel && /login required/.test(fallback.toast) && fallback.toast.includes('no <img src=x'), `Server Login without a session: the login page, and why, as text (${JSON.stringify(fallback)})`);
  await inspect('Server Login without a session');
  await page.unroute('**/api/virtualizor/servers/*/sso');
  const readOnly = await browser.newContext({ serviceWorkers: 'block' });
  await readOnly.addCookies([{ name: cookieName, value: rest.join('='), url: state.base }]);
  const rp = await readOnly.newPage();
  await rp.route('**/virtualizor', async route => {
    const resp = await route.fetch();
    await route.fulfill({ response: resp, body: (await resp.text()).replace('data-can-execute="1"', 'data-can-execute="0"') });
  });
  await rp.goto(state.base + '/virtualizor', { waitUntil: 'networkidle' });
  const ro = await rp.evaluate(() => [document.querySelectorAll('[data-server-login]').length, document.querySelectorAll('#servers-list a[data-open-provider="server"]').length]);
  ok(ro[0] === 0 && ro[1] > 0, `Virtualizor page without execute: no Login, only Open in Virtualizor (${JSON.stringify(ro)})`);
  await readOnly.close();
}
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

// Phones: every row action reachable without horizontal scrolling, the console control on every
// guest row (enabled, or disabled with the reason shown), and the desktop layout left tabular.
console.log('== Render check: phone widths');
for (const [w, h] of [[390, 844], [360, 800]]) {
  const phone = await browser.newContext({ viewport: { width: w, height: h }, isMobile: true, hasTouch: true });
  await phone.addCookies([{ name: cookieName, value: rest.join('='), url: state.base }]);
  const pp = await phone.newPage();
  for (const [path, label, provider] of [['/proxmox', 'Proxmox', 'proxmox'], ['/virtualizor', 'Virtualizor', 'virtualizor']]) {
    const resp = await pp.goto(state.base + path, { waitUntil: 'networkidle' });
    ok(resp && resp.status() === 200, `${label} at ${w}px: answers 200`);
    await pp.waitForTimeout(400);
    const m = await pp.evaluate(() => {
      const vw = document.documentElement.clientWidth;
      const shown = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; };
      const actions = [...document.querySelectorAll('#servers-list .cell-actions .btn, #guest-list .pve-actions .btn, #vps-list .pve-actions .btn, #synced-list .pve-actions .btn')];
      const out = actions.filter(e => { const r = e.getBoundingClientRect(); return !shown(e) || r.left < -1 || r.right > vw + 1; }).map(e => (e.getAttribute('aria-label') || e.textContent).trim());
      const unlabelled = actions.filter(e => shown(e) && !e.textContent.trim()).length;
      const rows = [...document.querySelectorAll('#guest-list tbody tr:not(.virt-group), #vps-list tbody tr:not(.virt-group)')].filter(tr => tr.querySelector('.pve-actions'));
      const consoles = rows.map(tr => {
        const c = tr.querySelector('[data-row-console]');
        if (!c || !shown(c)) return 'missing';
        if (!c.disabled) return 'on';
        const why = c.nextElementSibling;
        return why && why.classList.contains('row-why') && shown(why) && why.textContent.trim().length > 10 ? 'off-explained' : 'off-silent';
      });
      return { sw: document.documentElement.scrollWidth, vw, n: actions.length, out, unlabelled, consoles,
        thead: [...document.querySelectorAll('#guest-list thead, #vps-list thead')].some(shown), xss: window.__xss };
    });
    ok(m.sw <= m.vw, `${label} at ${w}px: no horizontal scrolling (${m.sw} <= ${m.vw})`);
    ok(m.n > 0 && m.out.length === 0, `${label} at ${w}px: all ${m.n} row actions are on screen (${JSON.stringify(m.out)})`);
    ok(m.unlabelled === 0, `${label} at ${w}px: every row action has a visible label (${m.unlabelled} without)`);
    ok(m.consoles.length > 0 && !m.consoles.some(c => c === 'missing' || c === 'off-silent'), `${label} at ${w}px: every guest row shows its console, or why not (${JSON.stringify(m.consoles)})`);
    ok(!m.thead, `${label} at ${w}px: the guest table is stacked`);
    ok(m.xss === undefined, `${label} at ${w}px: no injected script ran`);
    await pp.route('**/api/' + provider + '/servers', async route => { await new Promise(r => setTimeout(r, 1500)); await route.continue(); });
    await pp.goto(state.base + path, { waitUntil: 'networkidle' });
    await pp.waitForTimeout(400);
    const late = await pp.evaluate(() => [...document.querySelectorAll('#guest-list tbody tr:not(.virt-group), #vps-list tbody tr:not(.virt-group)')]
      .filter(tr => tr.querySelector('.pve-actions')).map(tr => { const c = tr.querySelector('[data-row-console]'); return !c ? 'missing' : c.disabled ? 'off' : 'on'; }));
    await pp.unroute('**/api/' + provider + '/servers');
    const early = m.consoles.map(c => c === 'on' ? 'on' : c === 'missing' ? 'missing' : 'off');
    ok(early.includes('on') && JSON.stringify(late) === JSON.stringify(early), `${label} at ${w}px: guests answering before the servers end with the same console controls (${JSON.stringify(late)} vs ${JSON.stringify(early)})`);
    const gid = await pp.evaluate(() => { const a = document.querySelector('#guest-list .gd-open, #vps-list .gd-open'); return a ? Number(JSON.parse(a.getAttribute('data-args') || '[0]')[0]) : 0; });
    await pp.evaluate(([p, i]) => window.GuestPanel.open(p, i), [provider, gid]);
    await pp.waitForSelector('.gd-drawer .gd-body', { timeout: 15000 }).catch(() => {});
    await pp.waitForTimeout(300);
    const d = await pp.evaluate(() => {
      const dr = document.querySelector('.gd-drawer');
      const vw = document.documentElement.clientWidth;
      const r = dr ? dr.getBoundingClientRect() : null;
      const wide = dr ? [...dr.querySelectorAll('*')].filter(e => { const b = e.getBoundingClientRect(); return b.width && b.right > vw + 1; }).length : -1;
      return { left: r && r.left, right: r && r.right, vw, wide, console: !!dr && !!(dr.querySelector('[data-console]') || dr.querySelector('.gd-locked')) };
    });
    ok(d.left >= -1 && d.right <= d.vw + 1 && d.wide === 0, `${label} drawer at ${w}px: fits the screen (${d.left}..${d.right} of ${d.vw}, ${d.wide} wider elements)`);
    ok(d.console, `${label} drawer at ${w}px: shows the console button or its reason`);
    await pp.evaluate(() => window.GuestPanel.close());
  }
  await phone.close();
}
{
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(state.base + '/proxmox', { waitUntil: 'networkidle' });
  const dsk = await page.evaluate(() => ({
    thead: !!document.querySelector('#guest-list thead') && getComputedStyle(document.querySelector('#guest-list thead')).display !== 'none',
    labels: [...document.querySelectorAll('#guest-list .lbl-m, #guest-list .row-why')].filter(e => getComputedStyle(e).display !== 'none').length,
  }));
  ok(dsk.thead && dsk.labels === 0, `Desktop (1440px): the guest table keeps its header and icon-only actions (${dsk.labels} phone labels shown)`);
}

await browser.close();
console.log(`\n${checks} render checks, ${failures.length} failed.`);
process.exit(failures.length ? 1 : 0);
