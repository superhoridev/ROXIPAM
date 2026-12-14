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
    text: document.body.innerText,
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
for (const id of state.guest_ids) {
  await page.evaluate(gid => window.pveIps && window.pveIps(gid), id);
  await inspect(`Proxmox IP editor of guest record ${id}`);
  await page.evaluate(() => window.Modal && window.Modal.close());
}
await visit('/virtualizor', 'Virtualizor page', ['host<img src=x onerror=', 'Virtualizor returned an empty VPS list', 'Nothing was reconciled']);
await page.evaluate(() => document.querySelectorAll('.tab, [data-tab]').forEach(t => t.click()));
await inspect('Virtualizor page, every tab');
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
