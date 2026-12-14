// Drives the subnet page in Chromium against the state tests/free-guard.php leaves (the real app,
// fake Proxmox, Virtualizor stub): the edit form refuses to free a running guest's address and says
// why, keeps a stopped guest's address as offline and says so, the list then shows it as Offline and
// Expected offline, and the selection bar's Set free with a running guest in it changes nothing and
// lists the blocked address. Run by scripts/check-free-guard.sh:
//
//   NODE_PATH=scripts/docs/node_modules node tests/free-guard-render-check.mjs <render-state.json> [shots-dir]
//
// Playwright comes from scripts/docs (cd scripts/docs && npm ci && npx playwright install chromium).

import { mkdirSync, readFileSync, unlinkSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const stateFile = process.argv[2];
const state = JSON.parse(readFileSync(stateFile, 'utf8'));
const shots = process.argv[3] || null;
if (shots) mkdirSync(shots, { recursive: true });
const [cookieName, ...rest] = state.cookie.split('=');
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };

const browser = await chromium.launch();
try {
  for (const [label, viewport] of [['desktop', { width: 1440, height: 900 }], ['phone', { width: 390, height: 844 }]]) {
    const context = await browser.newContext({ viewport, deviceScaleFactor: label === 'phone' ? 2 : 1 });
    await context.addCookies([{ name: cookieName, value: rest.join('='), url: state.base }]);
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    const shot = async name => { if (shots) await page.screenshot({ path: `${shots}/${label}-${name}.png` }); };
    const rowOf = ip => page.locator('#ip-table tr', { has: page.locator('td.ip-cell', { hasText: new RegExp(`^${ip.replace(/\./g, '\\.')}\\b`) }) });
    const modalText = async () => (await page.locator('#app-modal .modal').innerText()).replace(/\s+/g, ' ').toLowerCase();
    const closeModal = async () => { await page.locator('#app-modal .modal-foot .btn-primary, #app-modal .modal-close').first().click(); await page.waitForTimeout(200); };

    const resp = await page.goto(`${state.base}/subnets/detail?id=${state.subnet}`, { waitUntil: 'networkidle' });
    ok(resp && resp.status() === 200, `${label}: the subnet page answers 200`);
    await page.locator('#ip-table td.ip-cell').first().waitFor();

    if (label === 'desktop') {
      await rowOf('192.0.2.10').locator('button[title="Edit"]').click();
      const note = (await page.locator('.ip-guest-note').innerText()).toLowerCase();
      ok(note.includes('web-agent') && note.includes('pve-lab') && note.includes('asks'), `${label}: the edit form says whose address it is and that freeing asks first: ${note}`);
      await page.selectOption('#ip-status', 'free');
      await shot('edit-running');
      await page.click('#ip-save');
      await page.locator('#app-modal .free-checks').waitFor();
      let t = await modalText();
      ok(t.includes('not freed') && t.includes('nothing was changed') && t.includes('web-agent') && t.includes('pve-lab') && t.includes('running'), `${label}: the refusal names guest, server and state: ${t}`);
      ok(t.includes('asked pve-lab just now'), `${label}: the refusal says it was a live answer`);
      await shot('refusal-running');
      await closeModal();

      await rowOf('192.0.2.20').locator('button[title="Edit"]').click();
      await page.selectOption('#ip-status', 'free');
      await page.click('#ip-save');
      await page.locator('#app-modal .free-checks').waitFor();
      t = await modalText();
      ok(t.includes('kept, marked offline') && t.includes('app-cloudinit') && t.includes('not gone') && t.includes('offline instead of free'), `${label}: the stopped guest's address is kept as offline and the modal says so: ${t}`);
      await shot('offline-result');
      await closeModal();
      await page.waitForTimeout(500);
      const row = (await rowOf('192.0.2.20').innerText()).replace(/\s+/g, ' ').toLowerCase();
      ok(row.includes('offline') && row.includes('expected offline') && !/\bfree\b/.test(row), `${label}: the list shows the address as Offline, Expected offline, never Free: ${row}`);
      await rowOf('192.0.2.20').scrollIntoViewIfNeeded();
      await shot('offline-row');

      const orphan = (await rowOf('192.0.2.50').innerText()).replace(/\s+/g, ' ').toLowerCase();
      ok(orphan.includes('orphaned') && orphan.includes('offline') && !/\bfree\b/.test(orphan), `${label}: an orphaned link kept for a stopped guest reads Offline, never Free: ${orphan}`);
      await rowOf('192.0.2.50').locator('button[title="Edit"]').click();
      const oopts = await page.$$eval('#ip-status option', os => os.map(o => [o.value, o.selected]));
      ok(oopts[0][0] === '' && oopts[0][1], `${label}: and edits as "offline (keep)": ${JSON.stringify(oopts)}`);
      await page.locator('#app-modal .modal-close').click();
      await page.waitForTimeout(200);
      await page.selectOption('#sd-status', 'free');
      const freeList = (await page.locator('#ip-table').innerText()).toLowerCase();
      ok(!freeList.includes('192.0.2.50') && !freeList.includes('192.0.2.20'), `${label}: the Free filter leaves out guest addresses`);
      await page.selectOption('#sd-status', 'offline');
      const offList = (await page.locator('#ip-table').innerText()).toLowerCase();
      ok(offList.includes('192.0.2.50') && offList.includes('192.0.2.20'), `${label}: the Offline filter lists them`);
      await page.selectOption('#sd-status', '');
      await rowOf('192.0.2.20').locator('button[title="Edit"]').click();
      const opts = await page.$$eval('#ip-status option', os => os.map(o => [o.value, o.textContent, o.selected]));
      ok(opts[0][0] === '' && opts[0][2] && /offline/.test(opts[0][1]) && opts.some(o => o[0] === 'free' && /release/.test(o[1])), `${label}: an offline guest address edits as "offline (keep)" with an explicit "free: release" choice: ${JSON.stringify(opts)}`);
      await page.fill('#ip-host', 'app2.example.test');
      await page.click('#ip-save');
      await page.waitForTimeout(600);
      ok(!(await page.locator('#app-modal .free-checks').count()), `${label}: a hostname-only edit of that address saves without a hypervisor check`);
    }

    for (const ip of ['192.0.2.10', '192.0.2.99']) await rowOf(ip).locator('.sd-sel').check();
    const bar = page.locator('#sd-bulk');
    ok(await bar.isVisible(), `${label}: selecting addresses opens the selection bar`);
    ok((await bar.innerText()).includes('2'), `${label}: the bar counts the selection`);
    await shot('bulk-bar');
    await page.click('#sd-bulk-free');
    ok((await modalText()).includes('belong to hypervisor guests'), `${label}: the confirmation says guest addresses are asked first`);
    await shot('bulk-confirm');
    await page.click('#bk-yes');
    await page.locator('#app-modal .free-checks').waitFor();
    const t = await modalText();
    ok(t.includes('nothing was changed') && t.includes('1 of 2') && t.includes('192.0.2.10') && t.includes('running') && !t.includes('192.0.2.99:'), `${label}: the bulk refusal lists only the blocked address: ${t}`);
    await shot('bulk-refusal');
    await closeModal();
    const plain = (await rowOf('192.0.2.99').innerText()).replace(/\s+/g, ' ').toLowerCase();
    ok(plain.includes('in use'), `${label}: the free-able address in the refused bulk was not freed: ${plain}`);
    ok(errors.length === 0, `${label}: no page error: ${errors.join(' | ')}`);
    await context.close();
  }
} finally {
  await browser.close();
  try { unlinkSync(stateFile); } catch {}
}
console.log(`render check: ${checks} checks, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
