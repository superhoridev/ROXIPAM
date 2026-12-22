// Renders the reservation, IP request and scan schedule UI in Chromium against the app
// tests/ip-lifecycle.php started, on a 390 px phone and a desktop: the Settings panels, the subnet
// edit dialog, the subnet page with its end dates and schedule, and the request flow from the client
// asking to staff approving. No script error, no horizontal scrolling, stored markup stays inert.
//
//   NODE_PATH=scripts/docs/node_modules node tests/ip-lifecycle-render-check.mjs <base> <admin cookie> <client cookie> <subnet id> [shots-dir]

import { mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const [base, adminCookie, clientCookie, subnet, shots] = process.argv.slice(2);
if (shots) mkdirSync(shots, { recursive: true });
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };
const day = n => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);

const browser = await chromium.launch();
try {
  for (const [label, viewport] of [['phone', { width: 390, height: 844 }], ['desktop', { width: 1280, height: 900 }]]) {
    console.log(`== Render check: address lifecycle (${label})`);
    const errors = [];
    const open = async cookie => {
      const context = await browser.newContext({ viewport, hasTouch: label === 'phone', isMobile: label === 'phone' });
      const [name, ...rest] = cookie.split('=');
      await context.addCookies([{ name, value: rest.join('='), url: base }]);
      const page = await context.newPage();
      page.on('pageerror', e => errors.push(String(e)));
      return page;
    };
    const shot = async (page, name) => { if (shots) { await page.waitForTimeout(300); await page.screenshot({ path: `${shots}/${name}-${label}.png` }); } };
    const fits = async (page, what) => ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `${label}: ${what} has no horizontal scrolling`);
    const inModal = async (page, what) => ok(await page.evaluate(() => [...document.querySelectorAll('.modal .input, .modal .select')].filter(e => e.offsetParent).every(e => { const b = e.getBoundingClientRect(); return b.left >= 0 && b.right <= window.innerWidth && b.width > 60; })), `${label}: every field of ${what} is on screen`);
    const saved = page => page.waitForSelector('.toast.ok', { timeout: 8000 }).then(() => page.evaluate(() => document.querySelectorAll('.toast').forEach(t => t.remove())), () => ok(false, `${label}: a save showed no confirmation`));

    const admin = await open(adminCookie);
    await admin.goto(`${base}/settings#reservations`);
    await admin.waitForSelector('#s_reservation_default_days');
    await admin.fill('#s_reservation_default_days', '14');
    await admin.selectOption('#s_reservation_expiry_action', 'alert');
    await admin.locator('#s_ip_requests_enabled').setChecked(true);
    await admin.fill('#s_ip_request_max_pending', '5');
    await admin.click('#save-settings');
    await saved(admin);
    const s = await admin.evaluate(() => API.get('/api/settings'));
    ok(s.reservation_default_days === '14' && s.reservation_expiry_action === 'alert' && s.ip_requests_enabled === 'true' && s.ip_request_max_pending === '5', `${label}: the settings page saves them: ${JSON.stringify(s)}`);
    await fits(admin, 'Settings');
    await admin.locator('#reservations').scrollIntoViewIfNeeded();
    await admin.evaluate(() => document.getElementById('reservations').scrollIntoView());
    await shot(admin, 'settings');

    await admin.goto(`${base}/subnets`);
    await admin.waitForSelector('[data-action="editSubnet"]');
    await admin.locator('tr', { hasText: 'Office' }).locator('[data-action="editSubnet"]').click();
    await admin.selectOption('#ss-mode', 'inherit');
    ok(!(await admin.isVisible('#ss-interval')), `${label}: the interval is hidden while the subnet follows Settings`);
    await admin.selectOption('#ss-mode', 'custom');
    await admin.selectOption('#ss-interval', '168h');
    ok(await admin.isVisible('#ss-interval') && !(await admin.isVisible('#ss-time')), `${label}: a weekly schedule has no time of day`);
    await admin.selectOption('#ss-interval', '24h');
    await admin.fill('#ss-time', '02:30');
    await admin.selectOption('#ss-type', 'deep');
    await inModal(admin, 'the subnet dialog');
    await shot(admin, 'subnet-edit');
    await admin.click('#sn-save');
    await saved(admin);
    await admin.waitForFunction(() => document.getElementById('subnets-table').innerText.includes('Daily at 02:30 UTC, Deep'), null, { timeout: 8000 }).catch(() => null);
    ok((await admin.locator('#subnets-table').innerText()).includes('Daily at 02:30 UTC, Deep'), `${label}: the list shows the schedule in effect`);
    await fits(admin, 'Subnets');
    await shot(admin, 'subnets');

    await admin.goto(`${base}/subnets/detail?id=${subnet}&status=expired`);
    await admin.waitForSelector('#ip-table tbody tr');
    ok(await admin.locator('#ip-table tbody tr').count() === 1 && (await admin.locator('#ip-table').innerText()).includes(`ended ${day(-2)}`), `${label}: an alert's link shows only the ended reservation`);
    await shot(admin, 'subnet-ended');
    await admin.selectOption('#sd-status', '');
    ok((await admin.locator('#ip-table').innerText()).includes(`until ${day(12)}`), `${label}: a running reservation shows its last day`);
    const free = admin.locator('#ip-table tbody tr').filter({ hasText: /192\.0\.2\.15\b/ });
    await free.locator('[data-action="editIp"]').click();
    ok(!(await admin.isVisible('#ip-until')), `${label}: a free address has no end date field`);
    await admin.selectOption('#ip-status', 'reserved');
    ok(await admin.inputValue('#ip-until') === day(14), `${label}: reserving fills in the default end date: ${await admin.inputValue('#ip-until')}`);
    await inModal(admin, 'the address dialog');
    await shot(admin, 'ip-edit');
    await admin.click('#ip-save');
    await saved(admin);
    const of15 = () => admin.evaluate(async id => { const x = (await API.get(`/api/subnets/${id}/ips?limit=1000`)).ips.find(i => i.ip === '192.0.2.15'); return [x.id, x.status, x.reserved_until].join(' '); }, subnet);
    ok((await of15()).endsWith(`reserved ${day(14)}`), `${label}: and saves it: ${await of15()}`);
    await admin.waitForFunction(d => document.getElementById('ip-table').innerText.includes(d), day(14));
    await free.locator('.sd-sel').check();
    await admin.click('#sd-bulk-reserve');
    await admin.fill('#bk-until', day(20));
    await shot(admin, 'bulk-reserve');
    await admin.click('#bk-yes');
    await saved(admin);
    ok((await of15()).endsWith(`reserved ${day(20)}`), `${label}: the bulk dialog sets another date: ${await of15()}`);
    await admin.goto(`${base}/ip/detail?id=${(await of15()).split(' ')[0]}`);
    await admin.waitForSelector('#ipd-info .res-until');
    ok((await admin.locator('#ipd-info .res-until').innerText()).toLowerCase().includes(day(20)), `${label}: the address page shows it`);
    await admin.evaluate(id => API.put('/api/ips/' + id, { status: 'free' }), Number((await of15()).split(' ')[0]));

    await admin.goto(`${base}/subnets/detail?id=${subnet}#scanning`);
    await admin.waitForSelector('#ss-mode');
    ok(await admin.inputValue('#ss-mode') === 'custom' && await admin.inputValue('#ss-time') === '02:30', `${label}: the subnet page has the same schedule`);
    ok((await admin.locator('#ss-now').innerText()).includes('its own schedule'), `${label}: and says where it comes from`);
    await admin.locator('#ss-mode').evaluate(e => e.closest('.panel').scrollIntoView());
    await shot(admin, 'subnet-schedule');
    await admin.selectOption('#ss-mode', 'off');
    await admin.click('#sd-save-schedule');
    await saved(admin);
    ok((await admin.evaluate(id => API.get('/api/subnets/' + id), subnet)).auto_scan_mode === 'off', `${label}: and saves on its own`);
    await fits(admin, 'the subnet page');

    const client = await open(clientCookie);
    await client.goto(`${base}/ip-requests`);
    await client.waitForSelector('#ipr-list table');
    ok(await client.locator('.nav-item[href="/ip-requests"]').count() === 1, `${label}: the client has IP Requests in the menu`);
    await client.click('#ipr-new');
    ok(JSON.stringify(await client.$$eval('#ipr-subnet option', o => o.map(x => x.textContent))) === '["Office"]', `${label}: only the open subnet is offered`);
    await client.fill('#ipr-host', `shop-${label}.example.com`);
    await client.fill('#ipr-why', 'Second web server for the shop.\nNeeds to be reachable by March.');
    await inModal(client, 'the request dialog');
    await shot(client, 'client-request');
    await client.click('#ipr-ok');
    await saved(client);
    await client.waitForFunction(h => document.getElementById('ipr-list').innerText.includes(h), `shop-${label}.example.com`);
    await fits(client, 'the client\'s request page');
    await shot(client, 'client-requests');

    await admin.goto(`${base}/ip-requests`);
    await admin.waitForSelector('[data-action="approveIpRequest"]');
    ok(Number(await admin.locator('.nav-count').textContent()) >= 1, `${label}: the menu counts what waits`);
    ok(await admin.evaluate(() => window.__xss === undefined && document.querySelectorAll('#ipr-list img').length === 0), `${label}: markup in a note stays text`);
    await fits(admin, 'the queue');
    await shot(admin, 'staff-queue');
    const row = admin.locator('#ipr-list tr', { hasText: `shop-${label}` });
    await row.locator('[data-action="approveIpRequest"]').click();
    ok(await admin.inputValue('#ipr-until') === day(14), `${label}: approving proposes the default end date`);
    await inModal(admin, 'the approve dialog');
    await shot(admin, 'staff-approve');
    await admin.click('#ipr-ok');
    await saved(admin);
    await client.reload();
    await client.waitForSelector('#ipr-list table');
    const mine = await client.locator('#ipr-list tr', { hasText: `shop-${label}` }).innerText();
    ok(/approved/i.test(mine) && /192\.0\.2\.\d+/.test(mine), `${label}: the client reads its address: ${mine}`);
    await shot(client, 'client-approved');

    ok(errors.length === 0, `${label}: no script error: ${errors.join(' | ')}`);
    await admin.context().close();
    await client.context().close();
  }
} finally {
  await browser.close();
}
console.log(`\n${checks} render checks, ${failures.length} failed.`);
process.exit(failures.length ? 1 : 0);
