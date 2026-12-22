// Renders the small-finishes pages in Chromium against the app tests/small-finishes.php started,
// and checks what only a browser shows: the dashboard, subnet list and subnet detail show Offline
// and Free as separate counts that add up, the Settings → Ping Monitor retention fields save and
// prune through the real page, and the Health page shows a stale-worker warning, an OK state with
// fresh thresholds, scanner nodes and queues with no secrets, with no script errors and no
// horizontal scrolling at desktop and phone widths. Run by tests/small-finishes.php:
//
//   NODE_PATH=scripts/docs/node_modules node tests/small-finishes-render-check.mjs <base> <cookie> [shots-dir]

import { mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const [base, cookie, shots] = process.argv.slice(2);
if (shots) mkdirSync(shots, { recursive: true });
const [cookieName, ...rest] = cookie.split('=');
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };

const browser = await chromium.launch();
try {
  for (const [label, viewport] of [['phone', { width: 390, height: 844 }], ['desktop', { width: 1280, height: 900 }]]) {
    const context = await browser.newContext({ viewport, hasTouch: label === 'phone', isMobile: label === 'phone' });
    await context.addCookies([{ name: cookieName, value: rest.join('='), url: base }]);
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    const noScroll = async (where) => {
      const fits = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
      ok(fits, `${where} (${label}): no horizontal scrolling`);
    };

    console.log(`== Render check: free counts dashboard (${label})`);
    await page.goto(`${base}/`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#stat-grid .stat', { timeout: 15000 });
    await page.waitForSelector('#subnet-usage .progress-text, #subnet-usage .empty', { timeout: 15000 }).catch(() => null);
    const cards = await page.$$eval('#stat-grid .stat', els => Object.fromEntries(els.map(e => [
      (e.querySelector('.stat-label')?.textContent || '').replace(/\s+/g, ' ').trim(),
      (e.querySelector('.stat-value')?.textContent || '').trim(),
    ])));
    for (const [name, want] of [['Total IPs', '10'], ['In Use', '2'], ['Reserved', '2'], ['Offline', '3'], ['Free', '3']]) {
      ok(cards[name] === want, `${label}: dashboard card ${name} is ${want} (${cards[name]})`);
    }
    ok(Number(cards['In Use']) + Number(cards['Reserved']) + Number(cards['Offline']) + Number(cards['Free']) === Number(cards['Total IPs']),
      `${label}: dashboard cards add up to Total IPs`);
    const usage = await page.locator('#subnet-usage').innerText();
    ok(usage.includes('Counts A') && usage.includes('1 in use · 1 reserved · 2 offline · 2 free'), `${label}: Counts A breakdown names offline and free separately: ${usage.replace(/\s+/g, ' ').slice(0, 180)}`);
    ok(usage.includes('Pool A') && usage.includes('1 offline · 1 free'), `${label}: Pool A breakdown names offline and free separately`);
    const statusOpts = await page.$$eval('#aip-status option', os => os.map(o => o.value));
    ok(statusOpts.includes('offline') && statusOpts.includes('free'), `${label}: the address filter offers Offline and Free`);
    await noScroll('dashboard');
    if (shots) await page.screenshot({ path: `${shots}/dashboard-${label}.png` });

    console.log(`== Render check: subnet list counts (${label})`);
    await page.goto(`${base}/subnets`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#subnets-table table tbody tr', { timeout: 15000 });
    const headers = await page.$$eval('#subnets-table thead th', ths => ths.map(t => t.textContent.trim()));
    ok(headers.includes('Offline') && headers.includes('Free'), `${label}: subnet list has Offline and Free columns: ${headers}`);
    const listRows = await page.$$eval('#subnets-table tbody tr', trs => Object.fromEntries(trs.map(tr => {
      const td = [...tr.querySelectorAll('td')].map(c => c.textContent.replace(/\s+/g, ' ').trim());
      return [td[0], td];
    })));
    ok(listRows['Counts A'] && listRows['Counts A'][3] === '1' && listRows['Counts A'][4] === '1' && listRows['Counts A'][5] === '2' && listRows['Counts A'][6] === '2',
      `${label}: Counts A row shows 1 in use, 1 reserved, 2 offline, 2 free: ${JSON.stringify(listRows['Counts A'])}`);
    ok(listRows['Pool A'] && listRows['Pool A'][5] === '1' && listRows['Pool A'][6] === '1', `${label}: Pool A row shows 1 offline, 1 free: ${JSON.stringify(listRows['Pool A'])}`);
    ok((listRows['Counts A']?.[2] || '').includes('4 assigned/reserved/offline'), `${label}: Counts A utilization says 4 assigned/reserved/offline: ${listRows['Counts A']?.[2]}`);
    await noScroll('subnet list');
    if (shots) await page.screenshot({ path: `${shots}/subnets-${label}.png` });

    console.log(`== Render check: subnet detail counts (${label})`);
    const subnetId = await page.evaluate(async () => {
      const subs = await API.get('/api/subnets');
      return subs.find(s => s.name === 'Counts A')?.id;
    });
    ok(Number(subnetId) > 0, `${label}: found Counts A subnet id`);
    await page.goto(`${base}/subnets/detail?id=${subnetId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#sd-stats .stat', { timeout: 15000 });
    await page.waitForSelector('#ip-table table tbody tr', { timeout: 15000 });
    const detail = await page.$$eval('#sd-stats .stat', els => Object.fromEntries(els.map(e => [
      (e.querySelector('.stat-label')?.textContent || '').replace(/\s+/g, ' ').trim(),
      (e.querySelector('.stat-value')?.textContent || '').trim(),
    ])));
    ok(detail['Tracked IPs'] === '6' && detail['In Use'] === '1' && detail['Reserved'] === '1' && detail['Offline'] === '2' && detail['Free'] === '2',
      `${label}: subnet detail stats show 6 total, 1 in use, 1 reserved, 2 offline, 2 free: ${JSON.stringify(detail)}`);
    ok((await page.locator('#sd-stats').innerText()).includes('held by hypervisor guests'), `${label}: Offline stat explains guest-held addresses`);
    await page.selectOption('#sd-status', 'offline');
    await page.waitForFunction(() => document.querySelectorAll('#ip-table tbody tr').length === 2, null, { timeout: 5000 }).catch(() => null);
    const offlineRows = await page.$$eval('#ip-table tbody tr', trs => trs.map(tr => tr.querySelector('td.ip-cell')?.textContent.trim()));
    ok(JSON.stringify(offlineRows) === JSON.stringify(['192.0.2.3', '192.0.2.4']), `${label}: Offline filter lists only the guest-held free addresses: ${JSON.stringify(offlineRows)}`);
    await page.selectOption('#sd-status', 'free');
    await page.waitForFunction(() => document.querySelectorAll('#ip-table tbody tr').length === 2, null, { timeout: 5000 }).catch(() => null);
    const freeRows = await page.$$eval('#ip-table tbody tr', trs => trs.map(tr => tr.querySelector('td.ip-cell')?.textContent.trim()));
    ok(JSON.stringify(freeRows) === JSON.stringify(['192.0.2.5', '192.0.2.6']), `${label}: Free filter lists only unheld free addresses: ${JSON.stringify(freeRows)}`);
    await page.selectOption('#sd-status', '');
    await noScroll('subnet detail');
    if (shots) await page.screenshot({ path: `${shots}/subnet-detail-${label}.png` });

    console.log(`== Render check: Settings retention and prune (${label})`);
    await page.goto(`${base}/settings`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#s_ping_history_keep_days', { timeout: 15000 });
    const panel = page.locator('.panel', { has: page.locator('#s_ping_history_keep_days') });
    ok((await panel.locator('.panel-title').textContent()).includes('Ping Monitor'), `${label}: retention fields sit in the Ping Monitor panel`);
    ok(await panel.locator('#s_ping_history_prune_enabled').count() === 1, `${label}: automatic pruning switch is present`);
    ok((await page.locator('label[for="s_ping_history_keep_days"]').textContent()).trim() === 'Keep ping history (days)', `${label}: keep days label`);
    ok((await page.locator('label[for="s_ping_history_max_rows"]').textContent()).trim() === 'Max rows (0 = no limit)', `${label}: max rows label`);
    ok(await panel.locator('#prune-ping-history').count() === 1, `${label}: Prune now button is present`);
    const healthPanel = page.locator('.panel', { has: page.locator('#s_health_worker_stale_seconds') });
    ok((await healthPanel.locator('.panel-title').textContent()).includes('Health'), `${label}: Health thresholds panel is present`);
    ok(await healthPanel.locator('a[href="/health"]').count() === 1, `${label}: the Health panel links to /health`);
    const fits = await page.evaluate(() => {
      const r = ['s_ping_history_keep_days', 's_ping_history_max_rows'].map(id => document.getElementById(id).getBoundingClientRect());
      return r.every(b => b.left >= 0 && b.right <= window.innerWidth && b.width > 40);
    });
    ok(fits, `${label}: the retention inputs fit on screen`);
    await noScroll('settings');
    if (shots) {
      await panel.evaluate(e => e.scrollIntoView({ block: 'start' }));
      await page.screenshot({ path: `${shots}/settings-retention-${label}.png` });
    }
    if (label === 'desktop') {
      await page.fill('#s_ping_history_keep_days', '15');
      await page.fill('#s_ping_history_max_rows', '500');
      await page.click('#save-settings');
      await page.waitForFunction(() => API.get('/api/settings').then(s => s.ping_history_keep_days === '15' && s.ping_history_max_rows === '500'), null, { timeout: 7000 }).catch(() => null);
      const saved = await page.evaluate(() => API.get('/api/settings'));
      ok(saved.ping_history_keep_days === '15' && saved.ping_history_max_rows === '500', `retention settings save through the page: ${saved.ping_history_keep_days}/${saved.ping_history_max_rows}`);
      await page.reload({ waitUntil: 'domcontentloaded' });
      await page.waitForSelector('#s_ping_history_keep_days', { timeout: 15000 });
      ok(await page.inputValue('#s_ping_history_keep_days') === '15' && await page.inputValue('#s_ping_history_max_rows') === '500', 'after a reload the saved retention limits show');
      await page.fill('#s_ping_history_keep_days', '30');
      await page.click('#prune-ping-history');
      await page.waitForSelector('.toast.err', { timeout: 5000 }).catch(() => null);
      const guardToasts = await page.locator('.toast.err').allInnerTexts();
      ok(guardToasts.some(t => t.includes('Save Changes before pruning')), `Prune now refuses unsaved retention edits: ${guardToasts.join(' | ')}`);
      ok(await page.locator('#cf-yes').count() === 0, 'and opens no confirmation while the edits are unsaved');
      await page.fill('#s_ping_history_keep_days', '15');
      await page.click('#prune-ping-history');
      await page.waitForSelector('#cf-yes', { timeout: 5000 });
      const confirmText = await page.locator('.modal').innerText();
      ok(confirmText.includes('keep 15 days, max 500 rows'), `Prune now confirms the exact saved limits: ${confirmText.replace(/\s+/g, ' ')}`);
      await page.click('#cf-yes');
      await page.waitForSelector('.toast.ok', { timeout: 5000 }).catch(() => null);
      const toasts = await page.locator('.toast.ok').allInnerTexts();
      ok(toasts.some(t => t.includes('Pruned')), `Prune now posts and shows the result: ${toasts.join(' | ')}`);
      if (shots) {
        const p2 = page.locator('.panel', { has: page.locator('#s_ping_history_keep_days') });
        await p2.evaluate(e => e.scrollIntoView({ block: 'start' }));
        await page.screenshot({ path: `${shots}/settings-retention-desktop-saved.png` });
      }
    }

    console.log(`== Render check: Health warnings and OK state (${label})`);
    await page.goto(`${base}/health`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#health-body .stat-grid', { timeout: 15000 });
    await page.waitForSelector('#health-warnings:not([hidden])', { timeout: 5000 }).catch(() => null);
    const overall = await page.$$eval('#health-body .stat', els => {
      const find = (name) => els.find(e => (e.querySelector('.stat-label')?.textContent || '').includes(name));
      const text = (e) => (e?.querySelector('.stat-value')?.textContent || '').trim();
      return { overall: text(find('Overall')), version: text(find('Version')), database: text(find('Database')) };
    });
    ok(overall.overall === 'WARNINGS', `${label}: Health Overall says WARNINGS while the worker is stale (${overall.overall})`);
    ok(overall.database === 'Connected', `${label}: Health database card says Connected`);
    ok(/^v\d+/.test(overall.version), `${label}: Health shows the app version (${overall.version})`);
    const warnText = (await page.locator('#health-warnings').innerText()).toLowerCase();
    ok(warnText.includes('warnings (1)') && warnText.includes('worker is stale'), `${label}: the stale worker warning is shown: ${warnText.replace(/\s+/g, ' ')}`);
    const services = (await page.locator('.panel', { hasText: 'Services' }).first().innerText()).toLowerCase();
    ok(services.includes('scan worker') && services.includes('stale') && services.includes('ping monitor') && services.includes('ok'), `${label}: Services shows worker Stale and ping monitor OK`);
    const healthText = (await page.locator('#health-body').innerText()).toLowerCase();
    for (const expected of ['Storage & Disk', 'Queues', 'Ping History', 'Scanner Nodes', 'edge-health', 'local', 'Online', 'Deploy queue', 'Keep days']) {
      ok(healthText.includes(expected.toLowerCase()), `${label}: Health page shows ${expected}`);
    }
    for (const forbidden of ['rxa_', 'secret-host.example', 'secret-user', 'secret-url.example', 'secret-error-text', 'token_hash']) {
      ok(!healthText.includes(forbidden), `${label}: Health page does not show ${forbidden}`);
    }
    const nodesTable = (await page.locator('.panel', { hasText: 'Scanner Nodes' }).last().innerText()).toLowerCase();
    ok(nodesTable.includes('edge-health') && nodesTable.includes('online'), `${label}: scanner node table shows edge-health Online: ${nodesTable.replace(/\s+/g, ' ').slice(0, 180)}`);
    ok(nodesTable.includes('2/2 online'), `${label}: node summary says 2/2 online`);
    await noScroll('health (warning)');
    if (shots) await page.screenshot({ path: `${shots}/health-warning-${label}.png` });

    const apiSet = async (value) => {
      await page.evaluate(async (v) => {
        await API.put('/api/settings', { health_worker_stale_seconds: v });
      }, value);
      await page.reload({ waitUntil: 'domcontentloaded' });
      await page.waitForSelector('#health-body .stat-grid', { timeout: 15000 });
    };
    await apiSet(3600);
    await page.waitForFunction(() => {
      const el = [...document.querySelectorAll('#health-body .stat')].find(e => (e.querySelector('.stat-label')?.textContent || '').includes('Overall'));
      return (el?.querySelector('.stat-value')?.textContent || '').trim() === 'OK';
    }, null, { timeout: 5000 }).catch(() => null);
    const okOverall = await page.$$eval('#health-body .stat', els => {
      const el = els.find(e => (e.querySelector('.stat-label')?.textContent || '').includes('Overall'));
      return (el?.querySelector('.stat-value')?.textContent || '').trim();
    });
    ok(okOverall === 'OK', `${label}: Health Overall says OK once the worker threshold is raised above its last run`);
    ok(await page.locator('#health-warnings').isHidden(), `${label}: warnings box is hidden in the OK state`);
    await noScroll('health (OK)');
    if (shots) await page.screenshot({ path: `${shots}/health-ok-${label}.png` });
    await apiSet(120);

    ok(errors.length === 0, `${label}: no script error: ${errors.join(' | ')}`);
    await context.close();
  }
} finally {
  await browser.close();
}
console.log(`\n${checks} render checks, ${failures.length} failed.`);
process.exit(failures.length ? 1 : 0);
