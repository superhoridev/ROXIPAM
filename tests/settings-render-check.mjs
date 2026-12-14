// Renders Settings → Ping Monitor in Chromium against the app tests/ping-monitor.php started, and
// checks what only a browser shows: the Ping interval field sits in the Ping Monitor panel with its
// unit spelled out and a hint that follows the value, a stored 60 s reads as 1 minute, seconds and
// minutes both save as whole seconds, an out-of-range value is refused on the page with nothing
// saved, the page has no script error, and on a 390 px phone the field fits without horizontal
// scrolling. Run by tests/ping-monitor.php:
//
//   NODE_PATH=scripts/docs/node_modules node tests/settings-render-check.mjs <base> <cookie> [shots-dir]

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
    console.log(`== Render check: Settings → Ping Monitor (${label})`);
    const context = await browser.newContext({ viewport, hasTouch: label === 'phone', isMobile: label === 'phone' });
    await context.addCookies([{ name: cookieName, value: rest.join('='), url: base }]);
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    const stored = async () => (await page.evaluate(() => API.get('/api/settings'))).ping_monitor_interval;
    await page.goto(`${base}/settings`);
    await page.waitForSelector('#s_ping_interval', { timeout: 15000 });
    const panel = page.locator('.panel', { has: page.locator('#s_ping_interval') });
    ok((await panel.locator('.panel-title').textContent()).includes('Ping Monitor'), `${label}: the field is in the Ping Monitor panel`);
    ok(await panel.locator('#s_ping_monitor_enabled').count() === 1, `${label}: next to "Enable ping monitoring"`);
    ok((await page.locator('label[for="s_ping_interval"]').textContent()).trim() === 'Ping interval', `${label}: labelled "Ping interval"`);
    const unitLabels = await page.$$eval('#s_ping_interval_unit option', os => os.map(o => o.textContent));
    ok(JSON.stringify(unitLabels) === '["seconds","minutes"]', `${label}: the unit is spelled out: ${unitLabels}`);
    ok(await page.inputValue('#s_ping_interval') === '1' && await page.inputValue('#s_ping_interval_unit') === 'm', `${label}: a stored 60 s shows as 1 minute`);
    const hint = () => page.locator('#s_ping_interval_hint').innerText();
    ok((await hint()).includes('once every 1 minute.') && (await hint()).includes('Default 30 seconds'), `${label}: the hint names the interval and the default: ${await hint()}`);
    const fits = await page.evaluate(() => {
      const r = [document.getElementById('s_ping_interval'), document.getElementById('s_ping_interval_unit')].map(e => e.getBoundingClientRect());
      return { scroll: document.documentElement.scrollWidth <= window.innerWidth, inside: r.every(b => b.left >= 0 && b.right <= window.innerWidth && b.width > 40) };
    });
    ok(fits.scroll, `${label}: no horizontal scrolling`);
    ok(fits.inside, `${label}: the number and the unit are on screen`);
    if (shots) {
      await page.locator('#s_ping_monitor_enabled').evaluate(e => e.closest('.panel').scrollIntoView({ block: 'start' }));
      await page.screenshot({ path: `${shots}/ping-monitor-${label}.png` });
    }

    if (label === 'desktop') {
      await page.fill('#s_ping_interval', '45');
      await page.selectOption('#s_ping_interval_unit', 's');
      ok((await hint()).includes('once every 45 seconds.'), `the hint follows the value: ${await hint()}`);
      await page.click('#save-settings');
      await page.waitForSelector('.toast.ok', { timeout: 5000 }).catch(() => null);
      ok(await stored() === '45', `45 seconds saves as "45" (${await stored()})`);
      await page.fill('#s_ping_interval', '5');
      ok((await hint()).startsWith('Choose 10 seconds to 60 minutes.'), `5 s is flagged on the page: ${await hint()}`);
      await page.click('#save-settings');
      await page.waitForSelector('.toast.err', { timeout: 5000 }).catch(() => null);
      ok((await page.locator('.toast.err').allInnerTexts()).some(t => t.includes('Ping interval')), 'saving 5 s shows an error');
      ok(await stored() === '45', 'and saves nothing');
      await page.fill('#s_ping_interval', '61');
      await page.selectOption('#s_ping_interval_unit', 'm');
      ok((await hint()).startsWith('Choose 10 seconds to 60 minutes.'), '61 minutes is flagged too');
      await page.fill('#s_ping_interval', '2');
      await page.click('#save-settings');
      await page.waitForFunction(() => API.get('/api/settings').then(s => s.ping_monitor_interval === '120'), null, { timeout: 5000 }).catch(() => null);
      ok(await stored() === '120', `2 minutes saves as "120" (${await stored()})`);
      await page.reload();
      await page.waitForSelector('#s_ping_interval');
      ok(await page.inputValue('#s_ping_interval') === '2' && await page.inputValue('#s_ping_interval_unit') === 'm', 'after a reload it reads 2 minutes');
      if (shots) await panel.screenshot({ path: `${shots}/ping-monitor-desktop-2min.png` });
    }
    ok(errors.length === 0, `${label}: no script error: ${errors.join(' | ')}`);
    await context.close();
  }
} finally {
  await browser.close();
}
console.log(`\n${checks} render checks, ${failures.length} failed.`);
process.exit(failures.length ? 1 : 0);
