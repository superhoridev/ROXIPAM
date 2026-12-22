// Drives Settings > Notification delivery in Chromium against the state tests/notification-delivery.php
// leaves (the real app; one failed webhook with a hostile title in the log), at 1280 and 375 px:
//
//  - the stored webhook URL's path is nowhere in the page, the hostile title is text, not markup;
//  - switches show and hide their options; a changed event, digest time and recipient survive a save
//    and a reload; Generate makes a 64-character secret; Send test posts to the webhook and says so;
//  - no horizontal scrolling at phone width, and tap targets of the event switches at least 40 px;
//  - Settings read only: the form is disabled, no save or test button;
//  - /settings#notification-delivery scrolls to the panel; no CSP violation, no page error.
//
//   NODE_PATH=scripts/docs/node_modules node tests/notification-delivery-render-check.mjs <render-state.json> [shots-dir]

import { mkdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const state = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const shots = process.argv[3] || null;
if (shots) mkdirSync(shots, { recursive: true });
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };
const browser = await chromium.launch();

async function open(cookie, width) {
  const ctx = await browser.newContext({ viewport: { width, height: 900 }, serviceWorkers: 'block', hasTouch: width < 600 });
  const [name, ...v] = cookie.split('=');
  await ctx.addCookies([{ name, value: v.join('='), url: state.base }]);
  await ctx.route((u) => !u.href.startsWith(state.base), (r) => (/fontawesome|font-awesome|googleapis|gstatic/.test(r.request().url()) ? r.continue() : r.abort()));
  const page = await ctx.newPage();
  const problems = [];
  page.on('pageerror', (e) => problems.push(e.message));
  page.on('console', (m) => { if (/Content Security Policy/i.test(m.text())) problems.push(m.text()); });
  await page.goto(`${state.base}/settings#notification-delivery`);
  await page.waitForSelector('.nd-types [data-nd-type]');
  await page.waitForSelector('#nd-log table');
  await page.waitForSelector('#s_default_scan_type');
  await page.waitForTimeout(400);
  return { ctx, page, problems };
}
const shot = async (page, name) => { if (shots) await page.locator('#notification-delivery').screenshot({ path: `${shots}/${name}.png` }); };

for (const width of [1280, 375]) {
  const { ctx, page, problems } = await open(state.admin, width);
  const top = await page.locator('#notification-delivery').evaluate((e) => e.getBoundingClientRect().top);
  ok(top > -20 && top < 300, `${width}: the hash scrolls to the panel (${top})`);
  const html = await page.content();
  ok(state.secrets.every((s) => !html.includes(s)), `${width}: the webhook URL's path is not in the page`);
  ok(await page.locator('#nd-log img').count() === 0 && (await page.locator('#nd-log').innerText()).includes('<img src=x'), `${width}: a hostile title is shown as text`);
  await shot(page, `delivery-${width}`);
  const over = await page.evaluate(() => { const b = document.getElementById('notification-delivery'); return [document.documentElement.scrollWidth - window.innerWidth, b.scrollWidth - b.clientWidth]; });
  if (over[0] > 0) console.log(await page.evaluate(() => [...document.querySelectorAll('body *')].filter(e => e.getBoundingClientRect().right > innerWidth + 1).slice(0, 6).map(e => `${e.tagName}#${e.id}.${e.className} ${Math.round(e.getBoundingClientRect().right)}`)));
  ok(over[0] <= 0 && over[1] <= 0, `${width}: no horizontal scrolling (${over})`);
  if (width === 375) {
    const box = await page.locator('.nd-tick label').first().boundingBox();
    ok(box.width >= 40 && box.height >= 40, `375: event switches are easy to tap (${box.width}x${box.height})`);
  }
  ok(!(await page.locator('#nd-digest-wrap').isVisible()) && !(await page.locator('#nd-quiet-options').isVisible()), `${width}: options of what is off are hidden`);
  await page.selectOption('#nd-email-mode', 'digest');
  await page.check('#nd-quiet-enabled');
  ok(await page.locator('#nd-digest-wrap').isVisible() && await page.locator('#nd-quiet-options').isVisible(), `${width}: and shown once on`);
  await page.fill('#nd-digest-time', width === 375 ? '06:45' : '09:30');
  const tick = page.locator('[data-nd-type="exposure"][data-ch="email"]');
  const was = await tick.isChecked();
  await tick.setChecked(!was);
  await page.click('#nd-secret-new');
  ok(/^[0-9a-f]{64}$/.test(await page.inputValue('#nd-secret')), `${width}: Generate makes a secret`);
  await shot(page, `delivery-edited-${width}`);
  await page.click('#nd-save');
  await page.waitForSelector('.toast.ok');
  ok(await page.inputValue('#nd-secret') === '', `${width}: the secret is gone from the form after saving`);
  await page.reload();
  await page.waitForSelector('.nd-types [data-nd-type]');
  ok(await page.inputValue('#nd-digest-time') === (width === 375 ? '06:45' : '09:30') && await tick.isChecked() === !was && (await page.locator('#nd-addresses').inputValue()) === 'noc@example.com', `${width}: the choices survive a reload`);
  await page.click('#nd-test-webhook');
  await page.waitForSelector('#nd-test-result.ok');
  ok((await page.locator('#nd-test-result').innerText()).includes('HTTP 204'), `${width}: Send test says what the receiver answered`);
  await page.selectOption('#nd-email-mode', 'immediate');
  await page.uncheck('#nd-quiet-enabled');
  await page.click('#nd-save');
  await page.waitForSelector('.toast.ok');
  ok(problems.length === 0, `${width}: no page error or CSP violation: ${problems.join(' | ')}`);
  await ctx.close();
}
const { ctx, page, problems } = await open(state.operator, 1280);
ok(await page.locator('#nd-email-enabled').isDisabled() && await page.locator('#nd-save').count() === 0 && await page.locator('#nd-test-webhook').count() === 0, 'read only: nothing to change or send');
ok(!(await page.content()).includes('noc@example.com'), 'read only: addresses are masked');
ok(problems.length === 0, `read only: no page error: ${problems.join(' | ')}`);
await ctx.close();
await browser.close();
console.log(`\nRender: ${checks} checks, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
