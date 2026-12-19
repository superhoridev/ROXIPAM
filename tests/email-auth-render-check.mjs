// Drives the email sign-in pages in Chromium against the state tests/email-auth.php leaves (the real
// app, the SMTP sink, alice with email codes on, carol with an unverified address and a fresh link),
// at desktop (1280 px) and phone (375 px) widths:
//
//  - Security > Email for alice: the verified address and email codes on, with Turn off;
//  - Security > Email for carol: the unverified badge, the app-wide banner, and Turn on disabled with
//    the reason in words;
//  - the verification link: a confirm page that verifies nothing until the button is pressed (on the
//    phone pass), then says it is verified;
//  - the emailed-code sign-in: the password, then the challenge page in email mode (masked address,
//    resend waiting out its cooldown), the code read from the sink's last message signs in (desktop).
//
// Every page: no horizontal scrolling and no page errors.
//
//   NODE_PATH=scripts/docs/node_modules node tests/email-auth-render-check.mjs <render-state.json> [shots-dir]

import { mkdirSync, readFileSync, readdirSync, unlinkSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const stateFile = process.argv[2];
const state = JSON.parse(readFileSync(stateFile, 'utf8'));
const shots = process.argv[3] || null;
if (shots) mkdirSync(shots, { recursive: true });
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };
const cookieOf = (c) => { const [name, ...rest] = c.split('='); return { name, value: rest.join('='), url: state.base }; };
const lastMail = () => {
  const n = readdirSync(state.sink).filter(f => /^msg-\d+\.eml$/.test(f)).length;
  return n ? readFileSync(`${state.sink}/msg-${n}.eml`, 'utf8') : '';
};
const noScroll = (page) => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);

const browser = await chromium.launch();
try {
  for (const [label, viewport] of [['desktop', { width: 1280, height: 900 }], ['phone', { width: 375, height: 812 }]]) {
    const opts = { viewport, deviceScaleFactor: label === 'phone' ? 2 : 1 };
    const errors = [];

    const alice = await browser.newContext(opts);
    await alice.addCookies([cookieOf(state.cookie)]);
    let page = await alice.newPage();
    page.on('pageerror', e => errors.push(e.message));
    let res = await page.goto(`${state.base}/security`, { waitUntil: 'networkidle' });
    ok(res && res.status() === 200, `${label}: Security answers 200 for alice`);
    await page.locator('#em-off').waitFor({ timeout: 10000 });
    ok((await page.inputValue('#em-address')) === state.email, `${label}: alice's address is filled in`);
    ok(!(await page.locator('#em-resend').isVisible()), `${label}: no Send the link again for a verified address`);
    ok(/verified/i.test(await page.locator('#em-badge').innerText()), `${label}: and badged verified`);
    ok(await page.locator('.verify-strip').count() === 0, `${label}: no unverified banner for alice`);
    ok(await noScroll(page), `${label}: Security has no horizontal scrolling`);
    await page.locator('#email').scrollIntoViewIfNeeded();
    if (shots) await page.locator('#email').screenshot({ path: `${shots}/${label}-security-email-on.png` });
    await alice.close();

    const carol = await browser.newContext(opts);
    await carol.addCookies([cookieOf(state.carol)]);
    page = await carol.newPage();
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(`${state.base}/security`, { waitUntil: 'networkidle' });
    await page.locator('#em-on').waitFor({ timeout: 10000 });
    ok(await page.locator('#em-on').isDisabled(), `${label}: Turn on is disabled for an unverified address`);
    ok(/verify/i.test(await page.locator('#em-why').innerText()), `${label}: and says why`);
    ok(/unverified/i.test(await page.locator('#em-badge').innerText()), `${label}: badged unverified`);
    ok(await page.locator('#em-resend').isVisible(), `${label}: Send the link again is offered`);
    ok(await noScroll(page), `${label}: Security (unverified) has no horizontal scrolling`);
    if (shots) await page.screenshot({ path: `${shots}/${label}-security-email-unverified.png` });
    await page.goto(`${state.base}/`, { waitUntil: 'networkidle' });
    ok(await page.locator('.verify-strip').isVisible() && (await page.locator('.verify-strip').innerText()).includes('carol@example.com'), `${label}: the app's other pages show the unverified banner`);
    ok(await noScroll(page), `${label}: the dashboard with the banner has no horizontal scrolling`);
    if (shots) await page.screenshot({ path: `${shots}/${label}-unverified-banner.png` });

    res = await page.goto(`${state.base}/verify-email?token=${state.token}`, { waitUntil: 'networkidle' });
    await page.waitForTimeout(800);
    ok(res && res.status() === 200 && (await page.content()).includes('carol@example.com'), `${label}: the link opens a confirm page naming the address`);
    ok(await noScroll(page), `${label}: the confirm page has no horizontal scrolling`);
    if (shots) await page.screenshot({ path: `${shots}/${label}-verify-confirm.png` });
    if (label === 'phone') {
      await Promise.all([page.waitForNavigation(), page.click('#verify-btn')]);
      await page.waitForTimeout(800);
      ok(/verified/i.test(await page.locator('body').innerText()), `${label}: pressing Confirm verifies the address`);
      if (shots) await page.screenshot({ path: `${shots}/${label}-verify-done.png` });
    }
    await carol.close();

    const adm = await browser.newContext(opts);
    await adm.addCookies([cookieOf(state.admin)]);
    page = await adm.newPage();
    page.on('pageerror', e => errors.push(e.message));
    let dialogs = 0;
    page.on('dialog', d => { dialogs++; d.dismiss(); });
    await page.goto(`${state.base}/users`, { waitUntil: 'networkidle' });
    await page.locator('[data-edit]').first().waitFor({ timeout: 10000 });
    const row = page.locator('tr', { hasText: 'dave' });
    await row.hover();
    await row.locator('[data-edit]').click();
    await page.locator('#u-email').waitFor();
    ok((await page.inputValue('#u-email')).startsWith("o'x\"><img"), `${label}: a hostile address is shown as text in the edit form`);
    ok(!(await page.evaluate(() => window.__xss)) && dialogs === 0, `${label}: and runs nothing on the Users page`);
    ok(await noScroll(page), `${label}: Users has no horizontal scrolling`);
    if (shots) await page.screenshot({ path: `${shots}/${label}-users-email.png` });
    await adm.close();

    const anon = await browser.newContext(opts);
    page = await anon.newPage();
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(`${state.base}/login`, { waitUntil: 'networkidle' });
    await page.fill('#username', state.user);
    await page.fill('#password', state.password);
    await Promise.all([page.waitForNavigation(), page.click('button[type="submit"]')]);
    await page.waitForTimeout(800);
    ok(page.url().endsWith('/login/2fa'), `${label}: the password leads to the second step (${page.url()})`);
    const body = await page.locator('body').innerText();
    ok(body.includes('a•••@example.com') && !body.includes('alice@example.com'), `${label}: the challenge names the masked address only`);
    ok(await page.locator('#resend-btn').isDisabled(), `${label}: Send a new code waits out its cooldown`);
    ok(await noScroll(page), `${label}: the challenge page has no horizontal scrolling`);
    if (shots) await page.screenshot({ path: `${shots}/${label}-login-email-code.png` });
    if (label === 'desktop') {
      const code = (lastMail().match(/^Subject:[^\r\n]*?(\d{6})/m) || [])[1];
      ok(!!code, `${label}: the code reached the sink`);
      await Promise.all([page.waitForURL(u => new URL(u).pathname === '/', { timeout: 15000 }).catch(() => {}), page.fill('#code', code || '')]);
      ok(new URL(page.url()).pathname === '/', `${label}: the emailed code signs in (${page.url()})`);
    }
    await anon.close();
    ok(errors.length === 0, `${label}: no page errors: ${errors.join(' | ')}`);
  }
} finally {
  await browser.close();
  try { unlinkSync(stateFile); } catch { /* the PHP side waits for it to go */ }
}
console.log(`${checks} render checks, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
