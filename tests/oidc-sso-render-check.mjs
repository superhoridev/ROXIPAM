// Drives the single sign-on pages in Chromium against the state tests/oidc-sso.php leaves (the real
// app, the fake identity provider, tenant A with Google, Microsoft, GitHub and a generic provider
// whose button text is markup), at desktop (1280 px) and phone (375 px) widths:
//
//  - the sign-in page: a button per provider, the hostile text as text, and a click on it that goes
//    through the provider and comes back signed in, under the app's CSP;
//  - Settings > Single sign-on for the admin: the provider cards, Test, adding a provider with the
//    password, single sign-on only refused without a linked account, the linked accounts, deleting;
//    and no panel for a role that only has Settings write;
//  - Security > Single sign-on: linking and unlinking.
//
// Every page: no horizontal scrolling, no page errors, no markup from data.
//
//   NODE_PATH=scripts/docs/node_modules node tests/oidc-sso-render-check.mjs <render-state.json> [shots-dir]

import { mkdirSync, readFileSync, unlinkSync } from 'node:fs';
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
const noScroll = (page) => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);

const browser = await chromium.launch();
try {
  for (const [label, viewport] of [['desktop', { width: 1280, height: 900 }], ['phone', { width: 375, height: 812 }]]) {
    const errors = [];
    const open = async (cookie) => {
      const context = await browser.newContext({ viewport, deviceScaleFactor: label === 'phone' ? 2 : 1, ignoreHTTPSErrors: true, serviceWorkers: 'block' });
      if (cookie) await context.addCookies([cookieOf(cookie)]);
      const page = await context.newPage();
      page.setDefaultTimeout(15000);
      page.on('pageerror', e => errors.push(e.message));
      page.on('console', m => { if (/Content Security Policy/.test(m.text())) errors.push(m.text()); });
      return page;
    };
    const shot = async (page, name, target) => { if (shots) await (target || page).screenshot({ path: `${shots}/${label}-${name}.png` }); };
    const clean = async (page, what) => {
      ok(await noScroll(page), `${label}: ${what} has no horizontal scrolling`);
      ok(await page.evaluate(() => !window.__xss && !document.querySelector('img[onerror]')), `${label}: ${what} shows data as text, not markup`);
    };

    let page = await open(null);
    await page.goto(`${state.base}/login?next=/subnets`, { waitUntil: 'networkidle' });
    await page.waitForTimeout(700);
    ok(await page.locator('[data-sso]').count() === 4, `${label}: a button per provider`);
    ok((await page.locator('[data-sso="corp"]').textContent()).trim() === state.label, `${label}: the hostile button text is shown as text`);
    const boxes = await page.locator('[data-sso]').evaluateAll(els => els.map(e => e.getBoundingClientRect().height));
    ok(boxes.every(h => h >= 36), `${label}: the buttons are big enough to tap (${boxes.join(', ')})`);
    await clean(page, 'the sign-in page');
    await shot(page, 'login');
    await page.click('[data-sso="corp"]');
    await page.waitForURL(u => u.pathname === '/subnets').catch(() => {});
    ok(new URL(page.url()).pathname === '/subnets', `${label}: the button signs in through the provider and lands on the page asked for (${page.url()})`);
    await page.goto(`${state.base}/security`, { waitUntil: 'networkidle' });
    await page.locator('#sso-body [data-sso-unlink="corp"]').waitFor();
    ok(await page.locator('#sso-body [data-sso-link]').count() === 3, `${label}: Security lists the linked provider and three to link`);
    await clean(page, 'Security');
    await page.locator('#sso').scrollIntoViewIfNeeded();
    await shot(page, 'security', page.locator('#sso'));
    await page.click('#sso-body [data-sso-unlink="corp"]');
    await page.fill('#ra-pass', state.password);
    await page.click('#ra-yes');
    await page.waitForURL(u => u.pathname === '/login').catch(() => {});
    await page.context().close();

    page = await open(state.viewer);
    await page.goto(`${state.base}/security`, { waitUntil: 'networkidle' });
    await page.locator('#sso-body [data-sso-link="corp"]').waitFor();
    await page.click('#sso-body [data-sso-link="corp"]');
    ok(await page.locator('#ra-pass').isVisible(), `${label}: linking asks for the password first`);
    await page.click('#ra-no');
    await page.context().close();

    page = await open(state.setter);
    await page.goto(`${state.base}/settings`, { waitUntil: 'networkidle' });
    ok(await page.locator('#sso').count() === 0, `${label}: no Single sign-on panel for a role with Settings write only`);
    await page.context().close();

    page = await open(state.admin);
    await page.goto(`${state.base}/settings#sso`, { waitUntil: 'networkidle' });
    await page.locator('.sso-card').first().waitFor();
    ok(await page.locator('.sso-card').count() === 4, `${label}: a card per provider`);
    ok((await page.locator('.sso-card').nth(0).innerText()).includes('/auth/oidc/google/callback'), `${label}: with its callback address`);
    await clean(page, 'Settings');
    await shot(page, 'settings', page.locator('#sso'));
    const corp = page.locator('.sso-card', { hasText: '/auth/oidc/corp/callback' });
    await corp.locator('[data-act="test"]').click();
    await corp.locator('.mail-result.ok').waitFor();
    ok(/signing key/.test(await corp.locator('[data-result]').innerText()), `${label}: Test reports the keys it found`);
    await page.click('[data-add="oidc"]');
    await page.locator('#sso-form').waitFor();
    ok((await page.locator('#sso-new-uris').innerText()).includes('/auth/oidc/oidc/callback'), `${label}: the form shows the callback address to register`);
    await page.fill('#sso-slug', 'temp');
    ok((await page.locator('#sso-new-uris').innerText()).includes('/auth/oidc/temp/callback'), `${label}: and follows the name`);
    await page.fill('#sso-issuer', 'https://id.example.com');
    await page.fill('#sso-client', 'temp-client');
    await page.waitForTimeout(700);
    await clean(page, 'the provider form');
    ok(await page.evaluate(() => { const f = document.getElementById('sso-form'); return f.scrollWidth <= f.clientWidth; }), `${label}: the form fits its dialog`);
    await shot(page, 'provider-form');
    await page.fill('#sso-pass', state.password);
    await page.click('#sso-yes');
    await page.locator('#sso-form').waitFor({ state: 'detached' });
    ok(await page.locator('.sso-card').count() === 5, `${label}: the provider is added`);
    const temp = page.locator('.sso-card', { hasText: '/auth/oidc/temp/callback' });
    await temp.locator('[data-act="delete"]').click();
    await page.fill('#sso-pass', state.password);
    await page.click('#sso-yes');
    await temp.waitFor({ state: 'detached' });
    ok(await page.locator('.sso-card').count() === 4, `${label}: and deleted`);
    await corp.locator('[data-act="links"]').click();
    await page.locator('#modal, .modal').first().waitFor();
    await page.waitForTimeout(400);
    await clean(page, 'the linked accounts');
    await page.locator('[data-action="closeModal"]').last().click();
    await page.locator('#sso-password-login').click();
    await page.locator('#sso-proof').waitFor();
    await page.fill('#sso-pass', state.password);
    await page.click('#sso-yes');
    await page.locator('.toast', { hasText: 'lock yourself out' }).first().waitFor().catch(() => {});
    ok(await page.locator('.toast', { hasText: 'lock yourself out' }).count() > 0, `${label}: turning passwords off without a linked account is refused with the reason`);
    ok(await page.locator('#sso-password-login').isChecked(), `${label}: and the switch stays on`);
    await page.context().close();
    ok(errors.length === 0, `${label}: no page or CSP errors: ${errors.join(' | ')}`);
  }
} finally {
  await browser.close();
  try { unlinkSync(stateFile); } catch { /* the PHP side waits for it to go */ }
}
console.log(`${checks} render checks, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
