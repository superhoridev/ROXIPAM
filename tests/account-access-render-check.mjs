// Drives the account and access pages in Chromium against the state tests/account-access.php leaves (the
// real app on http://localhost, so passkeys work), at desktop (1280 px) and phone (375 px) widths:
//
//  - Security: the session list, signing one out, making an API key (shown once), revoking it, and the
//    revoked list;
//  - Users: the role picker with custom roles and what a role may do, a user's sessions; what a
//    delegated manager is offered;
//  - Permissions: every role with what it grants;
//  - Settings > Sign-in Policy: requiring two-factor sign-in, the count, clients, the days of grace;
//  - the two-factor setup page: an authenticator app with recovery codes, a passkey (virtual
//    authenticator), signing out;
//  - the dashboard of a custom role that may see little, and the reminder during the days of grace.
//
// Every page: no horizontal scrolling, no page errors, and hostile names shown as text.
//
//   NODE_PATH=scripts/docs/node_modules node tests/account-access-render-check.mjs <render-state.json> [shots-dir]

import { createHmac } from 'node:crypto';
import { mkdirSync, readFileSync, unlinkSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const stateFile = process.argv[2];
const state = JSON.parse(readFileSync(stateFile, 'utf8'));
const shots = process.argv[3] || null;
if (shots) mkdirSync(shots, { recursive: true });
let checks = 0;
let current = null;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };
const cookieOf = (c) => { const [name, ...rest] = c.split('='); return { name, value: rest.join('='), url: state.base }; };
const noScroll = (page) => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
const totp = (secret) => {
  const bits = [...secret.replace(/[\s=]/g, '')].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = createHmac('sha1', key).update(msg).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
};

const browser = await chromium.launch();
try {
  for (const [label, short, viewport] of [['desktop', 'desk', { width: 1280, height: 900 }], ['phone', 'phone', { width: 375, height: 812 }]]) {
    const opts = { viewport, deviceScaleFactor: label === 'phone' ? 2 : 1 };
    const errors = [];
    const open = async (cookie) => {
      const ctx = await browser.newContext(opts);
      if (cookie) await ctx.addCookies([cookieOf(cookie)]);
      const page = await ctx.newPage();
      current = page;
      page.on('pageerror', e => errors.push(`${page.url()}: ${e.message}`));
      return [ctx, page];
    };
    const shot = async (target, name) => { if (shots) await target.screenshot({ path: `${shots}/${label}-${name}.png` }); };
    const fits = async (page, what) => {
      const wide = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth ? [] : [...document.querySelectorAll('body *')].filter(e => e.getBoundingClientRect().right > window.innerWidth + 1 && !e.closest('.table-wrap')).map(e => [Math.round(e.getBoundingClientRect().right), `${e.tagName}.${e.className}#${e.id} ${e.children.length ? '' : (e.textContent || '').slice(0, 40)}`]).sort((a, b) => b[0] - a[0]).slice(0, 5).map(x => x.join(' ')));
      ok(await noScroll(page), `${label}: ${what} has no horizontal scrolling (${wide.join(', ')})`);
    };
    const clean = async (page, what) => ok(!(await page.evaluate(() => window.__xss)), `${label}: ${what} runs nothing from a name`);
    const settle = (page) => page.waitForTimeout(700);

    let [ctx, page] = await open(state.admin);
    await page.goto(`${state.base}/security`, { waitUntil: 'networkidle' });
    await page.locator('#se-list tbody tr').first().waitFor();
    ok(await page.locator('#se-list .badge-green', { hasText: 'This browser' }).count() === 1, `${label}: Security marks this browser`);
    await page.locator('#ak-list tbody tr').first().waitFor();
    ok(await page.locator('#ak-list tbody tr').count() >= 2, `${label}: the API keys are listed`);
    await fits(page, 'Security');
    await clean(page, 'Security');
    await page.locator('#sessions').scrollIntoViewIfNeeded();
    await shot(page.locator('#sessions'), 'security-sessions');
    await page.click('#ak-add');
    ok(await page.evaluate(() => document.activeElement && document.activeElement.id) === 'ak-name', `${label}: the new-key dialog focuses the name field straight away`);
    await page.fill('#ak-name', `${label} script`);
    await page.fill('#ak-pass', state.password);
    ok(await page.inputValue('#ak-name') === `${label} script` && await page.inputValue('#ak-pass') === state.password, `${label}: the new-key dialog keeps the name and password in their own fields`);
    await shot(page, 'api-key-new');
    await page.click('button[form="ak-form"]');
    await page.locator('#ak-value').waitFor();
    ok(/^roxy_[0-9a-f]{48}$/.test(await page.locator('#ak-value').innerText()), `${label}: the new key is shown`);
    await settle(page);
    await fits(page, 'the new key');
    await shot(page, 'api-key-shown-once');
    await page.click('#ak-ok');
    const keyRow = page.locator('#ak-list tr', { hasText: `${label} script` });
    await keyRow.locator('button').click();
    await page.locator('.modal button', { hasText: 'Revoke' }).last().click();
    await keyRow.waitFor({ state: 'detached' });
    ok(true, `${label}: revoking takes it off the list`);
    await page.check('#ak-revoked');
    await keyRow.waitFor();
    ok(/revoked/i.test(await keyRow.innerText()), `${label}: Show revoked keys brings it back as revoked`);
    await shot(page.locator('#apikeys'), 'security-api-keys');

    await page.goto(`${state.base}/permissions`, { waitUntil: 'networkidle' });
    await page.locator('.role-row').first().waitFor();
    ok(await page.locator('.role-row').count() >= 6, `${label}: Permissions lists every role`);
    ok(/Subnets\s*R/.test(await page.locator(`.role-row[data-role="${state.role}"]`).innerText()), `${label}: with what a custom role grants`);
    await fits(page, 'Permissions');
    await clean(page, 'Permissions');
    await shot(page, 'permissions-roles');
    await page.click(`.role-row[data-role="${state.role}"]`);
    await settle(page);
    await shot(page, 'permissions-edit');

    await page.goto(`${state.base}/users`, { waitUntil: 'networkidle' });
    await page.locator('[data-edit]').first().waitFor();
    await fits(page, 'Users');
    await clean(page, 'Users');
    await shot(page, 'users');
    const vera = page.locator('tr', { hasText: 'vera' }).first();
    await vera.hover();
    await vera.locator('[data-edit]').click();
    await page.locator('#u-role').waitFor();
    ok((await page.locator('#u-role option').allInnerTexts()).some(t => t.includes('Night Shift') && t.includes('(custom)')), `${label}: the role picker offers the custom role`);
    await page.selectOption('#u-role', state.role);
    ok(/Reads: Subnets\./.test(await page.locator('#u-role-hint').innerText()), `${label}: and says what it may do`);
    await settle(page);
    await fits(page, 'the user form');
    await clean(page, 'the user form');
    await shot(page, 'user-role-picker');
    await page.goto(`${state.base}/users`, { waitUntil: 'networkidle' });
    await vera.hover();
    await vera.locator('button[title="Sessions"]').click();
    await page.locator('#us-list tbody tr').first().waitFor();
    await settle(page);
    await fits(page, "a user's sessions");
    await clean(page, "a user's sessions");
    await shot(page, 'user-sessions');
    const before = await page.locator('#us-list tbody tr').count();
    await page.locator('#us-list [data-session]').first().click();
    await page.waitForFunction((n) => document.querySelectorAll('#us-list tbody tr').length === n, before - 1);
    ok(true, `${label}: signing one out takes it off the list`);

    await page.goto(`${state.base}/settings`, { waitUntil: 'networkidle' });
    await page.locator('#sip-state .badge').waitFor();
    await page.locator('#sign-in-policy').scrollIntoViewIfNeeded();
    ok(await page.locator('#sip-clients-wrap').isHidden(), `${label}: the clients choice shows only with All users`);
    await page.selectOption('#sip-mode', 'all');
    ok(await page.locator('#sip-clients-wrap').isVisible() && /\d+ accounts? ha/.test(await page.locator('#sip-missing').innerText()), `${label}: choosing All users counts who has no second step`);
    await page.fill('#sip-grace', '7');
    await fits(page, 'Settings');
    await shot(page.locator('#sign-in-policy'), 'settings-sign-in-policy');
    await page.click('#sip-save');
    await settle(page);
    await shot(page, 'settings-policy-confirm');
    await page.locator('.modal button', { hasText: 'Require it' }).click();
    await page.locator('#sip-state', { hasText: 'Required for everyone' }).waitFor();

    const [lctx, lpage] = await open(state.limited);
    await lpage.goto(`${state.base}/`, { waitUntil: 'networkidle' });
    ok(await lpage.locator('#policy-strip').isVisible(), `${label}: the reminder shows during the days of grace`);
    await settle(lpage);
    await fits(lpage, 'the dashboard of a custom role');
    await shot(lpage, 'dashboard-custom-role');
    ok(!/permission/i.test(await lpage.locator('body').innerText()), `${label}: and no refusals on it`);
    await lctx.close();

    const [hctx, hpage] = await open(state.helpdesk);
    await hpage.goto(`${state.base}/users`, { waitUntil: 'networkidle' });
    await hpage.locator('[data-edit]').first().waitFor();
    ok(await hpage.locator('button[title="Sessions"]').count() === 0, `${label}: a delegated manager gets no Sessions button`);
    const nils = hpage.locator('tr', { hasText: 'nils' }).first();
    await nils.hover();
    await nils.locator('[data-edit]').click();
    await hpage.locator('#u-role').waitFor();
    const offered = await hpage.locator('#u-role option').evaluateAll(o => o.map(x => x.value));
    ok(!offered.includes('admin') && !offered.includes('operator') && offered.includes(state.role), `${label}: and is offered only roles within their own: ${offered.join(', ')}`);
    await hctx.close();

    await page.goto(`${state.base}/settings#sign-in-policy`, { waitUntil: 'networkidle' });
    await page.locator('#sip-state .badge').waitFor();
    await page.fill('#sip-grace', '0');
    await page.click('#sip-save');
    await page.waitForTimeout(1000);

    const signIn = async (p, user) => {
      await p.goto(`${state.base}/login?next=/security`, { waitUntil: 'networkidle' });
      await p.fill('#username', user);
      await p.fill('#password', state.password);
      await Promise.all([p.waitForURL(u => !u.pathname.startsWith('/login')), p.click('button[type="submit"]')]);
      await p.waitForLoadState('networkidle');
    };
    const [tctx, tpage] = await open(null);
    await signIn(tpage, `${short}-totp`);
    ok(new URL(tpage.url()).pathname === '/two-factor-setup', `${label}: a sign-in without a second step lands on the setup page (${tpage.url()})`);
    await tpage.locator('#tfs-totp:enabled').waitFor();
    await fits(tpage, 'the setup page');
    await shot(tpage, 'setup-choose');
    await tpage.click('#tfs-totp');
    await tpage.locator('#tfs-code-form').waitFor({ state: 'visible' });
    await tpage.waitForFunction(() => document.getElementById('tfs-qr').naturalWidth > 0);
    await fits(tpage, 'the authenticator step');
    await shot(tpage, 'setup-authenticator');
    await tpage.fill('#tfs-code', '000000');
    await tpage.click('#tfs-verify');
    await tpage.locator('#tfs-err.show').waitFor();
    ok(await tpage.locator('#tfs-code-form').isVisible(), `${label}: a wrong code says so and stays`);
    await tpage.fill('#tfs-code', totp(await tpage.locator('#tfs-secret').innerText()));
    await tpage.click('#tfs-verify');
    await tpage.locator('#tfs-codes').waitFor({ state: 'visible' });
    ok(await tpage.locator('#tfs-code-list span').count() >= 8, `${label}: the recovery codes are shown`);
    await fits(tpage, 'the recovery codes');
    await shot(tpage, 'setup-recovery-codes');
    await Promise.all([tpage.waitForURL(u => u.pathname === '/security'), tpage.click('#tfs-done')]);
    await tpage.waitForLoadState('networkidle');
    ok(await tpage.locator('#policy-note').isVisible(), `${label}: then on to the page asked for, with the policy named`);
    await shot(tpage, 'security-policy-note');
    await tctx.close();

    const [kctx, kpage] = await open(null);
    const cdp = await kctx.newCDPSession(kpage);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
    await signIn(kpage, `${short}-key`);
    await kpage.locator('#tfs-passkey').waitFor({ state: 'visible' });
    await Promise.all([kpage.waitForURL(u => u.pathname === '/security'), kpage.click('#tfs-passkey')]);
    ok(true, `${label}: a passkey does it in one step`);
    await kctx.close();
    const [pctx, ppage] = await open(null);
    await ppage.goto(`${state.base}/login`, { waitUntil: 'networkidle' });
    await ppage.fill('#username', `${short}-key`);
    await ppage.fill('#password', state.password);
    await Promise.all([ppage.waitForNavigation(), ppage.click('button[type="submit"]')]);
    await settle(ppage);
    ok((await ppage.locator('body').innerText()).includes('sign in with your passkey'), `${label}: after that the password alone is refused, with what to do`);
    await fits(ppage, 'the refusal');
    await shot(ppage, 'login-passkey-needed');
    await pctx.close();

    const [gctx, gpage] = await open(null);
    await signIn(gpage, `${short}-gone`);
    await gpage.click('#tfs-out');
    await gpage.waitForURL(u => u.pathname === '/login');
    ok(true, `${label}: Sign out works from the setup page`);
    await gctx.close();

    await page.goto(`${state.base}/settings#sign-in-policy`, { waitUntil: 'networkidle' });
    await page.locator('#sip-state .badge').waitFor();
    await page.selectOption('#sip-mode', 'off');
    await page.click('#sip-save');
    await page.locator('#sip-state', { hasText: 'optional' }).waitFor();
    await ctx.close();
    ok(errors.length === 0, `${label}: no page errors: ${errors.join(' | ')}`);
  }
} catch (e) {
  failures.push(e.message);
  console.log(`  FAIL ${e.stack}\n  at ${current?.url()}`);
  if (shots && current) await current.screenshot({ path: `${shots}/failed.png` }).catch(() => {});
} finally {
  await browser.close();
  try { unlinkSync(stateFile); } catch { /* the PHP side waits for it to go */ }
}
console.log(`${checks} render checks, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
