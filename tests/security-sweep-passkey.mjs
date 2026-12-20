// ROX-117 #2 in Chromium with a virtual authenticator, for tests/security-sweep.php:
//   node tests/security-sweep-passkey.mjs <base on localhost> <username> <password>
// With only the user's session it tries to plant a passkey (Passkeys.register without the password),
// lets the user change the password, and tries to sign in with whatever was planted. Then it adds a
// passkey the right way (with the password) and signs in with it. Prints one line: RESULT {json}.
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const [base, user, password] = process.argv.slice(2);
const newPassword = password + '-changed';
const out = { attacker: null, planted: null, after_password_change: null, legit: null, legit_signin: null };

const browser = await chromium.launch();
try {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
  } });
  const count = async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length;
  const api = (method, path, body) => page.evaluate(async ([method, path, body]) => {
    const r = await fetch(path, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, json: await r.json().catch(() => null) };
  }, [method, path, body]);
  const signIn = async (pw) => {
    await page.goto(base + '/login');
    await page.fill('#username', user);
    await page.fill('#password', pw);
    await Promise.all([page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 15000 }), page.click('button[type=submit]')]);
  };
  const me = async () => {
    for (let i = 0; i < 20; i++) {
      try {
        await page.waitForLoadState('load');
        const r = await api('GET', '/api/auth/me');
        return r.status === 200 && r.json ? r.json.username : null;
      } catch (e) {
        await page.waitForTimeout(250);
      }
    }
    return null;
  };
  // The login page offers passkeys through autofill (conditional UI), which the virtual
  // authenticator may answer on its own; otherwise ask explicitly.
  const passkeySignIn = async () => {
    await page.goto(base + '/login');
    await page.waitForTimeout(1500);
    let who = await me();
    if (who) return who;
    const r = await page.evaluate(() => Passkeys.signIn().then(() => 'ok', (e) => 'error: ' + (e && e.message))).catch((e) => 'navigated: ' + e.message);
    who = await me();
    return who || r;
  };

  // The attacker holds the session only.
  await signIn(password);
  await page.goto(base + '/security');
  out.attacker = await page.evaluate(() => Passkeys.register('attacker-key').then(() => 'registered', (e) => 'error: ' + (e && e.message)));
  out.planted = await count();

  // The victim changes the password, which ends every other session.
  const ch = await api('PUT', '/api/auth/password', { currentPassword: password, newPassword });
  if (ch.status !== 200) throw new Error('password change failed: ' + ch.status);
  await api('POST', '/api/auth/logout');
  out.after_password_change = out.planted > 0 ? await passkeySignIn() : 'no passkey planted';
  await api('POST', '/api/auth/logout');

  // The owner adds a passkey with the password, and it works.
  await signIn(newPassword);
  await page.goto(base + '/security');
  out.legit = await page.evaluate((pw) => Passkeys.register('legit-key', pw).then(() => 'ok', (e) => 'error: ' + (e && e.message)), newPassword);
  await api('POST', '/api/auth/logout');
  out.legit_signin = await passkeySignIn();
} catch (e) {
  out.error = String(e && e.stack || e);
} finally {
  await browser.close();
}
console.log('RESULT ' + JSON.stringify(out));
