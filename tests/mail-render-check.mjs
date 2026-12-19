// Renders the emails and the mail pages in Chromium against the state tests/mail.php leaves (the
// real app, the SMTP sink told to refuse sign-in), at desktop (1280 px) and phone (375 px) widths:
//
//  - every template, as sent (its HTML loaded as is, no CSP in the way of measuring): no horizontal
//    scrolling, the frame 600 px wide on the desktop and inside the screen on the phone, and every
//    visible piece of text at a contrast of at least 4.5:1 against what is behind it;
//  - the same with every CSS background removed but the bgcolor attributes kept (what a client that
//    strips background styles shows): still 4.5:1, so no text disappears on a white ground;
//  - the preview page with its Desktop and Phone switch, and a link clicked inside a preview frame
//    opening in a new tab while the frame stays on its preview (no frame-src violation);
//  - System > Mail: the settings load without the password, and Send test shows the refused sign-in
//    in words, scrubbed;
//  - Settings > Mail for a tenant admin: the tenant's own relay loads without the password and its
//    Test goes through; for a role with Settings read only, the form is read-only and has no Test;
//  - no Content Security Policy violation and no page error on any of these pages.
//
//   NODE_PATH=scripts/docs/node_modules node tests/mail-render-check.mjs <render-state.json> [shots-dir]

import { mkdirSync, readFileSync, unlinkSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const stateFile = process.argv[2];
const state = JSON.parse(readFileSync(stateFile, 'utf8'));
const shots = process.argv[3] || null;
if (shots) mkdirSync(shots, { recursive: true });
const [cookieName, ...rest] = state.cookie.split('=');
const cookieFor = (c) => { const [n, ...v] = c.split('='); return [{ name: n, value: v.join('='), url: state.base }]; };
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };

const contrastProbe = () => {
  const parse = (c) => { const m = c.match(/rgba?\(([^)]+)\)/); if (!m) return null; const p = m[1].split(',').map(s => parseFloat(s)); return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 }; };
  const lum = ({ r, g, b }) => { const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
  const hex = (h) => { const m = /^#?([0-9a-f]{6})$/i.exec(h || ''); if (!m) return null; const n = parseInt(m[1], 16); return { r: n >> 16, g: (n >> 8) & 255, b: n & 255, a: 1 }; };
  const groundOf = (el) => {
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) {
      const c = parse(getComputedStyle(e).backgroundColor);
      if (c && c.a > 0.5) return c;
      const attr = hex(e.getAttribute('bgcolor'));
      if (attr) return attr;
    }
    return { r: 255, g: 255, b: 255, a: 1 };
  };
  const worst = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const text = n.textContent.replace(/[\s\u200c\u034f\ufeff\u2007\u00a0]+/g, '');
    if (!text) continue;
    const el = n.parentElement;
    const cs = getComputedStyle(el);
    const box = el.getBoundingClientRect();
    if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) === 0 || box.width < 2 || box.height < 2) continue;
    const fg = parse(cs.color);
    const bg = groundOf(el);
    const [a, b] = [lum(fg), lum(bg)].sort((x, y) => y - x);
    const ratio = (a + 0.05) / (b + 0.05);
    worst.push({ text: text.slice(0, 30), ratio: Math.round(ratio * 100) / 100 });
  }
  worst.sort((x, y) => x.ratio - y.ratio);
  return worst.slice(0, 3);
};

const browser = await chromium.launch();
try {
  const api = await browser.newContext();
  await api.addCookies([{ name: cookieName, value: rest.join('='), url: state.base }]);
  for (const [label, viewport] of [['desktop', { width: 1280, height: 900 }], ['phone', { width: 375, height: 812 }]]) {
    const context = await browser.newContext({ viewport, deviceScaleFactor: label === 'phone' ? 2 : 1 });
    await context.addCookies([{ name: cookieName, value: rest.join('='), url: state.base }]);
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    const csp = [];
    const watchCsp = (p) => p.on('console', m => { if (/Content Security Policy|violates the following|Refused to (load|execute|frame|apply|connect)/i.test(m.text())) csp.push(m.text()); });
    watchCsp(page);

    for (const name of state.templates) {
      const res = await api.request.get(`${state.base}/mail/preview/${name}`);
      ok(res.status() === 200, `${label} ${name}: preview answers 200`);
      const html = await res.text();
      await page.setContent(html, { waitUntil: 'load' });
      const m = await page.evaluate(() => {
        const frame = document.querySelector('table[width="600"]');
        return { scroll: document.documentElement.scrollWidth, inner: window.innerWidth, frame: frame ? Math.round(frame.getBoundingClientRect().width) : 0, right: frame ? Math.round(frame.getBoundingClientRect().right) : 0 };
      });
      ok(m.scroll <= m.inner, `${label} ${name}: no horizontal scrolling (${m.scroll} > ${m.inner})`);
      if (label === 'desktop') ok(m.frame === 600, `${label} ${name}: the frame is 600 px (${m.frame})`);
      else ok(m.frame > 300 && m.right <= m.inner, `${label} ${name}: the frame fits the phone (${m.frame} px, right edge ${m.right})`);
      const worst = await page.evaluate(contrastProbe);
      ok(worst.length > 0 && worst[0].ratio >= 4.5, `${label} ${name}: every text at 4.5:1 or more; lowest ${JSON.stringify(worst)}`);
      if (shots) await page.screenshot({ path: `${shots}/${label}-${name}.png`, fullPage: true });

      await page.setContent(html.replace(/background(-color|-image)?:[^;"]*;?/g, ''), { waitUntil: 'load' });
      const stripped = await page.evaluate(contrastProbe);
      ok(stripped.length > 0 && stripped[0].ratio >= 4.5, `${label} ${name}: with CSS backgrounds stripped (bgcolor kept) still 4.5:1; lowest ${JSON.stringify(stripped)}`);
      if (shots && label === 'desktop') await page.screenshot({ path: `${shots}/${label}-${name}-css-backgrounds-stripped.png`, fullPage: true });
    }

    const resp = await page.goto(`${state.base}/mail/preview`, { waitUntil: 'networkidle' });
    ok(resp && resp.status() === 200, `${label}: the preview page answers 200`);
    ok(await page.locator('iframe.mail-frame').count() === state.templates.length, `${label}: one frame per template`);
    await page.waitForTimeout(400);
    if (shots) await page.screenshot({ path: `${shots}/${label}-preview-page.png`, fullPage: label === 'desktop' });
    if (label === 'desktop') {
      await page.click('[data-width="375"]');
      await page.waitForTimeout(400);
      const w = await page.locator('iframe.mail-frame').first().evaluate(f => Math.round(f.getBoundingClientRect().width));
      ok(w === 375, `${label}: the Phone switch narrows the frames to 375 px (${w})`);
      if (shots) await page.screenshot({ path: `${shots}/${label}-preview-page-phone-width.png` });

      await page.goto(`${state.base}/mail/preview`, { waitUntil: 'networkidle' });
      const frameEl = page.locator('iframe.mail-frame').first();
      const before = await frameEl.evaluate(f => f.contentWindow.location.href);
      const link = page.frameLocator('iframe.mail-frame').first().locator('a').first();
      ok(await link.getAttribute('target') === '_blank' && /noopener/.test(await link.getAttribute('rel') || ''), `${label}: preview links carry target=_blank rel=noopener`);
      const popupWait = context.waitForEvent('page', { timeout: 10000 }).catch(() => null);
      await link.click();
      const popup = await popupWait;
      ok(popup !== null, `${label}: clicking a link in a preview frame opens a new tab`);
      if (popup) { watchCsp(popup); await popup.waitForLoadState('domcontentloaded').catch(() => {}); await popup.close(); }
      await page.waitForTimeout(500);
      const after = await frameEl.evaluate(f => f.contentWindow.location.href);
      ok(after === before && /\/mail\/preview\//.test(after), `${label}: the frame stays on its preview (${before} -> ${after})`);
      const blank = await page.frameLocator('iframe.mail-frame').first().locator('table[width="600"]').count();
      ok(blank === 1, `${label}: the frame still shows the email after the click`);
    }

    const sys = await page.goto(`${state.base}/system`, { waitUntil: 'networkidle' });
    ok(sys && sys.status() === 200, `${label}: System answers 200`);
    await page.locator('#mail-state .badge').waitFor();
    ok((await page.inputValue('#mail-password')) === '', `${label}: the password field is empty`);
    ok((await page.getAttribute('#mail-password', 'placeholder')).includes('stored'), `${label}: and says a password is stored`);
    const body = await page.content();
    ok(!state.secrets.some(s => body.includes(s)), `${label}: the page holds no form of the password`);
    const sysScroll = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
    ok(sysScroll, `${label}: System has no horizontal scrolling`);
    await page.locator('#mail').scrollIntoViewIfNeeded();
    if (shots) await page.locator('#mail').screenshot({ path: `${shots}/${label}-system-mail.png` });
    if (label === 'desktop') {
      await page.fill('#mail-test-to', 'rcpt@example.com');
      await page.click('#mail-test');
      await page.locator('#mail-test-result.err').waitFor({ timeout: 15000 });
      const t = await page.locator('#mail-test-result').innerText();
      ok(/sign-in refused/i.test(t) && t.includes('refused the username or password') && t.includes('[redacted]'), `${label}: a refused sign-in reads as such: ${t}`);
      ok(!state.secrets.some(s => t.includes(s)), `${label}: and carries no form of the password`);
      if (shots) await page.locator('#mail').screenshot({ path: `${shots}/${label}-system-mail-test-refused.png` });
    }

    const set = await page.goto(`${state.base}/settings`, { waitUntil: 'networkidle' });
    ok(set && set.status() === 200, `${label}: Settings answers 200 for the super-admin`);
    await context.clearCookies();
    await context.addCookies(cookieFor(state.tadmin));
    await page.goto('about:blank');
    const ts = await page.goto(`${state.base}/settings#mail`, { waitUntil: 'networkidle' });
    ok(ts && ts.status() === 200, `${label}: Settings answers 200 for the tenant admin`);
    await page.locator('#mail-state .badge').waitFor();
    ok((await page.locator('#mail-title').innerText()).trim().toLowerCase() === 'mail', `${label}: the tenant panel is titled Mail`);
    ok(/own smtp in use/i.test(await page.locator('#mail-state').innerText()), `${label}: the tenant's own relay is shown as in use`);
    ok((await page.inputValue('#mail-host')) === 'localhost' && (await page.inputValue('#mail-password')) === '', `${label}: the tenant relay loads, password empty`);
    ok((await page.getAttribute('#mail-password', 'placeholder')).includes('stored'), `${label}: and says a password is stored`);
    ok(await page.locator('#mail-remove').isVisible(), `${label}: Remove (back to the Main SMTP) is offered`);
    const tbody = await page.content();
    ok(!state.secrets.some(s => tbody.includes(s)), `${label}: the Settings page holds no form of any password`);
    const over = await page.evaluate(() => [...document.querySelectorAll('#mail, #mail *')]
      .filter(e => e.getBoundingClientRect().right > window.innerWidth + 1).map(e => `${e.tagName.toLowerCase()}${e.id ? '#' + e.id : ''} ${Math.round(e.getBoundingClientRect().right)}`));
    ok(over.length === 0, `${label}: the Mail panel fits the width: ${over.join(' | ')}`);
    const pageScroll = await page.evaluate(() => { const before = document.documentElement.scrollWidth; document.getElementById('mail').style.display = 'none'; const without = document.documentElement.scrollWidth; document.getElementById('mail').style.display = ''; return { before, without, inner: window.innerWidth }; });
    ok(pageScroll.before <= pageScroll.inner || pageScroll.without > pageScroll.inner, `${label}: the Mail panel adds no horizontal scrolling to Settings (${JSON.stringify(pageScroll)})`);
    if (pageScroll.without > pageScroll.inner) console.log(`  note: ${label} Settings scrolls sideways without the Mail panel too (${pageScroll.without} > ${pageScroll.inner}); not from this panel`);
    await page.locator('#mail').scrollIntoViewIfNeeded();
    if (shots) await page.locator('#mail').screenshot({ path: `${shots}/${label}-settings-mail.png` });
    if (label === 'desktop') {
      await page.fill('#mail-test-to', 'rcpt@example.com');
      await page.click('#mail-test');
      await page.locator('#mail-test-result.ok, #mail-test-result.err').first().waitFor({ timeout: 15000 });
      const t = await page.locator('#mail-test-result').innerText();
      ok(/^Sent to rcpt@example.com/.test(t), `${label}: the tenant Test goes through its own relay: ${t}`);
      if (shots) await page.locator('#mail').screenshot({ path: `${shots}/${label}-settings-mail-test-sent.png` });
    }
    await context.clearCookies();
    await context.addCookies(cookieFor(state.operator));
    await page.goto('about:blank');
    await page.goto(`${state.base}/settings#mail`, { waitUntil: 'networkidle' });
    await page.locator('#mail-state .badge').waitFor();
    ok(await page.locator('#mail-host').isDisabled() && await page.locator('#mail-save').count() === 0 && await page.locator('#mail-test-form').count() === 0, `${label}: with Settings read only the form is read-only and has no Test`);
    if (shots && label === 'desktop') await page.locator('#mail').screenshot({ path: `${shots}/${label}-settings-mail-read-only.png` });

    ok(errors.length === 0, `${label}: no page errors: ${errors.join(' | ')}`);
    ok(csp.length === 0, `${label}: no Content Security Policy violations: ${csp.slice(0, 3).join(' | ')}`);
    await context.close();
  }
} finally {
  await browser.close();
  try { unlinkSync(stateFile); } catch { /* the PHP side waits for it to go */ }
}
console.log(`${checks} render checks, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
