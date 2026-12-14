// Renders the Proxmox console page in Chromium through nginx (deploy/nginx-console-relay.conf),
// the console relay and the stub Proxmox that tests/console-relay.php started, and checks what
// only a browser shows: the vendored noVNC loads from the panel (no request leaves its origin),
// connects, draws the stub guest's screen (its pixels are #ff2bd6), a key typed into the page
// reaches the guest, the page has no power or configuration control, and on 360 and 390 px phones
// the bar is one line with the keys folded behind a Controls dropdown (one tap opens it, one tap
// on a key sends it and closes it, a tap outside closes it) and nothing scrolls sideways. Then a missing relay route: the page says so and links
// the guest in Proxmox. Run by scripts/check-console-relay.sh:
//
//   NODE_PATH=scripts/docs/node_modules node tests/console-render-check.mjs <render-state.json> [shots-dir]

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { inflateSync } from 'node:zlib';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const state = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const shots = process.argv[3] || null;
if (shots) mkdirSync(shots, { recursive: true });
const [cookieName, ...rest] = state.cookie.split('=');
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };
const stubKeys = () => readFileSync(state.stubLog, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l))
  .filter(e => e.event === 'msg' && e.type === 4).map(e => e.keysym);

const browser = await chromium.launch();
try {
  for (const [label, viewport] of [['desktop', { width: 1280, height: 800 }], ['phone-390', { width: 390, height: 844 }], ['phone-360', { width: 360, height: 740 }]]) {
    console.log(`== Render check: the console page (${label})`);
    const phone = label !== 'desktop';
    const context = await browser.newContext({ viewport, hasTouch: phone, isMobile: phone });
    await context.addCookies([{ name: cookieName, value: rest.join('='), url: state.base }]);
    const page = await context.newPage();
    const foreign = [];
    const errors = [];
    page.on('request', r => { if (!r.url().startsWith(state.base) && !r.url().startsWith(state.base.replace('http', 'ws'))) foreign.push(r.url()); });
    page.on('pageerror', e => errors.push(String(e)));
    await page.goto(`${state.base}/console/proxmox/${state.guest}`);
    let connected = true;
    try {
      await page.waitForFunction(() => document.getElementById('con').dataset.state === 'on', null, { timeout: 15000 });
    } catch (e) { connected = false; }
    ok(connected, `${label}: noVNC connects through nginx and the relay (state: ${await page.$eval('#con-state', e => e.textContent)})`);
    // The pixel on screen, from a 1x1 screenshot at the middle of the guest's canvas.
    const sample = async () => {
      const box = await page.$eval('#con-screen canvas', c => { const r = c.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2, c.width, c.height]; }).catch(() => null);
      if (!box) return null;
      const png = await page.screenshot({ clip: { x: Math.floor(box[0]), y: Math.floor(box[1]), width: 1, height: 1 } });
      const idat = [];
      for (let o = 8; o < png.length;) {
        const len = png.readUInt32BE(o);
        if (png.toString('ascii', o + 4, o + 8) === 'IDAT') idat.push(png.subarray(o + 8, o + 8 + len));
        o += 12 + len;
      }
      const raw = inflateSync(Buffer.concat(idat));
      return [raw[1], raw[2], raw[3], box[2], box[3]];
    };
    let px = null;
    for (let i = 0; i < 40; i++) {
      px = await sample();
      if (px && px[0] === 0xff) break;
      await page.waitForTimeout(250);
    }
    ok(px !== null && Math.abs(px[0] - 0xff) <= 2 && Math.abs(px[1] - 0x2b) <= 2 && Math.abs(px[2] - 0xd6) <= 2 && px[3] === 64 && px[4] === 48, `${label}: the guest's 64x48 screen is drawn in its colour: ${JSON.stringify(px)}`);
    const visible = sel => page.$eval(sel, e => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden').catch(() => false);
    const keysShown = () => visible('#con-keys');
    if (phone) {
      ok(await visible('#con-menu') && !(await keysShown()), `${label}: the keys are folded behind the Controls button`);
      const barH = await page.$eval('.con-bar', e => e.getBoundingClientRect().height);
      ok(barH <= 60, `${label}: the bar is one line (${barH}px)`);
      const screenH = await page.$eval('#con-screen', e => e.getBoundingClientRect().height);
      ok(screenH >= viewport.height - 60, `${label}: the screen gets the room (${screenH}px of ${viewport.height})`);
      await page.tap('#con-menu');
      ok(await keysShown() && await page.$eval('#con-menu', e => e.getAttribute('aria-expanded')) === 'true', `${label}: one tap opens the dropdown`);
      const entries = await page.$$eval('#con-keys [data-key]', bs => bs.filter(b => b.getClientRects().length).map(b => {
        const r = b.getBoundingClientRect(); return [b.dataset.key, r.x, r.right, r.height];
      }));
      ok(JSON.stringify(entries.map(e => e[0])) === JSON.stringify(['kbd', 'esc', 'tab', 'cad', 'end']), `${label}: the dropdown holds Keyboard, Esc, Tab, Ctrl+Alt+Del and Disconnect: ${JSON.stringify(entries.map(e => e[0]))}`);
      ok(entries.every(e => e[1] >= 0 && e[2] <= viewport.width && e[3] >= 44), `${label}: every entry is on screen and at least 44 px tall: ${JSON.stringify(entries)}`);
      if (shots) await page.screenshot({ path: `${shots}/console-${label}-menu.png` });
      await page.tap('#con-scrim');
      ok(!(await keysShown()) && await page.$eval('#con-scrim', e => e.hidden), `${label}: a tap outside closes the dropdown`);
    } else {
      ok(!(await visible('#con-menu')) && await keysShown(), `${label}: the keys sit in the bar, no Controls button`);
    }
    const press = async key => {
      if (phone) { await page.tap('#con-menu'); await page.tap(`[data-key="${key}"]`); } else await page.click(`[data-key="${key}"]`);
    };
    const before = stubKeys().length;
    if (!phone) {
      await page.click('#con-screen canvas');
      await page.keyboard.press('z');
    } else {
      await press('kbd');
      ok(!(await keysShown()) && await page.evaluate(() => document.activeElement && document.activeElement.id === 'con-kbd'), `${label}: Keyboard closes the dropdown and focuses the typing field`);
      await page.keyboard.type('z');
    }
    await page.waitForTimeout(800);
    const keys = stubKeys().slice(before);
    ok(keys.includes(0x7a), `${label}: a key typed in the page reaches the guest (keysyms ${JSON.stringify(keys)})`);
    const escBefore = stubKeys().filter(k => k === 0xff1b).length;
    await press('esc');
    await page.waitForTimeout(500);
    ok(stubKeys().filter(k => k === 0xff1b).length > escBefore, `${label}: the Esc button sends Escape`);
    if (phone) {
      ok(!(await keysShown()), `${label}: the dropdown closes after a key is sent`);
      const tabBefore = stubKeys().filter(k => k === 0xff09).length;
      await press('tab');
      await page.waitForTimeout(500);
      ok(stubKeys().filter(k => k === 0xff09).length > tabBefore, `${label}: Tab from the dropdown reaches the guest`);
    }
    const text = await page.evaluate(() => document.body.innerText);
    ok(!/shut ?down|reboot|reset|power|stop|delete|snapshot/i.test(text), `${label}: no power or configuration control on the page`);
    ok(foreign.length === 0, `${label}: every request stays on the panel's origin: ${JSON.stringify(foreign)}`);
    ok(errors.length === 0, `${label}: no script error: ${JSON.stringify(errors)}`);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    ok(overflow <= 0, `${label}: no horizontal scrolling (${overflow}px)`);
    const bar = await page.evaluate(() => { const r = document.querySelector('.con-bar').getBoundingClientRect(); return [r.width, r.height]; });
    ok(bar[0] <= viewport.width && bar[1] < 200, `${label}: the bar fits (${bar})`);
    if (shots) await page.screenshot({ path: `${shots}/console-${label}.png` });
    await press('end');
    await page.waitForTimeout(500);
    ok(await page.$eval('#con-note', e => !e.hidden), `${label}: Disconnect closes the session and says so`);
    await context.close();
  }

  console.log('== Render check: the dropdown in a short landscape phone (568x240)');
  {
    const context = await browser.newContext({ viewport: { width: 568, height: 240 }, hasTouch: true, isMobile: true });
    await context.addCookies([{ name: cookieName, value: rest.join('='), url: state.base }]);
    const page = await context.newPage();
    await page.goto(`${state.base}/console/proxmox/${state.guest}`);
    await page.waitForFunction(() => document.getElementById('con').dataset.state === 'on', null, { timeout: 15000 }).catch(() => {});
    await page.tap('#con-menu');
    const box = await page.$eval('#con-keys', e => { const r = e.getBoundingClientRect(); return [r.top, r.bottom, e.scrollHeight, e.clientHeight]; });
    ok(box[1] <= 240 && box[2] > box[3], `landscape: the dropdown stays inside the screen and scrolls (top/bottom/scroll/client ${JSON.stringify(box)})`);
    if (shots) await page.screenshot({ path: `${shots}/console-phone-landscape-menu.png` });
    await page.$eval('[data-key="end"]', e => e.scrollIntoView({ block: 'nearest' }));
    const end = await page.$eval('[data-key="end"]', e => { const r = e.getBoundingClientRect(); return [r.top, r.bottom]; });
    ok(end[0] >= 0 && end[1] <= 240, `landscape: Disconnect can be scrolled into view (${JSON.stringify(end)})`);
    await page.tap('[data-key="end"]');
    await page.waitForTimeout(500);
    ok(await page.$eval('#con-note', e => !e.hidden), 'landscape: Disconnect from the scrolled dropdown closes the session');
    await context.close();
  }

  console.log('== Render check: a missing nginx route');
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  await context.addCookies([{ name: cookieName, value: rest.join('='), url: state.appBase }]);
  const page = await context.newPage();
  await page.goto(`${state.appBase}/console/proxmox/${state.guest}`);
  await page.waitForFunction(() => !document.getElementById('con-note').hidden, null, { timeout: 15000 }).catch(() => {});
  const note = await page.$eval('#con-note', e => e.innerText);
  ok(/no route to the console relay/.test(note) && /Open in Proxmox/.test(note), `without the nginx location the page says so and links the guest in Proxmox: ${note}`);
  if (shots) await page.screenshot({ path: `${shots}/console-no-route.png` });
  await context.close();
} finally {
  await browser.close();
  writeFileSync(state.done, failures.length ? 'fail' : 'ok');
}
console.log(failures.length ? `${failures.length} of ${checks} render checks failed.` : `${checks} render checks, 0 failed.`);
process.exit(failures.length ? 1 : 0);
