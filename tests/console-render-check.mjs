// Renders the Proxmox console page in Chromium through nginx (deploy/nginx-console-relay.conf),
// the console relay and the stub Proxmox that tests/console-relay.php started, and checks what
// only a browser shows: the vendored noVNC loads from the panel (no request leaves its origin),
// connects, draws the stub guest's screen (its pixels are #ff2bd6), a key typed into the page
// reaches the guest, the page has no power or configuration control, and on a 390 px phone the
// bar fits without horizontal scrolling. Then a missing relay route: the page says so and links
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
  for (const [label, viewport] of [['desktop', { width: 1280, height: 800 }], ['phone', { width: 390, height: 844 }]]) {
    console.log(`== Render check: the console page (${label})`);
    const context = await browser.newContext({ viewport, hasTouch: label === 'phone', isMobile: label === 'phone' });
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
    const before = stubKeys().length;
    if (label === 'desktop') {
      await page.click('#con-screen canvas');
      await page.keyboard.press('z');
    } else {
      await page.click('[data-key="kbd"]');
      await page.keyboard.type('z');
    }
    await page.waitForTimeout(800);
    const keys = stubKeys().slice(before);
    ok(keys.includes(0x7a), `${label}: a key typed in the page reaches the guest (keysyms ${JSON.stringify(keys)})`);
    await page.click('[data-key="esc"]');
    await page.waitForTimeout(500);
    ok(stubKeys().includes(0xff1b), `${label}: the Esc button sends Escape`);
    const text = await page.evaluate(() => document.body.innerText);
    ok(!/shut ?down|reboot|reset|power|stop|delete|snapshot/i.test(text), `${label}: no power or configuration control on the page`);
    ok(foreign.length === 0, `${label}: every request stays on the panel's origin: ${JSON.stringify(foreign)}`);
    ok(errors.length === 0, `${label}: no script error: ${JSON.stringify(errors)}`);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    ok(overflow <= 0, `${label}: no horizontal scrolling (${overflow}px)`);
    const bar = await page.evaluate(() => { const r = document.querySelector('.con-bar').getBoundingClientRect(); return [r.width, r.height]; });
    ok(bar[0] <= viewport.width && bar[1] < 200, `${label}: the bar fits (${bar})`);
    if (shots) await page.screenshot({ path: `${shots}/console-${label}.png` });
    await page.click('[data-key="end"]');
    await page.waitForTimeout(500);
    ok(await page.$eval('#con-note', e => !e.hidden), `${label}: Disconnect closes the session and says so`);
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
