// Chromium half of tests/server-security.php (scripts/check-server-security.sh starts it): opens the
// branding image URLs as top-level pages, the way the ROX-103 audit proved the SVG upload XSS, and
// checks no script ran. Reads the state file the PHP check wrote and deletes it when done.
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const statePath = process.argv[2];
const state = JSON.parse(fs.readFileSync(statePath, 'utf8'));
const browser = await chromium.launch();
let failures = 0;
let checks = 0;
const ok = (cond, msg) => {
  checks++;
  if (!cond) {
    failures++;
    console.log(`  FAIL ${msg}`);
  }
};
try {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  for (const [what, url] of [['/logo.png holding an SVG with script', state.logo], ['the old direct URL of a legacy SVG with script', state.legacy]]) {
    const res = await page.goto(state.base + url, { waitUntil: 'load' });
    await page.waitForTimeout(300);
    const ran = await page.evaluate(() => window.__xss === 1 || document.title === 'SVG-XSS-EXECUTED').catch(() => false);
    ok(!ran, `${what}: no script ran (HTTP ${res ? res.status() : '?'})`);
    if (url === state.logo) {
      ok(res && res.status() === 200, `${what} is served (HTTP ${res ? res.status() : '?'})`);
      ok(res && /sandbox/.test(res.headers()['content-security-policy'] || ''), `${what} carries the sandbox CSP`);
    } else {
      ok(res && res.status() === 404, `${what} is 404 (HTTP ${res ? res.status() : '?'})`);
    }
  }
  await page.setContent(`<img id="i" src="${state.base}${state.logo}">`);
  await page.waitForTimeout(300);
  ok(!(await page.evaluate(() => window.__xss === 1)), 'the logo in an <img> runs nothing either');
} finally {
  await browser.close();
  fs.unlinkSync(statePath);
}
console.log(failures === 0 ? `PASS: render check, ${checks} checks` : `FAIL: ${failures} of ${checks} render checks failed`);
process.exit(failures === 0 ? 0 : 1);
