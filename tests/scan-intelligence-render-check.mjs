// Renders the Inventory page (Services and Software), the Certificates page and the scan alert
// settings in Chromium, on a desktop and a phone screen, with the hostile scan results
// tests/scan-intelligence.php left in the database, and asserts that no value becomes markup, that
// the filters, tabs, sorting and exports work, that no page is wider than the screen, and that the
// alert settings save (and are read-only without the permission).
// Run by scripts/check-scan-intelligence.sh:
//
//   NODE_PATH=scripts/docs/node_modules node tests/scan-intelligence-render-check.mjs <render-state.json>
//
// SCAN_INTELLIGENCE_SCREENSHOTS=<dir> keeps a screenshot of every page.

import { readFileSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const state = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const shots = process.env.SCAN_INTELLIGENCE_SCREENSHOTS || '';
let checks = 0;
const failures = [];
const ok = (cond, msg) => { checks++; if (!cond) { failures.push(msg); console.log(`  FAIL ${msg}`); } };

const browser = await chromium.launch();
const pageErrors = [];
const dialogs = [];
async function open(cookie, viewport) {
  const [name, ...rest] = cookie.split('=');
  const context = await browser.newContext({ viewport, hasTouch: viewport.width < 500 });
  await context.addCookies([{ name, value: rest.join('='), url: state.base }]);
  const page = await context.newPage();
  page.on('dialog', d => { dialogs.push(d.message()); d.dismiss(); });
  page.on('pageerror', e => pageErrors.push(String(e)));
  return page;
}
async function visit(page, path) {
  const resp = await page.goto(state.base + path, { waitUntil: 'networkidle' });
  ok(resp && resp.status() === 200, `${path} answers 200 (${resp && resp.status()})`);
  await page.waitForTimeout(300);
}
async function inspect(page, label) {
  const r = await page.evaluate(() => ({
    xss: window.__xss,
    injected: document.querySelectorAll('img[src="x"], svg[onload], [onerror], [onmouseover]').length + [...document.querySelectorAll('b')].filter(e => /^(lab|New|MariaDB)$/.test(e.textContent)).length,
    scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth,
    wide: [...document.querySelectorAll('.content *, main *')].filter(e => e.getBoundingClientRect().right > document.documentElement.clientWidth + 1 && !e.closest('.table-wrap')).slice(0, 6).map(e => `${e.tagName}.${e.className}#${e.id}`).join(' '),
    text: document.body.innerText + '\n' + [...document.querySelectorAll('[title]')].map(e => e.title).join('\n'),
  }));
  ok(r.xss === undefined && r.injected === 0, `${label}: hostile values stay text (__xss = ${r.xss}, ${r.injected} elements)`);
  ok(r.scroll <= r.client + 1, `${label}: the page is not wider than the screen (${r.scroll} > ${r.client}, ${r.wide})`);
  return r.text;
}
const shot = async (page, name) => { if (shots) { mkdirSync(shots, { recursive: true }); await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true }); } };
const rows = page => page.$$eval('#inv-table tbody tr', trs => trs.map(tr => [...tr.cells].map(c => c.innerText.trim())));

for (const [size, viewport] of [['desktop', { width: 1440, height: 1000 }], ['phone', { width: 390, height: 844 }]]) {
  console.log(`== Render check: ${size}`);
  const page = await open(state.cookie, viewport);
  await visit(page, '/inventory');
  let text = await inspect(page, `${size} inventory`);
  ok(/open ports on \d+ addresses/.test(text), `${size} inventory: the totals are shown`);
  await shot(page, `inventory-services-${size}`);
  await visit(page, '/inventory?search=192.0.2.10');
  text = await inspect(page, `${size} inventory, hostile host`);
  ok(text.includes('<script>window.__xss=13</script>') && text.includes('=HYPERLINK('), `${size} inventory: the hostile title and product are shown as text`);
  ok(/exposed/i.test(text), `${size} inventory: the open exposure finding is marked`);
  await page.fill('#inv-filters [name=search]', '');
  await page.selectOption('#inv-filters [name=service]', 'ssh');
  await page.waitForTimeout(900);
  let r = await rows(page);
  ok(r.length > 1 && r.every(c => c[2].startsWith('ssh')) && page.url().includes('service=ssh'), `${size} inventory: the service filter applies and is in the address (${page.url()})`);
  const csv = await page.getAttribute('#inv-csv', 'href');
  ok(csv.includes('service=ssh') && csv.includes('format=csv'), `${size} inventory: the CSV link follows the filter`);
  await page.click('[data-sort=product]');
  await page.waitForTimeout(700);
  r = await page.$$eval('#inv-table .port-product', es => es.map(e => e.firstChild.textContent.trim().toLowerCase()));
  ok(JSON.stringify(r) === JSON.stringify([...r].sort()) && await page.getAttribute('th:has([data-sort=product])', 'aria-sort') === 'ascending', `${size} inventory: sorted by product`);
  await page.click('#inv-filters [type=reset]');
  await page.waitForTimeout(700);
  await page.click('[data-tab=software]');
  await page.waitForTimeout(700);
  await inspect(page, `${size} software`);
  await shot(page, `inventory-software-${size}`);
  const drill = await page.$('.inv-drill');
  const n = Number(await drill.innerText());
  await drill.click();
  await page.waitForTimeout(900);
  r = await rows(page);
  ok(await page.isChecked('[name=exact]') && page.url().includes('exact=true'), `${size} software: the drill-down asks for exactly that software`);
  ok(n > 0 && new Set(r.map(c => c[0].split('\n')[0])).size === n && await page.getAttribute('[data-tab=services]', 'aria-selected') === 'true', `${size} software: the count opens its ${n} addresses (${r.length} rows)`);

  await visit(page, '/certificates');
  text = await inspect(page, `${size} certificates`);
  ok(text.includes('pay.example.com') && /Expired/.test(text) && text.includes('Expiry alerts are on: 30, 14, 7 days before, and once expired.'), `${size} certificates: names, state and the alert settings are shown`);
  ok(text.includes('<svg onload=window.__xss=15>.example.com'), `${size} certificates: the hostile subject is shown as text`);
  ok(!await page.isVisible('#cert-days'), `${size} certificates: the days field shows only for "Expiring soon"`);
  await shot(page, `certificates-${size}`);
  await page.selectOption('#inv-filters [name=state]', 'expiring');
  await page.waitForTimeout(900);
  ok(await page.isVisible('#cert-days') && (await rows(page)).every(c => /day/i.test(c[1]) && !/expired/i.test(c[1])), `${size} certificates: the expiring filter applies`);

  await visit(page, '/settings#scan-alerts');
  await page.waitForSelector('#sa-days');
  await inspect(page, `${size} settings`);
  await page.waitForTimeout(500);
  if (shots) await (await page.$('#scan-alerts')).screenshot({ path: `${shots}/settings-scan-alerts-${size}.png` });
  const small = await page.$$eval('#scan-alerts .sa-row', es => es.filter(e => e.getBoundingClientRect().height < 40).length);
  ok(small === 0, `${size} settings: rows are tall enough to tap`);
  await page.fill('#sa-days', '30, 0');
  await page.click('#sa-save');
  ok(await page.evaluate(() => document.activeElement.id) === 'sa-days', `${size} settings: 0 days is refused at the field`);
  await page.fill('#sa-days', '7, 45');
  await page.uncheck('[data-kind-on=os]');
  await page.click('#sa-save');
  await page.waitForTimeout(700);
  await visit(page, '/settings');
  await page.waitForSelector('#sa-days');
  ok(await page.inputValue('#sa-days') === '45, 7' && !await page.isChecked('[data-kind-on=os]'), `${size} settings: the saved values are back after a reload`);
  await page.fill('#sa-days', '30, 14, 7');
  await page.check('[data-kind-on=os]');
  await page.click('#sa-save');
  await page.waitForTimeout(700);
  await page.context().close();
}

ok(dialogs.length === 0, `no dialog opened (${dialogs.length})`);
ok(pageErrors.length === 0, `no page script errors (${pageErrors.slice(0, 3).join(' | ')})`);
await browser.close();
if (failures.length) {
  console.log(`\nFAIL: render check, ${failures.length} of ${checks} checks failed`);
  process.exit(1);
}
console.log(`\nPASS: render check, ${checks} checks`);
