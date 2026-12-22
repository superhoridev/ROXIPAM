'use strict';

/** The signed-in page's boot data (role, tenant), from the layout's JSON block: no inline script. */
(function () {
  const boot = document.getElementById('app-boot');
  if (boot) { try { window.APP = JSON.parse(boot.textContent); } catch (e) { window.APP = {}; } }
})();

const API = {
  async req(method, path, body) {
    const opts = {
      method,
      headers: { 'X-Requested-With': 'XMLHttpRequest' },
      credentials: 'same-origin',
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    if (res.status === 401) {
      window.location = '/login';
      throw new Error('unauthorized');
    }
    let data = null;
    const ct = res.headers.get('content-type') || '';
    if (ct.includes('application/json')) data = await res.json();
    else data = await res.text();
    if (!res.ok) {
      if (data && data.two_factor_setup_required) window.location = '/two-factor-setup';
      const msg = (data && data.error) ? data.error : (typeof data === 'string' && data ? data : `Request failed (${res.status})`);
      const err = new Error(msg);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  },
  get(p) { return this.req('GET', p); },
  post(p, b) { return this.req('POST', p, b); },
  put(p, b) { return this.req('PUT', p, b); },
  del(p, b) { return this.req('DELETE', p, b); },
};

function toast(msg, type = 'ok') {
  let wrap = document.querySelector('.toast-wrap');
  if (!wrap) { wrap = el('div', 'toast-wrap'); document.body.appendChild(wrap); }
  const icons = { ok: 'fa-circle-check', err: 'fa-circle-exclamation', warn: 'fa-triangle-exclamation', info: 'fa-circle-info' };
  const t = el('div', 'toast ' + type);
  t.innerHTML = `<i class="fa-solid ${icons[type] || icons.info}"></i><span></span>`;
  t.querySelector('span').textContent = msg;
  wrap.appendChild(t);
  setTimeout(() => { t.style.opacity = '0'; t.style.transform = 'translateX(40px)'; t.style.transition = 'all .3s'; setTimeout(() => t.remove(), 300); }, 3800);
}

function el(tag, cls, html) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (html !== undefined) e.innerHTML = html;
  return e;
}

function esc(s) {
  if (s === null || s === undefined) return '';
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/*
 * Markup never carries script: the CSP allows no inline handler. A control names its action instead:
 * act('delTag', t.id, t.name) gives data-action="delTag" data-args="[...]" (JSON, escaped for the
 * attribute), and one delegated listener calls the handler registered with onAction('delTag', fn)
 * with those arguments and the element as `this`. data-href="/path" makes an element a link to a
 * path on this site; a click inside a data-stop area goes no further than its own controls.
 */
const ACTIONS = Object.create(null);
/* A path on this origin: one leading slash, no backslash, control character or space anywhere
   (browsers drop tabs and newlines and read a backslash as a slash, so "/\t/host" would be
   "//host"), and it still resolves to this origin. */
function isLocalPath(href) {
  if (typeof href !== 'string' || !/^\/(?![\/\\])/.test(href) || /[\\\x00-\x20\x7f]/.test(href)) return false;
  try { return new URL(href, location.origin).origin === location.origin; } catch (e) { return false; }
}
function onAction(name, fn) { ACTIONS[name] = fn; }
function act(name, ...args) {
  return `data-action="${esc(name)}"` + (args.length ? ` data-args="${esc(JSON.stringify(args))}"` : '');
}
document.addEventListener('click', (e) => {
  const t = e.target instanceof Element ? e.target.closest('[data-action], [data-href], [data-stop]') : null;
  if (!t || t.hasAttribute('data-stop') || t.disabled) return;
  if (t.hasAttribute('data-href')) {
    const href = t.getAttribute('data-href');
    if (isLocalPath(href)) window.location = href;
    return;
  }
  const fn = ACTIONS[t.dataset.action];
  if (typeof fn !== 'function') return;
  if (t.tagName === 'A') e.preventDefault();
  let args = [];
  try { args = t.dataset.args ? JSON.parse(t.dataset.args) : []; } catch (err) { return; }
  fn.apply(t, Array.isArray(args) ? args : []);
});
onAction('closeModal', () => Modal.close());
onAction('logout', () => logout());
onAction('vpsSSO', (id) => vpsSSO(id));

function fmtDate(s) {
  if (!s) return '-';
  const d = new Date(s.includes('T') ? s : s.replace(' ', 'T') + 'Z');
  if (isNaN(d)) return esc(s);
  return d.toLocaleString(undefined, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}
function fmtRel(s) {
  if (!s) return '-';
  const d = new Date(s.includes('T') ? s : s.replace(' ', 'T') + 'Z');
  if (isNaN(d)) return esc(s);
  const diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 60) return 'just now';
  if (diff < 3600) return Math.floor(diff / 60) + 'm ago';
  if (diff < 86400) return Math.floor(diff / 3600) + 'h ago';
  if (diff < 604800) return Math.floor(diff / 86400) + 'd ago';
  return fmtDate(s);
}

const STATUS_BADGE = {
  in_use: '<span class="badge badge-green"><span class="dot-status up"></span>In Use</span>',
  free: '<span class="badge badge-gray">Free</span>',
  reserved: '<span class="badge badge-amber">Reserved</span>',
};
/** A guest link is still on the address (allocated, or orphaned and not yet reviewed): not answering is offline, never free. */
function guestHeld(ip) { return !!ip && (ip.allocation === 'allocated' || ip.allocation === 'orphaned'); }
function statusBadge(s, ip) {
  if (s === 'free' && guestHeld(ip)) return '<span class="badge badge-gray" title="Linked to a hypervisor guest and not answering: offline, not free"><span class="dot-status down"></span>Offline</span>';
  return (STATUS_BADGE[s] || `<span class="badge badge-gray">${esc(s)}</span>`) + (s === 'reserved' && ip ? reservedUntil(ip) : '');
}
/** Today in UTC (YYYY-MM-DD), the calendar reservations end on. */
function utcToday() { return new Date().toISOString().slice(0, 10); }
function reservationOver(ip) { return ip.status === 'reserved' && !!ip.reserved_until && ip.reserved_until < utcToday(); }
function reservedUntil(ip) {
  if (!ip.reserved_until) return '';
  return `<span class="res-until${reservationOver(ip) ? ' is-over' : ''}" title="Last day of the reservation (UTC)">${reservationOver(ip) ? 'ended' : 'until'} ${esc(ip.reserved_until)}</span>`;
}

const FREE_OUTCOME = {
  free: ['badge-green', 'fa-circle-check', 'Freed'],
  offline: ['badge-gray', 'fa-moon', 'Kept, offline'],
  blocked: ['badge-red', 'fa-ban', 'Not freed'],
};
function freeCheckRows(checks) {
  return '<ul class="free-checks">' + checks.map(c => {
    const [cls, icon, label] = FREE_OUTCOME[c.outcome] || FREE_OUTCOME.blocked;
    const why = c.outcome === 'blocked' && c.code !== 'guest_running' ? 'Unknown' : label;
    const src = c.source === 'sync' ? `<div class="free-check-src"><i class="fa-solid fa-clock-rotate-left"></i>From the last sync, because the live check failed: ${esc(c.error || '')}</div>`
      : (c.source === 'live' && c.server ? `<div class="free-check-src"><i class="fa-solid fa-satellite-dish"></i>Asked ${esc(c.server)} just now</div>` : '');
    return `<li><span class="mono free-check-ip">${esc(c.ip)}</span><span class="badge ${cls}"><i class="fa-solid ${icon}"></i>${why}</span><p>${esc(c.reason)}</p>${src}</li>`;
  }).join('') + '</ul>';
}
/** The outcome of setting addresses free: refused (nothing changed) or done with some kept as offline. */
function showFreeChecks(title, lede, checks) {
  Modal.open(title, `<p class="bulk-lede">${lede}</p>${freeCheckRows(checks)}`, '<button class="btn btn-primary" data-action="closeModal">OK</button>', { large: true });
}

const POWER_BADGE = { running: ['badge-green', 'Running'], stopped: ['badge-gray', 'Stopped'], unknown: ['badge-gray', 'Unknown'] };
const POWER_UNKNOWN = {
  orphaned: 'the link is orphaned', 'no-server': 'the link matches no configured server', 'no-record': 'no guest record yet (next sync)',
  removed: 'the guest was removed', 'sync-failing': "the server's last sync failed or was incomplete", stale: 'no recent sync confirmed it',
  state: 'the hypervisor reports a state that is neither running nor stopped',
};
function guestName(g) { return g ? (g.name || ('#' + g.vmid)) : ''; }
function powerBadge(power, g) {
  if (!power) return '';
  const [cls, label] = POWER_BADGE[power] || POWER_BADGE.unknown;
  const why = power === 'unknown' && g && POWER_UNKNOWN[g.unknown_reason] ? `Unknown: ${POWER_UNKNOWN[g.unknown_reason]}. Alerts are not suppressed.` : `Guest power state${g && g.state && g.state !== power ? ' (' + g.state + ')' : ''}`;
  return `<span class="badge ${cls}" title="${esc(why)}"><i class="fa-solid fa-power-off"></i>${label}</span>`;
}
function allocationBadge(ip, withServer = true) {
  const g = ip.guest;
  if (ip.allocation === 'allocated') return `<span class="badge badge-blue" title="Allocated to ${esc(guestName(g))} (#${esc(g.vmid)})${g.server ? ' on ' + esc(g.server) : ''}"><i class="fa-solid fa-cube"></i>${esc(guestName(g))}${withServer && g.server ? ` <span class="muted">· ${esc(g.server)}</span>` : ''}</span>`;
  if (ip.allocation === 'orphaned') return `<span class="badge badge-amber" title="Was allocated to ${esc(guestName(g))} (#${esc(g.vmid)}); the hypervisor no longer reports it"><i class="fa-solid fa-link-slash"></i>Orphaned</span>`;
  return '<span class="badge badge-gray" title="No hypervisor guest holds this address">Unallocated</span>';
}
function guestCondition(ip) {
  if (ip.power !== 'stopped') return '';
  return ip.status === 'in_use'
    ? '<span class="badge badge-amber" title="The guest is stopped, yet the address answers: it may be in use elsewhere"><i class="fa-solid fa-triangle-exclamation"></i>Answers while stopped</span>'
    : '<span class="badge badge-gray" title="The guest is stopped, so the address not answering is expected: no outage is raised"><i class="fa-solid fa-moon"></i>Expected offline</span>';
}
function guestBadges(ip, withServer = true) {
  if (!ip.allocation) return '';
  return [allocationBadge(ip, withServer), powerBadge(ip.power, ip.guest), guestCondition(ip)].filter(Boolean).join(' ');
}

// Every OS key the server knows (App\Scanner\OsCatalog::KEYS): [label, colour family, icon classes].
// Families map to existing badge colours: windows blue, apple gray, linux green, bsd amber,
// appliances/hypervisors magenta, network gear cyan. Icons are Font Awesome 6.7.2 free.
const OS_FAMILY_BADGE = { windows: 'badge-blue', apple: 'badge-gray', linux: 'badge-green', bsd: 'badge-amber', appliance: 'badge-magenta', network: 'badge-cyan' };
const OS_CATALOG = {
  windows: ['Windows', 'windows', 'fa-brands fa-windows'],
  macos: ['macOS', 'apple', 'fa-brands fa-apple'],
  ios: ['iOS / iPadOS', 'apple', 'fa-solid fa-mobile-screen-button'],
  android: ['Android', 'linux', 'fa-brands fa-android'],
  chromeos: ['ChromeOS', 'linux', 'fa-brands fa-chrome'],
  linux: ['Linux', 'linux', 'fa-brands fa-linux'],
  debian: ['Debian', 'linux', 'fa-brands fa-debian'],
  ubuntu: ['Ubuntu', 'linux', 'fa-brands fa-ubuntu'],
  mint: ['Linux Mint', 'linux', 'fa-solid fa-leaf'],
  kali: ['Kali Linux', 'linux', 'fa-solid fa-dragon'],
  raspbian: ['Raspberry Pi OS', 'linux', 'fa-brands fa-raspberry-pi'],
  proxmox: ['Proxmox VE', 'appliance', 'fa-solid fa-server'],
  rhel: ['Red Hat Enterprise Linux', 'linux', 'fa-brands fa-redhat'],
  centos: ['CentOS', 'linux', 'fa-brands fa-centos'],
  fedora: ['Fedora', 'linux', 'fa-brands fa-fedora'],
  rocky: ['Rocky Linux', 'linux', 'fa-solid fa-mountain'],
  almalinux: ['AlmaLinux', 'linux', 'fa-solid fa-feather-pointed'],
  oracle: ['Oracle Linux', 'linux', 'fa-solid fa-database'],
  suse: ['SUSE / openSUSE', 'linux', 'fa-brands fa-suse'],
  arch: ['Arch Linux', 'linux', 'fa-solid fa-angle-up'],
  alpine: ['Alpine Linux', 'linux', 'fa-solid fa-mountain-sun'],
  gentoo: ['Gentoo', 'linux', 'fa-solid fa-gem'],
  nixos: ['NixOS', 'linux', 'fa-solid fa-snowflake'],
  openwrt: ['OpenWrt', 'network', 'fa-solid fa-tower-broadcast'],
  routeros: ['MikroTik RouterOS', 'network', 'fa-solid fa-network-wired'],
  synology: ['Synology DSM', 'appliance', 'fa-solid fa-boxes-stacked'],
  unraid: ['Unraid', 'appliance', 'fa-solid fa-box-archive'],
  qnap: ['QNAP QTS', 'appliance', 'fa-solid fa-warehouse'],
  freebsd: ['FreeBSD', 'bsd', 'fa-brands fa-freebsd'],
  truenas: ['TrueNAS', 'appliance', 'fa-solid fa-hard-drive'],
  pfsense: ['pfSense', 'network', 'fa-solid fa-shield-halved'],
  opnsense: ['OPNsense', 'network', 'fa-solid fa-building-shield'],
  openbsd: ['OpenBSD', 'bsd', 'fa-solid fa-fish'],
  netbsd: ['NetBSD', 'bsd', 'fa-solid fa-flag'],
  solaris: ['Solaris / illumos', 'bsd', 'fa-solid fa-sun'],
  esxi: ['VMware ESXi', 'appliance', 'fa-solid fa-cubes'],
  cisco: ['Cisco IOS', 'network', 'fa-solid fa-ethernet'],
  junos: ['Juniper Junos', 'network', 'fa-solid fa-circle-nodes'],
  fortios: ['FortiOS', 'network', 'fa-solid fa-shield'],
  virtualizor: ['Virtualizor guest', 'appliance', 'fa-solid fa-cube'],
};
function osLabel(os) {
  const c = Object.prototype.hasOwnProperty.call(OS_CATALOG, os) ? OS_CATALOG[os] : null;
  return c ? c[0] : String(os || '');
}
function osBadge(os) {
  if (!os || os === 'unknown') return '<span class="muted mono" style="font-size:12px">-</span>';
  const c = Object.prototype.hasOwnProperty.call(OS_CATALOG, os) ? OS_CATALOG[os] : null;
  const label = c ? c[0] : String(os);
  const cls = c ? OS_FAMILY_BADGE[c[1]] : 'badge-gray';
  const icon = c ? c[2] : 'fa-solid fa-circle-question';
  return `<span class="badge os-badge ${cls}" data-os="${esc(os)}" title="${esc(label)}" aria-label="Operating system: ${esc(label)}"><i class="${icon}" aria-hidden="true"></i>${esc(label)}</span>`;
}

function vpsSSO(ipId, ev) {
  if (ev) { ev.preventDefault(); ev.stopPropagation(); }
  return openVirtualizorSSO('/api/virtualizor/sso/' + ipId);
}
async function openVirtualizorSSO(path) {
  const tab = window.open('', '_blank');
  if (tab) tab.opener = null;
  if (tab) tab.document.write('<p style="font-family:monospace;padding:20px">Opening Virtualizor session...</p>');
  try {
    const r = await API.post(path, {});
    if (r && r.url) {
      if (tab) tab.location = r.url; else window.open(r.url, '_blank', 'noopener');
      if (typeof toast === 'function') toast(r.sso ? 'Opening Virtualizor session' : 'Opening Virtualizor (login required)' + (r.reason ? ': ' + r.reason : ''), 'ok');
    } else {
      if (tab) tab.close();
      if (typeof toast === 'function') toast('Could not open Virtualizor', 'err');
    }
  } catch (e) {
    if (tab) tab.close();
    if (typeof toast === 'function') toast(e.message, 'err');
  }
}

const Modal = {
  open(title, bodyHtml, footHtml, opts = {}) {
    this.close();
    const overlay = el('div', 'modal-overlay show');
    overlay.id = 'app-modal';
    overlay.innerHTML = `
      <div class="modal ${opts.xl ? 'lg xl' : (opts.large ? 'lg' : '')}">
        <div class="modal-head">
          <div class="modal-title">${esc(title)}</div>
          <button class="modal-close" type="button">&times;</button>
        </div>
        <div class="modal-body">${bodyHtml}</div>
        ${footHtml ? `<div class="modal-foot">${footHtml}</div>` : ''}
      </div>`;
    document.body.appendChild(overlay);
    overlay.querySelector('.modal-close').onclick = () => this.close();
    overlay.onclick = (e) => { if (e.target === overlay) this.close(); };
    return overlay;
  },
  close() { const m = document.getElementById('app-modal'); if (m) m.remove(); },
};
document.addEventListener('keydown', e => { if (e.key === 'Escape') Modal.close(); });

async function confirmAction(title, message, confirmLabel = 'Confirm', danger = true) {
  return new Promise(resolve => {
    const m = Modal.open(title, `<p style="color:var(--paper-dim);font-size:14px;line-height:1.6">${esc(message)}</p>`,
      `<button class="btn btn-ghost" id="cf-no">Cancel</button><button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" id="cf-yes">${esc(confirmLabel)}</button>`);
    m.querySelector('#cf-no').onclick = () => { Modal.close(); resolve(false); };
    m.querySelector('#cf-yes').onclick = () => { Modal.close(); resolve(true); };
  });
}

function initSearch() {
  const input = document.getElementById('global-search');
  const results = document.getElementById('search-results');
  if (!input) return;
  let timer = null;
  input.addEventListener('input', () => {
    clearTimeout(timer);
    const q = input.value.trim();
    if (q.length < 2) { results.classList.remove('show'); return; }
    timer = setTimeout(async () => {
      try {
        const d = await API.get('/api/search?q=' + encodeURIComponent(q));
        let html = '';
        if (d.subnets && d.subnets.length) {
          html += '<div class="search-group-label">Subnets</div>';
          d.subnets.forEach(s => { html += `<div class="search-hit" data-href="/subnets/detail?id=${Number(s.id)}"><i class="fa-solid fa-sitemap muted"></i><span class="h-ip">${esc(s.name)}</span><span class="h-sub">${esc(s.cidr)}</span></div>`; });
        }
        if (d.ips && d.ips.length) {
          html += '<div class="search-group-label">IP Addresses</div>';
          d.ips.forEach(ip => {
            const meta = [];
            if (ip.hostname) meta.push(esc(ip.hostname));
            if (ip.vmid) meta.push('VM ' + esc(ip.vmid));
            if (ip.vname) meta.push(esc(ip.vname));
            if (ip.vserver) meta.push(esc(ip.vserver));
            html += `<div class="search-hit" data-href="/ip/detail?id=${Number(ip.id)}"><span class="h-ip">${esc(ip.ip)}</span><span class="h-sub">${meta.join(' · ')}</span></div>`;
          });
        }
        results.innerHTML = html || '<div class="empty" style="padding:20px">No matches</div>';
        results.classList.add('show');
      } catch (e) {}
    }, 250);
  });
  document.addEventListener('click', e => { if (!input.contains(e.target) && !results.contains(e.target)) results.classList.remove('show'); });
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'k') { e.preventDefault(); input.focus(); }
  });
}

const BELL_SEV = { danger: ['red', 'fa-triangle-exclamation'], warning: ['amber', 'fa-circle-exclamation'], success: ['green', 'fa-circle-check'], info: ['cyan', 'fa-circle-info'] };
let bellData = null;

function renderBellMenu() {
  const menu = document.getElementById('bell-menu');
  if (!menu || !bellData) return;
  const items = bellData.groups.map(grp => {
    const [c, i] = BELL_SEV[grp.max_severity] || BELL_SEV.info;
    const extra = [];
    if (grp.state_label) extra.push(`<span class="badge ${grp.state === 'up' ? 'badge-green' : 'badge-red'}">${esc(grp.state_label)}</span>`);
    if (grp.flapping) extra.push(`<span class="badge badge-amber">flapped ${grp.flaps}×</span>`);
    else if (grp.count > 1) extra.push(`<span class="badge badge-magenta">×${grp.count}</span>`);
    if (grp.subjects_label) extra.push(`<span class="badge badge-gray">${esc(grp.subjects_label)}</span>`);
    return `<a class="bell-item" href="/alerts?group=${grp.id}">
      <i class="fa-solid ${i}" style="color:var(--${c})"></i>
      <span class="bell-item-body"><span class="bell-item-title">${esc(grp.title)}</span><span class="bell-item-meta">${extra.join(' ')} <span class="mono">${fmtRel(grp.last_at)}</span></span></span>
    </a>`;
  }).join('');
  const n = bellData.unreadCount;
  const more = n > bellData.groups.length ? `<div class="bell-more mono">${n - bellData.groups.length} more unread group${n - bellData.groups.length === 1 ? '' : 's'}</div>` : '';
  menu.innerHTML = `<div class="bell-head"><span>Alerts</span><span class="mono">${n} unread group${n === 1 ? '' : 's'}</span></div>
    ${items || '<div class="empty" style="padding:24px"><i class="fa-solid fa-bell-slash"></i>Nothing unread</div>'}${more}
    <div class="bell-foot"><button class="btn btn-sm btn-ghost" id="bell-read-all"${n ? '' : ' disabled'}><i class="fa-solid fa-check-double"></i> Mark all read</button><a class="btn btn-sm btn-primary" href="/alerts">Open alerts</a></div>`;
  const ra = document.getElementById('bell-read-all');
  if (ra) ra.onclick = async (e) => { e.stopPropagation(); try { await API.put('/api/notifications/read-all', {}); await initBell(); if (typeof window.reloadAlerts === 'function') window.reloadAlerts(); } catch (err) { toast(err.message, 'err'); } };
}

async function initBell() {
  const bell = document.getElementById('notif-count');
  if (!bell) return;
  try {
    bellData = await API.get('/api/notifications/preview');
    const n = bellData.unreadCount;
    if (n > 0) { bell.textContent = n > 99 ? '99+' : n; bell.style.display = 'flex'; }
    else bell.style.display = 'none';
    renderBellMenu();
  } catch (e) {}
}

function initBellMenu() {
  const btn = document.getElementById('notif-bell');
  const menu = document.getElementById('bell-menu');
  if (!btn || !menu) return;
  btn.onclick = (e) => {
    e.stopPropagation();
    const open = !menu.classList.contains('show');
    menu.classList.toggle('show', open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) initBell();
  };
  document.addEventListener('click', (e) => { if (!menu.contains(e.target) && e.target !== btn) { menu.classList.remove('show'); btn.setAttribute('aria-expanded', 'false'); } });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') menu.classList.remove('show'); });
}

const TENANT_PARENT = { '/subnets/detail': '/subnets', '/groups/detail': '/groups', '/ip/detail': '/subnets' };
let tenantData = null;

async function switchTenant(id) {
  try {
    await API.post('/api/tenants/switch', { tenant_id: id });
  } catch (e) { toast(e.message, 'err'); return; }
  window.location = TENANT_PARENT[location.pathname] || location.pathname;
}

function renderTenantMenu(filter) {
  const menu = document.getElementById('tenant-menu');
  if (!menu || !tenantData) return;
  const q = (filter || '').trim().toLowerCase();
  const list = tenantData.tenants.filter(t => !q || t.name.toLowerCase().includes(q) || t.slug.includes(q) || t.domains.some(d => d.includes(q)));
  const items = list.map(t => {
    const current = t.id === tenantData.acting_tenant_id;
    const home = t.id === tenantData.home_tenant_id;
    const marks = [];
    if (home) marks.push('<span class="tenant-mark" title="Your own tenant"><i class="fa-solid fa-house"></i></span>');
    if (t.status === 'suspended') marks.push('<span class="badge badge-red">suspended</span>');
    return `<button type="button" class="tenant-item${current ? ' is-current' : ''}" data-tenant-id="${t.id}" role="menuitemradio" aria-checked="${current}">
      <span class="tenant-item-body"><span class="tenant-item-name">${esc(t.name)} ${marks.join(' ')}</span>
      <span class="tenant-item-meta mono">${esc(t.domains[0] || t.slug)}${t.domains.length > 1 ? ' +' + (t.domains.length - 1) : ''}</span></span>
      <span class="tenant-item-ips mono">${t.ips.toLocaleString()}<small>IPs</small></span>
      ${current ? '<i class="fa-solid fa-check tenant-item-check"></i>' : ''}
    </button>`;
  }).join('');
  const body = menu.querySelector('.tenant-list');
  if (body) { body.innerHTML = items || '<div class="empty" style="padding:20px">No tenant matches</div>'; return; }
  menu.innerHTML = `<div class="bell-head"><span>Act in tenant</span><span class="mono">${tenantData.tenants.length} tenant${tenantData.tenants.length === 1 ? '' : 's'}</span></div>
    <div class="tenant-search"><i class="fa-solid fa-magnifying-glass"></i><input type="text" id="tenant-search" placeholder="Name, slug or domain" autocomplete="off" aria-label="Find a tenant"></div>
    <div class="tenant-list">${items}</div>
    <div class="bell-foot"><a class="btn btn-sm btn-ghost" href="/domains"><i class="fa-solid fa-globe"></i> Domains</a><a class="btn btn-sm btn-primary" href="/tenants">Manage tenants</a></div>`;
  const input = menu.querySelector('#tenant-search');
  input.oninput = () => renderTenantMenu(input.value);
  input.onkeydown = (e) => {
    if (e.key === 'Enter') { const first = menu.querySelector('.tenant-item:not(.is-current)'); if (first) first.click(); }
  };
}

function initTenantSwitcher() {
  document.querySelectorAll('[data-tenant-switch]').forEach(b => { b.onclick = () => switchTenant(+b.dataset.tenantSwitch); });
  const btn = document.getElementById('tenant-pill');
  const menu = document.getElementById('tenant-menu');
  if (!btn || !menu) return;
  const close = () => { menu.classList.remove('show'); btn.setAttribute('aria-expanded', 'false'); };
  btn.onclick = async (e) => {
    e.stopPropagation();
    if (menu.classList.contains('show')) { close(); return; }
    menu.classList.add('show');
    btn.setAttribute('aria-expanded', 'true');
    if (!tenantData) {
      menu.innerHTML = '<div class="loading"><span class="spinner"></span></div>';
      try { tenantData = await API.get('/api/tenants'); } catch (err) { menu.innerHTML = `<div class="empty" style="padding:20px">${esc(err.message)}</div>`; return; }
    }
    renderTenantMenu('');
    const input = menu.querySelector('#tenant-search');
    if (input) { input.value = ''; if (window.matchMedia('(pointer: fine)').matches) input.focus(); }
  };
  menu.onclick = (e) => {
    e.stopPropagation();
    const item = e.target.closest('.tenant-item');
    if (item && !item.classList.contains('is-current')) { item.disabled = true; switchTenant(+item.dataset.tenantId); }
  };
  document.addEventListener('click', (e) => { if (!menu.contains(e.target) && !btn.contains(e.target)) close(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') close(); });
}

function initSidebar() {
  const toggle = document.getElementById('menu-toggle');
  const sidebar = document.getElementById('sidebar');
  const backdrop = document.getElementById('sidebar-backdrop');
  const closeBtn = document.getElementById('sidebar-close');
  if (!toggle || !sidebar) return;
  const docked = window.matchMedia('(min-width: 961px)');
  const isOpen = () => sidebar.classList.contains('open');
  const syncInert = () => { sidebar.inert = !docked.matches && !isOpen(); };
  const setOpen = (open, restoreFocus) => {
    if (open && docked.matches) return;
    sidebar.classList.toggle('open', open);
    document.body.classList.toggle('sidebar-open', open);
    toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (backdrop) backdrop.classList.toggle('show', open);
    syncInert();
    if (!open && restoreFocus) toggle.focus();
  };
  toggle.onclick = (e) => { e.preventDefault(); setOpen(!isOpen(), isOpen()); };
  if (closeBtn) closeBtn.onclick = () => setOpen(false, true);
  if (backdrop) backdrop.onclick = () => setOpen(false, true);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && isOpen()) { setOpen(false, true); } });
  sidebar.querySelectorAll('a[href]').forEach((a) => a.addEventListener('click', () => setOpen(false, false)));
  window.addEventListener('resize', () => { if (docked.matches && isOpen()) setOpen(false, false); else syncInert(); });
  syncInert();
}

async function logout() {
  try { await API.post('/api/auth/logout', {}); } catch (e) {}
  if (window.RoxPwa) { try { await window.RoxPwa.clearCaches(); } catch (e) {} }
  window.location = '/login';
}

document.addEventListener('DOMContentLoaded', () => {
  initSearch();
  initBell();
  initBellMenu();
  initSidebar();
  initTenantSwitcher();
  setInterval(initBell, 60000);
});

const PERSPECTIVE_BADGE = { external: 'badge-amber', internal: 'badge-cyan', mixed: 'badge-magenta', unknown: 'badge-gray' };
function perspectiveBadge(p, src) {
  return `<span class="badge ${PERSPECTIVE_BADGE[p] || 'badge-gray'}">${esc(p || 'unknown')}</span>${src && src !== 'derived' ? ` <span class="muted mono" style="font-size:10px">${esc(src)}</span>` : ''}`;
}

/** Every scanner node's inside/outside view of one IP, with a per-IP override where allowed. */
const PerspectivePanel = {
  async render(box, ip) {
    let d;
    try { d = await API.get('/api/exposure/ip-perspective?ip=' + encodeURIComponent(ip)); } catch (e) { box.innerHTML = `<div class="muted" style="font-size:12px">${esc(e.message)}</div>`; return; }
    const scope = d.subnet ? (d.subnet.per_ip ? `Derived per IP (${esc(d.subnet.name)} has no CIDR)` : `Derived for ${esc(d.subnet.cidr)}`) : 'Derived per IP (not in a subnet)';
    const rows = d.nodes.map(n => {
      const sel = d.can_override ? `<select class="select" data-ipov="${n.id}" style="min-width:150px;padding:4px 8px;font-size:12px">
          <option value="" ${!n.ip_override ? 'selected' : ''}>No IP override</option>
          <option value="internal" ${n.ip_override === 'internal' ? 'selected' : ''}>Internal for this IP</option>
          <option value="external" ${n.ip_override === 'external' ? 'selected' : ''}>External for this IP</option></select>` : (n.ip_override ? esc(n.ip_override) : '');
      return `<tr>
        <td style="font-weight:600">${esc(n.name)}${n.enabled ? '' : ' <span class="muted mono" style="font-size:10px">disabled</span>'}</td>
        <td>${perspectiveBadge(n.perspective, n.source)}<div class="cell-meta" style="max-width:320px">${esc(n.why)}</div></td>
        <td>${sel}</td></tr>`;
    }).join('');
    box.innerHTML = `<div class="cell-meta" style="margin-bottom:8px">${scope}. An IP override beats the subnet override and the derivation.</div>
      <div class="table-wrap"><table class="grid"><thead><tr><th>Node</th><th>View of ${esc(d.ip)}</th><th>${d.can_override ? 'Override' : ''}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    box.querySelectorAll('[data-ipov]').forEach(s => s.onchange = async () => {
      try { await API.put('/api/exposure/ip-perspective', { ip: d.ip, node_id: +s.dataset.ipov, perspective: s.value }); toast('Saved; findings follow from the next scan', 'ok'); PerspectivePanel.render(box, ip); } catch (e) { toast(e.message, 'err'); }
    });
  },
};
