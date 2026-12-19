'use strict';
/*
 * The guest detail drawer shared by the Proxmox VE and Virtualizor pages: live figures, a usage
 * chart (inline SVG), power buttons, console, tags and notes. Everything a hypervisor reported is
 * passed through esc() or Number() before it reaches the DOM; element ids in handlers are integers.
 */
(function () {
  const PROVIDER = { proxmox: 'Proxmox VE', virtualizor: 'Virtualizor' };
  const POWER = [
    ['start', 'fa-play', 'Start', 'Boots the guest.'],
    ['shutdown', 'fa-power-off', 'Shut down', 'Asks the guest OS to shut down cleanly.'],
    ['reboot', 'fa-rotate', 'Reboot', 'Asks the guest OS to reboot.'],
    ['stop', 'fa-stop', 'Stop', 'Powers the guest off at once, like pulling the plug. Unsaved data in the guest is lost.'],
  ];
  const STATE = { running: ['up', 'Running'], stopped: ['down', 'Stopped'], suspended: ['warn', 'Suspended'], 'network-suspended': ['warn', 'Network suspended'],
    'bandwidth-suspended': ['warn', 'Bandwidth suspended'], locked: ['warn', 'Locked'], rescue: ['warn', 'Rescue'], unknown: ['idle', 'Unknown'] };
  let cur = null;

  const n = v => (typeof v === 'number' && isFinite(v) ? v : null);
  function bytes(v) {
    v = n(v); if (v === null) return '-';
    const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']; let i = 0;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return (v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)) + ' ' + u[i];
  }
  const rate = v => (n(v) === null ? '-' : bytes(v) + '/s');
  function uptime(s) {
    s = n(s); if (s === null) return '-';
    const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
    return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
  }
  function gauge(label, used, total, fmt, why) {
    used = n(used); total = n(total);
    const pct = used !== null && total ? Math.min(100, used / total * 100) : null;
    const heat = pct === null ? '' : pct >= 90 ? 'over' : pct >= 75 ? 'hot' : '';
    return `<div class="gd-gauge"><div class="gd-gauge-k">${label}</div>
      <div class="gd-gauge-v">${used === null ? '<span class="muted">-</span>' : fmt(used)}<span class="of">${total ? ' of ' + fmt(total) : ''}</span>${pct !== null ? `<span class="pct">${pct.toFixed(0)}%</span>` : ''}</div>
      <div class="gd-track"><i class="${heat}" style="width:${pct === null ? 0 : pct.toFixed(1)}%"></i></div>
      ${why ? `<div class="gd-why"><i class="fa-solid fa-circle-info"></i> ${esc(why)}</div>` : ''}</div>`;
  }

  function chart(stats, metric) {
    const h = stats.history;
    if (!h || !Array.isArray(h.points) || !h.points.length) {
      return `<div class="gd-chart-empty"><i class="fa-solid fa-chart-line"></i> ${esc(stats.history_reason || 'No usage history for this period.')}</div>`;
    }
    const pts = h.points.filter(p => Array.isArray(p) && n(p[0]) !== null);
    const series = metric === 'cpu' ? [{ i: 1, cls: 'cpu', label: 'CPU %' }]
      : metric === 'mem' ? [{ i: 2, cls: 'mem', label: 'Memory used' }]
        : [{ i: 4, cls: 'in', label: 'In' }, { i: 5, cls: 'out', label: 'Out' }];
    const W = 520, H = 150, P = 6;
    const t0 = pts[0][0], t1 = pts[pts.length - 1][0] || t0 + 1;
    let max = 0;
    series.forEach(s => pts.forEach(p => { const v = n(p[s.i]); if (v !== null && v > max) max = v; }));
    if (metric === 'cpu') max = Math.max(max, 5);
    if (metric === 'mem') pts.forEach(p => { const v = n(p[3]); if (v !== null && v > max) max = v; });
    max = max || 1;
    const x = t => P + (W - 2 * P) * ((t - t0) / Math.max(1, t1 - t0));
    const y = v => H - P - (H - 2 * P) * (v / max);
    const paths = series.map(s => {
      let d = '', pen = false;
      pts.forEach(p => { const v = n(p[s.i]); if (v === null) { pen = false; return; } d += (pen ? 'L' : 'M') + x(p[0]).toFixed(1) + ' ' + y(v).toFixed(1) + ' '; pen = true; });
      return d ? `<path class="gd-line ${s.cls}" d="${d}"/>` : '';
    }).join('');
    const fmt = metric === 'cpu' ? v => v.toFixed(1) + '%' : metric === 'mem' ? bytes : (h.columns || [])[4] === 'net_in_rate' ? rate : bytes;
    const when = t => new Date(t * 1000).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    const grid = [0.25, 0.5, 0.75].map(f => `<line class="gd-grid" x1="${P}" x2="${W - P}" y1="${y(max * f).toFixed(1)}" y2="${y(max * f).toFixed(1)}"/>`).join('');
    const legend = series.length > 1 ? series.map(s => `<span class="gd-key ${s.cls}">${s.label}</span>`).join('') : '';
    return `<div class="gd-chart" data-max="${max}">
      <div class="gd-chart-top"><span class="mono">peak ${esc(fmt(max))}</span>${legend}<span class="gd-readout mono"></span></div>
      <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${esc(series.map(s => s.label).join(', '))} over time">${grid}${paths}<line class="gd-cursor" x1="0" x2="0" y1="0" y2="${H}" style="display:none"/></svg>
      <div class="gd-chart-axis mono"><span>${esc(when(t0))}</span><span>${esc(when(t1))}</span></div></div>`;
  }

  function wireChart(box, stats, metric) {
    const svg = box.querySelector('svg');
    if (!svg) return;
    const pts = stats.history.points.filter(p => Array.isArray(p) && n(p[0]) !== null);
    const idx = metric === 'cpu' ? [1] : metric === 'mem' ? [2] : [4, 5];
    const isRate = (stats.history.columns || [])[4] === 'net_in_rate';
    const fmt = metric === 'cpu' ? v => v.toFixed(1) + '%' : metric === 'mem' ? bytes : isRate ? rate : bytes;
    const cursor = svg.querySelector('.gd-cursor');
    const out = box.querySelector('.gd-readout');
    svg.addEventListener('mousemove', e => {
      const r = svg.getBoundingClientRect();
      const f = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
      const p = pts[Math.round(f * (pts.length - 1))];
      if (!p) return;
      const t0 = pts[0][0], t1 = pts[pts.length - 1][0] || t0 + 1;
      const cx = 6 + 508 * ((p[0] - t0) / Math.max(1, t1 - t0));
      cursor.setAttribute('x1', cx); cursor.setAttribute('x2', cx); cursor.style.display = '';
      out.textContent = new Date(p[0] * 1000).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) + '  '
        + idx.map(i => (n(p[i]) === null ? '-' : fmt(p[i]))).join(' / ');
    });
    svg.addEventListener('mouseleave', () => { cursor.style.display = 'none'; out.textContent = ''; });
  }

  function why(map) {
    const items = Object.values(map || {}).filter(Boolean);
    return items.length ? `<ul class="gd-unavail">${items.map(t => `<li><i class="fa-solid fa-triangle-exclamation"></i> ${esc(t)}</li>`).join('')}</ul>` : '';
  }

  function render() {
    const { d, provider, metric } = cur;
    const g = d.guest, s = d.stats, c = d.controls;
    const [dot, label] = STATE[s.state] || STATE.unknown;
    const src = s.source === 'sync'
      ? `<span class="gd-src stale" title="Live figures could not be read">from the last sync${s.synced_at ? ', ' + esc(fmtRel(s.synced_at)) : ''}</span>`
      : `<span class="gd-src">${s.cached ? 'cached ' + (n(s.age) ?? 0) + ' s ago' : 'live'}</span>`;
    const ignoredAll = g.ip_source === 'ignored';
    const addrsAge = g.ip_source === 'override' ? `<span class="gd-src${g.ip_stale ? ' stale' : ''}">set by hand${g.ip_stale ? ' · stale' : ''}</span>`
      : (g.ip_read_at ? `<span class="gd-src${g.ip_stale ? ' stale' : ''}">reported ${esc(fmtRel(g.ip_read_at))}${g.ip_stale ? ' · stale' : ''}</span>` : '');
    const addrs = ignoredAll ? [] : [...(g.addresses || []).map(a => a.ip_id ? `<a href="/ip/detail?id=${Number(a.ip_id)}">${esc(a.ip)}</a>` : `<span>${esc(a.ip)}</span>`),
      ...((g.addresses ? [] : g.ipv4) || []).map(ip => `<span>${esc(ip)}</span>`), ...(g.ipv6 || []).map(ip => `<span class="v6">${esc(ip)}</span>`)];
    const net = s.net || {};
    const netLine = provider === 'proxmox'
      ? `<div class="gd-net"><div><span class="k">In</span>${rate(net.in_rate)}<small>${bytes(net.in_total)} total</small></div><div><span class="k">Out</span>${rate(net.out_rate)}<small>${bytes(net.out_total)} total</small></div></div>`
      : `<div class="gd-net"><div><span class="k">In</span>${bytes(net.in_sample)}<small>last sample</small></div><div><span class="k">Out</span>${bytes(net.out_sample)}<small>last sample</small></div>${s.bandwidth && n(s.bandwidth.limit) ? `<div><span class="k">Bandwidth</span>${bytes(s.bandwidth.used)}<small>of ${bytes(s.bandwidth.limit)} this month</small></div>` : ''}</div>`;
    const tf = ['hour', 'day', 'week'].map(t => `<button class="gd-seg ${s.timeframe === t ? 'on' : ''}" data-tf="${t}">${t === 'hour' ? 'Hour' : t === 'day' ? 'Day' : 'Week'}</button>`).join('');
    const mt = [['cpu', 'CPU'], ['mem', 'Memory'], ['net', 'Network']].map(([k, l]) => `<button class="gd-seg ${metric === k ? 'on' : ''}" data-metric="${k}">${l}</button>`).join('');
    const powerRow = c.power.allowed
      ? POWER.map(([a, icon, l]) => `<button class="btn btn-sm ${a === 'stop' ? 'btn-danger' : 'btn-ghost'}" data-power="${a}"><i class="fa-solid ${icon}"></i> ${l}</button>`).join('')
      : `<div class="gd-locked"><i class="fa-solid fa-lock"></i> ${esc(c.power.reason || 'Power controls are not available.')}</div>`;
    const consoleRow = c.console.allowed
      ? `<button class="btn btn-sm btn-ghost" data-console="1"><i class="fa-solid fa-terminal"></i> Open console</button>`
      : `<div class="gd-locked"><i class="fa-solid fa-lock"></i> ${esc(c.console.reason || 'Console is not available.')}</div>`;
    const consoleHint = !c.console.allowed ? '' : provider === 'proxmox'
      ? (cur.d.guest.type === 'lxc'
        ? '<div class="gd-why"><i class="fa-solid fa-circle-info"></i> Opens this container\'s page in Proxmox: container consoles are not relayed, so they need a Proxmox login in this browser.</div>'
        : '<div class="gd-why"><i class="fa-solid fa-circle-info"></i> Opens the console in a new tab through this panel\'s console relay, with no Proxmox login. Without the relay, the guest\'s page in Proxmox opens instead.</div>')
      : '<div class="gd-why"><i class="fa-solid fa-circle-info"></i> Opens the console in a new tab through this panel\'s console relay, with no Virtualizor login. Without the relay, a Virtualizor admin session (SSO) on this VPS\'s page opens instead.</div>';
    const where = w => (w === 'proxmox' ? 'Saved to Proxmox' : 'Kept in ROXIPAM; Virtualizor is not changed');
    const tags = Array.isArray(s.tags) ? s.tags : [];
    const notes = typeof s.notes === 'string' ? s.notes : '';
    const draft = cur.draft;
    cur.box.innerHTML = `
      <div class="gd-head">
        <div class="gd-title-row"><div class="gd-title">${esc(g.name || g.vmid)}</div><button class="gd-close" title="Close" aria-label="Close">&times;</button></div>
        <div class="gd-meta mono">${esc(PROVIDER[provider])} ${esc(g.type || '')} ${esc(g.vmid)} on ${esc(g.server.name)}${g.node ? ', node ' + esc(g.node) : ''}</div>
        <div class="gd-state"><span class="gd-dot ${dot}"></span>${label}${n(s.uptime) !== null ? `<span class="mono muted">up ${uptime(s.uptime)}</span>` : ''}${src}</div>
      </div>
      <div class="gd-body">
        <div class="gd-gauges">
          ${gauge('CPU', s.cpu ? s.cpu.percent : null, s.cpu ? 100 : null, v => v.toFixed(1) + '%', s.unavailable && s.unavailable.cpu)}
          ${gauge('Memory', s.ram && s.ram.used, s.ram && s.ram.total, bytes, s.unavailable && s.unavailable.ram)}
          ${gauge('Disk', s.disk && s.disk.used, s.disk && s.disk.total, bytes, s.unavailable && s.unavailable.disk_used)}
        </div>
        ${s.cpu && n(s.cpu.cores) !== null ? `<div class="gd-sub mono">${Number(s.cpu.cores)} vCPU</div>` : ''}
        ${netLine}
        ${why({ live: s.unavailable && s.unavailable.live, usage: s.unavailable && s.unavailable.live_usage, up: s.unavailable && s.unavailable.uptime })}
        <div class="gd-section"><div class="gd-section-head"><span>Usage over time</span><span class="gd-segs">${mt}</span><span class="gd-segs">${tf}</span></div>
          <div class="gd-chart-box">${chart(s, metric)}</div></div>
        <div class="gd-section"><div class="gd-section-head"><span>Addresses</span>${addrsAge}</div><div class="gd-addrs mono">${addrs.length ? addrs.join('') : (ignoredAll ? '<span class="muted"><i class="fa-solid fa-filter-circle-xmark"></i> every address it reports is in an ignored range</span>' : '<span class="muted">none known</span>')}</div></div>
        <div class="gd-section"><div class="gd-section-head"><span>Power</span></div><div class="gd-actions">${powerRow}</div></div>
        <div class="gd-section"><div class="gd-section-head"><span>Console</span></div><div class="gd-actions">${consoleRow}</div>${consoleHint}</div>
        <div class="gd-section"><div class="gd-section-head"><span>Tags</span><small>${where(c.tags.where)}</small></div>
          ${c.tags.editable
            ? `<input class="input mono" id="gd-tags" value="${esc(draft.tags !== undefined ? draft.tags : tags.join(', '))}" placeholder="web, prod" maxlength="600"><div class="gd-row"><small class="muted">Up to ${Number(c.max_tags)} tags: letters, digits and _ - + .</small><button class="btn btn-sm btn-ghost" data-save="tags">Save tags</button></div>`
            : `<div class="gd-tags">${tags.length ? tags.map(t => `<span>${esc(t)}</span>`).join('') : '<span class="muted none">no tags</span>'}</div>${c.tags.reason ? `<div class="gd-why"><i class="fa-solid fa-circle-info"></i> ${esc(c.tags.reason)}</div>` : ''}`}</div>
        <div class="gd-section"><div class="gd-section-head"><span>Notes</span><small>${where(c.notes.where)}</small></div>
          ${c.notes.editable
            ? `<textarea class="input" id="gd-notes" rows="5" maxlength="${Number(c.max_note_bytes)}">${esc(draft.notes !== undefined ? draft.notes : notes)}</textarea><div class="gd-row"><small class="muted" id="gd-notes-len"></small><button class="btn btn-sm btn-ghost" data-save="notes">Save notes</button></div>`
            : `<div class="gd-notes">${notes ? esc(notes) : '<span class="muted">no notes</span>'}</div>${c.notes.reason ? `<div class="gd-why"><i class="fa-solid fa-circle-info"></i> ${esc(c.notes.reason)}</div>` : ''}`}
          ${s.notes_truncated ? '<div class="gd-why"><i class="fa-solid fa-scissors"></i> The description is longer than 8 KiB; only the first 8 KiB is shown.</div>' : ''}</div>
        ${g.link ? `<a class="gd-out" data-open-provider="guest" href="${esc(g.link)}" target="_blank" rel="noopener noreferrer"><i class="fa-solid fa-arrow-up-right-from-square"></i> Open in ${esc(PROVIDER[provider])}</a>` : ''}
      </div>`;
    wire();
  }

  function wire() {
    const box = cur.box;
    box.querySelector('.gd-close').onclick = close;
    box.querySelectorAll('[data-tf]').forEach(b => { b.onclick = () => load(b.dataset.tf); });
    box.querySelectorAll('[data-metric]').forEach(b => { b.onclick = () => { cur.metric = b.dataset.metric; render(); }; });
    box.querySelectorAll('[data-power]').forEach(b => { b.onclick = () => power(b.dataset.power, b); });
    const con = box.querySelector('[data-console]');
    if (con) con.onclick = () => openConsole(con);
    box.querySelectorAll('[data-save]').forEach(b => { b.onclick = () => save(b.dataset.save, b); });
    const ta = box.querySelector('#gd-notes');
    if (ta) {
      const lenBox = box.querySelector('#gd-notes-len');
      const upd = () => { lenBox.textContent = new TextEncoder().encode(ta.value).length + ' / ' + cur.d.controls.max_note_bytes + ' bytes'; };
      ta.oninput = () => { cur.draft.notes = ta.value; upd(); }; upd();
    }
    const ti = box.querySelector('#gd-tags');
    if (ti) ti.oninput = () => { cur.draft.tags = ti.value; };
    if (cur.d.stats.history) wireChart(box.querySelector('.gd-chart-box'), cur.d.stats, cur.metric);
  }

  const base = (p = cur) => `/api/${p.provider}/guests/${Number(p.id)}`;

  async function load(tf) {
    const me = cur;
    try {
      const d = await API.get(base(me) + '/detail?timeframe=' + encodeURIComponent(tf || 'hour'));
      if (cur !== me) return;
      cur.d = d;
      render();
    } catch (e) {
      if (cur !== me) return;
      if (!cur.d) cur.box.innerHTML = `<div class="gd-head"><div class="gd-title-row"><div class="gd-title">Guest</div><button class="gd-close" aria-label="Close">&times;</button></div></div><div class="gd-body"><div class="gd-locked">${esc(e.message)}</div></div>`;
      const x = cur.box.querySelector('.gd-close'); if (x) x.onclick = close;
      toast(e.message, 'err');
    }
  }

  async function power(action, btn) {
    const p = POWER.find(x => x[0] === action);
    if (!p) return;
    const name = cur.d.guest.name || cur.d.guest.vmid;
    if (action !== 'start' && !await confirmAction(`${p[2]} ${name}?`, p[3], p[2], action === 'stop')) return;
    const me = cur;
    btn.disabled = true;
    try {
      const r = await API.post(base(me) + '/power', { action });
      toast(r.message, 'ok');
      if (me.onChange) me.onChange();
      setTimeout(() => cur === me && load(cur.d.stats.timeframe), 1500);
    } catch (e) { toast(e.message, 'err'); btn.disabled = false; }
  }

  async function openConsole(btn, p = cur) {
    const tab = window.open('', '_blank');
    if (tab) tab.opener = null;
    btn.disabled = true;
    try {
      const r = await API.post(base(p) + '/console', {});
      if (!r || typeof r.url !== 'string' || !(/^https:\/\//i.test(r.url) || /^\/console\/(proxmox|virtualizor)\/[1-9][0-9]*$/.test(r.url))) throw new Error('The hypervisor did not return a usable console address');
      if (tab) tab.location = r.url; else window.open(r.url, '_blank', 'noopener,noreferrer');
      if (!r.console) toast((r.message || 'Opening the guest page instead of a console session.') + (r.reason ? ' (' + r.reason + ')' : ''), 'warn');
    } catch (e) { if (tab) tab.close(); toast(e.message, 'err'); }
    btn.disabled = false;
  }

  async function save(what, btn) {
    const me = cur;
    btn.disabled = true;
    try {
      const body = what === 'notes' ? { notes: me.box.querySelector('#gd-notes').value }
        : { tags: me.box.querySelector('#gd-tags').value.split(/[\s,;]+/).filter(Boolean) };
      const r = await API.put(base(me) + '/' + what, body);
      toast(r.message, 'ok');
      if (me.onChange) me.onChange();
      if (cur !== me) return;
      if (what === 'notes') cur.d.stats.notes = r.notes; else cur.d.stats.tags = r.tags;
      delete cur.draft[what];
      render();
    } catch (e) { toast(e.message, 'err'); btn.disabled = false; }
  }

  function close() {
    if (!cur) return;
    cur.overlay.remove();
    document.removeEventListener('keydown', cur.key);
    cur = null;
  }

  /**
   * The console control of a guest row: the same rule as the panel's (the server's console switch,
   * the user's execute right, a guest the hypervisor still reports on a server whose credentials
   * open), with the reason on a disabled button when it does not hold.
   */
  function consoleControl(provider, g, srv, canExecute) {
    const unit = provider === 'proxmox' ? 'guest' : 'VPS';
    const reason = !srv || !srv.console_enabled ? 'Console access is turned off for this server. An admin can turn it on in the server\'s settings.'
      : !canExecute ? 'Your role cannot open consoles.'
      : g.removed_at || srv.credential_problem ? `This ${unit} cannot be reached now.` : null;
    if (!reason) {
      return `<button class="btn btn-sm btn-ghost" data-row-console="${Number(g.id)}" title="Open the console" aria-label="Open console" ${act('guestConsole', provider, Number(g.id))}><i class="fa-solid fa-terminal"></i><span class="lbl-m">Console</span></button>`;
    }
    return `<button class="btn btn-sm btn-ghost" data-row-console="${Number(g.id)}" disabled title="${esc(reason)}" aria-label="Console unavailable: ${esc(reason)}"><i class="fa-solid fa-terminal"></i><span class="lbl-m">Console off</span></button><div class="row-why">${esc(reason)}</div>`;
  }

  window.GuestPanel = {
    consoleControl,
    console(provider, id, btn) {
      if (!PROVIDER[provider]) return;
      openConsole(btn, { provider, id: Number(id) });
    },
    open(provider, id, opts = {}) {
      close();
      if (!PROVIDER[provider]) return;
      const overlay = el('div', 'gd-overlay');
      overlay.innerHTML = '<aside class="gd-drawer" role="dialog" aria-modal="true"><div class="gd-loading"><span class="spinner"></span> Reading the guest</div></aside>';
      document.body.appendChild(overlay);
      overlay.onclick = e => { if (e.target === overlay) close(); };
      const key = e => { if (e.key === 'Escape' && !document.getElementById('app-modal')) close(); };
      document.addEventListener('keydown', key);
      cur = { provider, id: Number(id), onChange: opts.onChange, overlay, box: overlay.querySelector('.gd-drawer'), metric: 'cpu', d: null, draft: {}, key };
      load('hour');
    },
    close,
  };
  onAction('guestConsole', function (provider, id) { window.GuestPanel.console(provider, id, this); });
})();
