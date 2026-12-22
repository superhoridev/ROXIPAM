'use strict';
(function () {
  const id = new URLSearchParams(location.search).get('id');
  let allIps = [], subnet = null, shown = [], defaultUntil = '';
  const selected = new Set();
  if (!id) { document.getElementById('ip-table').innerHTML = '<div class="empty">No subnet specified</div>'; return; }

  document.getElementById('sd-scan').onclick = async () => {
    if (!subnet) return;
    try { await API.post('/api/scans', { target: subnet.cidr, scan_type: 'standard' }); toast('Scan queued', 'ok'); } catch (e) { toast(e.message, 'err'); }
  };

  function ports(json) {
    let arr = []; try { arr = JSON.parse(json || '[]'); } catch (e) {}
    if (!Array.isArray(arr) || !arr.length) return '<span class="muted">-</span>';
    const line = p => `${Number(p.port)}/${p.proto === 'udp' ? 'udp' : 'tcp'} ${p.service || ''} ${[p.product, p.version].filter(Boolean).join(' ')}`.trim();
    const all = arr.map(line).join('\n');
    const chips = arr.slice(0, 4).map(p => `<span class="port-chip${p.proto === 'udp' ? ' udp' : ''}" title="${esc(line(p))}">${Number(p.port)}${p.service && p.service !== 'unknown' ? ' ' + esc(p.service) : ''}</span>`).join('');
    return `<div class="port-chips" title="${esc(all)}">${chips}${arr.length > 4 ? `<span class="muted mono" style="font-size:10px">+${arr.length - 4}</span>` : ''}</div>`;
  }
  function tags(arr) {
    if (!arr || !arr.length) return '';
    return arr.map(t => `<span class="pill-tag" style="color:${esc(t.color)};border-color:${esc(t.color)}55">${esc(t.name)}</span>`).join('');
  }

  function render() {
    const f = document.getElementById('sd-filter').value.toLowerCase();
    const st = document.getElementById('sd-status').value;
    const rows = allIps.filter(ip => {
      if (st === 'offline') { if (!(ip.status === 'free' && guestHeld(ip))) return false; }
      else if (st === 'free') { if (ip.status !== 'free' || guestHeld(ip)) return false; }
      else if (st === 'expired') { if (!reservationOver(ip)) return false; }
      else if (st && ip.status !== st) return false;
      if (!f) return true;
      return ip.ip.includes(f)
        || (ip.hostname || '').toLowerCase().includes(f)
        || (ip.vname || '').toLowerCase().includes(f)
        || (ip.vmid || '').toString().toLowerCase().includes(f)
        || (ip.vserver || '').toLowerCase().includes(f)
        || (ip.os || '').toLowerCase().includes(f)
        || (osLabel(ip.os) || '').toLowerCase().includes(f)
        || (ip.open_ports || '').toLowerCase().includes(f);
    });
    const box = document.getElementById('ip-table');
    shown = rows;
    if (!rows.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-network-wired"></i>No matching IPs</div>'; syncSelection(); return; }
    let html = '<div class="table-wrap"><table class="grid"><thead><tr><th class="sel-col"><label class="sel-hit" title="Select all shown"><input type="checkbox" id="sd-sel-all" aria-label="Select all shown IPs"></label></th><th>IP</th><th>Server</th><th>VM ID</th><th>vName</th><th>Hostname</th><th>Status</th><th>Guest</th><th>OS</th><th>Services</th><th>Tags</th><th>Last Seen</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
    rows.forEach(ip => {
      html += `<tr>
        <td class="sel-col"><label class="sel-hit"><input type="checkbox" class="sd-sel" data-sel="${ip.id}" aria-label="Select ${esc(ip.ip)}"></label></td>
        <td class="ip-cell clickable" data-href="/ip/detail?id=${Number(ip.id)}">${esc(ip.ip)}${ip.ping_monitored ? ' <i class="fa-solid fa-heart-pulse" style="color:var(--magenta);font-size:11px" title="Ping monitored"></i>' : ''}</td>
        <td>${ip.vserver ? `<span class="badge badge-blue" style="font-size:11px">${esc(ip.vserver)}</span>` : '<span class="muted">-</span>'}</td>
        <td>${ip.vmid ? ((window.APP && window.APP.isAdmin) ? `<a href="#" ${act('vpsSSO', ip.id)} class="mono" style="font-size:12px;color:var(--cyan)" title="Open in Virtualizor">${esc(ip.vmid)}</a>` : `<span class="mono" style="font-size:12px;color:var(--cyan)">${esc(ip.vmid)}</span>`) : '<span class="muted">-</span>'}</td>
        <td>${ip.vname ? `<span style="color:var(--magenta)">${esc(ip.vname)}</span>` : '<span class="muted">-</span>'}</td>
        <td>${esc(ip.hostname || '') || '<span class="muted">-</span>'}</td>
        <td>${statusBadge(ip.status, ip)}</td>
        <td class="nowrap">${guestBadges(ip, false)}</td>
        <td>${osBadge(ip.os)}</td>
        <td>${ports(ip.open_ports)}</td>
        <td>${tags(ip.tags)}</td>
        <td class="muted mono nowrap" style="font-size:12px">${ip.last_seen ? fmtRel(ip.last_seen) : '-'}</td>
        <td style="text-align:right"><div class="cell-actions">
          <button class="btn btn-sm btn-ghost btn-icon" title="Edit" ${act('editIp', ip)}><i class="fa-solid fa-pen"></i></button>
          <button class="btn btn-sm btn-danger btn-icon" title="Delete" ${act('delIp', ip.id, ip.ip)}><i class="fa-solid fa-trash"></i></button>
        </div></td>
      </tr>`;
    });
    html += '</tbody></table></div>';
    box.innerHTML = html;
    box.querySelectorAll('.sd-sel').forEach(cb => { cb.onchange = () => { if (cb.checked) selected.add(+cb.dataset.sel); else selected.delete(+cb.dataset.sel); syncSelection(); }; });
    const all = document.getElementById('sd-sel-all');
    all.onchange = () => { shown.forEach(ip => { if (all.checked) selected.add(ip.id); else selected.delete(ip.id); }); syncSelection(); };
    syncSelection();
  }

  function syncSelection() {
    const ids = new Set(allIps.map(i => i.id));
    [...selected].forEach(i => { if (!ids.has(i)) selected.delete(i); });
    document.querySelectorAll('#ip-table .sd-sel').forEach(cb => { cb.checked = selected.has(+cb.dataset.sel); cb.closest('tr').classList.toggle('is-selected', cb.checked); });
    const all = document.getElementById('sd-sel-all');
    if (all) {
      const n = shown.filter(ip => selected.has(ip.id)).length;
      all.checked = n > 0 && n === shown.length;
      all.indeterminate = n > 0 && n < shown.length;
    }
    let bar = document.getElementById('sd-bulk');
    if (!bar) {
      bar = document.createElement('div');
      bar.id = 'sd-bulk';
      bar.className = 'bulk-bar';
      bar.hidden = true;
      bar.innerHTML = `
        <div class="bulk-count" aria-live="polite"><span class="bulk-num" id="sd-bulk-count">0</span><span id="sd-bulk-noun">IPs selected</span></div>
        <div class="bulk-actions">
          <button class="btn btn-ghost" id="sd-bulk-reserve"><i class="fa-solid fa-lock"></i> Reserve</button>
          <button class="btn btn-primary" id="sd-bulk-free"><i class="fa-solid fa-unlock"></i> Set free</button>
        </div>
        <button class="btn btn-ghost btn-sm bulk-clear" id="sd-bulk-clear"><i class="fa-solid fa-xmark"></i> Clear</button>`;
      document.body.appendChild(bar);
      bar.querySelector('#sd-bulk-free').onclick = () => bulkStatus('free');
      bar.querySelector('#sd-bulk-reserve').onclick = () => bulkStatus('reserved');
      bar.querySelector('#sd-bulk-clear').onclick = () => { selected.clear(); syncSelection(); };
    }
    const n = selected.size;
    document.getElementById('sd-bulk-count').textContent = n;
    document.getElementById('sd-bulk-noun').textContent = n === 1 ? 'IP selected' : 'IPs selected';
    bar.hidden = n === 0;
    document.body.classList.toggle('has-bulk-bar', n > 0);
  }

  async function bulkStatus(status) {
    const ids = [...selected];
    const picked = allIps.filter(i => selected.has(i.id));
    const guests = picked.filter(guestHeld).length;
    const lede = status === 'free'
      ? `Set <b>${ids.length}</b> ${ids.length === 1 ? 'address' : 'addresses'} free?` + (guests ? ` ${guests} belong to hypervisor guests: their servers are asked first. A running guest blocks the whole change, and a stopped guest keeps its address as offline.` : '')
      : `Reserve <b>${ids.length}</b> ${ids.length === 1 ? 'address' : 'addresses'}?`;
    let until = '';
    const ok = await new Promise(resolve => {
      const m = Modal.open(status === 'free' ? 'Set free' : 'Reserve', `<p class="bulk-lede">${lede}</p>${status === 'reserved' ? untilField('bk-until', defaultUntil) : ''}`,
        `<button class="btn btn-ghost" id="bk-no">Cancel</button><button class="btn btn-primary" id="bk-yes">${status === 'free' ? 'Ask and set free' : 'Reserve'}</button>`);
      m.querySelector('#bk-no').onclick = () => { Modal.close(); resolve(false); };
      m.querySelector('#bk-yes').onclick = () => { if (status === 'reserved') until = m.querySelector('#bk-until').value; Modal.close(); resolve(true); };
    });
    if (!ok) return;
    try {
      const r = await API.put('/api/ips/bulk', status === 'reserved' ? { ids, status, reserved_until: until || null } : { ids, status });
      selected.clear();
      if (r.offline && r.offline.length) {
        showFreeChecks('Set free: done, with exceptions', `${r.updated - r.offline.length} freed. <b>${r.offline.length}</b> stay allocated to stopped guests and are marked offline instead.`, r.offline);
      } else toast(`${r.updated} updated`, 'ok');
      load();
    } catch (e) {
      if (e.data && e.data.blocked) {
        showFreeChecks('Nothing was changed', `<b>${e.data.blocked.length}</b> of ${ids.length} selected addresses cannot be set free, so none were. Fix or deselect these and try again:`, e.data.blocked);
      } else toast(e.message, 'err');
    }
  }

  async function load() {
    try {
      const d = await API.get('/api/subnets/' + id + '/ips?limit=1000');
      subnet = d.subnet; allIps = d.ips; defaultUntil = d.reservation_default_until || '';
      document.getElementById('sd-title').textContent = subnet.name;
      document.getElementById('sd-sub').textContent = subnet.cidr + (subnet.description ? ' - ' + subnet.description : '');
      const c = d.counts || {
        total_ips: allIps.length,
        used_ips: allIps.filter(i => i.status === 'in_use').length,
        reserved_ips: allIps.filter(i => i.status === 'reserved').length,
        offline_ips: allIps.filter(i => i.status === 'free' && guestHeld(i)).length,
        free_ips: allIps.filter(i => i.status === 'free' && !guestHeld(i)).length,
      };
      document.getElementById('sd-stats').innerHTML = `
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-network-wired"></i> Tracked IPs</div><div class="stat-value sm">${c.total_ips}</div></div>
        <div class="stat accent-green"><div class="stat-label"><i class="fa-solid fa-circle-check"></i> In Use</div><div class="stat-value sm">${c.used_ips}</div></div>
        <div class="stat accent-amber"><div class="stat-label"><i class="fa-solid fa-lock"></i> Reserved</div><div class="stat-value sm">${c.reserved_ips}</div></div>
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-moon"></i> Offline</div><div class="stat-value sm">${c.offline_ips}</div><div class="stat-foot">held by a guest</div></div>
        <div class="stat accent-cyan"><div class="stat-label"><i class="fa-solid fa-circle-dot"></i> Free</div><div class="stat-value sm">${c.free_ips}</div></div>`;
      render();
    } catch (e) { toast(e.message, 'err'); document.getElementById('ip-table').innerHTML = '<div class="empty">Could not load subnet</div>'; }
  }

  document.getElementById('sd-filter').oninput = render;
  document.getElementById('sd-status').onchange = render;

  function untilField(fieldId, value) {
    return `<div class="field"><label for="${fieldId}">Reserved until</label><input class="input" type="date" id="${fieldId}" value="${esc(value || '')}"><small>Last day of the reservation (UTC). Empty for no end date.</small></div>`;
  }
  function bindUntil(ip) {
    const status = document.getElementById('ip-status'), box = document.getElementById('ip-until-box');
    const sync = () => { box.hidden = status.value !== 'reserved'; };
    status.onchange = sync;
    sync();
    if (ip.status !== 'reserved') document.getElementById('ip-until').value = defaultUntil;
  }
  function ipForm(ip) {
    const g = ip && ip.guest;
    const held = guestHeld(ip);
    const offline = held && ip.status === 'free';
    const opts = offline
      ? [['', 'offline (keep)'], ['free', 'free: release the address'], ['in_use', 'in_use'], ['reserved', 'reserved']]
      : ['free', 'in_use', 'reserved'].map(s => [s, s]);
    const note = held ? `<div class="ip-guest-note">This address belongs to <b>${esc(guestName(g))}</b>${g && g.server ? ' on ' + esc(g.server) : ''}. Setting it free asks ${esc(g && g.server ? g.server : 'its hypervisor')} first: a running guest keeps it, a stopped guest keeps it as offline, and only a guest that no longer exists lets it go.</div>` : '';
    return `
      <div class="field"><label>IP Address <span class="req">*</span></label><input class="input mono" id="ip-addr" value="${esc(ip?.ip || '')}" ${ip ? 'readonly' : ''}></div>
      <div class="field"><label>Hostname</label><input class="input" id="ip-host" value="${esc(ip?.hostname || '')}"></div>
      <div class="form-row">
        <div class="field"><label>Status</label><select class="select" id="ip-status">
          ${opts.map(([v, l]) => `<option value="${v}" ${(offline ? v === '' : ip?.status === v) ? 'selected' : ''}>${l}</option>`).join('')}
        </select></div>
        <div class="field"><label>OS</label><input class="input" id="ip-os" value="${esc(ip?.os && ip.os !== 'unknown' ? ip.os : '')}" placeholder="linux, windows..."></div>
      </div>
      ${note}
      ${ip ? `<div id="ip-until-box">${untilField('ip-until', ip.reserved_until)}</div>` : ''}
      <div class="field"><label>Notes</label><textarea class="input" id="ip-notes">${esc(ip?.notes || '')}</textarea></div>`;
  }
  window.newIp = function () {
    Modal.open('Add IP', ipForm(null), `<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="ip-save">Create</button>`);
    document.getElementById('ip-save').onclick = () => saveIp(null);
  };
  window.editIp = function (ip) {
    Modal.open('Edit ' + ip.ip, ipForm(ip), `<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="ip-save">Save</button>`);
    bindUntil(ip);
    document.getElementById('ip-save').onclick = () => saveIp(ip.id, ip);
  };
  async function saveIp(ipId, ip) {
    const status = document.getElementById('ip-status').value;
    const body = {
      hostname: document.getElementById('ip-host').value.trim(),
      os: document.getElementById('ip-os').value.trim() || 'unknown',
      notes: document.getElementById('ip-notes').value.trim(),
    };
    if (status && (!ip || status !== ip.status || (status === 'free' && ip.vmid))) body.status = status;
    if (ip && status === 'reserved') body.reserved_until = document.getElementById('ip-until').value || null;
    try {
      if (ipId) {
        const r = await API.put('/api/ips/' + ipId, body);
        Modal.close();
        if (r.free_check && r.free_check.outcome === 'offline') showFreeChecks('Kept, marked offline', `${esc(r.ip)} was not freed.`, [r.free_check]);
        else toast(r.free_check && r.free_check.code === 'guest_gone' ? r.free_check.reason : 'Saved', 'ok');
      } else { body.ip = document.getElementById('ip-addr').value.trim(); body.subnet_id = Number(id); if (!body.ip) { toast('IP required', 'warn'); return; } await API.post('/api/ips', body); Modal.close(); toast('Saved', 'ok'); }
      load();
    } catch (e) {
      if (e.data && e.data.free_check) { Modal.close(); showFreeChecks('Not freed', 'Nothing was changed.', [e.data.free_check]); }
      else toast(e.message, 'err');
    }
  }
  window.delIp = async function (ipId, ip) {
    if (!await confirmAction('Delete IP', `Remove ${ip} from this subnet?`, 'Delete')) return;
    try { await API.del('/api/ips/' + ipId); toast('Deleted', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };

  async function loadScanning() {
    const box = document.getElementById('sd-scanning');
    let d;
    try { d = await API.get('/api/subnets/' + id + '/scanning'); } catch (e) { document.getElementById('scanning').style.display = 'none'; return; }
    const s = d.subnet;
    document.getElementById('sd-scan-times').innerHTML = `last scan ${s.last_scan_at ? fmtRel(s.last_scan_at) : 'never'} · last external check ${s.last_external_scan_at ? fmtRel(s.last_external_scan_at) : 'never'}`;
    const names = ids => ids.map(i => (d.nodes.find(n => n.id === i) || { name: '#' + i }).name).join(', ');
    const plan = d.plan.nodes ? `as a multi-node scan on ${esc(names(d.plan.nodes))}, with exposure analysis` : 'on the local worker alone: a single-node scan with no exposure analysis';
    const dis = d.can_write ? '' : 'disabled';
    const rows = d.nodes.map(n => `<tr>
      <td style="width:40px"><input type="checkbox" class="sd-node" value="${n.id}" ${n.selected ? 'checked' : ''} ${dis} ${n.enabled ? '' : 'title="disabled or revoked"'}></td>
      <td style="font-weight:600">${esc(n.name)} ${n.is_local ? '<span class="badge badge-gray">local</span>' : ''}${n.is_local || n.online ? '' : ' <span class="badge badge-gray">offline</span>'}${n.shared_by ? ` <span class="badge badge-cyan" title="Shared with this tenant; only its owner manages it"><i class="fa-solid fa-share-nodes"></i>${esc(n.shared_by)}</span>` : ''}</td>
      <td>${perspectiveBadge(n.perspective, n.source)}</td>
      <td class="muted" style="font-size:12px;max-width:380px">${d.per_ip ? `<span class="mono">${esc(n.text || n.why)}</span>${n.source === 'override' ? '<br>' + esc(n.why) : ''}` : esc(n.source === 'override' ? n.why + '. ' + n.derived_why : n.why)}</td>
      <td style="width:150px"><select class="select sd-persp" data-node="${n.id}" ${d.can_override ? '' : 'disabled'} style="padding-top:4px;padding-bottom:4px">
        <option value="">Derive</option><option value="internal" ${n.override === 'internal' ? 'selected' : ''}>Internal</option><option value="external" ${n.override === 'external' ? 'selected' : ''}>External</option></select></td>
    </tr>`).join('');
    box.innerHTML = `
      <div style="max-width:720px;margin-bottom:18px">${ScanSchedule.form(s, !d.can_schedule)}
        ${d.can_schedule ? '<button class="btn btn-sm btn-primary" id="sd-save-schedule" style="margin-top:12px"><i class="fa-solid fa-floppy-disk"></i> Save schedule</button>' : ''}</div>
      <div class="flex-between" style="flex-wrap:wrap;gap:12px;margin-bottom:12px">
        <div class="muted" style="font-size:13px">Scheduled scans run ${plan}.${d.per_ip ? `<br>This pool has no CIDR, so each node's view is derived per IP over its ${d.ip_count} addresses. Per-IP overrides are on each IP's page.` : ''}</div>
        <div class="flex" style="gap:12px;align-items:center">
          <label class="switch"><input type="checkbox" id="sd-ext" ${s.auto_scan_external ? 'checked' : ''} ${dis}><span class="track"></span><span>Include external nodes</span></label>
          ${d.can_write ? '<button class="btn btn-sm btn-primary" id="sd-save-nodes"><i class="fa-solid fa-floppy-disk"></i> Save scan nodes</button>' : ''}
        </div>
      </div>
      <div class="table-wrap"><table class="grid"><thead><tr><th title="Runs this subnet's scheduled scan">Run</th><th>Node</th><th>Perspective</th><th>Why</th><th>Override</th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="cell-meta" style="margin-top:10px">"Include external nodes" adds every enabled, online node whose perspective on this subnet${d.per_ip ? ' (on at least one of its IPs)' : ''} is external at the time the scan is due. Nothing selected and the switch off is the local worker alone, as before.</div>`;
    ScanSchedule.bind(box);
    const saveSchedule = box.querySelector('#sd-save-schedule');
    if (saveSchedule) saveSchedule.onclick = async () => {
      try { await ScanSchedule.save(id, ScanSchedule.value(box)); toast('Scan schedule saved', 'ok'); loadScanning(); } catch (e) { toast(e.message, 'err'); }
    };
    const save = box.querySelector('#sd-save-nodes');
    if (save) save.onclick = async () => {
      const nodes = [...box.querySelectorAll('.sd-node:checked')].map(c => +c.value);
      try { await API.put('/api/subnets/' + id + '/auto-scan', { nodes, include_external: box.querySelector('#sd-ext').checked }); toast('Scan nodes saved', 'ok'); loadScanning(); } catch (e) { toast(e.message, 'err'); }
    };
    box.querySelectorAll('.sd-persp').forEach(sel => {
      sel.onchange = async () => {
        try { await API.put('/api/subnets/' + id + '/perspective', { node_id: +sel.dataset.node, perspective: sel.value }); toast('Perspective saved; findings follow from the next scan', 'ok'); loadScanning(); } catch (e) { toast(e.message, 'err'); }
      };
    });
  }

  const wanted = new URLSearchParams(location.search).get('status');
  if (['reserved', 'expired'].includes(wanted)) document.getElementById('sd-status').value = wanted;
  load();
  loadScanning();
  onAction('delIp', (...a) => window.delIp(...a));
  onAction('editIp', (...a) => window.editIp(...a));
  onAction('newIp', () => window.newIp());
})();
