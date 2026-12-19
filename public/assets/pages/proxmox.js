'use strict';
(function () {
  const page = document.getElementById('pve-page');
  const canWrite = page.dataset.canWrite === '1';
  const canExecute = page.dataset.canExecute === '1';
  const params = new URLSearchParams(location.search);
  const FILTERS = ['all', 'running', 'stopped', 'suspended', 'qemu', 'lxc', 'unowned', 'noips', 'orphaned'];
  let servers = [];
  let manage = { enabled: false, reason: '' };
  let data = { guests: [], orphans: [] };
  let guestsLoaded = false;
  let filter = FILTERS.includes(params.get('filter')) ? params.get('filter') : 'all';

  const STATE = {
    running: ['badge-green', 'Running'],
    stopped: ['badge-gray', 'Stopped'],
    suspended: ['badge-amber', 'Suspended'],
    unknown: ['badge-gray', 'Unknown'],
  };
  const SOURCE = {
    agent: 'guest agent', 'lxc-config': 'container config', 'lxc-interfaces': 'container interfaces',
    'cloud-init': 'cloud-init', override: 'set by hand', ignored: 'all reported addresses ignored', none: 'no source',
  };
  const ADDR = {
    linked: ['linked', 'Linked to this guest in IPAM'],
    other: ['linked elsewhere', 'IPAM links this address to another VM or VPS'],
    ipam: ['in IPAM', 'An IPAM record exists but is not linked (reserved, or the guest shares it)'],
    reserved: ['reserved', 'Reserved IPs are never changed by a sync'],
    subnet: ['pending', 'Inside a subnet; the next sync adds it'],
    unowned: ['not in IPAM', 'No subnet or pool owns this address. Add a subnet or pool for it, or ignore it.'],
  };

  function stateBadge(g) {
    if (g.removed_at) return '<span class="badge badge-gray virt-gone" title="No longer reported by Proxmox">Removed</span>';
    const [cls, label] = STATE[g.state] || STATE.unknown;
    const dot = g.state === 'running' ? '<span class="dot-status up"></span>' : '';
    return `<span class="badge ${cls}"${g.suspend_reason ? ` title="${esc(g.suspend_reason)}"` : ''}>${dot}${label}</span>`
      + (g.suspend_reason ? `<div class="virt-sub">${esc(g.suspend_reason)}</div>` : '');
  }
  function syncBadge(s) {
    if (!s.last_sync_status) return '<span class="badge badge-gray">Never</span>';
    const map = { ok: ['badge-green', 'OK'], partial: ['badge-amber', 'Incomplete'], failed: ['badge-red', 'Failing'] };
    const denied = s.last_sync_status === 'failed' && ((s.last_sync_summary || {}).problem || {}).kind === 'permission';
    const [cls, label] = denied ? ['badge-red', 'No permission'] : (map[s.last_sync_status] || ['badge-gray', esc(s.last_sync_status)]);
    return `<span class="badge ${cls}">${label}</span> <span class="mono muted" style="font-size:11px">${fmtRel(s.last_sync_at)}</span>`;
  }
  function gb(n) { return n == null ? '-' : (n >= 1024 ? (n / 1024).toFixed(1) + ' TB' : (Math.round(n * 10) / 10) + ' GB'); }
  function ram(mb) { return mb == null ? '-' : (mb >= 1024 ? (Math.round(mb / 102.4) / 10) + ' GB' : mb + ' MB'); }
  function heat(pct) { return pct >= 100 ? 'over' : pct >= 80 ? 'hot' : ''; }
  function meter(label, used, total, fmt) {
    if (used == null) return `<div class="virt-meter"><span class="k">${label}</span><span>${fmt(total)}</span></div>`;
    const pct = total ? Math.min(100, used / total * 100) : 0;
    return `<div class="virt-meter" title="${label}: ${fmt(used)} used of ${fmt(total)}"><span class="k">${label}</span>`
      + `<span>${fmt(used)} / ${fmt(total)}${total ? `<div class="bar"><i class="${heat(pct)}" style="width:${pct.toFixed(1)}%"></i></div>` : ''}</span></div>`;
  }
  function usage(g) {
    const cpu = g.cpu_percent != null ? `<span class="cpu">${g.cpu_percent.toFixed(1)}% CPU</span>` : '';
    return `<div class="head">${g.cores ?? '-'} vCPU${cpu}</div>${meter('RAM', g.ram_used_mb, g.ram_mb, ram)}${meter('Disk', g.disk_used_gb, g.disk_gb, gb)}`;
  }
  function addressAge(g) {
    if (g.ip_source === 'override') return 'set by hand' + (g.ip_stale ? ' <span class="warn">(stale)</span>' : '');
    if (!g.ip_read_at) return '';
    return 'reported ' + fmtRel(g.ip_read_at) + (g.ip_stale ? ' <span class="warn">(stale)</span>' : '');
  }

  function addresses(g) {
    const age = addressAge(g);
    if (g.ip_source === 'ignored') {
      return `<div class="pve-addr ignored"><i class="fa-solid fa-filter-circle-xmark"></i>every address it reports is in an ignored range</div>`
        + `<div class="pve-src">nothing shown, linked or counted as "not in IPAM"; see Settings${age ? ' · ' + age : ''}</div>`;
    }
    const v4 = (g.addresses || []).map(a => {
      const [label, title] = ADDR[a.state] || [a.state, ''];
      const ip = a.ip_id ? `<a href="/ip/detail?id=${a.ip_id}">${esc(a.ip)}</a>` : `<span>${esc(a.ip)}</span>`;
      return `<div class="pve-addr">${ip}<span class="st ${a.state}" title="${esc(title)}">${label}</span></div>`;
    });
    const v6 = (g.ipv6 || []).map(a => `<div class="pve-addr"><span class="muted" title="IPv6 (kept on the guest record; ROXIPAM's IPAM is IPv4-only)">${esc(a)}</span></div>`);
    const src = g.ip_source || 'none';
    const label = `<div class="pve-src${src === 'override' ? ' override' : ''}">${src === 'none' ? 'no agent, static IP or cloud-init' : 'from ' + esc(SOURCE[src] || src)}${age ? ' · ' + age : ''}</div>`;
    if (!v4.length && !v6.length) return `<span class="muted">-</span>${label}`;
    return v4.join('') + v6.join('') + label;
  }
  function typeBadge(g) { return `<span class="pve-type ${esc(g.virt)}">${g.virt === 'lxc' ? 'LXC' : 'QEMU'}</span>`; }

  async function loadServers() {
    try {
      const d = await API.get('/api/proxmox/servers');
      servers = d.servers;
      manage = d.manage;
      const running = d.running ? ' <span class="badge badge-cyan"><span class="spinner" style="width:10px;height:10px"></span> syncing</span>' : '';
      const sched = d.settings.interval ? `every ${d.settings.interval} min` : 'schedule off';
      document.getElementById('last-sync').innerHTML = (d.lastSync ? 'Last sync ' + fmtRel(d.lastSync) : 'Never synced') + ` <span class="muted">(${sched})</span>` + running;
      const linked = servers.reduce((a, s) => a + s.linked_ips, 0);
      const orphaned = servers.reduce((a, s) => a + s.orphaned_ips, 0);
      const t = d.guest_totals || {};
      const failing = servers.filter(s => s.last_sync_status && s.last_sync_status !== 'ok').length;
      const nodes = servers.reduce((a, s) => a + ((s.last_sync_summary || {}).nodes || []).length, 0);
      const unowned = servers.reduce((a, s) => a + ((s.last_sync_summary || {}).skipped || 0), 0);
      document.getElementById('pve-stats').innerHTML = `
        <div class="stat${failing ? ' accent-red' : ''}"><div class="stat-label"><i class="fa-solid fa-server"></i> Servers</div><div class="stat-value sm">${servers.length}</div><div class="stat-foot">${failing ? failing + ' not syncing cleanly' : nodes + ' node' + (nodes === 1 ? '' : 's')}</div></div>
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-cubes-stacked"></i> Guests</div><div class="stat-value sm">${t.total || 0}</div><div class="stat-foot">${+t.qemu || 0} VM${+t.qemu === 1 ? '' : 's'}, ${+t.lxc || 0} container${+t.lxc === 1 ? '' : 's'}; ${t.running || 0} running</div></div>
        <div class="stat accent-green"><div class="stat-label"><i class="fa-solid fa-link"></i> Linked IPs</div><div class="stat-value sm">${linked}</div><div class="stat-foot">IPv4 only</div></div>
        <div class="stat clickable" ${act('pveFilter', 'unowned')}><div class="stat-label"><i class="fa-solid fa-circle-question"></i> Not in IPAM</div><div class="stat-value sm" style="${unowned ? 'color:var(--amber)' : ''}">${unowned}</div><div class="stat-foot">guest IPs no subnet or pool owns</div></div>
        <div class="stat clickable" ${act('pveFilter', 'orphaned')}><div class="stat-label"><i class="fa-solid fa-link-slash"></i> Orphaned IPs</div><div class="stat-value sm" style="${orphaned ? 'color:var(--amber)' : ''}">${orphaned}</div><div class="stat-foot">stale links awaiting review</div></div>`;

      document.getElementById('manage-notice').innerHTML = canWrite && !manage.enabled
        ? `<div class="virt-notice"><i class="fa-solid fa-lock"></i> Adding servers is disabled: ${esc(manage.reason)}.</div>` : '';
      const addBtn = document.getElementById('add-server');
      if (addBtn) { addBtn.disabled = !manage.enabled; addBtn.title = manage.enabled ? '' : manage.reason; }

      const sel = document.getElementById('guest-server');
      const cur = sel.value;
      sel.innerHTML = '<option value="">All servers</option>' + servers.map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('');
      sel.value = cur;
      renderServers();
      if (guestsLoaded) renderGuests();
      renderSettings(d.settings);
    } catch (e) { toast(e.message, 'err'); }
  }

  function renderServers() {
    const box = document.getElementById('servers-list');
    if (!servers.length) {
      box.innerHTML = `<div class="empty"><i class="fa-solid fa-server"></i>No Proxmox servers yet. ${canWrite && manage.enabled ? 'Add one with an API token (see Help, Proxmox VE).' : 'An admin can add one with an API token.'}</div>`;
      return;
    }
    let html = '<div class="table-wrap"><table class="grid stack"><thead><tr><th>Name</th><th>API</th><th>Guests</th><th>Linked IPs</th><th>Orphaned</th><th>Last sync</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
    servers.forEach(s => {
      const sum = s.last_sync_summary || {};
      const nodes = (sum.nodes || []).map(n => `<span class="pve-node ${n.status === 'online' ? 'up' : 'down'}" title="${esc(n.status)}${n.cpu != null ? ', CPU ' + n.cpu + '%' : ''}${n.maxmem_mb ? ', RAM ' + ram(n.mem_mb) + ' / ' + ram(n.maxmem_mb) : ''}">${esc(n.node)}</span>`).join('');
      const tls = s.verify_tls ? '' : '<span class="pill-tag" style="color:var(--amber);border-color:rgba(255,138,85,0.35)" title="TLS certificate is not verified for this server">TLS unverified</span>';
      const st = s.stored || {};
      const detail = s.guest_count != null
        ? `<div class="virt-sub">${+st.qemu || 0} VMs, ${+st.lxc || 0} CTs, ${+st.ipv4 || 0} IPv4, ${+st.ipv6 || 0} IPv6${sum.kept ? ', ' + (+sum.kept) + ' link(s) kept (addresses not fully read)' : ''}</div>` : '';
      const warn = (sum.warnings || []).length ? `<div class="pve-warn" title="${esc(sum.warnings.join('\n'))}"><i class="fa-solid fa-triangle-exclamation"></i> ${esc(sum.warnings[0])}</div>` : '';
      const err = s.credential_problem || s.last_sync_error || sum.guard || '';
      const fix = !s.credential_problem && sum.problem && sum.problem.fix ? `<div class="virt-sub pve-fix">${esc(sum.problem.fix)}</div>` : '';
      const since = s.failing_since ? `<div class="virt-sub">failing since ${fmtRel(s.failing_since)}</div>` : '';
      const ctl = `<div class="gd-ctl"><span class="${s.power_enabled ? 'on' : ''}" title="Power controls ${s.power_enabled ? 'on' : 'off'} (server settings)"><i class="fa-solid fa-power-off"></i> power ${s.power_enabled ? 'on' : 'off'}</span><span class="${s.console_enabled ? 'on' : ''}" title="Console ${s.console_enabled ? 'on' : 'off'} (server settings)"><i class="fa-solid fa-terminal"></i> console ${s.console_enabled ? 'on' : 'off'}</span></div>`;
      html += `<tr>
        <td style="font-weight:600"><i class="fa-solid fa-server muted" style="margin-right:8px"></i>${esc(s.name)} ${tls}${nodes ? `<div class="pve-nodes">${nodes}</div>` : ''}${ctl}</td>
        <td data-label="API"><div class="ip-cell">${esc(s.address)}</div><div class="virt-sub">${esc(s.token_id || '')}</div></td>
        <td class="mono" data-label="Guests">${s.guest_count == null ? '<span class="muted">-</span>' : s.guest_count}</td>
        <td data-label="Linked IPs"><span class="badge badge-green">${s.linked_ips}</span></td>
        <td data-label="Orphaned">${s.orphaned_ips ? `<a href="#" ${act('pveFilter', 'orphaned', s.id)}><span class="badge badge-amber">${s.orphaned_ips}</span></a>` : '<span class="muted">0</span>'}</td>
        <td data-label="Last sync">${syncBadge(s)}${detail}${since}${err ? `<div class="virt-err">${esc(err)}</div>` : ''}${fix}${warn}</td>
        <td><div class="cell-actions">
          ${canExecute ? `<button class="btn btn-sm btn-ghost" ${act('pveTest', s.id)}><i class="fa-solid fa-plug-circle-check"></i> Test</button>` : ''}
          <button class="btn btn-sm btn-ghost btn-icon" title="Show this server's guests" aria-label="Show guests" ${act('pveFilter', 'all', s.id)}><i class="fa-solid fa-cubes-stacked"></i><span class="lbl-m">Guests</span></button>
          ${canWrite ? `<button class="btn btn-sm btn-ghost btn-icon" title="Edit" aria-label="Edit" ${act('pveEdit', s.id)} ${manage.enabled ? '' : 'disabled'}><i class="fa-solid fa-pen"></i><span class="lbl-m">Edit</span></button>
            <button class="btn btn-sm btn-danger btn-icon" title="Remove" aria-label="Remove" ${act('pveRemove', s.id)}><i class="fa-solid fa-trash"></i><span class="lbl-m">Remove</span></button>` : ''}
          ${s.panel_url ? `<a href="${esc(s.panel_url)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm btn-ghost" data-open-provider="server" title="Open this server's Proxmox web UI (you sign in there)"><i class="fa-solid fa-arrow-up-right-from-square"></i> Open in Proxmox</a>` : ''}
        </div></td>
      </tr>`;
    });
    box.innerHTML = html + '</tbody></table></div>';
  }

  const POLICY = { orphan: 'Flag orphaned for review', free: 'Unlink and mark free', leave: 'Leave linked' };
  function renderSettings(st) {
    const box = document.getElementById('sync-settings');
    if (!canWrite) {
      box.innerHTML = `<div class="virt-notice" style="color:var(--paper-dim);border-top:1px solid var(--line-2);border-bottom:0">Scheduled sync ${st.interval ? 'every ' + st.interval + ' min' : 'off'}. Stale links: ${esc(POLICY[st.stale_policy])}.</div>`;
      return;
    }
    box.innerHTML = `<div class="virt-settings" style="border-top:1px solid var(--line-2)">
      <div class="field"><label>Scheduled sync (minutes)</label><input class="input mono" id="ps-interval" type="number" min="0" max="1440" value="${st.interval}"><small>Shared with Virtualizor. 0 turns it off.</small></div>
      <div class="field" style="min-width:260px"><label>When a guest or its IP disappears</label><select class="select" id="ps-policy">
        ${Object.entries(POLICY).map(([k, v]) => `<option value="${k}" ${k === st.stale_policy ? 'selected' : ''}>${v}</option>`).join('')}</select>
        <small>Applied only after a complete read. Reserved IPs are never changed.</small></div>
      <div class="field" style="flex:0 0 170px"><label>Addresses older than (hours)</label><input class="input mono" id="ps-ip-stale" type="number" min="0" max="8760" value="${st.ip_stale_hours}"><small>A guest keeps its last known addresses; past this age they are marked stale. 0 = never.</small></div>
      <button class="btn btn-ghost" id="ps-save" style="margin-bottom:22px"><i class="fa-solid fa-floppy-disk"></i> Save</button></div>`;
    document.getElementById('ps-save').onclick = async () => {
      try {
        await API.put('/api/proxmox/settings', { interval: Number(document.getElementById('ps-interval').value), stale_policy: document.getElementById('ps-policy').value, ip_stale_hours: Number(document.getElementById('ps-ip-stale').value) });
        toast('Sync settings saved', 'ok'); loadServers();
      } catch (e) { toast(e.message, 'err'); }
    };
  }

  async function loadGuests() {
    try { data = await API.get('/api/proxmox/guests'); guestsLoaded = true; renderGuests(); } catch (e) { toast(e.message, 'err'); }
  }

  function matches(g, q) {
    if (!q) return true;
    return [g.vpsid, g.vps_name, g.hostname, g.node, g.pool, g.server_name, g.os_name, ...(g.tags || []), ...(g.ipv4 || []), ...(g.ipv6 || [])]
      .some(x => x != null && String(x).toLowerCase().includes(q));
  }

  function renderGuests() {
    const sid = document.getElementById('guest-server').value;
    const q = (document.getElementById('guest-search').value || '').toLowerCase().trim();
    const inServer = x => !sid || String(x.server_id) === sid;
    const live = data.guests.filter(g => inServer(g) && !g.removed_at);
    const orphans = data.orphans.filter(inServer);
    const test = {
      all: () => true, running: g => g.state === 'running', stopped: g => g.state === 'stopped', suspended: g => g.state === 'suspended',
      qemu: g => g.virt === 'qemu', lxc: g => g.virt === 'lxc', unowned: g => g.unowned > 0, noips: g => !(g.ipv4 || []).length && !(g.ipv6 || []).length,
    };
    const labels = { all: 'All', running: 'Running', stopped: 'Stopped', suspended: 'Suspended', qemu: 'VMs', lxc: 'Containers', unowned: 'Not in IPAM', noips: 'No IPs', orphaned: 'Orphaned' };
    const counts = {};
    Object.keys(test).forEach(k => { counts[k] = live.filter(test[k]).length; });
    counts.orphaned = orphans.reduce((a, g) => a + g.ips.length, 0);
    document.getElementById('guest-filter').innerHTML = FILTERS.filter(k => counts[k] || ['all', 'running', 'stopped', 'orphaned'].includes(k) || filter === k).map(k =>
      `<div class="tab ${filter === k ? 'active' : ''}" ${act('pveFilter', k)}>${labels[k]}<span class="n">${counts[k]}</span></div>`).join('');

    const box = document.getElementById('guest-list');
    if (filter === 'orphaned') { renderOrphans(box, orphans.filter(g => matches({ ...(g.guest || {}), vpsid: g.vmid, hostname: g.vname, server_name: g.server_name, ipv4: g.ips.map(i => i.ip) }, q))); return; }
    const rows = live.filter(g => test[filter](g) && matches(g, q));
    if (!rows.length) {
      box.innerHTML = `<div class="empty"><i class="fa-solid fa-cubes-stacked"></i>${data.guests.length ? 'No guests match this filter.' : 'No guests synced yet. Add a server and run a sync.'}</div>`;
      return;
    }
    let html = '<div class="table-wrap"><table class="grid stack"><thead><tr><th>ID</th><th>Guest</th><th>State</th><th>Resources</th><th>IPs</th><th>Synced</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
    let group = null;
    rows.forEach(g => {
      if (g.server_name !== group) {
        group = g.server_name;
        const n = rows.filter(x => x.server_name === group).length;
        html += `<tr class="virt-group"><td colspan="7"><i class="fa-solid fa-server" style="color:var(--magenta);margin-right:8px"></i>${esc(group)}<span class="muted">${n} guest${n === 1 ? '' : 's'}</span></td></tr>`;
      }
      const tags = (g.tags || []).length ? `<div class="pve-tags">${g.tags.map(t => `<span>${esc(t)}</span>`).join('')}</div>` : '';
      html += `<tr>
        <td class="mono" data-label="ID">${g.link ? `<a href="${esc(g.link)}" target="_blank" rel="noopener noreferrer" title="Open in the Proxmox web UI">${esc(g.vpsid)}</a>` : esc(g.vpsid)}</td>
        <td data-label="Guest"><div style="font-weight:600"><a href="#" class="gd-open" ${act('pveDetail', Number(g.id))}>${esc(g.vps_name || g.hostname || '-')}</a>${typeBadge(g)}${g.has_notes ? ' <i class="fa-regular fa-note-sticky muted" title="Has notes"></i>' : ''}</div><div class="virt-sub">node ${esc(g.node || '?')}${g.pool ? ' <span style="margin-left:8px">pool ' + esc(g.pool) + '</span>' : ''}${g.os_name ? ' <span style="margin-left:8px">' + esc(g.os_name) + '</span>' : ''}</div>${tags}</td>
        <td data-label="State">${stateBadge(g)}</td>
        <td class="virt-res" data-label="Resources">${usage(g)}</td>
        <td data-label="IPs">${addresses(g)}</td>
        <td class="mono muted nowrap" style="font-size:11px" data-label="Synced">${fmtRel(g.last_synced_at)}</td>
        <td><div class="pve-actions"><button class="btn btn-sm btn-ghost btn-icon" title="Stats, power, console, notes and tags" aria-label="Stats and power" ${act('pveDetail', Number(g.id))}><i class="fa-solid fa-chart-line"></i><span class="lbl-m">Stats &amp; power</span></button>${GuestPanel.consoleControl('proxmox', g, servers.find(s => Number(s.id) === Number(g.server_id)), canExecute)}${g.link ? `<a class="btn btn-sm btn-ghost btn-icon" data-open-provider="guest" href="${esc(g.link)}" target="_blank" rel="noopener noreferrer" title="Open in Proxmox (you sign in there)" aria-label="Open in Proxmox"><i class="fa-solid fa-arrow-up-right-from-square"></i><span class="lbl-m">Open in Proxmox</span></a>` : ''}${canWrite ? `<button class="btn btn-sm btn-ghost btn-icon" title="Set IPs by hand" aria-label="Set IPs" ${act('pveIps', g.id)}><i class="fa-solid fa-pen-to-square"></i><span class="lbl-m">Set IPs</span></button>` : ''}</div></td>
      </tr>`;
    });
    box.innerHTML = html + '</tbody></table></div>';
  }

  function renderOrphans(box, groups) {
    if (!groups.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-link-slash"></i>No orphaned IPs. Every linked IP is on a guest Proxmox still reports.</div>'; return; }
    let html = '<div class="table-wrap"><table class="grid stack"><thead><tr><th>ID</th><th>Last known guest</th><th>State</th><th>Orphaned IPs</th><th>Flagged</th></tr></thead><tbody>';
    let group = null;
    groups.forEach(g => {
      if (g.server_name !== group) {
        group = g.server_name;
        html += `<tr class="virt-group"><td colspan="5"><i class="fa-solid fa-server" style="color:var(--magenta);margin-right:8px"></i>${esc(group || 'Unknown server')}</td></tr>`;
      }
      const v = g.guest;
      const ips = g.ips.map(i => `<div style="display:flex;gap:8px;align-items:center;margin:2px 0">
          <a class="ip-cell" href="/ip/detail?id=${i.id}">${esc(i.ip)}</a>${statusBadge(i.status)}
          ${canWrite ? `<button class="btn btn-sm btn-ghost" ${act('pveResolve', i.id, 'free')} title="Unlink and mark free">Free</button><button class="btn btn-sm btn-ghost" ${act('pveResolve', i.id, 'unlink')} title="Unlink, keep status">Unlink</button>` : ''}</div>`).join('');
      html += `<tr>
        <td class="mono virt-gone" data-label="ID">${esc(g.vmid)}</td>
        <td data-label="Last known"><div style="font-weight:600">${esc((v && (v.vps_name || v.hostname)) || g.vname || '-')}${v ? typeBadge(v) : ''}</div>${v && v.removed_at ? `<div class="virt-sub">last seen ${fmtRel(v.last_synced_at)} on node ${esc(v.node || '?')}</div>` : (v ? '<div class="virt-sub">still running, without this address</div>' : '')}</td>
        <td data-label="State">${v ? stateBadge(v) : '<span class="badge badge-gray virt-gone">Gone</span>'}</td>
        <td data-label="Orphaned IPs">${ips}</td>
        <td class="mono muted nowrap" style="font-size:11px" data-label="Flagged">${fmtRel(g.ips[0].orphaned_at)}</td>
      </tr>`;
    });
    box.innerHTML = html + '</tbody></table></div>';
  }

  window.pveFilter = function (f, serverId) {
    filter = f;
    if (serverId !== undefined) document.getElementById('guest-server').value = String(serverId);
    const u = new URL(location.href);
    if (f === 'all') u.searchParams.delete('filter'); else u.searchParams.set('filter', f);
    history.replaceState(null, '', u);
    renderGuests();
    document.getElementById('guest-list').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  };

  window.pveResolve = async function (ipId, action) {
    const ok = await confirmAction(action === 'free' ? 'Free this IP?' : 'Unlink this IP?',
      action === 'free' ? 'Asks Proxmox whether the guest is really gone; if it is, removes the stale link and marks the IP free.' : 'Removes the stale guest link and keeps the current status.', action === 'free' ? 'Free' : 'Unlink', action === 'free');
    if (!ok) return;
    try {
      const r = await API.post('/api/proxmox/orphans/' + ipId, { action });
      if (r.outcome === 'offline') showFreeChecks('Kept, marked offline', `${esc(r.ip)} was not freed.`, [r.free_check]); else toast('Done', 'ok');
      refresh();
    } catch (e) {
      if (e.data && e.data.free_check) showFreeChecks('Not freed', 'Nothing was changed.', [e.data.free_check]); else toast(e.message, 'err');
    }
  };

  window.pveDetail = function (id) { GuestPanel.open('proxmox', id, { onChange: loadGuests }); };

  window.pveIps = function (id) {
    const g = data.guests.find(x => x.id === id);
    if (!g) return;
    const current = g.ip_override || [...(g.ipv4 || []), ...(g.ipv6 || [])];
    Modal.open('IPs of ' + (g.vps_name || g.vpsid), `
      <p class="muted" style="margin-top:0">Discovery found ${(g.ipv4 || []).length + (g.ipv6 || []).length} address(es)${g.ip_source === 'ignored' ? ', because every address it reports is in an ignored range' : ' from ' + esc(SOURCE[g.ip_source] || g.ip_source || 'nothing')}. Addresses set here replace discovery for this guest from the next sync on.</p>
      <div class="field"><label>Addresses, one per line</label><textarea class="input mono" id="pi-ips" rows="5" placeholder="192.0.2.10&#10;2001:db8::10">${esc(current.join('\n'))}</textarea>
      <small>IPv4 and IPv6. Leave empty and save to declare that this guest has no addresses.</small></div>`,
      '<button class="btn btn-ghost" data-action="closeModal">Cancel</button>'
      + (g.ip_override ? '<button class="btn btn-ghost" id="pi-clear">Use discovery</button>' : '')
      + '<button class="btn btn-primary" id="pi-save">Save</button>');
    const send = async ips => {
      try { const r = await API.put(`/api/proxmox/guests/${id}/ips`, { ips }); Modal.close(); toast(r.message, 'ok'); loadGuests(); } catch (e) { toast(e.message, 'err'); }
    };
    document.getElementById('pi-save').onclick = () => send(document.getElementById('pi-ips').value.split(/[\s,;]+/).filter(Boolean));
    const clear = document.getElementById('pi-clear');
    if (clear) clear.onclick = () => send(null);
  };

  window.pveTest = async function (id, btn) {
    const old = btn.innerHTML;
    btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>';
    try {
      const r = await API.post('/api/proxmox/test/' + id, {});
      if (r.ok) {
        toast(`Proxmox VE ${r.version}: ${r.guests} guest(s)${r.nodes != null ? ' on ' + r.nodes + ' node(s)' : ''}${r.warning ? ' (' + r.warning + ')' : ''}`, r.warning || (r.missing || []).length ? 'warn' : 'ok');
        if ((r.permissions || []).length) showPermissions(r);
      } else toast('Test failed: ' + r.error, 'err');
    } catch (e) { toast(e.message, 'err'); }
    btn.disabled = false; btn.innerHTML = old;
  };

  function permissionTable(r) {
    if (!(r.permissions || []).length) return r.permissions_error ? `<div style="color:var(--amber)">Could not read the token's permissions: ${esc(r.permissions_error)}</div>` : '';
    return `<table class="gd-perm"><thead><tr><th>Feature</th><th>Privilege</th><th>Path</th><th></th></tr></thead><tbody>${r.permissions.map(p => `<tr><td>${esc(p.feature)}</td><td class="mono">${esc(p.privilege)}</td><td class="mono">${esc(p.path)}</td><td>${p.ok ? '<span style="color:var(--green)"><i class="fa-solid fa-check"></i> held</span>' : '<span style="color:var(--amber)"><i class="fa-solid fa-xmark"></i> missing</span>'}</td></tr>`).join('')}</tbody></table>`
      + ((r.missing || []).length ? `<ul class="gd-unavail">${r.missing.map(m => `<li><i class="fa-solid fa-triangle-exclamation"></i> ${esc(m)}</li>`).join('')}</ul>` : '');
  }
  function showPermissions(r) {
    Modal.open('What this API token may do', `<p class="muted" style="margin-top:0">Read from Proxmox (/access/permissions). Grants made per guest through a pool are not shown. Help, Proxmox VE, Required privileges lists the role to create.</p>${permissionTable(r)}`,
      '<button class="btn btn-ghost" data-action="closeModal">Close</button>', { large: true });
  }

  function serverForm(s) {
    const edit = !!s;
    s = s || { name: '', address: '', token_id: '', verify_tls: false };
    return `
      <div class="form-row">
        <div class="field"><label>Name <span class="req">*</span></label><input class="input" id="pf-name" value="${esc(s.name)}" placeholder="pve-cluster"></div>
        <div class="field"><label>Host <span class="req">*</span></label><input class="input mono" id="pf-host" value="${esc(s.address)}" placeholder="pve1.example.com"><small>Any node of the cluster. Port 8006 unless you give another.</small></div>
      </div>
      <div class="form-row">
        <div class="field"><label>API token ID <span class="req">*</span></label><input class="input mono" id="pf-token" value="${esc(s.token_id || '')}" autocomplete="off" placeholder="roxipam@pve!sync"><small>user@realm!tokenid</small></div>
        <div class="field"><label>Token secret ${edit ? '' : '<span class="req">*</span>'}</label><input class="input mono" id="pf-secret" type="password" autocomplete="new-password" placeholder="${edit ? 'unchanged' : 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'}"></div>
      </div>
      <label class="switch" style="margin:4px 0 8px"><input type="checkbox" id="pf-verify" ${s.verify_tls ? 'checked' : ''}><span class="track"></span>Verify the TLS certificate</label>
      <small class="mono muted" style="display:block;font-size:11px">Proxmox ships a self-signed certificate: leave this off unless the API has a certificate this server trusts. ${edit ? 'Leave the secret blank to keep it; changing the host or token ID needs it again. ' : ''}The secret is stored encrypted with DEPLOY_SECRET_KEY and never shown again.</small>
      ${s && s.id ? `<div class="gd-switches"><div class="gd-switches-k">Guest controls on this server</div>
        <label class="switch"><input type="checkbox" id="pf-power" ${s.power_enabled ? 'checked' : ''}><span class="track"></span>Power controls (start, shut down, reboot, stop)</label>
        <label class="switch"><input type="checkbox" id="pf-console" ${s.console_enabled ? 'checked' : ''}><span class="track"></span>Console access</label>
        <small class="mono muted">Stats, notes and tags are always available. Nothing in ROXIPAM can delete a guest or touch its disks, snapshots, backups or storage.</small></div>`
        : '<small class="mono muted" style="display:block;font-size:11px;margin-top:8px">Power controls and console access start off. Turn them on in this server\'s settings after adding it.</small>'}
      <div id="pf-result" class="mono" style="font-size:12px;margin-top:12px;white-space:normal"></div>`;
  }
  function formBody() {
    return {
      name: document.getElementById('pf-name').value.trim(),
      host: document.getElementById('pf-host').value.trim(),
      token_id: document.getElementById('pf-token').value.trim(),
      secret: document.getElementById('pf-secret').value.trim(),
      verify_tls: document.getElementById('pf-verify').checked,
      ...(document.getElementById('pf-power') ? { power_enabled: document.getElementById('pf-power').checked, console_enabled: document.getElementById('pf-console').checked } : {}),
    };
  }
  const testBtn = canExecute ? '<button class="btn btn-ghost" id="pf-test"><i class="fa-solid fa-plug-circle-check"></i> Test</button>' : '';
  function wireTest(id) {
    const btn = document.getElementById('pf-test');
    if (!btn) return;
    btn.onclick = async () => {
      const out = document.getElementById('pf-result');
      out.innerHTML = '<span class="spinner"></span> Testing';
      try {
        const r = await API.post('/api/proxmox/servers/test', { ...formBody(), id: id || 0 });
        out.innerHTML = r.ok ? `<span style="color:var(--green)"><i class="fa-solid fa-circle-check"></i> Proxmox VE ${esc(r.version)}: ${Number(r.guests)} guest(s)${r.nodes != null ? ' on ' + Number(r.nodes) + ' node(s)' : ''}</span>${r.warning ? `<div style="color:var(--amber)">${esc(r.warning)}</div>` : ''}${permissionTable(r)}`
          : `<span style="color:var(--red)"><i class="fa-solid fa-circle-xmark"></i> ${esc(r.error)}</span>`;
      } catch (e) { out.innerHTML = `<span style="color:var(--red)">${esc(e.message)}</span>`; }
    };
  }
  const addBtn = document.getElementById('add-server');
  if (addBtn) addBtn.onclick = () => {
    if (!manage.enabled) { toast(manage.reason, 'warn'); return; }
    Modal.open('Add Proxmox VE Server', serverForm(), '<button class="btn btn-ghost" data-action="closeModal">Cancel</button>' + testBtn + '<button class="btn btn-primary" id="pf-save">Add</button>');
    wireTest(0);
    document.getElementById('pf-save').onclick = async () => {
      try { await API.post('/api/proxmox/servers', formBody()); Modal.close(); toast('Server added. Run a sync to pull its guests.', 'ok'); loadServers(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.pveEdit = function (id) {
    const s = servers.find(x => x.id === id);
    if (!s) return;
    Modal.open('Edit ' + s.name, serverForm(s), '<button class="btn btn-ghost" data-action="closeModal">Cancel</button>' + testBtn + '<button class="btn btn-primary" id="pf-save">Save</button>');
    wireTest(id);
    document.getElementById('pf-save').onclick = async () => {
      try { await API.put('/api/proxmox/servers/' + id, formBody()); Modal.close(); toast('Saved', 'ok'); refresh(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.pveRemove = async function (id) {
    const s = servers.find(x => x.id === id);
    if (!s) return;
    if (!await confirmAction('Remove ' + s.name + '?', 'Deletes the server, its saved token and its guest records. Linked IPs keep their status but lose the link.', 'Remove')) return;
    try { await API.del('/api/proxmox/servers/' + id); toast('Removed', 'ok'); refresh(); } catch (e) { toast(e.message, 'err'); }
  };

  document.getElementById('guest-search').oninput = renderGuests;
  document.getElementById('guest-server').onchange = renderGuests;

  const syncBtn = document.getElementById('sync-all');
  if (syncBtn) syncBtn.onclick = async () => {
    syncBtn.disabled = true;
    syncBtn.innerHTML = '<span class="spinner"></span> Syncing';
    try { const r = await API.post('/api/proxmox/sync', {}); toast(r.message || 'Sync complete', 'ok'); } catch (e) { toast(e.message, 'err'); }
    syncBtn.disabled = false;
    syncBtn.innerHTML = '<i class="fa-solid fa-arrows-rotate"></i> Sync All';
    refresh();
  };

  function refresh() { loadServers(); loadGuests(); }
  refresh();
  onAction('pveDetail', (...a) => window.pveDetail(...a));
  onAction('pveEdit', (...a) => window.pveEdit(...a));
  onAction('pveFilter', (...a) => window.pveFilter(...a));
  onAction('pveIps', (...a) => window.pveIps(...a));
  onAction('pveRemove', (...a) => window.pveRemove(...a));
  onAction('pveResolve', (...a) => window.pveResolve(...a));
  onAction('pveTest', function (id) { return window.pveTest(id, this); });
})();
