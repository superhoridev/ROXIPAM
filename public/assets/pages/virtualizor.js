'use strict';
(function () {
  const page = document.getElementById('virt-page');
  const canWrite = page.dataset.canWrite === '1';
  const canExecute = page.dataset.canExecute === '1';
  const params = new URLSearchParams(location.search);
  let servers = [];
  let manage = { enabled: false, reason: '' };
  let vpsData = { vps: [], orphans: [] };
  let vpsLoaded = false;
  let filter = ['all', 'running', 'stopped', 'suspended', 'unknown', 'orphaned'].includes(params.get('filter')) ? params.get('filter') : 'all';
  const SUSPENDED = ['suspended', 'network-suspended', 'bandwidth-suspended'];

  const STATE = {
    running: ['badge-green', 'Running'],
    stopped: ['badge-gray', 'Stopped'],
    suspended: ['badge-red', 'Suspended'],
    'network-suspended': ['badge-red', 'Net suspended'],
    'bandwidth-suspended': ['badge-amber', 'BW suspended'],
    locked: ['badge-amber', 'Locked'],
    rescue: ['badge-magenta', 'Rescue'],
    unknown: ['badge-gray', 'Unknown'],
  };
  function stateBadge(v) {
    if (v.removed_at) return '<span class="badge badge-gray virt-gone" title="No longer reported by the hypervisor">Removed</span>';
    const [cls, label] = STATE[v.state] || STATE.unknown;
    const dot = v.state === 'running' ? '<span class="dot-status up"></span>' : '';
    return `<span class="badge ${cls}"${v.suspend_reason ? ` title="${esc(v.suspend_reason)}"` : ''}>${dot}${label}</span>`
      + (v.suspend_reason ? `<div class="virt-sub">${esc(v.suspend_reason)}</div>` : '');
  }
  function syncBadge(s) {
    if (!s.last_sync_status) return '<span class="badge badge-gray">Never</span>';
    const map = { ok: ['badge-green', 'OK'], partial: ['badge-amber', 'Incomplete'], failed: ['badge-red', 'Failing'] };
    const [cls, label] = map[s.last_sync_status] || ['badge-gray', s.last_sync_status];
    return `<span class="badge ${cls}">${label}</span> <span class="mono muted" style="font-size:11px">${fmtRel(s.last_sync_at)}</span>`;
  }
  function gb(n) { return n == null ? '-' : (n >= 1024 ? (n / 1024).toFixed(1) + ' TB' : (Math.round(n * 10) / 10) + ' GB'); }
  function ram(mb) { return mb == null ? '-' : (mb >= 1024 ? (Math.round(mb / 102.4) / 10) + ' GB' : mb + ' MB'); }
  function bytes(n) {
    if (n == null) return '-';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : n) + ' ' + u[i];
  }
  function heat(pct) { return pct >= 100 ? 'over' : pct >= 80 ? 'hot' : ''; }
  function meter(label, used, total, fmt) {
    if (used == null) return `<div class="virt-meter"><span class="k">${label}</span><span>${fmt(total)}</span></div>`;
    const pct = total ? Math.min(100, used / total * 100) : 0;
    return `<div class="virt-meter" title="${label}: ${fmt(used)} used of ${fmt(total)}${total ? ' (' + pct.toFixed(0) + '%)' : ''}"><span class="k">${label}</span>`
      + `<span>${fmt(used)} / ${fmt(total)}${total ? `<div class="bar"><i class="${heat(pct)}" style="width:${pct.toFixed(1)}%"></i></div>` : ''}</span></div>`;
  }
  function usage(v) {
    const cpu = v.cpu_percent != null ? `<span class="cpu" title="CPU use reported by the panel at the last sync">${v.cpu_percent.toFixed(1)}% CPU</span>` : '';
    const net = v.net_in != null || v.net_out != null
      ? `<div class="virt-net" title="Network traffic in the last sample the panel reported at sync time, not a running total"><span>in ${bytes(v.net_in)}</span><span>out ${bytes(v.net_out)}</span></div>`
      : '';
    return `<div class="head">${v.cores ?? '-'} vCPU${cpu}</div>${meter('RAM', v.ram_used_mb, v.ram_mb, ram)}${meter('Disk', v.disk_used_gb, v.disk_gb, gb)}${net}`;
  }
  function bwPct(v) { return v.bandwidth_limit_gb ? (v.bandwidth_used_gb || 0) / v.bandwidth_limit_gb * 100 : 0; }
  function bw(v) {
    if (v.bandwidth_used_gb == null && v.bandwidth_limit_gb == null) return '<span class="muted">-</span>';
    const used = v.bandwidth_used_gb || 0;
    const limit = v.bandwidth_limit_gb || 0;
    if (!limit) return `<div class="virt-bw">${gb(used)} <span class="muted">/ unmetered</span></div>`;
    const pct = bwPct(v);
    const flag = pct >= 100 ? '<div><span class="badge badge-red">Over limit</span></div>' : pct >= 80 ? '<div><span class="badge badge-amber">Near limit</span></div>' : '';
    const fmt = limit >= 1024 ? gb : n => (Math.round(n * 10) / 10) + ' GB';
    return `<div class="virt-bw" title="${pct.toFixed(0)}% of the monthly limit used">${fmt(used)} / ${fmt(limit)}<div class="bar"><i class="${heat(pct)}" style="width:${Math.min(100, pct).toFixed(1)}%"></i></div>${flag}</div>`;
  }
  function ipList(v) {
    const v4 = (v.ipv4 || []).map(a => `<span class="v4">${esc(a)}</span>`);
    const v6 = (v.ipv6 || []).map(a => `<span class="v6" title="IPv6 (kept on the VPS record; ROXIPAM's IPAM is IPv4-only)">${esc(a)}</span>`);
    return v4.length + v6.length ? `<div class="virt-ips">${v4.join('')}${v6.join('')}</div>` : '<span class="muted">-</span>';
  }

  async function loadServers() {
    try {
      const d = await API.get('/api/virtualizor/servers');
      servers = d.servers;
      manage = d.manage;
      const running = d.running ? ' <span class="badge badge-cyan"><span class="spinner" style="width:10px;height:10px"></span> syncing</span>' : '';
      const sched = d.settings.interval ? `every ${d.settings.interval} min` : 'schedule off';
      document.getElementById('last-sync').innerHTML = (d.lastSync ? 'Last sync ' + fmtRel(d.lastSync) : 'Never synced') + ` <span class="muted">(${sched})</span>` + running;
      const linked = servers.reduce((a, s) => a + s.linked_ips, 0);
      const orphaned = servers.reduce((a, s) => a + s.orphaned_ips, 0);
      const t = d.vps_totals || {};
      const failing = servers.filter(s => s.last_sync_status && s.last_sync_status !== 'ok').length;
      document.getElementById('virt-stats').innerHTML = `
        <div class="stat${failing ? ' accent-red' : ''}"><div class="stat-label"><i class="fa-solid fa-server"></i> Servers</div><div class="stat-value sm">${servers.length}</div><div class="stat-foot">${failing ? failing + ' not syncing cleanly' : 'all syncing'}</div></div>
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-cubes"></i> VPS</div><div class="stat-value sm">${t.total || 0}</div><div class="stat-foot">${t.running || 0} running, ${t.stopped || 0} stopped${+t.unknown ? `, <span style="color:var(--amber)" title="The panel did not report power state for these at the last sync">${t.unknown} unknown</span>` : ''}</div></div>
        <div class="stat accent-green"><div class="stat-label"><i class="fa-solid fa-link"></i> Linked IPs</div><div class="stat-value sm">${linked}</div><div class="stat-foot">${d.unmatched_links ? d.unmatched_links + ' match no server' : 'IPv4 only'}</div></div>
        <div class="stat clickable" ${act('virtFilter', 'suspended')}><div class="stat-label"><i class="fa-solid fa-ban"></i> Suspended</div><div class="stat-value sm">${t.suspended || 0}</div><div class="stat-foot">incl. network and bandwidth</div></div>
        <div class="stat clickable" ${act('virtFilter', 'orphaned')}><div class="stat-label"><i class="fa-solid fa-link-slash"></i> Orphaned IPs</div><div class="stat-value sm" style="${orphaned ? 'color:var(--amber)' : ''}">${orphaned}</div><div class="stat-foot">stale links awaiting review</div></div>`;

      document.getElementById('manage-notice').innerHTML = canWrite && !manage.enabled
        ? `<div class="virt-notice"><i class="fa-solid fa-lock"></i> Adding and editing servers is disabled: ${esc(manage.reason)}.</div>` : '';
      const addBtn = document.getElementById('add-server');
      if (addBtn) { addBtn.disabled = !manage.enabled; addBtn.title = manage.enabled ? '' : manage.reason; }

      const sel = document.getElementById('vps-server');
      const cur = sel.value;
      sel.innerHTML = '<option value="">All servers</option>' + servers.map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('');
      sel.value = cur;

      renderServers();
      if (vpsLoaded) renderVps();
      renderSettings(d.settings);
    } catch (e) { toast(e.message, 'err'); }
  }

  function renderServers() {
    const box = document.getElementById('servers-list');
    if (!servers.length) {
      box.innerHTML = `<div class="empty"><i class="fa-solid fa-server"></i>No servers configured.${canWrite && manage.enabled ? ' Add one with Add Server.' : ''}</div>`;
      return;
    }
    let html = '<div class="table-wrap"><table class="grid stack"><thead><tr><th>Name</th><th>Host</th><th>VPS</th><th>Linked IPs</th><th>Orphaned</th><th>Last sync</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
    servers.forEach(s => {
      const sum = s.last_sync_summary || {};
      const detail = s.last_sync_status && s.last_sync_status !== 'failed' && sum.pages ? `<div class="virt-sub">${sum.pages} page${sum.pages === 1 ? '' : 's'}, ${sum.ipv4 || 0} IPv4, ${sum.ipv6 || 0} IPv6</div>` : '';
      const power = sum.power && sum.power !== 'ok' && sum.power !== 'skipped'
        ? `<div class="virt-sub" style="color:var(--amber)" title="${esc(sum.power_error || 'The panel did not report power state for these VPS')}">power: ${sum.power_unknown || 0} unknown</div>` : '';
      const err = s.credential_problem || s.last_sync_error || (sum.guard || '');
      const since = s.failing_since ? `<div class="virt-sub">failing since ${fmtRel(s.failing_since)}</div>` : '';
      const ctl = `<div class="gd-ctl"><span class="${s.power_enabled ? 'on' : ''}" title="Power controls ${s.power_enabled ? 'on' : 'off'} (server settings)"><i class="fa-solid fa-power-off"></i> power ${s.power_enabled ? 'on' : 'off'}</span><span class="${s.console_enabled ? 'on' : ''}" title="Console ${s.console_enabled ? 'on' : 'off'} (server settings)"><i class="fa-solid fa-terminal"></i> console ${s.console_enabled ? 'on' : 'off'}</span></div>`;
      html += `<tr>
        <td style="font-weight:600"><i class="fa-solid fa-server muted" style="margin-right:8px"></i>${esc(s.name)}${ctl}</td>
        <td class="ip-cell" data-label="Host">${esc(s.host)}</td>
        <td class="mono" data-label="VPS">${s.vps_count == null ? '<span class="muted">-</span>' : s.vps_count}</td>
        <td data-label="Linked IPs"><span class="badge badge-green">${s.linked_ips}</span></td>
        <td data-label="Orphaned">${s.orphaned_ips ? `<a href="#" ${act('virtFilter', 'orphaned', s.id)}><span class="badge badge-amber">${s.orphaned_ips}</span></a>` : '<span class="muted">0</span>'}</td>
        <td data-label="Last sync">${syncBadge(s)}${detail}${power}${since}${err ? `<div class="virt-err">${esc(err)}</div>` : ''}</td>
        <td><div class="cell-actions">
          ${canExecute ? `<button class="btn btn-sm btn-ghost" ${act('testServer', s.id)}><i class="fa-solid fa-plug-circle-check"></i> Test</button>` : ''}
          <button class="btn btn-sm btn-ghost btn-icon" title="Show this server's VPS" aria-label="Show VPS" ${act('virtFilter', 'all', s.id)}><i class="fa-solid fa-cubes"></i><span class="lbl-m">VPS</span></button>
          ${canWrite ? `<button class="btn btn-sm btn-ghost btn-icon" title="Edit" aria-label="Edit" ${act('editServer', s.id)} ${manage.enabled ? '' : 'disabled'}><i class="fa-solid fa-pen"></i><span class="lbl-m">Edit</span></button>
            <button class="btn btn-sm btn-danger btn-icon" title="Remove" aria-label="Remove" ${act('removeServer', s.id)}><i class="fa-solid fa-trash"></i><span class="lbl-m">Remove</span></button>` : ''}
          ${canExecute && s.panel_url ? `<button class="btn btn-sm btn-ghost" data-server-login ${act('virtLogin', s.id)} title="${s.console_enabled ? 'Open this server\'s Virtualizor admin panel, signed in as the API key\'s owner' : 'Console access is off for this server, so this opens the panel\'s login page'}"><i class="fa-solid fa-right-to-bracket"></i> Login</button>` : ''}
          ${s.panel_url ? `<a href="${esc(s.panel_url)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm btn-ghost btn-icon" data-open-provider="server" title="Open in Virtualizor (you sign in there)" aria-label="Open in Virtualizor"><i class="fa-solid fa-arrow-up-right-from-square"></i><span class="lbl-m">Open in Virtualizor</span></a>` : ''}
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
      <div class="field"><label>Scheduled sync (minutes)</label><input class="input mono" id="vs-interval" type="number" min="0" max="1440" value="${st.interval}"><small>0 turns it off. Runs in the worker.</small></div>
      <div class="field" style="min-width:260px"><label>When a VPS or its IP disappears</label><select class="select" id="vs-policy">
        ${Object.entries(POLICY).map(([k, v]) => `<option value="${k}" ${k === st.stale_policy ? 'selected' : ''}>${v}</option>`).join('')}</select>
        <small>Applied only after a complete fetch. Reserved IPs are never changed.</small></div>
      <button class="btn btn-ghost" id="vs-save" style="margin-bottom:22px"><i class="fa-solid fa-floppy-disk"></i> Save</button></div>`;
    document.getElementById('vs-save').onclick = async () => {
      try {
        await API.put('/api/virtualizor/settings', { interval: Number(document.getElementById('vs-interval').value), stale_policy: document.getElementById('vs-policy').value });
        toast('Sync settings saved', 'ok'); loadServers();
      } catch (e) { toast(e.message, 'err'); }
    };
  }

  async function loadVps() {
    try {
      vpsData = await API.get('/api/virtualizor/vps');
      vpsLoaded = true;
      renderVps();
    } catch (e) { toast(e.message, 'err'); }
  }

  function matches(v, q) {
    if (!q) return true;
    return [v.vpsid, v.vps_name, v.hostname, v.owner_email, v.plan_name, v.os_distro, v.server_name, ...(v.tags || []), ...(v.ipv4 || []), ...(v.ipv6 || [])]
      .some(x => x != null && String(x).toLowerCase().includes(q));
  }

  function renderVps() {
    const sid = document.getElementById('vps-server').value;
    const q = (document.getElementById('vps-search').value || '').toLowerCase().trim();
    const inServer = x => !sid || String(x.server_id) === sid;
    const live = vpsData.vps.filter(v => inServer(v) && !v.removed_at);
    const orphans = vpsData.orphans.filter(inServer);
    const orphanIps = orphans.reduce((a, g) => a + g.ips.length, 0);
    const counts = {
      all: live.length,
      running: live.filter(v => v.state === 'running').length,
      stopped: live.filter(v => v.state === 'stopped').length,
      suspended: live.filter(v => SUSPENDED.includes(v.state)).length,
      unknown: live.filter(v => v.state === 'unknown').length,
      orphaned: orphanIps,
    };
    const labels = { all: 'All', running: 'Running', stopped: 'Stopped', suspended: 'Suspended', unknown: 'Unknown', orphaned: 'Orphaned' };
    document.getElementById('vps-filter').innerHTML = Object.keys(labels).filter(k => k !== 'unknown' || counts.unknown || filter === 'unknown').map(k =>
      `<div class="tab ${filter === k ? 'active' : ''}" ${act('virtFilter', k)}>${labels[k]}<span class="n">${counts[k]}</span></div>`).join('');

    const box = document.getElementById('vps-list');
    if (filter === 'orphaned') { renderOrphans(box, orphans.filter(g => matches({ ...(g.vps || {}), vpsid: g.vmid, hostname: g.vname, server_name: g.server_name, ipv4: g.ips.map(i => i.ip) }, q))); return; }

    const rows = live.filter(v => (filter === 'all' || (filter === 'suspended' ? SUSPENDED.includes(v.state) : v.state === filter)) && matches(v, q));
    if (!rows.length) {
      box.innerHTML = `<div class="empty"><i class="fa-solid fa-cubes"></i>${vpsData.vps.length ? 'No VPS match this filter.' : 'No VPS synced yet. Run a sync.'}</div>`;
      return;
    }
    let html = '<div class="table-wrap"><table class="grid stack"><thead><tr><th>ID</th><th>VPS</th><th>State</th><th>Plan</th><th>Usage</th><th>Bandwidth</th><th>Owner</th><th>IPs</th><th>Synced</th><th></th></tr></thead><tbody>';
    let group = null;
    rows.forEach(v => {
      if (v.server_name !== group) {
        group = v.server_name;
        const n = rows.filter(x => x.server_name === group).length;
        html += `<tr class="virt-group"><td colspan="10"><i class="fa-solid fa-server" style="color:var(--magenta);margin-right:8px"></i>${esc(group)}<span class="muted">${n} VPS</span></td></tr>`;
      }
      html += `<tr>
        <td class="mono" data-label="ID">${v.link ? `<a href="${esc(v.link)}" target="_blank" rel="noopener noreferrer" title="Open in Virtualizor">${esc(v.vpsid)}</a>` : esc(v.vpsid)}</td>
        <td data-label="VPS"><a href="#" class="gd-open" ${act('virtDetail', Number(v.id))} style="font-weight:600">${esc(v.hostname || v.vps_name || '-')}</a>${v.has_notes ? ' <i class="fa-regular fa-note-sticky muted" title="Has notes"></i>' : ''}<div class="virt-sub">${esc(v.vps_name || '')}${v.os_distro ? ' <span style="margin-left:8px">' + esc(v.os_distro) + '</span>' : ''}${v.virt ? ' <span style="margin-left:8px">' + esc(v.virt) + '</span>' : ''}</div>${(v.tags || []).length ? `<div class="pve-tags">${v.tags.map(t => `<span>${esc(t)}</span>`).join('')}</div>` : ''}</td>
        <td data-label="State">${stateBadge(v)}</td>
        <td data-label="Plan">${v.plan_name ? esc(v.plan_name) : (v.plan_id ? '<span class="mono muted">#' + esc(v.plan_id) + '</span>' : '<span class="muted">-</span>')}</td>
        <td class="virt-res" data-label="Usage"${v.usage_at ? ` title="Usage sampled ${esc(v.usage_at)} UTC"` : ''}>${usage(v)}</td>
        <td data-label="Bandwidth">${bw(v)}</td>
        <td class="mono" style="font-size:12px" data-label="Owner">${esc(v.owner_email || '-')}</td>
        <td data-label="IPs">${ipList(v)}</td>
        <td class="mono muted nowrap" style="font-size:11px" data-label="Synced">${fmtRel(v.last_synced_at)}</td>
        <td><div class="pve-actions"><button class="btn btn-sm btn-ghost btn-icon" title="Stats, power, console, notes and tags" aria-label="Stats and power" ${act('virtDetail', Number(v.id))}><i class="fa-solid fa-chart-line"></i><span class="lbl-m">Stats &amp; power</span></button>${GuestPanel.consoleControl('virtualizor', v, servers.find(s => Number(s.id) === Number(v.server_id)), canExecute)}${v.link ? `<a class="btn btn-sm btn-ghost btn-icon" data-open-provider="guest" href="${esc(v.link)}" target="_blank" rel="noopener noreferrer" title="Open in Virtualizor (you sign in there)" aria-label="Open in Virtualizor"><i class="fa-solid fa-arrow-up-right-from-square"></i><span class="lbl-m">Open in Virtualizor</span></a>` : ''}</div></td>
      </tr>`;
    });
    box.innerHTML = html + '</tbody></table></div>';
  }

  window.virtDetail = function (id) { GuestPanel.open('virtualizor', id, { onChange: loadVps }); };

  function renderOrphans(box, groups) {
    if (!groups.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-link-slash"></i>No orphaned IPs. Every linked IP is on a VPS its hypervisor still reports.</div>'; return; }
    let html = '<div class="table-wrap"><table class="grid stack"><thead><tr><th>ID</th><th>Last known VPS</th><th>State</th><th>Owner</th><th>Orphaned IPs</th><th>Flagged</th></tr></thead><tbody>';
    let group = null;
    groups.forEach(g => {
      if (g.server_name !== group) {
        group = g.server_name;
        html += `<tr class="virt-group"><td colspan="6"><i class="fa-solid fa-server" style="color:var(--magenta);margin-right:8px"></i>${esc(group || 'Unknown server')}</td></tr>`;
      }
      const v = g.vps;
      const ips = g.ips.map(i => `<div style="display:flex;gap:8px;align-items:center;margin:2px 0">
          <a class="ip-cell" href="/ip/detail?id=${i.id}">${esc(i.ip)}</a>${statusBadge(i.status)}
          ${canWrite ? `<button class="btn btn-sm btn-ghost" ${act('resolveOrphan', i.id, 'free')} title="Unlink and mark free">Free</button><button class="btn btn-sm btn-ghost" ${act('resolveOrphan', i.id, 'unlink')} title="Unlink, keep status">Unlink</button>` : ''}</div>`).join('');
      html += `<tr>
        <td class="mono virt-gone" data-label="ID">${esc(g.vmid)}</td>
        <td data-label="Last known"><div style="font-weight:600">${esc((v && (v.hostname || v.vps_name)) || g.vname || '-')}</div>${v && v.removed_at ? `<div class="virt-sub">last seen ${fmtRel(v.last_synced_at)}</div>` : '<div class="virt-sub">deleted before ROXIPAM tracked VPS records</div>'}</td>
        <td data-label="State">${v ? stateBadge(v) : '<span class="badge badge-gray virt-gone">Gone</span>'}</td>
        <td class="mono" style="font-size:12px" data-label="Owner">${esc((v && v.owner_email) || '-')}</td>
        <td data-label="Orphaned IPs">${ips}</td>
        <td class="mono muted nowrap" style="font-size:11px" data-label="Flagged">${fmtRel(g.ips[0].orphaned_at)}</td>
      </tr>`;
    });
    box.innerHTML = html + '</tbody></table></div>';
  }

  window.virtFilter = function (f, serverId) {
    filter = f;
    if (serverId !== undefined) document.getElementById('vps-server').value = String(serverId);
    const u = new URL(location.href);
    if (f === 'all') u.searchParams.delete('filter'); else u.searchParams.set('filter', f);
    history.replaceState(null, '', u);
    renderVps();
    document.getElementById('vps-list').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  };

  window.resolveOrphan = async function (ipId, action) {
    const ok = await confirmAction(action === 'free' ? 'Free this IP?' : 'Unlink this IP?',
      action === 'free' ? 'Asks the server whether the VPS is really gone; if it is, removes the stale link and marks the IP free.' : 'Removes the stale VPS link and keeps the current status.', action === 'free' ? 'Free' : 'Unlink', action === 'free');
    if (!ok) return;
    try {
      const r = await API.post('/api/virtualizor/orphans/' + ipId, { action });
      if (r.outcome === 'offline') showFreeChecks('Kept, marked offline', `${esc(r.ip)} was not freed.`, [r.free_check]); else toast('Done', 'ok');
      refresh();
    } catch (e) {
      if (e.data && e.data.free_check) showFreeChecks('Not freed', 'Nothing was changed.', [e.data.free_check]); else toast(e.message, 'err');
    }
  };

  window.testServer = async function (id, btn) {
    const old = btn.innerHTML;
    btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>';
    try {
      const r = await API.post('/api/virtualizor/test/' + id, {});
      if (r.ok) toast(`API answered: ${r.vps_count} VPS${r.complete ? '' : ' (incomplete: ' + (r.error || 'paging') + ')'}`, r.complete ? 'ok' : 'warn');
      else toast('Test failed: ' + r.error, 'err');
    } catch (e) { toast(e.message, 'err'); }
    btn.disabled = false; btn.innerHTML = old;
  };

  function serverForm(s) {
    const edit = !!s && s.has_credentials;
    s = s || { name: '', host: '' };
    return `
      <div class="form-row">
        <div class="field"><label>Name <span class="req">*</span></label><input class="input" id="vf-name" value="${esc(s.name)}" placeholder="Virt-1"></div>
        <div class="field"><label>Host <span class="req">*</span></label><input class="input mono" id="vf-host" value="${esc(s.host)}" placeholder="virt1.example.com"><small>Hostname or IP. The Admin API is reached on https port 4085.</small></div>
      </div>
      <div class="form-row">
        <div class="field"><label>Admin API key ${edit ? '' : '<span class="req">*</span>'}</label><input class="input mono" id="vf-key" autocomplete="off" placeholder="${edit ? 'unchanged' : ''}"></div>
        <div class="field"><label>Admin API password ${edit ? '' : '<span class="req">*</span>'}</label><input class="input mono" id="vf-pass" type="password" autocomplete="new-password" placeholder="${edit ? 'unchanged' : ''}"></div>
      </div>
      <small class="mono muted" style="display:block;font-size:11px">${edit ? 'Leave both blank to keep the saved credentials. Changing the host needs them again. ' : ''}Stored encrypted with DEPLOY_SECRET_KEY and never shown again.</small>
      ${s && s.id ? `<div class="gd-switches"><div class="gd-switches-k">Guest controls on this server</div>
        <label class="switch"><input type="checkbox" id="vf-power" ${s.power_enabled ? 'checked' : ''}><span class="track"></span>Power controls (start, shut down, reboot, stop)</label>
        <label class="switch"><input type="checkbox" id="vf-console" ${s.console_enabled ? 'checked' : ''}><span class="track"></span>Console access</label>
        <small class="mono muted">Stats, notes and tags are always available. Nothing in ROXIPAM can delete a guest or touch its disks, snapshots, backups or storage.</small></div>`
        : '<small class="mono muted" style="display:block;font-size:11px;margin-top:8px">Power controls and console access start off. Turn them on in this server\'s settings after adding it.</small>'}
      <div id="vf-result" class="mono" style="font-size:12px;margin-top:12px"></div>`;
  }
  function formBody() {
    return {
      name: document.getElementById('vf-name').value.trim(),
      host: document.getElementById('vf-host').value.trim(),
      key: document.getElementById('vf-key').value.trim(),
      pass: document.getElementById('vf-pass').value,
      ...(document.getElementById('vf-power') ? { power_enabled: document.getElementById('vf-power').checked, console_enabled: document.getElementById('vf-console').checked } : {}),
    };
  }
  const testBtn = canExecute ? '<button class="btn btn-ghost" id="vf-test"><i class="fa-solid fa-plug-circle-check"></i> Test</button>' : '';
  function wireTest(id) {
    const btn = document.getElementById('vf-test');
    if (!btn) return;
    btn.onclick = async () => {
      const out = document.getElementById('vf-result');
      out.innerHTML = '<span class="spinner"></span> Testing';
      try {
        const r = await API.post('/api/virtualizor/servers/test', { ...formBody(), id: id || 0 });
        out.innerHTML = r.ok ? `<span style="color:var(--green)"><i class="fa-solid fa-circle-check"></i> API answered: ${r.vps_count} VPS${r.complete ? '' : ' (incomplete)'}</span>`
          : `<span style="color:var(--red)"><i class="fa-solid fa-circle-xmark"></i> ${esc(r.error)}</span>`;
      } catch (e) { out.innerHTML = `<span style="color:var(--red)">${esc(e.message)}</span>`; }
    };
  }
  const addBtn = document.getElementById('add-server');
  if (addBtn) addBtn.onclick = () => {
    if (!manage.enabled) { toast(manage.reason, 'warn'); return; }
    Modal.open('Add Virtualizor Server', serverForm(), '<button class="btn btn-ghost" data-action="closeModal">Cancel</button>' + testBtn + '<button class="btn btn-primary" id="vf-save">Add</button>');
    wireTest(0);
    document.getElementById('vf-save').onclick = async () => {
      try { await API.post('/api/virtualizor/servers', formBody()); Modal.close(); toast('Server added. Run a sync to pull its VPS.', 'ok'); loadServers(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.editServer = function (id) {
    const s = servers.find(x => x.id === id);
    if (!s) return;
    Modal.open('Edit ' + s.name, serverForm(s), '<button class="btn btn-ghost" data-action="closeModal">Cancel</button>' + testBtn + '<button class="btn btn-primary" id="vf-save">Save</button>');
    wireTest(id);
    document.getElementById('vf-save').onclick = async () => {
      try { await API.put('/api/virtualizor/servers/' + id, formBody()); Modal.close(); toast('Saved', 'ok'); refresh(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.removeServer = async function (id) {
    const s = servers.find(x => x.id === id);
    if (!s) return;
    if (!await confirmAction('Remove ' + s.name + '?', 'Deletes the server, its saved credentials and its VPS records. Linked IPs keep their VPS id and name but are no longer synced or reconciled.', 'Remove')) return;
    try { await API.del('/api/virtualizor/servers/' + id); toast('Removed', 'ok'); refresh(); } catch (e) { toast(e.message, 'err'); }
  };

  let syncedIps = [];
  async function loadSynced() {
    try {
      const d = await API.get('/api/virtualizor/synced');
      syncedIps = d.ips || [];
      renderSynced();
    } catch (e) { toast(e.message, 'err'); }
  }

  function renderSynced() {
    const box = document.getElementById('synced-list');
    if (!syncedIps.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-network-wired"></i>No synced IPs yet. Run a sync.</div>'; return; }
    const f = (document.getElementById('synced-filter').value || '').toLowerCase().trim();
    const onlyOrphans = document.getElementById('synced-orphaned').checked;
    const rows = syncedIps.filter(ip => (!onlyOrphans || ip.virt_orphaned_at) && (!f
      || ip.ip.includes(f)
      || (ip.vserver || '').toLowerCase().includes(f)
      || (ip.vname || '').toLowerCase().includes(f)
      || (ip.vmid || '').toString().toLowerCase().includes(f)
      || (ip.os || '').toLowerCase().includes(f)
      || (ip.hostname || '').toLowerCase().includes(f)));
    if (!rows.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-magnifying-glass"></i>No synced IPs match the filter.</div>'; return; }
    let html = '<div class="table-wrap"><table class="grid stack"><thead><tr><th>IP</th><th>Server</th><th>vName</th><th>VPS</th><th>Hostname</th><th>OS</th><th>Subnet</th><th style="text-align:right">Manage</th></tr></thead><tbody>';
    rows.forEach(ip => {
      const vpsCell = ip.virt_orphaned_at
        ? `<span class="badge badge-amber" title="The hypervisor no longer reports this VPS or IP"><i class="fa-solid fa-link-slash"></i>Orphaned</span>`
        : (ip.vps_state ? stateBadge({ state: ip.vps_state }) : (ip.virt_server_id ? '<span class="muted">-</span>' : '<span class="badge badge-gray" title="Link matches no configured server">No server</span>'));
      html += `<tr>
        <td class="ip-cell clickable" data-href="/ip/detail?id=${Number(ip.id)}">${esc(ip.ip)}</td>
        <td data-label="Server">${ip.vserver ? `<span class="badge badge-blue"><i class="fa-solid fa-server" style="margin-right:5px"></i>${esc(ip.vserver)}</span>` : '<span class="muted">-</span>'}</td>
        <td data-label="vName">${ip.vname ? `<span style="color:var(--magenta)">${esc(ip.vname)}</span>` : '<span class="muted">-</span>'}<div class="virt-sub">VPS ${esc(ip.vmid)}</div></td>
        <td data-label="VPS">${vpsCell}</td>
        <td data-label="Hostname">${esc(ip.hostname || '') || '<span class="muted">-</span>'}</td>
        <td data-label="OS">${osBadge(ip.os)}</td>
        <td class="muted" data-label="Subnet">${esc(ip.subnet_name || '-')}</td>
        <td style="text-align:right">${ip.vmid && !ip.virt_orphaned_at && canExecute ? `<div class="pve-actions"><button ${act('vpsSSO', ip.id)} class="btn btn-sm btn-ghost btn-icon" title="Open in Virtualizor" aria-label="Open in Virtualizor"><i class="fa-solid fa-up-right-from-square"></i><span class="lbl-m">Open in Virtualizor</span></button></div>` : ''}</td>
      </tr>`;
    });
    box.innerHTML = html + '</tbody></table></div>';
  }

  document.getElementById('synced-filter').oninput = renderSynced;
  document.getElementById('synced-orphaned').onchange = renderSynced;
  document.getElementById('vps-search').oninput = renderVps;
  document.getElementById('vps-server').onchange = renderVps;

  const syncBtn = document.getElementById('sync-all');
  if (syncBtn) syncBtn.onclick = async () => {
    syncBtn.disabled = true;
    syncBtn.innerHTML = '<span class="spinner"></span> Syncing';
    try {
      const r = await API.post('/api/virtualizor/sync', {});
      toast(r.message || 'Sync complete', 'ok');
    } catch (e) { toast(e.message, 'err'); }
    syncBtn.disabled = false;
    syncBtn.innerHTML = '<i class="fa-solid fa-arrows-rotate"></i> Sync All';
    refresh();
  };

  function refresh() { loadServers(); loadVps(); loadSynced(); }
  refresh();
  onAction('editServer', (...a) => window.editServer(...a));
  onAction('removeServer', (...a) => window.removeServer(...a));
  onAction('resolveOrphan', (...a) => window.resolveOrphan(...a));
  onAction('testServer', function (id) { return window.testServer(id, this); });
  onAction('virtLogin', (id) => openVirtualizorSSO(`/api/virtualizor/servers/${Number(id)}/sso`));
  onAction('virtDetail', (...a) => window.virtDetail(...a));
  onAction('virtFilter', (...a) => window.virtFilter(...a));
})();
