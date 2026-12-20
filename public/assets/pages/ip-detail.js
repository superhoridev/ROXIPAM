'use strict';
(function () {
  const id = new URLSearchParams(location.search).get('id');
  let ip = null;
  if (!id) { document.getElementById('ipd-info').innerHTML = '<div class="empty">No IP specified</div>'; return; }
  document.getElementById('ipd-back').onclick = () => { if (ip && ip.subnet_id) window.location = '/subnets/detail?id=' + ip.subnet_id; else history.back(); };

  async function load() {
    try {
      ip = await API.get('/api/ips/' + id);
      document.getElementById('ipd-title').textContent = ip.ip;
      document.getElementById('ipd-sub').textContent = ip.hostname || 'No hostname';
      document.getElementById('ipd-info').innerHTML = `
        <dl class="kv">
          <dt>Status</dt><dd>${statusBadge(ip.status, ip)}${ip.flapping ? ` <a class="badge badge-amber" href="/alerts?group=${ip.flapping.id}" title="State changes inside the burst window are counted on one alert group"><i class="fa-solid fa-wave-square"></i>Flapping, ${Math.floor((ip.flapping.flaps + 1) / 2)} cycles</a>` : ''}</dd>
          <dt>Allocation</dt><dd>${allocationBadge(ip)}</dd>
          ${ip.power ? `<dt>Guest Power</dt><dd>${powerBadge(ip.power, ip.guest)} ${guestCondition(ip)}${ip.guest && ip.guest.synced_at ? `<div class="cell-meta">synced ${fmtRel(ip.guest.synced_at)}</div>` : ''}</dd>` : ''}
          <dt>Exposure</dt><dd id="ipd-exposure"><span class="muted">-</span></dd>
          <dt>Server</dt><dd>${ip.vserver ? `<span class="badge badge-blue"><i class="fa-solid fa-server" style="margin-right:5px"></i>${esc(ip.vserver)}</span>` : '<span class="muted">-</span>'}</dd>
          <dt>VM ID</dt><dd id="ipd-vmid">${ip.vmid ? ((window.APP && window.APP.isAdmin) ? `<a href="#" ${act('vpsSSO', ip.id)} class="mono" title="Open in Virtualizor (managevps)">${esc(ip.vmid)} <i class="fa-solid fa-up-right-from-square" style="font-size:10px"></i></a>` : `<span class="mono">${esc(ip.vmid)}</span>`) : '<span class="muted">-</span>'}</dd>
          <dt>vName</dt><dd>${ip.vname ? `<span style="color:var(--magenta)">${esc(ip.vname)}</span>` : '<span class="muted">-</span>'}</dd>
          <dt>Hostname</dt><dd>${esc(ip.hostname || '-')}</dd>
          <dt>OS</dt><dd>${osBadge(ip.os)}${osSourceNote(ip.os_source)}</dd>
          ${hostDetailRows(hostDetails(ip))}
          <dt>Latency</dt><dd>${ip.latency != null ? ip.latency + ' ms' : '-'}</dd>
          <dt>Last Seen</dt><dd>${ip.last_seen ? fmtDate(ip.last_seen) : '-'}</dd>
          <dt>Scan Reason</dt><dd>${esc(ip.scan_reason || '-')}</dd>
          <dt>Notes</dt><dd>${esc(ip.notes || '-')}</dd>
        </dl>`;
      updatePingBtn();
      renderPorts();
      loadExposure();
      const pbox = document.getElementById('ipd-perspective');
      if (pbox) PerspectivePanel.render(pbox, ip.ip);
      loadHistory();
      loadPingState();
      loadVps();
      loadPve();
    } catch (e) { toast(e.message, 'err'); }
  }
  function hostDetails(x) {
    if (!x || !x.host_details) return {};
    try { const d = JSON.parse(x.host_details); return d && typeof d === 'object' ? d : {}; } catch (e) { return {}; }
  }
  function osSourceNote(src) {
    const label = { scan: 'detected by a scan', manual: 'set by hand', virtualizor: 'reported by Virtualizor', proxmox: 'reported by Proxmox' }[src];
    return label ? ` <span class="cell-meta" style="display:inline">${esc(label)}</span>` : '';
  }
  function fmtDuration(sec) {
    sec = Number(sec) || 0;
    const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
    return d ? `${d}d ${h}h` : (h ? `${h}h ${m}m` : `${m}m`);
  }
  const INFO_LABELS = {
    banner: 'Banner', title: 'HTTP title', redirect: 'Redirects to', server: 'Server header', generator: 'Generator',
    tls_subject: 'TLS subject', tls_issuer: 'TLS issuer', tls_san: 'TLS names', tls_not_before: 'Valid from', tls_not_after: 'Valid until',
    tls_key: 'TLS key', tls_sig: 'Signature', tls_fingerprint: 'Fingerprint', alpn: 'ALPN', ssh_hostkeys: 'SSH host keys',
    smb_os: 'SMB OS', smb_computer: 'Computer name', smb_domain: 'Domain', smb_fqdn: 'FQDN', ntlm_computer: 'NTLM computer',
    ntlm_domain: 'NTLM domain', windows_version: 'Windows version', netbios_name: 'NetBIOS name', mysql_info: 'MySQL version',
    redis_info: 'Redis version', mongodb_info: 'MongoDB version', vnc_info: 'VNC protocol', ntp_info: 'NTP version', ntp: 'NTP',
    dns_version: 'DNS version', upnp_server: 'UPnP server', quic_versions: 'QUIC versions', ftp_system: 'FTP system',
  };
  function infoValue(k, v) {
    if (k === 'tls_not_after') {
      const t = Date.parse(v);
      if (!isNaN(t)) {
        const days = Math.round((t - Date.now()) / 86400000);
        const badge = days < 0 ? '<span class="badge badge-red">expired</span>' : (days <= 30 ? `<span class="badge badge-amber">${days} days left</span>` : '');
        return `${esc(v)} ${badge}`;
      }
    }
    return esc(v);
  }
  function infoRows(info) {
    return Object.keys(info || {}).map(k => `<dt>${esc(INFO_LABELS[k] || k)}</dt><dd>${infoValue(k, info[k])}</dd>`).join('');
  }
  function hostDetailRows(h) {
    let out = '';
    const m = (h.os_matches || [])[0];
    if (m) {
      const more = (h.os_matches || []).slice(1).map(x => `${x.name} (${Number(x.accuracy)}%)`).join('\n');
      out += `<dt>OS Match</dt><dd><span title="${esc(more ? 'Other matches:\n' + more : 'nmap OS detection')}">${esc(m.name)}</span> <span class="badge ${m.accuracy >= 90 ? 'badge-green' : (m.accuracy >= 80 ? 'badge-amber' : 'badge-gray')}">${Number(m.accuracy)}%</span>${(m.cpe || []).length ? `<div class="cell-meta">${m.cpe.map(esc).join(' ')}</div>` : ''}</dd>`;
    }
    if (h.mac) out += `<dt>MAC</dt><dd>${esc(h.mac)}${h.mac_vendor ? ` <span class="muted">${esc(h.mac_vendor)}</span>` : ''}</dd>`;
    if (h.uptime) out += `<dt>Uptime</dt><dd>${fmtDuration(h.uptime)}${h.last_boot ? ` <span class="cell-meta" style="display:inline">since ${esc(h.last_boot)}</span>` : ''}</dd>`;
    if (h.distance != null) out += `<dt>Distance</dt><dd>${Number(h.distance)} hop${h.distance === 1 ? '' : 's'}</dd>`;
    out += infoRows(h.info);
    return out;
  }
  function portSummary(p) {
    const i = p.info || {};
    const bits = [];
    if (i.title) bits.push(`<span class="port-sum" title="HTTP title: ${esc(i.title)}"><i class="fa-solid fa-heading muted"></i> ${esc(i.title)}</span>`);
    if (i.tls_subject) bits.push(`<span class="port-sum" title="TLS certificate subject: ${esc(i.tls_subject)}"><i class="fa-solid fa-lock muted"></i> ${esc(i.tls_subject)}</span>`);
    if (!bits.length && i.server) bits.push(`<span class="port-sum" title="Server header: ${esc(i.server)}">${esc(i.server)}</span>`);
    if (!bits.length && i.banner) bits.push(`<span class="port-sum mono" title="Banner: ${esc(i.banner)}">${esc(i.banner.split('\n')[0])}</span>`);
    return bits.join('');
  }
  function portExtra(p) {
    const rows = [];
    if (p.extrainfo) rows.push(['Extra info', esc(p.extrainfo)]);
    if ((p.cpe || []).length) rows.push(['CPE', p.cpe.map(esc).join('<br>')]);
    if (p.detect) rows.push(['Identified by', p.detect === 'probed' ? 'service probe' + (p.conf != null ? ` (confidence ${Number(p.conf)}/10)` : '') : 'port number only' + (p.conf != null ? ` (confidence ${Number(p.conf)}/10)` : '')]);
    if (p.tunnel) rows.push(['Tunnel', esc(p.tunnel)]);
    if (p.ostype || p.devicetype) rows.push(['Reports', esc([p.ostype, p.devicetype].filter(Boolean).join(', '))]);
    if (p.seen_by != null && p.nodes) rows.push(['Seen by', `${Number(p.seen_by)} of ${Number(p.nodes)} nodes`]);
    let html = '<dl class="kv">' + rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('') + infoRows(p.info) + '</dl>';
    const scripts = Object.keys(p.scripts || {});
    if (scripts.length) html += scripts.map(id => `<div class="cell-meta">${esc(id)}</div><pre>${esc(p.scripts[id])}</pre>`).join('');
    return html;
  }
  function hasExtra(p) {
    return !!(p.extrainfo || (p.cpe || []).length || p.detect || p.tunnel || p.ostype || p.devicetype || Object.keys(p.info || {}).length || Object.keys(p.scripts || {}).length);
  }
  function renderPorts() {
    let arr = []; try { arr = JSON.parse(ip.open_ports || '[]'); } catch (e) {}
    if (!Array.isArray(arr)) arr = [];
    const box = document.getElementById('ipd-ports');
    if (!arr.length) { box.innerHTML = '<div class="empty" style="padding:20px"><i class="fa-solid fa-plug-circle-xmark"></i>No open ports detected</div>'; return; }
    arr.sort((a, b) => (a.proto === b.proto ? 0 : (a.proto === 'udp' ? 1 : -1)) || (Number(a.port) - Number(b.port)));
    const udp = arr.filter(p => p.proto === 'udp').length;
    box.innerHTML = `<div class="cell-meta" style="margin:0 0 8px">${arr.length - udp} TCP, ${udp} UDP</div><table class="grid"><thead><tr><th>Port</th><th>Service</th><th>Product</th><th>Details</th><th></th></tr></thead><tbody>` +
      arr.map((p, i) => `<tr>
        <td class="mono nowrap" style="color:${p.proto === 'udp' ? 'var(--amber)' : 'var(--cyan)'}">${Number(p.port)}/${esc(p.proto || 'tcp')}</td>
        <td>${esc(p.service || '-')}${p.tunnel === 'ssl' ? '<span class="tag-ssl" title="TLS">tls</span>' : ''}</td>
        <td class="port-product">${esc(p.product || '')} <span class="muted">${esc(p.version || '')}</span></td>
        <td class="port-details">${portSummary(p)}</td>
        <td class="nowrap">${hasExtra(p) ? `<button type="button" class="port-toggle" data-port-row="${i}" aria-expanded="false" title="More about this port">more</button>` : ''}</td>
      </tr>${hasExtra(p) ? `<tr class="port-extra" data-port-extra="${i}" hidden><td colspan="5">${portExtra(p)}</td></tr>` : ''}`).join('') +
      '</tbody></table>';
    box.querySelectorAll('[data-port-row]').forEach(b => b.addEventListener('click', () => {
      const row = box.querySelector(`[data-port-extra="${b.dataset.portRow}"]`);
      if (!row) return;
      row.hidden = !row.hidden;
      b.setAttribute('aria-expanded', String(!row.hidden));
      b.textContent = row.hidden ? 'more' : 'less';
    }));
  }
  async function loadExposure() {
    const box = document.getElementById('ipd-exposure');
    let d;
    try { d = await API.get('/api/exposure/findings?state=active&ip=' + encodeURIComponent(ip.ip)); } catch (e) { box.closest('dd').previousElementSibling.remove(); box.remove(); return; }
    const open = d.findings.filter(f => f.state === 'open' && f.kind !== 'internal_only');
    const inner = d.findings.filter(f => f.kind === 'internal_only');
    const accepted = d.findings.filter(f => f.state === 'accepted');
    const link = f => `<a href="/exposure?finding=${f.id}" class="mono" title="${esc(f.kind)}">${f.port}</a>`;
    const parts = [];
    if (open.length) {
      const alert = open.some(f => f.severity === 'alert');
      parts.push(`<span class="badge ${alert ? 'badge-red' : 'badge-amber'}"><i class="fa-solid ${alert ? 'fa-triangle-exclamation' : 'fa-circle-exclamation'}"></i> Exposed</span> ${open.map(link).join(', ')}`);
    }
    if (accepted.length) parts.push(`<span class="badge badge-gray">Accepted</span> ${accepted.map(link).join(', ')}`);
    if (inner.length) parts.push(`<span class="badge badge-green">Internal only</span> ${inner.map(link).join(', ')}`);
    box.innerHTML = parts.length ? parts.join('<br>') : '<span class="muted">No findings (or no external scan yet)</span>';
  }
  function orphanDone(r) {
    if (r.outcome === 'offline') showFreeChecks('Kept, marked offline', `${esc(r.ip)} was not freed.`, [r.free_check]);
    else toast('Unlinked', 'ok');
  }
  function orphanFailed(e) {
    if (e.data && e.data.free_check) showFreeChecks('Not freed', 'Nothing was changed.', [e.data.free_check]);
    else toast(e.message, 'err');
  }
  const VPS_STATE = {
    running: ['badge-green', 'Running'], stopped: ['badge-gray', 'Stopped'], suspended: ['badge-red', 'Suspended'],
    'network-suspended': ['badge-red', 'Net suspended'], 'bandwidth-suspended': ['badge-amber', 'BW suspended'],
    locked: ['badge-amber', 'Locked'], rescue: ['badge-magenta', 'Rescue'], unknown: ['badge-gray', 'Unknown'],
  };
  async function loadVps() {
    const panel = document.getElementById('ipd-vps-panel');
    if (!panel) return;
    let d;
    try { d = await API.get('/api/virtualizor/ips/' + id); } catch (e) { return; }
    if (!d.linked) { panel.style.display = 'none'; return; }
    panel.style.display = '';
    const v = d.vps;
    const gb = n => n == null ? '-' : (Math.round(n * 10) / 10) + ' GB';
    const ram = mb => mb == null ? '-' : (mb >= 1024 ? (Math.round(mb / 102.4) / 10) + ' GB' : mb + ' MB');
    let html = '';
    if (d.orphaned_at) {
      html += `<div style="border:1px solid rgba(255,138,85,0.4);background:rgba(255,138,85,0.08);padding:12px 14px;margin-bottom:14px;font-size:13px">
        <span class="badge badge-amber"><i class="fa-solid fa-link-slash"></i>Orphaned</span>
        <div style="margin-top:8px">${esc(d.server ? d.server.name : (d.server_label || 'The hypervisor'))} no longer reports VPS ${esc(d.vmid)} with this IP (flagged ${fmtRel(d.orphaned_at)}).</div>
        ${d.can_write ? `<div style="margin-top:10px;display:flex;gap:8px"><button class="btn btn-sm btn-ghost" data-orphan="free">Unlink and free</button><button class="btn btn-sm btn-ghost" data-orphan="unlink">Unlink, keep status</button></div>` : ''}</div>`;
    }
    if (!v) {
      html += `<dl class="kv"><dt>VPS</dt><dd class="mono">${esc(d.vmid)} ${d.vname ? '<span style="color:var(--magenta)">' + esc(d.vname) + '</span>' : ''}</dd>
        <dt>Server</dt><dd>${esc(d.server ? d.server.name : (d.server_label || '-'))}</dd></dl>
        <div class="muted mono" style="font-size:11px;margin-top:8px">${!d.server ? 'This link matches no configured Virtualizor server.' : (d.orphaned_at ? 'The VPS was deleted before ROXIPAM kept VPS records, so no details are available.' : 'No VPS record yet. It appears after the next sync.')}</div>`;
    } else {
      const [cls, label] = v.removed_at ? ['badge-gray', 'Removed'] : (VPS_STATE[v.state] || VPS_STATE.unknown);
      const others = (v.ipv4 || []).filter(a => a !== (ip && ip.ip));
      const pctOf = (u, t) => (u != null && t) ? ` <span class="muted">(${Math.round(u / t * 100)}%)</span>` : '';
      const bwPct = v.bandwidth_limit_gb ? (v.bandwidth_used_gb || 0) / v.bandwidth_limit_gb * 100 : 0;
      const bwFlag = bwPct >= 100 ? ' <span class="badge badge-red">Over limit</span>' : bwPct >= 80 ? ' <span class="badge badge-amber">Near limit</span>' : '';
      const bwText = (v.bandwidth_limit_gb ? `${gb(v.bandwidth_used_gb)} of ${gb(v.bandwidth_limit_gb)}${pctOf(v.bandwidth_used_gb, v.bandwidth_limit_gb)}` : `${gb(v.bandwidth_used_gb)} (unmetered)`) + bwFlag;
      const bytes = n => { if (n == null) return '-'; const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + ' ' + u[i]; };
      const usage = v.usage_at ? `
        <dt>CPU</dt><dd class="mono" style="font-size:12px">${v.cpu_percent != null ? v.cpu_percent.toFixed(1) + '%' : '-'}</dd>
        <dt>RAM used</dt><dd class="mono" style="font-size:12px">${ram(v.ram_used_mb)} of ${ram(v.ram_mb)}${pctOf(v.ram_used_mb, v.ram_mb)}</dd>
        <dt>Disk used</dt><dd class="mono" style="font-size:12px">${gb(v.disk_used_gb)} of ${gb(v.disk_gb)}${pctOf(v.disk_used_gb, v.disk_gb)}</dd>
        <dt>Network</dt><dd class="mono" style="font-size:12px" title="Traffic in the last sample the panel reported at sync time, not a running total">in ${bytes(v.net_in)}, out ${bytes(v.net_out)}</dd>
        <dt>Usage at</dt><dd>${fmtRel(v.usage_at)}</dd>` : '';
      html += `<dl class="kv">
        <dt>Server</dt><dd><span class="badge badge-blue"><i class="fa-solid fa-server" style="margin-right:5px"></i>${esc(d.server.name)}</span></dd>
        <dt>VPS</dt><dd><a class="mono" href="${esc(v.link)}" target="_blank" rel="noopener">${esc(v.vpsid)}</a> <span class="muted">${esc(v.vps_name || '')}</span></dd>
        <dt>Hostname</dt><dd>${esc(v.hostname || '-')}</dd>
        <dt>State</dt><dd><span class="badge ${cls}">${label}</span>${v.suspend_reason ? `<div class="muted" style="font-size:12px;margin-top:4px">${esc(v.suspend_reason)}</div>` : ''}</dd>
        <dt>Plan</dt><dd>${esc(v.plan_name || (v.plan_id ? '#' + v.plan_id : '-'))}</dd>
        <dt>Resources</dt><dd class="mono" style="font-size:12px">${v.cores ?? '-'} vCPU, ${ram(v.ram_mb)} RAM, ${gb(v.disk_gb)} disk</dd>
        <dt>Bandwidth</dt><dd class="mono" style="font-size:12px">${bwText}</dd>${usage}
        <dt>Owner</dt><dd class="mono" style="font-size:12px">${esc(v.owner_email || '-')}</dd>
        <dt>OS</dt><dd>${esc(v.os_distro || v.os_name || '-')}${v.virt ? ' <span class="muted mono" style="font-size:11px">' + esc(v.virt) + '</span>' : ''}</dd>
        ${others.length ? `<dt>Other IPv4</dt><dd class="mono" style="font-size:12px">${others.map(esc).join('<br>')}</dd>` : ''}
        <dt>IPv6</dt><dd class="mono" style="font-size:12px;color:var(--cyan)">${(v.ipv6 || []).length ? v.ipv6.map(esc).join('<br>') : '<span class="muted">-</span>'}</dd>
        <dt>Synced</dt><dd>${v.removed_at ? 'removed ' + fmtRel(v.removed_at) : fmtRel(v.last_synced_at)}</dd>
      </dl>`;
    }
    const box = document.getElementById('ipd-vps');
    box.innerHTML = html;
    box.querySelectorAll('[data-orphan]').forEach(b => b.onclick = async () => {
      try { const r = await API.post('/api/virtualizor/orphans/' + id, { action: b.dataset.orphan }); orphanDone(r); load(); } catch (e) { orphanFailed(e); }
    });
  }
  const PVE_STATE = { running: ['badge-green', 'Running'], stopped: ['badge-gray', 'Stopped'], suspended: ['badge-amber', 'Suspended'], unknown: ['badge-gray', 'Unknown'] };
  async function loadPve() {
    const panel = document.getElementById('ipd-pve-panel');
    if (!panel) return;
    let d;
    try { d = await API.get('/api/proxmox/ips/' + id); } catch (e) { return; }
    if (!d.linked) { panel.style.display = 'none'; return; }
    panel.style.display = '';
    const g = d.guest;
    const vm = document.getElementById('ipd-vmid');
    if (vm && g && g.link) vm.innerHTML = `<a href="${esc(g.link)}" target="_blank" rel="noopener" class="mono" title="Open in the Proxmox web UI">${esc(d.vmid)} <i class="fa-solid fa-up-right-from-square" style="font-size:10px"></i></a>`;
    const gb = n => n == null ? '-' : (Math.round(n * 10) / 10) + ' GB';
    const ram = mb => mb == null ? '-' : (mb >= 1024 ? (Math.round(mb / 102.4) / 10) + ' GB' : mb + ' MB');
    let html = '';
    if (d.orphaned_at) {
      html += `<div style="border:1px solid rgba(255,138,85,0.4);background:rgba(255,138,85,0.08);padding:12px 14px;margin-bottom:14px;font-size:13px">
        <span class="badge badge-amber"><i class="fa-solid fa-link-slash"></i>Orphaned</span>
        <div style="margin-top:8px">${esc(d.server.name)} no longer reports guest ${esc(d.vmid)} with this IP (flagged ${fmtRel(d.orphaned_at)}).</div>
        ${d.can_write ? `<div style="margin-top:10px;display:flex;gap:8px"><button class="btn btn-sm btn-ghost" data-pve-orphan="free">Unlink and free</button><button class="btn btn-sm btn-ghost" data-pve-orphan="unlink">Unlink, keep status</button></div>` : ''}</div>`;
    }
    if (!g) {
      html += `<dl class="kv"><dt>Guest</dt><dd class="mono">${esc(d.vmid)} ${esc(d.vname || '')}</dd><dt>Server</dt><dd>${esc(d.server.name)}</dd></dl>`;
    } else {
      const [cls, label] = g.removed_at ? ['badge-gray', 'Removed'] : (PVE_STATE[g.state] || PVE_STATE.unknown);
      const others = (g.ipv4 || []).filter(a => a !== (ip && ip.ip));
      const src = { agent: 'guest agent', 'lxc-config': 'container config', 'lxc-interfaces': 'container interfaces', 'cloud-init': 'cloud-init', override: 'set by hand', none: 'none found' }[g.ip_source] || g.ip_source || '-';
      html += `<dl class="kv">
        <dt>Server</dt><dd><span class="badge badge-blue"><i class="fa-solid fa-server" style="margin-right:5px"></i>${esc(d.server.name)}</span> <span class="muted mono" style="font-size:11px">node ${esc(g.node || '?')}</span></dd>
        <dt>Guest</dt><dd><a class="mono" href="${esc(g.link)}" target="_blank" rel="noopener">${esc(g.vpsid)}</a> ${esc(g.vps_name || '')} <span class="muted mono" style="font-size:11px">${g.virt === 'lxc' ? 'LXC' : 'QEMU'}</span></dd>
        <dt>State</dt><dd><span class="badge ${cls}">${label}</span></dd>
        <dt>Resources</dt><dd class="mono" style="font-size:12px">${g.cores ?? '-'} vCPU, ${ram(g.ram_mb)} RAM, ${gb(g.disk_gb)} disk</dd>
        ${g.pool ? `<dt>Pool</dt><dd>${esc(g.pool)}</dd>` : ''}
        ${(g.tags || []).length ? `<dt>Tags</dt><dd>${g.tags.map(esc).join(', ')}</dd>` : ''}
        <dt>IPs from</dt><dd>${esc(src)}</dd>
        ${others.length ? `<dt>Other IPv4</dt><dd class="mono" style="font-size:12px">${others.map(esc).join('<br>')}</dd>` : ''}
        <dt>IPv6</dt><dd class="mono" style="font-size:12px;color:var(--cyan)">${(g.ipv6 || []).length ? g.ipv6.map(esc).join('<br>') : '<span class="muted">-</span>'}</dd>
        <dt>Synced</dt><dd>${g.removed_at ? 'removed ' + fmtRel(g.removed_at) : fmtRel(g.last_synced_at)}</dd>
      </dl>`;
    }
    const box = document.getElementById('ipd-pve');
    box.innerHTML = html;
    box.querySelectorAll('[data-pve-orphan]').forEach(b => b.onclick = async () => {
      try { const r = await API.post('/api/proxmox/orphans/' + id, { action: b.dataset.pveOrphan }); orphanDone(r); load(); } catch (e) { orphanFailed(e); }
    });
  }
  async function loadHistory() {
    try {
      const h = await API.get('/api/history/ip/' + id + '?limit=20');
      const box = document.getElementById('ipd-history');
      if (!h.length) { box.innerHTML = '<div class="empty" style="padding:20px">No history</div>'; return; }
      box.innerHTML = '<table class="grid"><tbody>' + h.map(x => {
        let c = '';
        if (x.old_status !== x.new_status) c = `${statusBadge(x.old_status)} <i class="fa-solid fa-arrow-right muted"></i> ${statusBadge(x.new_status)}`;
        else if (x.old_os !== x.new_os) c = `${osBadge(x.old_os)} <i class="fa-solid fa-arrow-right muted"></i> ${osBadge(x.new_os)}`;
        else c = '<span class="muted">' + esc(x.details || 'updated') + '</span>';
        return `<tr><td class="muted mono nowrap" style="font-size:11px">${fmtRel(x.created_at)}</td><td>${c}</td><td class="muted mono" style="font-size:11px">${esc(x.changed_by)}</td></tr>`;
      }).join('') + '</tbody></table>';
    } catch (e) {}
  }
  let pingOn = false;
  function updatePingBtn() {
    const b = document.getElementById('ipd-ping');
    b.innerHTML = pingOn ? '<i class="fa-solid fa-heart-pulse" style="color:var(--magenta)"></i> Monitoring' : '<i class="fa-solid fa-heart-pulse"></i> Ping Monitor';
    b.className = pingOn ? 'btn btn-primary' : 'btn btn-ghost';
  }
  async function loadPingState() {
    try { const t = await API.get('/api/ping/targets'); pingOn = t.some(x => x.ip_id == id); updatePingBtn(); } catch (e) {}
  }
  document.getElementById('ipd-ping').onclick = async () => {
    try {
      if (pingOn) { await API.del('/api/ping/targets/' + id); toast('Ping monitoring off', 'ok'); }
      else { await API.post('/api/ping/targets', { ip_id: Number(id) }); toast('Ping monitoring on', 'ok'); }
      pingOn = !pingOn; updatePingBtn();
    } catch (e) { toast(e.message, 'err'); }
  };
  const traceBtn = document.getElementById('ipd-trace');
  if (traceBtn) {
    traceBtn.onclick = async () => {
      if (!ip || !ip.ip) { toast('IP not loaded yet', 'warn'); return; }
      Modal.open('Traceroute to ' + ip.ip,
        `<pre id="trace-out" class="mono" style="background:var(--void-2);border:1px solid var(--line-2);border-radius:8px;padding:14px;max-height:60vh;overflow:auto;font-size:12px;line-height:1.5;white-space:pre-wrap;margin:0">Starting traceroute...\n</pre>`,
        `<button class="btn btn-ghost" id="trace-close">Close</button>`, { large: true });
      const out = document.getElementById('trace-out');
      const closeBtn = document.getElementById('trace-close');
      const controller = new AbortController();
      if (closeBtn) closeBtn.onclick = () => { controller.abort(); Modal.close(); };
      try {
        const resp = await fetch('/api/tools/traceroute?ip=' + encodeURIComponent(ip.ip), {
          headers: { 'X-Requested-With': 'XMLHttpRequest' },
          signal: controller.signal,
        });
        if (!resp.ok) { out.textContent = 'Error: ' + resp.status + ' ' + resp.statusText; return; }
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        out.textContent = '';
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          out.textContent += decoder.decode(value, { stream: true });
          out.scrollTop = out.scrollHeight;
        }
      } catch (e) {
        if (e.name !== 'AbortError') out.textContent += '\n[Error: ' + e.message + ']';
      }
    };
  }

  load();
})();
