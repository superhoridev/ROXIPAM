'use strict';
(async function () {
  const isClient = window.APP && window.APP.isClient;

  if (isClient) {
    await renderClientDashboard();
    return;
  }

  try {
    const d = await API.get('/api/dashboard');
    const sg = document.getElementById('stat-grid');
    sg.innerHTML = '';
    const cards = [
      { label: 'Total IPs', value: d.total_ips, icon: 'fa-network-wired', cls: '' },
      { label: 'In Use', value: d.used_ips, icon: 'fa-circle-check', cls: 'accent-green' },
      { label: 'Reserved', value: d.reserved_ips, icon: 'fa-lock', cls: 'accent-amber' },
      { label: 'Offline', value: d.offline_ips, icon: 'fa-moon', cls: '' },
      { label: 'Free', value: d.free_ips, icon: 'fa-circle-dot', cls: 'accent-cyan' },
      { label: 'Subnets', value: d.subnet_count, icon: 'fa-sitemap', cls: '' },
    ];
    cards.forEach(c => {
      const pct = c.label === 'In Use' && d.total_ips ? Math.round(d.used_ips / d.total_ips * 100) + '% of pool' : '';
      sg.appendChild(el('div', 'stat ' + c.cls, `
        <div class="stat-label"><i class="fa-solid ${c.icon}"></i> ${c.label}</div>
        <div class="stat-value">${c.value ?? 0}</div>
        ${pct ? `<div class="stat-foot">${pct}</div>` : ''}`));
    });
    if (d.exposure) {
      const x = d.exposure;
      const tile = el('div', 'stat clickable ' + (x.alert ? 'accent-red' : x.warn ? 'accent-amber' : 'accent-green'), `
        <div class="stat-label"><i class="fa-solid fa-shield-virus"></i> Exposure</div>
        <div class="stat-value">${x.alert + x.warn}</div>
        <div class="stat-foot">${x.alert} alert · ${x.warn} warn · ${x.internal_only} internal only · ${x.accepted} accepted<br>external check ${x.last_external_check ? fmtRel(x.last_external_check) : 'never'}</div>`);
      tile.onclick = () => { window.location = '/exposure'; };
      tile.title = 'Open exposure findings';
      tile.style.cursor = 'pointer';
      sg.appendChild(tile);
    }

    const su = document.getElementById('subnet-usage');
    if (!d.subnet_usage || !d.subnet_usage.length) su.innerHTML = '<div class="empty"><i class="fa-solid fa-sitemap"></i>No subnets yet</div>';
    else {
      su.innerHTML = '';
      d.subnet_usage.forEach(s => {
        const offline = Number(s.offline) || 0;
        const free = Number(s.free) || 0;
        const occupied = s.used + s.reserved + offline;
        const used = s.total ? Math.round(occupied / s.total * 100) : 0;
        const row = el('div', '', `
          <div class="flex-between" style="margin-bottom:6px">
            <span style="font-weight:600">${esc(s.name)} <span class="mono muted" style="font-size:11px">${esc(s.cidr)}</span></span>
            <span class="mono muted" style="font-size:12px">${occupied}/${s.total}</span>
          </div>
          <div class="progress"><div class="progress-bar" style="width:${used}%"></div></div>
          <div class="muted mono" style="font-size:11px;margin-top:5px">${s.used} in use · ${s.reserved} reserved · ${offline} offline · ${free} free</div>`);
        row.style.marginBottom = '16px';
        su.appendChild(row);
      });
    }

    const od = document.getElementById('os-dist');
    const osEntries = Object.entries(d.os_distribution || {}).filter(([k, v]) => v > 0);
    if (!osEntries.length) od.innerHTML = '<div class="empty"><i class="fa-solid fa-microchip"></i>No data</div>';
    else {
      const total = osEntries.reduce((a, [, v]) => a + v, 0);
      od.innerHTML = '';
      osEntries.sort((a, b) => b[1] - a[1]).forEach(([os, cnt]) => {
        const pct = Math.round(cnt / total * 100);
        const row = el('div', '', `
          <div class="flex-between" style="margin-bottom:5px">${osBadge(os)}<span class="mono muted" style="font-size:12px">${cnt} (${pct}%)</span></div>
          <div class="progress"><div class="progress-bar" style="width:${pct}%"></div></div>`);
        row.style.marginBottom = '14px';
        od.appendChild(row);
      });
    }
    renderServices(d.services);
  } catch (e) { toast(e.message, 'err'); }

  try {
    const t = await API.get('/api/dashboard/trends?days=7');
    renderTrends(t.changes_per_day || []);
  } catch (e) { document.getElementById('trends-chart').innerHTML = '<div class="empty">Could not load trends</div>'; }

  try {
    const h = await API.get('/api/dashboard/health');
    renderHealth(h);
    renderRecords(h);
  } catch (e) {
    document.getElementById('sys-health').innerHTML = '<div class="empty">Could not load health</div>';
    document.getElementById('records-sched').innerHTML = '';
  }

  try {
    const acts = await API.get('/api/dashboard/activity?limit=15');
    const box = document.getElementById('activity');
    if (!acts.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-wave-square"></i>No recent activity</div>'; }
    else {
      let html = '<table class="grid"><tbody>';
      acts.forEach(a => {
        const icon = a.source === 'audit' ? 'fa-user-pen' : 'fa-rotate';
        html += `<tr>
          <td style="width:40px"><i class="fa-solid ${icon}" style="color:var(--brand-primary)"></i></td>
          <td><span style="font-weight:600">${esc((a.event_type || '').replace(/[._]/g, ' '))}</span> <span class="mono muted">${esc(a.target || '')}</span></td>
          <td class="muted mono" style="font-size:12px">${esc(a.actor || 'system')}</td>
          <td class="muted mono nowrap" style="font-size:12px;text-align:right">${fmtRel(a.created_at)}</td>
        </tr>`;
      });
      html += '</tbody></table>';
      box.innerHTML = html;
    }
  } catch (e) { document.getElementById('activity').innerHTML = '<div class="empty">Could not load activity</div>'; }

  initAllIpsList();

  function initAllIpsList() {
    const listBox = document.getElementById('all-ips-list');
    if (!listBox) return;
    const searchInput = document.getElementById('aip-search');
    const statusSel = document.getElementById('aip-status');
    const osSel = document.getElementById('aip-os');
    const footer = document.getElementById('all-ips-footer');
    const countLabel = document.getElementById('aip-count');
    const prevBtn = document.getElementById('aip-prev');
    const nextBtn = document.getElementById('aip-next');
    let page = 1, totalPages = 1, timer = null;

    async function fetchList() {
      try {
        const params = new URLSearchParams({ page: String(page), limit: '50' });
        const q = searchInput.value.trim();
        if (q) params.set('search', q);
        if (statusSel.value) params.set('status', statusSel.value);
        if (osSel && osSel.value) params.set('os', osSel.value);
        const d = await API.get('/api/ips/all?' + params.toString());
        renderList(d.ips || []);
        const pg = d.pagination || { total: 0, page: 1, totalPages: 1 };
        totalPages = pg.totalPages || 1;
        page = pg.page || 1;
        countLabel.textContent = pg.total + ' IP' + (pg.total === 1 ? '' : 's') + ' · page ' + page + ' of ' + totalPages;
        footer.style.display = pg.total > 0 ? '' : 'none';
        prevBtn.disabled = page <= 1;
        nextBtn.disabled = page >= totalPages;
      } catch (e) {
        listBox.innerHTML = '<div class="empty">Could not load IPs</div>';
        footer.style.display = 'none';
      }
    }

    function renderList(ips) {
      if (!ips.length) { listBox.innerHTML = '<div class="empty"><i class="fa-solid fa-network-wired"></i>No matching IP addresses</div>'; return; }
      let html = '<table class="grid"><thead><tr><th>IP Address</th><th>Hostname</th><th>Status</th><th>OS</th><th>VM ID</th><th>Server</th><th>Subnet</th></tr></thead><tbody>';
      ips.forEach(ip => {
        const statusColor = ip.status === 'in_use' ? 'var(--green)' : (ip.status === 'reserved' ? 'var(--amber)' : 'var(--paper-dim)');
        const statusLabel = ip.status === 'in_use' ? 'In Use' : (ip.status === 'reserved' ? 'Reserved' : (guestHeld(ip) ? 'Offline' : 'Free'));
        html += `<tr style="cursor:pointer" data-href="/ip/detail?id=${Number(ip.id)}">
          <td class="mono" style="font-weight:600;color:var(--cyan)">${esc(ip.ip)}</td>
          <td>${ip.hostname ? esc(ip.hostname) : '<span class="muted">-</span>'}</td>
          <td><span style="color:${statusColor}">${statusLabel}</span></td>
          <td>${ip.os ? osBadge(ip.os) : '<span class="muted">-</span>'}</td>
          <td class="mono muted" style="font-size:12px">${ip.vmid ? esc(ip.vmid) : '-'}</td>
          <td class="muted">${ip.vserver ? esc(ip.vserver) : ''}</td>
          <td class="muted">${esc(ip.subnet_name || '-')}</td>
        </tr>`;
      });
      html += '</tbody></table>';
      listBox.innerHTML = html;
    }

    searchInput.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { page = 1; fetchList(); }, 250); });
    statusSel.addEventListener('change', () => { page = 1; fetchList(); });
    if (osSel) osSel.addEventListener('change', () => { page = 1; fetchList(); });
    prevBtn.addEventListener('click', () => { if (page > 1) { page--; fetchList(); } });
    nextBtn.addEventListener('click', () => { if (page < totalPages) { page++; fetchList(); } });
    fetchList();
  }

  function renderServices(sv) {
    const box = document.getElementById('svc-dist');
    const sum = document.getElementById('svc-summary');
    if (!box) return;
    if (!sv || !sv.top || !sv.top.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-plug-circle-xmark"></i>No services found yet</div>'; return; }
    if (sum) sum.textContent = `${sv.open_ports} open ports (${sv.udp_ports} UDP) on ${sv.hosts} hosts, ${sv.distinct} services`;
    const max = Math.max(...sv.top.map(s => s.hosts), 1);
    box.innerHTML = '<div class="svc-grid">' + sv.top.map(s => `
      <div class="svc-row">
        <div class="flex-between" style="margin-bottom:5px">
          <span><a class="mono" href="#all-ips-panel" data-svc="${esc(s.service)}" style="color:var(--cyan)">${esc(s.service)}</a>
            ${(s.products || []).map(p => `<span class="muted" style="font-size:11px" title="${esc(p.name)}">${esc(p.name.length > 32 ? p.name.slice(0, 31) + '…' : p.name)} <span class="mono">×${Number(p.count)}</span></span>`).join(' · ')}</span>
          <span class="mono muted nowrap" style="font-size:12px">${Number(s.hosts)} host${s.hosts === 1 ? '' : 's'}</span>
        </div>
        <div class="progress"><div class="progress-bar" style="width:${Math.round(s.hosts / max * 100)}%"></div></div>
      </div>`).join('') + '</div>';
    box.querySelectorAll('a[data-svc]').forEach(a => a.addEventListener('click', ev => {
      const input = document.getElementById('aip-search');
      if (!input) return;
      ev.preventDefault();
      input.value = a.dataset.svc;
      input.dispatchEvent(new Event('input'));
      input.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }));
  }

  function renderTrends(series) {
    const box = document.getElementById('trends-chart');
    const W = 900, H = 200, pad = 30;
    const days = [];
    for (let i = 6; i >= 0; i--) {
      const dt = new Date(); dt.setUTCDate(dt.getUTCDate() - i);
      const key = dt.toISOString().slice(0, 10);
      const found = series.find(s => (s.day || '').slice(0, 10) === key);
      days.push({ label: dt.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }), count: found ? Number(found.count) : 0 });
    }
    const max = Math.max(1, ...days.map(d => d.count));
    const stepX = (W - pad * 2) / (days.length - 1);
    const pts = days.map((d, i) => [pad + i * stepX, H - pad - (d.count / max) * (H - pad * 2)]);
    const line = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
    const area = line + ` L ${pts[pts.length - 1][0].toFixed(1)} ${H - pad} L ${pts[0][0].toFixed(1)} ${H - pad} Z`;
    let grid = '';
    for (let g = 0; g <= 4; g++) { const y = pad + g * (H - pad * 2) / 4; grid += `<line x1="${pad}" y1="${y}" x2="${W - pad}" y2="${y}" stroke="rgba(255,255,255,0.06)" stroke-width="1"/><text x="4" y="${y + 3}" fill="var(--paper-dimmer)" font-size="10" font-family="var(--font-mono)">${Math.round(max - g * max / 4)}</text>`; }
    const dots = pts.map((p, i) => `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="3.5" fill="var(--brand-primary)"><title>${days[i].label}: ${days[i].count} changes</title></circle>`).join('');
    const labels = days.map((d, i) => `<text x="${(pad + i * stepX).toFixed(1)}" y="${H - 8}" fill="var(--paper-dim)" font-size="10" text-anchor="middle" font-family="var(--font-mono)">${d.label}</text>`).join('');
    box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto" preserveAspectRatio="xMidYMid meet">
      <defs><linearGradient id="tg" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="var(--brand-primary)" stop-opacity="0.35"/><stop offset="100%" stop-color="var(--brand-primary)" stop-opacity="0"/></linearGradient></defs>
      ${grid}<path d="${area}" fill="url(#tg)"/><path d="${line}" fill="none" stroke="var(--brand-primary)" stroke-width="2"/>${dots}${labels}</svg>`;
  }

  function renderHealth(h) {
    const p = h.ping_monitor || {};
    document.getElementById('sys-health').innerHTML = `
      <div class="stat-grid" style="margin-bottom:0">
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-server"></i> Core Engine</div><div class="stat-value sm" style="color:var(--green)">ONLINE</div><div class="stat-foot">uptime ${fmtUptime(h.server_uptime_seconds)}</div></div>
        <div class="stat accent-cyan"><div class="stat-label"><i class="fa-solid fa-database"></i> Database</div><div class="stat-value sm">${esc(h.db_size_human || '-')}</div><div class="stat-foot">${h.records ? h.records.ips + ' IPs / ' + h.records.subnets + ' subnets' : ''}</div></div>
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-list-check"></i> Scan Queue</div><div class="stat-value sm" style="color:${(h.scan_queue && h.scan_queue.running) ? 'var(--cyan)' : 'var(--paper-dim)'}">${(h.scan_queue && h.scan_queue.running) ? 'ACTIVE' : 'IDLE'}</div><div class="stat-foot">${h.scan_queue ? h.scan_queue.pending + ' pending' : ''}</div></div>
        <div class="stat ${p.enabled ? 'accent-green' : ''}"><div class="stat-label"><i class="fa-solid fa-heart-pulse"></i> Ping Monitor</div><div class="stat-value sm" style="color:${p.enabled ? 'var(--green)' : 'var(--paper-dim)'}">${p.enabled ? 'ACTIVE' : 'OFF'}</div><div class="stat-foot">${p.active_targets != null ? p.active_targets + ' targets' : ''}</div></div>
      </div>`;
  }

  function renderRecords(h) {
    const r = h.records || {};
    const a = h.auto_scan || {};
    document.getElementById('records-sched').innerHTML = `
      <div class="stat-grid" style="margin-bottom:0">
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-clock"></i> Auto Scan</div><div class="stat-value sm" style="color:${a.enabled ? 'var(--green)' : 'var(--paper-dim)'}">${a.enabled ? 'ON' : 'OFF'}</div><div class="stat-foot">interval ${esc(a.interval || 'disabled')}</div></div>
        <div class="stat ${h.unread_notifications ? 'accent-red' : ''}"><div class="stat-label"><i class="fa-solid fa-bell"></i> Alerts</div><div class="stat-value sm" style="color:${h.unread_notifications ? 'var(--red)' : 'var(--paper-dim)'}">${h.unread_notifications || 0}</div><div class="stat-foot">unread</div></div>
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-clock-rotate-left"></i> History</div><div class="stat-value sm">${(r.history_entries || 0).toLocaleString()}</div><div class="stat-foot">change records</div></div>
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-shield-halved"></i> Audit</div><div class="stat-value sm">${(r.audit_logs || 0).toLocaleString()}</div><div class="stat-foot">${r.users || 0} users</div></div>
      </div>`;
  }

  function fmtUptime(sec) {
    if (!sec) return '-';
    const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600);
    return d > 0 ? `${d}d ${h}h` : `${h}h`;
  }

  async function renderClientDashboard() {
    let d;
    try {
      d = await API.get('/api/dashboard/client');
    } catch (e) {
      const sg = document.getElementById('stat-grid');
      if (sg) sg.innerHTML = '<div class="empty">Could not load your dashboard</div>';
      toast(e.message, 'err');
      return;
    }

    const sg = document.getElementById('stat-grid');
    if (sg) {
      sg.innerHTML = '';
      const cards = [
        { label: 'Your IPs', value: d.total_ips, icon: 'fa-network-wired', cls: '' },
        { label: 'Online', value: d.online_ips, icon: 'fa-circle-check', cls: 'accent-green' },
        { label: 'Offline', value: d.offline_ips, icon: 'fa-circle-dot', cls: 'accent-amber' },
      ];
      cards.forEach(c => {
        sg.appendChild(el('div', 'stat ' + c.cls, `
          <div class="stat-label"><i class="fa-solid ${c.icon}"></i> ${c.label}</div>
          <div class="stat-value">${c.value ?? 0}</div>`));
      });
    }

    const su = document.getElementById('subnet-usage');
    const suPanel = su ? su.closest('.panel') : null;
    if (suPanel) {
      const title = suPanel.querySelector('.panel-title');
      if (title) title.innerHTML = '<i class="fa-solid fa-network-wired"></i> Your IP Addresses';
    }
    if (su) {
      if (!d.ips || !d.ips.length) {
        su.innerHTML = '<div class="empty"><i class="fa-solid fa-network-wired"></i>No IP addresses assigned to your group yet</div>';
      } else {
        let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>IP Address</th><th>Hostname</th><th>Status</th><th>OS</th><th>Subnet</th></tr></thead><tbody>';
        d.ips.forEach(ip => {
          const statusColor = ip.status === 'in_use' ? 'var(--green)' : (ip.status === 'reserved' ? 'var(--amber)' : 'var(--paper-dim)');
          const statusLabel = ip.status === 'in_use' ? 'Online' : (ip.status === 'reserved' ? 'Reserved' : 'Free');
          html += `<tr>
            <td class="mono" style="font-weight:600;color:var(--cyan)">${esc(ip.ip)}</td>
            <td>${ip.hostname ? esc(ip.hostname) : '<span class="muted">-</span>'}</td>
            <td><span style="color:${statusColor}">${statusLabel}</span></td>
            <td>${ip.os ? osBadge(ip.os) : '<span class="muted">-</span>'}</td>
            <td class="muted">${esc(ip.subnet_name || '-')}</td>
          </tr>`;
        });
        html += '</tbody></table></div>';
        su.innerHTML = html;
      }
    }

    const od = document.getElementById('os-dist');
    const odPanel = od ? od.closest('.panel') : null;
    if (odPanel) {
      const title = odPanel.querySelector('.panel-title');
      if (title) title.innerHTML = '<i class="fa-solid fa-triangle-exclamation"></i> Incidents';
      if (od) {
        if (!d.incidents || !d.incidents.length) {
          od.innerHTML = '<div class="empty"><i class="fa-solid fa-circle-check"></i>No incidents. All monitored IPs reachable.</div>';
        } else {
          let html = '';
          d.incidents.forEach(inc => {
            html += `<div style="padding:8px 0;border-bottom:1px solid var(--line-2)">
              <div class="mono" style="color:var(--red);font-weight:600">${esc(inc.ip)}</div>
              <div class="muted" style="font-size:12px">${esc(inc.error_msg || 'Unreachable')} ${inc.last_checked ? '· ' + fmtRel(inc.last_checked) : ''}</div>
            </div>`;
          });
          od.innerHTML = html;
        }
      }
    }

    hideClientAdminPanels();
  }

  function hideClientAdminPanels() {
    ['trends-chart', 'sys-health', 'records-sched', 'activity'].forEach(id => {
      const node = document.getElementById(id);
      const panel = node ? node.closest('.panel') : null;
      if (panel) panel.style.display = 'none';
    });
    const allIps = document.getElementById('all-ips-panel');
    if (allIps) allIps.style.display = 'none';
  }
})();
