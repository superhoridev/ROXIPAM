'use strict';
(function () {
  async function loadServers() {
    try {
      const d = await API.get('/api/virtualizor/servers');
      document.getElementById('last-sync').textContent = d.lastSync ? 'Last sync: ' + fmtRel(d.lastSync) : 'Never synced';
      const total = d.servers.reduce((a, s) => a + s.linked_ips, 0);
      document.getElementById('virt-stats').innerHTML = `
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-server"></i> Servers</div><div class="stat-value sm">${d.servers.length}</div></div>
        <div class="stat accent-green"><div class="stat-label"><i class="fa-solid fa-link"></i> Linked IPs</div><div class="stat-value sm">${total}</div></div>`;
      const box = document.getElementById('servers-list');
      if (!d.servers.length) {
        box.innerHTML = '<div class="empty"><i class="fa-solid fa-server"></i>No servers configured. Set VIRTUALIZOR_n_NAME / _IP / _KEY / _PASS in your .env and restart.</div>';
        return;
      }
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>Name</th><th>Host</th><th>Linked IPs</th><th>Panel</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
      d.servers.forEach(s => {
        html += `<tr>
          <td style="font-weight:600"><i class="fa-solid fa-server muted" style="margin-right:8px"></i>${esc(s.name)}</td>
          <td class="ip-cell">${esc(s.ip)}</td>
          <td><span class="badge badge-green">${s.linked_ips}</span></td>
          <td><a href="${esc(s.panel_url)}" target="_blank" rel="noopener" class="mono" style="font-size:12px">:4085 <i class="fa-solid fa-arrow-up-right-from-square" style="font-size:10px"></i></a></td>
          <td style="text-align:right"><div class="cell-actions">
            <span id="test-${s.slot}"></span>
            <button class="btn btn-sm btn-ghost" onclick="testServer(${s.slot})"><i class="fa-solid fa-plug-circle-check"></i> Test</button>
            <button class="btn btn-sm btn-ghost" onclick="viewVps(${s.slot},'${esc(s.name)}')"><i class="fa-solid fa-list"></i> VPS List</button>
          </div></td>
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
    } catch (e) { toast(e.message, 'err'); }
  }

  window.testServer = async function (slot) {
    const cell = document.getElementById('test-' + slot);
    cell.innerHTML = '<span class="spinner"></span>';
    try {
      const r = await API.post('/api/virtualizor/test/' + slot, {});
      if (r.reachable) { cell.innerHTML = `<span class="badge badge-green"><i class="fa-solid fa-check"></i>${r.vps_count} VPS</span>`; toast('Server reachable', 'ok'); }
      else { cell.innerHTML = '<span class="badge badge-red">Unreachable</span>'; toast('Server unreachable', 'err'); }
    } catch (e) { cell.innerHTML = '<span class="badge badge-red">Error</span>'; toast(e.message, 'err'); }
  };

  window.viewVps = async function (slot, name) {
    Modal.open(name + ' - VPS List', '<div class="loading"><span class="spinner"></span> Querying hypervisor</div>', '<button class="btn btn-ghost" onclick="Modal.close()">Close</button>', { large: true });
    try {
      const r = await API.get('/api/virtualizor/vps/' + slot);
      const body = document.querySelector('#app-modal .modal-body');
      if (!r.ok || !r.vps || !r.vps.length) { body.innerHTML = '<div class="empty"><i class="fa-solid fa-inbox"></i>No VPS returned (check connectivity and credentials)</div>'; return; }
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>ID</th><th>Hostname</th><th>OS</th><th>Status</th><th>IPs</th><th></th></tr></thead><tbody>';
      r.vps.forEach(v => {
        const ips = v.ips.map(ip => `<span class="pill-tag" style="color:var(--cyan);border-color:rgba(77,225,255,0.3)">${esc(ip)}</span>`).join(' ');
        html += `<tr>
          <td class="mono">${esc(String(v.vpsid || '-'))}</td>
          <td>${esc(v.hostname || '-')}</td>
          <td>${esc(v.os_name || '-')}</td>
          <td>${v.status ? '<span class="badge badge-green">Online</span>' : '<span class="badge badge-gray">Offline</span>'}</td>
          <td>${ips || '<span class="muted">-</span>'}</td>
          <td><a href="${esc(v.link)}" target="_blank" rel="noopener" class="btn btn-sm btn-ghost btn-icon"><i class="fa-solid fa-arrow-up-right-from-square"></i></a></td>
        </tr>`;
      });
      html += '</tbody></table></div>';
      body.innerHTML = html;
    } catch (e) {
      const body = document.querySelector('#app-modal .modal-body');
      if (body) body.innerHTML = `<div class="empty">${esc(e.message)}</div>`;
    }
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
    const rows = !f ? syncedIps : syncedIps.filter(ip =>
      ip.ip.includes(f)
      || (ip.vserver || '').toLowerCase().includes(f)
      || (ip.vname || '').toLowerCase().includes(f)
      || (ip.vmid || '').toString().toLowerCase().includes(f)
      || (ip.os || '').toLowerCase().includes(f)
      || (ip.hostname || '').toLowerCase().includes(f)
    );
    if (!rows.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-magnifying-glass"></i>No synced IPs match the filter.</div>'; return; }
    let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>IP</th><th>Server</th><th>vName</th><th>Hostname (rDNS)</th><th>OS</th><th>Subnet</th><th style="text-align:right">Manage</th></tr></thead><tbody>';
    rows.forEach(ip => {
      html += `<tr>
        <td class="ip-cell clickable" onclick="window.location='/ip/detail?id=${ip.id}'">${esc(ip.ip)}</td>
        <td>${ip.vserver ? `<span class="badge badge-blue"><i class="fa-solid fa-server" style="margin-right:5px"></i>${esc(ip.vserver)}</span>` : '<span class="muted">-</span>'}</td>
        <td>${ip.vname ? `<span style="color:var(--magenta)">${esc(ip.vname)}</span>` : '<span class="muted">-</span>'}</td>
        <td>${esc(ip.hostname || '') || '<span class="muted">-</span>'}</td>
        <td>${osBadge(ip.os)}</td>
        <td class="muted">${esc(ip.subnet_name || '-')}</td>
        <td style="text-align:right">${ip.vmid ? `<button onclick="vpsSSO(${ip.id}, event)" class="btn btn-sm btn-ghost btn-icon" title="Open in Virtualizor (managevps)"><i class="fa-solid fa-up-right-from-square"></i></button>` : ''}</td>
      </tr>`;
    });
    html += '</tbody></table></div>';
    box.innerHTML = html;
  }

  document.getElementById('synced-filter').oninput = renderSynced;

  document.getElementById('sync-all').onclick = async () => {
    const btn = document.getElementById('sync-all');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Syncing';
    try {
      const r = await API.post('/api/virtualizor/sync', {});
      toast(r.message || 'Sync complete', 'ok');
      loadServers(); loadSynced();
    } catch (e) { toast(e.message, 'err'); }
    btn.disabled = false;
    btn.innerHTML = '<i class="fa-solid fa-arrows-rotate"></i> Sync All';
  };

  loadServers();
  loadSynced();
})();
