'use strict';
(function () {
  const id = new URLSearchParams(location.search).get('id');
  let allIps = [], subnet = null;
  if (!id) { document.getElementById('ip-table').innerHTML = '<div class="empty">No subnet specified</div>'; return; }

  document.getElementById('sd-scan').onclick = async () => {
    if (!subnet) return;
    try { await API.post('/api/scans', { target: subnet.cidr, scan_type: 'standard' }); toast('Scan queued', 'ok'); } catch (e) { toast(e.message, 'err'); }
  };

  function ports(json) {
    let arr = []; try { arr = JSON.parse(json || '[]'); } catch (e) {}
    if (!arr.length) return '<span class="muted">-</span>';
    return arr.slice(0, 4).map(p => `<span class="pill-tag" style="color:var(--cyan);border-color:rgba(77,225,255,0.3)">${p.port}/${esc(p.proto || 'tcp')}</span>`).join('') + (arr.length > 4 ? `<span class="muted mono" style="font-size:10px">+${arr.length - 4}</span>` : '');
  }
  function tags(arr) {
    if (!arr || !arr.length) return '';
    return arr.map(t => `<span class="pill-tag" style="color:${esc(t.color)};border-color:${esc(t.color)}55">${esc(t.name)}</span>`).join('');
  }

  function render() {
    const f = document.getElementById('sd-filter').value.toLowerCase();
    const st = document.getElementById('sd-status').value;
    const rows = allIps.filter(ip => {
      if (st && ip.status !== st) return false;
      if (!f) return true;
      return ip.ip.includes(f)
        || (ip.hostname || '').toLowerCase().includes(f)
        || (ip.vname || '').toLowerCase().includes(f)
        || (ip.vmid || '').toString().toLowerCase().includes(f)
        || (ip.vserver || '').toLowerCase().includes(f)
        || (ip.os || '').toLowerCase().includes(f);
    });
    const box = document.getElementById('ip-table');
    if (!rows.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-network-wired"></i>No matching IPs</div>'; return; }
    let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>IP</th><th>Server</th><th>VM ID</th><th>vName</th><th>Hostname</th><th>Status</th><th>OS</th><th>Open Ports</th><th>Tags</th><th>Last Seen</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
    rows.forEach(ip => {
      html += `<tr>
        <td class="ip-cell clickable" onclick="window.location='/ip/detail?id=${ip.id}'">${esc(ip.ip)}${ip.ping_monitored ? ' <i class="fa-solid fa-heart-pulse" style="color:var(--magenta);font-size:11px" title="Ping monitored"></i>' : ''}</td>
        <td>${ip.vserver ? `<span class="badge badge-blue" style="font-size:11px">${esc(ip.vserver)}</span>` : '<span class="muted">-</span>'}</td>
        <td>${ip.vmid ? ((window.APP && window.APP.isAdmin) ? `<a href="#" onclick="vpsSSO(${ip.id}, event)" class="mono" style="font-size:12px;color:var(--cyan)" title="Open in Virtualizor">${esc(ip.vmid)}</a>` : `<span class="mono" style="font-size:12px;color:var(--cyan)">${esc(ip.vmid)}</span>`) : '<span class="muted">-</span>'}</td>
        <td>${ip.vname ? `<span style="color:var(--magenta)">${esc(ip.vname)}</span>` : '<span class="muted">-</span>'}</td>
        <td>${esc(ip.hostname || '') || '<span class="muted">-</span>'}</td>
        <td>${statusBadge(ip.status)}</td>
        <td>${osBadge(ip.os)}</td>
        <td>${ports(ip.open_ports)}</td>
        <td>${tags(ip.tags)}</td>
        <td class="muted mono nowrap" style="font-size:12px">${ip.last_seen ? fmtRel(ip.last_seen) : '-'}</td>
        <td style="text-align:right"><div class="cell-actions">
          <button class="btn btn-sm btn-ghost btn-icon" title="Edit" onclick='editIp(${JSON.stringify(ip).replace(/'/g, "&#39;")})'><i class="fa-solid fa-pen"></i></button>
          <button class="btn btn-sm btn-danger btn-icon" title="Delete" onclick="delIp(${ip.id},'${esc(ip.ip)}')"><i class="fa-solid fa-trash"></i></button>
        </div></td>
      </tr>`;
    });
    html += '</tbody></table></div>';
    box.innerHTML = html;
  }

  async function load() {
    try {
      const d = await API.get('/api/subnets/' + id + '/ips?limit=1000');
      subnet = d.subnet; allIps = d.ips;
      document.getElementById('sd-title').textContent = subnet.name;
      document.getElementById('sd-sub').textContent = subnet.cidr + (subnet.description ? ' - ' + subnet.description : '');
      const used = allIps.filter(i => i.status === 'in_use').length;
      const res = allIps.filter(i => i.status === 'reserved').length;
      document.getElementById('sd-stats').innerHTML = `
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-network-wired"></i> Tracked IPs</div><div class="stat-value sm">${allIps.length}</div></div>
        <div class="stat accent-green"><div class="stat-label"><i class="fa-solid fa-circle-check"></i> In Use</div><div class="stat-value sm">${used}</div></div>
        <div class="stat accent-amber"><div class="stat-label"><i class="fa-solid fa-lock"></i> Reserved</div><div class="stat-value sm">${res}</div></div>`;
      render();
    } catch (e) { toast(e.message, 'err'); document.getElementById('ip-table').innerHTML = '<div class="empty">Could not load subnet</div>'; }
  }

  document.getElementById('sd-filter').oninput = render;
  document.getElementById('sd-status').onchange = render;

  function ipForm(ip) {
    return `
      <div class="field"><label>IP Address <span class="req">*</span></label><input class="input mono" id="ip-addr" value="${esc(ip?.ip || '')}" ${ip ? 'readonly' : ''}></div>
      <div class="field"><label>Hostname</label><input class="input" id="ip-host" value="${esc(ip?.hostname || '')}"></div>
      <div class="form-row">
        <div class="field"><label>Status</label><select class="select" id="ip-status">
          ${['free', 'in_use', 'reserved'].map(s => `<option value="${s}" ${ip?.status === s ? 'selected' : ''}>${s}</option>`).join('')}
        </select></div>
        <div class="field"><label>OS</label><input class="input" id="ip-os" value="${esc(ip?.os && ip.os !== 'unknown' ? ip.os : '')}" placeholder="linux, windows..."></div>
      </div>
      <div class="field"><label>Notes</label><textarea class="input" id="ip-notes">${esc(ip?.notes || '')}</textarea></div>`;
  }
  window.newIp = function () {
    Modal.open('Add IP', ipForm(null), `<button class="btn btn-ghost" onclick="Modal.close()">Cancel</button><button class="btn btn-primary" id="ip-save">Create</button>`);
    document.getElementById('ip-save').onclick = () => saveIp(null);
  };
  window.editIp = function (ip) {
    Modal.open('Edit ' + ip.ip, ipForm(ip), `<button class="btn btn-ghost" onclick="Modal.close()">Cancel</button><button class="btn btn-primary" id="ip-save">Save</button>`);
    document.getElementById('ip-save').onclick = () => saveIp(ip.id);
  };
  async function saveIp(ipId) {
    const body = {
      hostname: document.getElementById('ip-host').value.trim(),
      status: document.getElementById('ip-status').value,
      os: document.getElementById('ip-os').value.trim() || 'unknown',
      notes: document.getElementById('ip-notes').value.trim(),
    };
    try {
      if (ipId) await API.put('/api/ips/' + ipId, body);
      else { body.ip = document.getElementById('ip-addr').value.trim(); body.subnet_id = Number(id); if (!body.ip) { toast('IP required', 'warn'); return; } await API.post('/api/ips', body); }
      Modal.close(); toast('Saved', 'ok'); load();
    } catch (e) { toast(e.message, 'err'); }
  }
  window.delIp = async function (ipId, ip) {
    if (!await confirmAction('Delete IP', `Remove ${ip} from this subnet?`, 'Delete')) return;
    try { await API.del('/api/ips/' + ipId); toast('Deleted', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };

  load();
})();
