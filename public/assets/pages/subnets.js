'use strict';
(function () {
  async function load() {
    try {
      const subs = await API.get('/api/subnets');
      const box = document.getElementById('subnets-table');
      if (!subs.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-sitemap"></i>No subnets yet. Add one to get started.</div>'; return; }
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>Name</th><th>CIDR</th><th>Utilization</th><th>In Use</th><th>Reserved</th><th>Offline</th><th>Free</th><th>Auto scan</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
      subs.forEach(s => {
        const reserved = Number(s.reserved_ips) || 0;
        const offline = Number(s.offline_ips) || 0;
        const free = s.free_ips != null ? Number(s.free_ips) : Math.max(0, s.total_ips - s.used_ips - reserved - offline);
        const occupied = s.used_ips + reserved + offline;
        const pct = s.total_ips ? Math.round(occupied / s.total_ips * 100) : 0;
        html += `<tr class="clickable" data-href="/subnets/detail?id=${Number(s.id)}">
          <td style="font-weight:600">${esc(s.name)}${Number(s.client_requests) ? '<div class="cell-meta">open for IP requests</div>' : ''}</td>
          <td class="ip-cell">${esc(s.cidr)}</td>
          <td style="min-width:160px"><div class="progress"><div class="progress-bar" style="width:${pct}%"></div></div><div class="progress-text">${pct}% of ${s.total_ips} · ${occupied} assigned/reserved/offline</div></td>
          <td><span class="badge badge-green">${s.used_ips}</span></td>
          <td><span class="badge badge-amber">${reserved}</span></td>
          <td><span class="badge badge-gray" title="Held by a guest and not in use: offline, not free">${offline}</span></td>
          <td><span class="badge badge-cyan">${free}</span></td>
          <td><span class="nowrap">${esc(ScanSchedule.text(s.auto_scan))}</span>${s.auto_scan_mode === 'inherit' && !s.auto_scan_type ? '' : '<div class="cell-meta">set on this subnet</div>'}</td>
          <td style="text-align:right" data-stop>
            <div class="cell-actions">
              <button class="btn btn-sm btn-ghost btn-icon" title="Scan" ${act('scanSubnet', s.cidr)}><i class="fa-solid fa-terminal"></i></button>
              <button class="btn btn-sm btn-ghost btn-icon" title="Edit" ${act('editSubnet', s)}><i class="fa-solid fa-pen"></i></button>
              <button class="btn btn-sm btn-danger btn-icon" title="Delete" ${act('delSubnet', s.id, s.name)}><i class="fa-solid fa-trash"></i></button>
            </div>
          </td>
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
    } catch (e) { toast(e.message, 'err'); }
  }

  function subnetForm(s) {
    return `
      <div class="field"><label>Name <span class="req">*</span></label><input class="input" id="sn-name" value="${esc(s?.name || '')}"></div>
      <div class="field"><label>CIDR / Pool <span class="req">*</span></label><input class="input mono" id="sn-cidr" value="${esc(s?.cidr || '')}" placeholder="192.168.1.0/24"><small>A CIDR range like 10.0.0.0/24, or custom:name for a manual IP pool.</small></div>
      <div class="field"><label>Description</label><input class="input" id="sn-desc" value="${esc(s?.description || '')}"></div>
      ${s ? `<div class="field"><label class="check-opt"><input type="checkbox" id="sn-requests" ${Number(s.client_requests) ? 'checked' : ''}> Clients may request addresses</label><small>Client users can ask for an address here while IP requests are on in Settings. Staff approve each one.</small></div>
      ${ScanSchedule.form(s)}` : ''}`;
  }

  window.newSubnet = function () {
    Modal.open('Add Subnet', subnetForm(null),
      `<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="sn-save">Create</button>`);
    document.getElementById('sn-save').onclick = () => saveSubnet(null);
  };
  window.editSubnet = function (s) {
    Modal.open('Edit Subnet', subnetForm(s),
      `<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="sn-save">Save</button>`);
    const modal = document.getElementById('app-modal');
    ScanSchedule.bind(modal);
    const before = JSON.stringify(ScanSchedule.value(modal));
    document.getElementById('sn-save').onclick = () => saveSubnet(s.id, before);
  };
  async function saveSubnet(id, scheduleBefore) {
    const body = { name: document.getElementById('sn-name').value.trim(), cidr: document.getElementById('sn-cidr').value.trim(), description: document.getElementById('sn-desc').value.trim() };
    if (!body.name || !body.cidr) { toast('Name and CIDR are required', 'warn'); return; }
    try {
      if (id) {
        const schedule = ScanSchedule.value(document.getElementById('app-modal'));
        body.client_requests = document.getElementById('sn-requests').checked;
        await API.put('/api/subnets/' + id, body);
        if (JSON.stringify(schedule) !== scheduleBefore) await ScanSchedule.save(id, schedule);
      } else await API.post('/api/subnets', body);
      Modal.close(); toast('Subnet saved', 'ok'); load();
    } catch (e) { toast(e.message, 'err'); }
  }
  window.delSubnet = async function (id, name) {
    if (!await confirmAction('Delete Subnet', `Delete "${name}" and all its IP records? This cannot be undone.`, 'Delete')) return;
    try { await API.del('/api/subnets/' + id); toast('Subnet deleted', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };
  window.scanSubnet = async function (cidr) {
    try { await API.post('/api/scans', { target: cidr, scan_type: 'standard' }); toast('Scan queued for ' + cidr, 'ok'); } catch (e) { toast(e.message, 'err'); }
  };

  load();
  onAction('delSubnet', (...a) => window.delSubnet(...a));
  onAction('editSubnet', (...a) => window.editSubnet(...a));
  onAction('scanSubnet', (...a) => window.scanSubnet(...a));
  onAction('newSubnet', () => window.newSubnet());
})();
