'use strict';
(function () {
  const id = new URLSearchParams(location.search).get('id');
  if (!id) { document.getElementById('gd-members').innerHTML = '<div class="empty">No group specified</div>'; return; }
  const canWrite = document.getElementById('gd-members').dataset.write === '1';
  let memberIds = new Set();
  async function load() {
    try {
      const g = await API.get('/api/groups/' + id);
      document.getElementById('gd-title').textContent = g.name;
      document.getElementById('gd-sub').textContent = (g.member_count || 0) + ' members' + (g.description ? ' - ' + g.description : '');
      memberIds = new Set((g.members || []).map(m => m.id));
      const box = document.getElementById('gd-members');
      if (!g.members || !g.members.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-network-wired"></i>No members in this group</div>'; return; }
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>IP</th><th>Hostname</th><th>Status</th><th>Subnet</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
      g.members.forEach(ip => {
        html += `<tr>
          <td class="ip-cell clickable" data-href="/ip/detail?id=${Number(ip.id)}">${esc(ip.ip)}</td>
          <td>${esc(ip.hostname || '') || '<span class="muted">-</span>'}</td>
          <td>${statusBadge(ip.status)}</td>
          <td class="muted">${esc(ip.subnet_name || '')} <span class="mono" style="font-size:11px">${esc(ip.subnet_cidr || '')}</span></td>
          <td style="text-align:right">${canWrite ? `<button class="btn btn-sm btn-danger btn-icon" title="Remove" ${act('removeMember', ip.id)}><i class="fa-solid fa-xmark"></i></button>` : ''}</td>
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
    } catch (e) { toast(e.message, 'err'); }
  }
  window.removeMember = async function (ipId) {
    if (!await confirmAction('Remove Member', 'Remove this IP from the group?', 'Remove')) return;
    try { await API.del('/api/groups/' + id + '/members', { ip_ids: [ipId] }); toast('Removed', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };
  const picked = new Set();
  let pg = 1, q = '', timer = null;
  async function loadPicker() {
    const list = document.getElementById('gp-list');
    if (!list) return;
    list.innerHTML = '<div class="loading"><span class="spinner"></span> Loading</div>';
    try {
      const r = await API.get('/api/ips/all?limit=50&page=' + pg + '&search=' + encodeURIComponent(q));
      const rows = r.ips || [];
      if (!rows.length) { list.innerHTML = '<div class="empty">No IPs found</div>'; }
      else {
        list.innerHTML = '<table class="grid"><tbody>' + rows.map(ip => {
          const inGrp = memberIds.has(ip.id);
          return `<tr><td style="width:32px"><input type="checkbox" class="gp-cb" data-id="${ip.id}" ${inGrp ? 'disabled checked' : ''} ${picked.has(ip.id) ? 'checked' : ''}></td>
            <td class="ip-cell">${esc(ip.ip)}</td><td>${esc(ip.hostname || '')}</td><td class="muted">${esc(ip.subnet_name || '')}</td><td class="muted">${inGrp ? 'in group' : ''}</td></tr>`;
        }).join('') + '</tbody></table>';
        list.querySelectorAll('.gp-cb').forEach(cb => cb.onchange = () => {
          const n = parseInt(cb.dataset.id, 10);
          if (cb.checked) picked.add(n); else picked.delete(n);
          updCount();
        });
      }
      const p = r.pagination || {};
      document.getElementById('gp-page').textContent = 'Page ' + (p.page || 1) + ' / ' + (p.totalPages || 1);
      document.getElementById('gp-prev').disabled = (p.page || 1) <= 1;
      document.getElementById('gp-next').disabled = (p.page || 1) >= (p.totalPages || 1);
    } catch (e) { list.innerHTML = '<div class="empty">' + esc(e.message) + '</div>'; }
  }
  function updCount() {
    const b = document.getElementById('gp-add');
    if (b) { b.textContent = 'Add ' + picked.size + ' selected'; b.disabled = picked.size === 0; }
  }
  function openPicker() {
    picked.clear(); pg = 1; q = '';
    Modal.open('Add IPs to group',
      `<input class="input" id="gp-search" placeholder="Search IP, hostname, vmid, OS..." style="width:100%;margin-bottom:10px">
       <div id="gp-list" style="max-height:360px;overflow:auto"></div>
       <div style="display:flex;gap:8px;align-items:center;justify-content:center;margin-top:10px">
         <button class="btn btn-sm btn-ghost" id="gp-prev">Prev</button><span class="muted" id="gp-page"></span><button class="btn btn-sm btn-ghost" id="gp-next">Next</button>
       </div>`,
      '<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="gp-add" disabled>Add 0 selected</button>',
      { wide: true });
    document.getElementById('gp-search').oninput = (e) => { clearTimeout(timer); timer = setTimeout(() => { q = e.target.value.trim(); pg = 1; loadPicker(); }, 250); };
    document.getElementById('gp-prev').onclick = () => { if (pg > 1) { pg--; loadPicker(); } };
    document.getElementById('gp-next').onclick = () => { pg++; loadPicker(); };
    document.getElementById('gp-add').onclick = async () => {
      try {
        const r = await API.post('/api/groups/' + id + '/members', { ip_ids: Array.from(picked) });
        Modal.close(); toast('Added ' + r.added + ' IP(s)', 'ok'); load();
      } catch (e) { toast(e.message, 'err'); }
    };
    loadPicker();
  }
  const addBtn = document.getElementById('gd-add');
  if (addBtn) addBtn.onclick = openPicker;
  load();
  onAction('removeMember', (...a) => window.removeMember(...a));
})();
