'use strict';
(function () {
  const id = new URLSearchParams(location.search).get('id');
  if (!id) { document.getElementById('gd-members').innerHTML = '<div class="empty">No group specified</div>'; return; }
  async function load() {
    try {
      const g = await API.get('/api/groups/' + id);
      document.getElementById('gd-title').textContent = g.name;
      document.getElementById('gd-sub').textContent = (g.member_count || 0) + ' members' + (g.description ? ' - ' + g.description : '');
      const box = document.getElementById('gd-members');
      if (!g.members || !g.members.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-network-wired"></i>No members in this group</div>'; return; }
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>IP</th><th>Hostname</th><th>Status</th><th>Subnet</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
      g.members.forEach(ip => {
        html += `<tr>
          <td class="ip-cell clickable" onclick="window.location='/ip/detail?id=${ip.id}'">${esc(ip.ip)}</td>
          <td>${esc(ip.hostname || '') || '<span class="muted">-</span>'}</td>
          <td>${statusBadge(ip.status)}</td>
          <td class="muted">${esc(ip.subnet_name || '')} <span class="mono" style="font-size:11px">${esc(ip.subnet_cidr || '')}</span></td>
          <td style="text-align:right"><button class="btn btn-sm btn-danger btn-icon" title="Remove" onclick="removeMember(${ip.id})"><i class="fa-solid fa-xmark"></i></button></td>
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
  load();
})();
