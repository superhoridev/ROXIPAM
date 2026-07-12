'use strict';
(function () {
  async function load() {
    try {
      const q = new URLSearchParams({ limit: 100 });
      const u = document.getElementById('au-user').value.trim(); if (u) q.set('username', u);
      const a = document.getElementById('au-action').value.trim(); if (a) q.set('action', a);
      const d = await API.get('/api/audit?' + q.toString());
      const box = document.getElementById('audit-table');
      if (!d.logs.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-shield-halved"></i>No audit entries</div>'; return; }
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th><th>Details</th></tr></thead><tbody>';
      d.logs.forEach(l => {
        html += `<tr>
          <td class="muted mono nowrap" style="font-size:12px">${fmtDate(l.created_at)}</td>
          <td><span class="badge badge-gray">${esc(l.username || 'system')}</span></td>
          <td class="mono" style="color:var(--brand-accent)">${esc(l.action)}</td>
          <td class="mono">${esc(l.target || '') || '<span class="muted">-</span>'}</td>
          <td class="muted mono" style="font-size:11px;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(l.details || '')}</td>
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
    } catch (e) { toast(e.message, 'err'); }
  }
  let timer; const deb = () => { clearTimeout(timer); timer = setTimeout(load, 300); };
  document.getElementById('au-user').oninput = deb;
  document.getElementById('au-action').oninput = deb;
  load();
})();
