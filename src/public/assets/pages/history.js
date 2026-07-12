'use strict';
(function () {
  async function loadStats() {
    try {
      const s = await API.get('/api/history/stats');
      document.getElementById('hist-stats').innerHTML = `
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-calendar-day"></i> Today</div><div class="stat-value sm">${s.counts.today}</div></div>
        <div class="stat accent-cyan"><div class="stat-label"><i class="fa-solid fa-calendar-week"></i> This Week</div><div class="stat-value sm">${s.counts.this_week}</div></div>
        <div class="stat accent-amber"><div class="stat-label"><i class="fa-solid fa-calendar"></i> This Month</div><div class="stat-value sm">${s.counts.this_month}</div></div>
        <div class="stat"><div class="stat-label"><i class="fa-solid fa-database"></i> Total</div><div class="stat-value sm">${s.counts.total}</div></div>`;
    } catch (e) {}
  }
  async function load() {
    try {
      const q = new URLSearchParams({ limit: 100 });
      const s = document.getElementById('h-search').value.trim(); if (s) q.set('search', s);
      const t = document.getElementById('h-type').value; if (t) q.set('change_type', t);
      const d = await API.get('/api/history/recent?' + q.toString());
      const box = document.getElementById('hist-table');
      if (!d.history.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-clock-rotate-left"></i>No history entries</div>'; return; }
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>Time</th><th>IP</th><th>Subnet</th><th>Change</th><th>By</th></tr></thead><tbody>';
      d.history.forEach(h => {
        let change = '';
        if (h.old_status !== h.new_status) change += `${statusBadge(h.old_status)} <i class="fa-solid fa-arrow-right muted"></i> ${statusBadge(h.new_status)} `;
        if (h.old_os && h.new_os && h.old_os !== h.new_os) change += `${osBadge(h.old_os)} <i class="fa-solid fa-arrow-right muted"></i> ${osBadge(h.new_os)}`;
        if (!change) change = '<span class="muted">' + esc(h.details || 'updated') + '</span>';
        html += `<tr>
          <td class="muted mono nowrap" style="font-size:12px">${fmtDate(h.created_at)}</td>
          <td class="ip-cell clickable" onclick="window.location='/ip/detail?id=${h.ip_id}'">${esc(h.ip)}</td>
          <td class="muted">${esc(h.subnet_name || '')}</td>
          <td>${change}</td>
          <td>${h.changed_by === 'scanner' ? '<span class="badge badge-magenta"><i class="fa-solid fa-terminal"></i>scanner</span>' : '<span class="badge badge-gray">' + esc(h.changed_by) + '</span>'}</td>
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
    } catch (e) { toast(e.message, 'err'); }
  }
  let timer; document.getElementById('h-search').oninput = () => { clearTimeout(timer); timer = setTimeout(load, 300); };
  document.getElementById('h-type').onchange = load;
  loadStats(); load();
})();
