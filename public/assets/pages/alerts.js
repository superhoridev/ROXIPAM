'use strict';
(function () {
  const SEV = { danger: { c: 'red', i: 'fa-triangle-exclamation' }, warning: { c: 'amber', i: 'fa-circle-exclamation' }, success: { c: 'green', i: 'fa-circle-check' }, info: { c: 'cyan', i: 'fa-circle-info' } };
  async function load() {
    try {
      const q = new URLSearchParams({ limit: 100 });
      const sev = document.getElementById('a-sev').value; if (sev) q.set('severity', sev);
      if (document.getElementById('a-unread').checked) q.set('unread', 'true');
      const d = await API.get('/api/notifications?' + q.toString());
      const box = document.getElementById('alerts-list');
      if (!d.notifications.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-bell-slash"></i>No notifications</div>'; return; }
      let html = '<table class="grid"><tbody>';
      d.notifications.forEach(n => {
        const s = SEV[n.severity] || SEV.info;
        html += `<tr style="${n.read ? 'opacity:.55' : ''}">
          <td style="width:44px"><i class="fa-solid ${s.i}" style="color:var(--${s.c})"></i></td>
          <td><div style="font-weight:600">${n.target_url && n.target_url.startsWith('/') ? `<a href="${esc(n.target_url)}">${esc(n.title)}</a>` : esc(n.title)}</div><div class="muted" style="font-size:13px">${esc(n.message || '')}</div></td>
          <td class="muted mono nowrap" style="font-size:12px;text-align:right">${fmtRel(n.created_at)}</td>
          <td style="width:44px;text-align:right">${n.read ? '' : `<button class="btn btn-sm btn-ghost btn-icon" title="Mark read" onclick="markRead(${n.id})"><i class="fa-solid fa-check"></i></button>`}</td>
        </tr>`;
      });
      html += '</tbody></table>';
      box.innerHTML = html;
      initBell();
    } catch (e) { toast(e.message, 'err'); }
  }
  window.markRead = async function (nid) { try { await API.put('/api/notifications/' + nid + '/read', {}); load(); } catch (e) { toast(e.message, 'err'); } };
  document.getElementById('mark-all').onclick = async () => { try { await API.put('/api/notifications/read-all', {}); toast('All marked read', 'ok'); load(); } catch (e) { toast(e.message, 'err'); } };
  document.getElementById('clear-read').onclick = async () => { if (!await confirmAction('Clear Read', 'Delete all read notifications?', 'Clear')) return; try { await API.del('/api/notifications/clear'); toast('Cleared', 'ok'); load(); } catch (e) { toast(e.message, 'err'); } };
  document.getElementById('a-sev').onchange = load;
  document.getElementById('a-unread').onchange = load;
  load();
})();
