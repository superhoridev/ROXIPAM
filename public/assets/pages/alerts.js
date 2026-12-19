'use strict';
(function () {
  const SEV = { danger: { c: 'red', i: 'fa-triangle-exclamation' }, warning: { c: 'amber', i: 'fa-circle-exclamation' }, success: { c: 'green', i: 'fa-circle-check' }, info: { c: 'cyan', i: 'fa-circle-info' } };
  const sev = (s) => SEV[s] || SEV.info;
  const g = (id) => document.getElementById(id);
  const expanded = new Set();
  const params = new URLSearchParams(location.search);
  let focus = Number(params.get('group')) || 0;
  if (focus) expanded.add(focus);
  let page = 1;
  let groups = [];
  let typesLoaded = false;

  function titleHtml(t, url) {
    return url && /^\/(?![\/\\])/.test(url) ? `<a href="${esc(url)}">${esc(t)}</a>` : esc(t);
  }

  function guestChip(n) {
    if (!n.guest) return '';
    return `<span class="badge badge-blue" title="The guest this alert was about, and its power state at the time"><i class="fa-solid fa-cube"></i>${esc(n.guest.replace(/^guest /, ''))}</span> ${powerBadge(n.guest_power || 'unknown')}`;
  }

  function stateBadge(grp) {
    if (!grp.state_label) return '';
    if (grp.state === 'expected') return `<span class="badge badge-gray" title="Current state"><i class="fa-solid fa-moon"></i>${esc(grp.state_label)}</span>`;
    if (grp.state === 'anomaly') return `<span class="badge badge-amber" title="Current state"><i class="fa-solid fa-triangle-exclamation"></i>${esc(grp.state_label)}</span>`;
    const up = grp.state === 'up';
    return `<span class="badge ${up ? 'badge-green' : 'badge-red'}" title="Current state"><span class="dot-status ${up ? 'up' : 'down-red'}"></span>${esc(grp.state_label)}</span>`;
  }

  function groupRow(grp) {
    const s = sev(grp.max_severity);
    const open = expanded.has(grp.id);
    const chips = [];
    if (grp.flapping) chips.push(`<span class="badge badge-amber" title="${grp.count} events, ${grp.flaps} state changes inside the burst window, counted on this one group"><i class="fa-solid fa-wave-square"></i> flapping, ${grp.cycles} cycle${grp.cycles === 1 ? '' : 's'}</span>`);
    else if (grp.count > 1) chips.push(`<span class="badge badge-magenta" title="${grp.count} events in ${grp.items} item${grp.items === 1 ? '' : 's'}">×${grp.count}</span>`);
    if (grp.subjects_label) chips.push(`<span class="badge badge-gray">${esc(grp.subjects_label)}</span>`);
    if (grp.unread && grp.unread < grp.items) chips.push(`<span class="badge badge-cyan">${grp.unread} new</span>`);
    if (grp.dismissed) chips.push('<span class="badge badge-gray">dismissed</span>');
    if (grp.linked) chips.push('<span class="badge badge-cyan" title="Opened from a link; not on this page of the list">linked</span>');
    const span = grp.count > 1 && grp.first_at !== grp.last_at ? `first ${fmtRel(grp.first_at)}, last ${fmtRel(grp.last_at)}` : fmtRel(grp.last_at);
    return `<tr class="ngroup ${grp.unread ? 'unread' : 'is-read'} sev-${esc(grp.max_severity)} ${open ? 'open' : ''}" data-gid="${grp.id}">
      <td class="ngroup-icon"><i class="fa-solid ${s.i}" style="color:var(--${s.c})" title="Highest severity: ${esc(grp.max_severity)}"></i></td>
      <td>
        <div class="ngroup-title">${titleHtml(grp.title, grp.target_url)} ${stateBadge(grp)} ${guestChip(grp)} ${chips.join(' ')}</div>
        <div class="muted ngroup-msg">${esc(grp.message || '')}</div>
        <div class="cell-meta">${esc(grp.group_key)}${grp.derived ? ' (derived)' : ''}</div>
      </td>
      <td class="muted mono nowrap ngroup-time" title="${esc(fmtDate(grp.first_at))} to ${esc(fmtDate(grp.last_at))}">${span}</td>
      <td class="nowrap ngroup-actions">
        <button class="btn btn-sm btn-ghost btn-icon" title="${open ? 'Collapse' : 'Show items'}" data-act="toggle"><i class="fa-solid fa-chevron-${open ? 'up' : 'down'}"></i>${grp.items > 1 ? ` <span class="mono">${grp.items}</span>` : ''}</button>
        ${grp.unread ? '<button class="btn btn-sm btn-ghost btn-icon" title="Mark group read" data-act="read"><i class="fa-solid fa-check"></i></button>' : ''}
        ${grp.dismissed ? '' : '<button class="btn btn-sm btn-ghost btn-icon" title="Dismiss group" data-act="dismiss"><i class="fa-solid fa-eye-slash"></i></button>'}
        <button class="btn btn-sm btn-ghost btn-icon" title="Delete group" data-act="delete"><i class="fa-solid fa-trash"></i></button>
      </td>
    </tr>${open ? `<tr class="ngroup-items" data-items="${grp.id}"><td></td><td colspan="3"><div class="loading"><span class="spinner"></span> Loading items</div></td></tr>` : ''}`;
  }

  function itemsTable(d) {
    const rows = d.items.map(n => {
      const s = sev(n.severity);
      const rep = n.repeats ? ` <span class="badge badge-gray" title="Identical repeats folded into this item by the per-type dedupe setting; last ${esc(fmtDate(n.last_event_at))}">+${n.repeats} repeat${n.repeats === 1 ? '' : 's'}</span>` : '';
      return `<tr class="${n.read ? 'is-read' : ''}" data-nid="${n.id}">
        <td style="width:28px"><i class="fa-solid ${s.i}" style="color:var(--${s.c})"></i></td>
        <td><div>${titleHtml(n.title, n.target_url)}${rep} ${guestChip(n)}${n.dismissed ? ' <span class="badge badge-gray">dismissed</span>' : ''}</div><div class="muted" style="font-size:12px">${esc(n.message || '')}</div></td>
        <td class="muted mono nowrap" style="font-size:11px">${fmtDate(n.created_at)}${n.repeats ? `<div class="cell-meta">last ${fmtDate(n.last_event_at)}</div>` : ''}</td>
        <td class="nowrap" style="text-align:right">
          ${n.read ? '' : '<button class="btn btn-sm btn-ghost btn-icon" title="Mark read" data-iact="read"><i class="fa-solid fa-check"></i></button>'}
          ${n.dismissed ? '' : '<button class="btn btn-sm btn-ghost btn-icon" title="Dismiss" data-iact="dismiss"><i class="fa-solid fa-eye-slash"></i></button>'}
          <button class="btn btn-sm btn-ghost btn-icon" title="Delete" data-iact="delete"><i class="fa-solid fa-trash"></i></button>
        </td></tr>`;
    }).join('');
    const more = d.group.items > d.items.length ? `<div class="cell-meta" style="padding:6px 0">Showing the latest ${d.items.length} of ${d.group.items} items.</div>` : '';
    return `<table class="grid ngroup-subgrid"><tbody>${rows}</tbody></table>${more}`;
  }

  async function loadItems(gid) {
    const cell = document.querySelector(`tr[data-items="${gid}"] td:last-child`);
    if (!cell) return;
    try { cell.innerHTML = itemsTable(await API.get('/api/notifications/groups/' + gid)); }
    catch (e) { cell.innerHTML = `<div class="muted">${esc(e.message)}</div>`; }
  }

  async function load() {
    try {
      const q = new URLSearchParams({ limit: 50, page });
      if (g('a-sev').value) q.set('severity', g('a-sev').value);
      if (g('a-type').value) q.set('type', g('a-type').value);
      if (g('a-search').value.trim()) q.set('search', g('a-search').value.trim());
      if (g('a-unread').checked) q.set('unread', 'true');
      if (g('a-dismissed').checked) q.set('dismissed', 'true');
      if (g('a-flapping').checked) q.set('flapping', 'true');
      const d = await API.get('/api/notifications?' + q.toString());
      const pages = d.pagination.totalPages;
      if (page > 1 && page > pages) { page = Math.max(1, pages); return load(); }
      groups = d.groups;
      if (focus && !groups.some(x => x.id === focus)) {
        try { const f = await API.get('/api/notifications/groups/' + focus); groups.unshift(Object.assign(f.group, { linked: true })); }
        catch (e) { focus = 0; }
      }
      if (!typesLoaded) {
        g('a-type').innerHTML = '<option value="">All types</option>' + d.types.map(t => `<option value="${esc(t)}">${esc(t)}</option>`).join('');
        typesLoaded = true;
      }
      g('a-flapping-n').textContent = d.flapping_count ? `(${d.flapping_count})` : '';
      g('a-window').innerHTML = `${d.pagination.total} group${d.pagination.total === 1 ? '' : 's'}, ${d.unreadCount} unread. Burst window ${d.window_hours}h <a href="/settings#notifications" title="Change in Settings"><i class="fa-solid fa-gear"></i></a>`;
      const box = g('alerts-list');
      if (!groups.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-bell-slash"></i>No notifications</div>'; g('alerts-pager').innerHTML = ''; initBell(); return; }
      box.innerHTML = `<table class="grid ngroups"><tbody>${groups.map(groupRow).join('')}</tbody></table>`;
      g('alerts-pager').innerHTML = pages > 1 ? `<button class="btn btn-sm btn-ghost" data-page="${page - 1}" ${page <= 1 ? 'disabled' : ''}><i class="fa-solid fa-chevron-left"></i></button><span class="mono muted">Page ${page} of ${pages}</span><button class="btn btn-sm btn-ghost" data-page="${page + 1}" ${page >= pages ? 'disabled' : ''}><i class="fa-solid fa-chevron-right"></i></button>` : '';
      groups.filter(x => expanded.has(x.id)).forEach(x => loadItems(x.id));
      initBell();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function act(fn, okMsg) {
    try { await fn(); if (okMsg) toast(okMsg, 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  }

  g('alerts-list').addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    const item = b.closest('tr[data-nid]');
    if (item && b.dataset.iact) {
      const nid = item.dataset.nid;
      if (b.dataset.iact === 'read') return act(() => API.put(`/api/notifications/${nid}/read`, {}));
      if (b.dataset.iact === 'dismiss') return act(() => API.put(`/api/notifications/${nid}/dismiss`, {}));
      if (b.dataset.iact === 'delete') {
        if (!await confirmAction('Delete Notification', 'Delete this notification?', 'Delete')) return;
        return act(() => API.del(`/api/notifications/${nid}`), 'Deleted');
      }
      return;
    }
    const row = b.closest('tr[data-gid]');
    if (!row) return;
    const gid = Number(row.dataset.gid);
    const grp = groups.find(x => x.id === gid);
    if (b.dataset.act === 'toggle') { expanded.has(gid) ? expanded.delete(gid) : expanded.add(gid); return load(); }
    if (b.dataset.act === 'read') return act(() => API.put(`/api/notifications/groups/${gid}/read`, {}));
    if (b.dataset.act === 'dismiss') return act(() => API.put(`/api/notifications/groups/${gid}/dismiss`, {}), 'Group dismissed');
    if (b.dataset.act === 'delete') {
      if (!await confirmAction('Delete Group', `Delete all ${grp ? grp.items : ''} notification${grp && grp.items === 1 ? '' : 's'} in this group?`, 'Delete')) return;
      return act(() => API.del(`/api/notifications/groups/${gid}`), 'Group deleted');
    }
  });
  g('alerts-pager').addEventListener('click', (e) => { const b = e.target.closest('button[data-page]'); if (b && !b.disabled) { page = Number(b.dataset.page); focus = 0; load(); } });
  g('mark-all').onclick = () => act(() => API.put('/api/notifications/read-all', {}), 'All marked read');
  g('clear-read').onclick = async () => { if (!await confirmAction('Clear Read', 'Delete every group whose notifications are all read?', 'Clear')) return; act(() => API.del('/api/notifications/clear'), 'Cleared'); };
  const reset = () => { page = 1; focus = 0; load(); };
  ['a-sev', 'a-type', 'a-unread', 'a-dismissed', 'a-flapping'].forEach(id => { g(id).onchange = reset; });
  let t;
  g('a-search').addEventListener('input', () => { clearTimeout(t); t = setTimeout(reset, 300); });
  window.reloadAlerts = load;
  load();
})();
