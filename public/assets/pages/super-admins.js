'use strict';
(function () {
  const g = (id) => document.getElementById(id);
  let me = null;

  async function load(q) {
    let d;
    try { d = await API.get('/api/platform/users' + (q ? '?q=' + encodeURIComponent(q) : '')); } catch (e) { toast(e.message, 'err'); return; }
    me = d.me;
    if (!q) renderCards(d.users.filter(u => +u.is_super_admin), d.super_admins);
    const rest = d.users.filter(u => !+u.is_super_admin);
    g('sa-users').innerHTML = rest.length ? '<div class="table-wrap"><table class="grid stack"><thead><tr><th>User</th><th>Tenant</th><th>Role</th><th>Last login</th><th></th></tr></thead><tbody>' + rest.map(u => `<tr>
        <td style="font-weight:600"><i class="fa-solid fa-user muted" style="margin-right:8px"></i>${esc(u.username)}</td>
        <td data-label="Tenant">${esc(u.tenant_name)}</td>
        <td data-label="Role"><span class="badge badge-gray">${esc(u.role)}</span></td>
        <td data-label="Last login" class="muted mono nowrap" style="font-size:12px">${u.last_login_at ? fmtRel(u.last_login_at) : 'never'}</td>
        <td style="text-align:right"><div class="cell-actions"><button class="btn btn-sm btn-ghost" data-promote="${u.id}" data-name="${esc(u.username)}" data-tenant="${esc(u.tenant_name)}"><i class="fa-solid fa-arrow-up"></i> Promote</button></div></td></tr>`).join('') + '</tbody></table></div>'
      : `<div class="empty" style="padding:24px"><i class="fa-solid fa-user"></i>${q ? 'No user matches' : 'Every user is already a super-admin'}</div>`;
  }

  function renderCards(list, total) {
    g('sa-count').textContent = `${total} in total`;
    const last = total <= 1;
    g('sa-cards').innerHTML = list.map(u => `<div class="sa-card">
        <div class="user-avatar">${esc((u.username || '?').charAt(0).toUpperCase())}</div>
        <div class="sa-meta"><div class="sa-name">${esc(u.username)}${+u.id === me ? ' <span class="badge badge-gray">you</span>' : ''}</div>
          <div class="sa-sub">home ${esc(u.tenant_name)} · ${u.last_login_at ? 'seen ' + fmtRel(u.last_login_at) : 'never logged in'}</div></div>
        <button class="btn btn-sm btn-ghost" data-demote="${u.id}" data-name="${esc(u.username)}" ${last ? 'disabled title="The last super-admin cannot be demoted; promote another user first"' : ''}>Demote</button>
      </div>`).join('');
  }

  async function set(id, on, name, extra) {
    const msg = on
      ? `Make ${name} (${extra}) a super-admin? They can then open every tenant, change domains and system settings, and move data between tenants.`
      : `Remove ${name}'s super-admin rights? They keep their role in their own tenant${+id === me ? '. You lose access to the Platform pages straight away' : ''}.`;
    if (!await confirmAction(on ? 'Promote to super-admin' : 'Demote super-admin', msg, on ? 'Promote' : 'Demote', !on)) return;
    try {
      await API.put(`/api/platform/users/${id}/super-admin`, { is_super_admin: on });
      toast(on ? `${name} is now a super-admin` : `${name} is no longer a super-admin`, 'ok');
      if (!on && +id === me) { window.location = '/'; return; }
      g('sa-q').value = '';
      load('');
    } catch (e) { toast(e.message, 'err'); }
  }

  document.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-promote], button[data-demote]');
    if (!b) return;
    if (b.dataset.promote) set(+b.dataset.promote, true, b.dataset.name, b.dataset.tenant);
    else set(+b.dataset.demote, false, b.dataset.name, '');
  });
  let timer;
  g('sa-q').oninput = () => { clearTimeout(timer); timer = setTimeout(() => load(g('sa-q').value.trim()), 250); };
  load('');
})();
