'use strict';
(function () {
  const ROLE_BADGE = { admin: 'badge-red', operator: 'badge-amber', viewer: 'badge-cyan', client: 'badge-magenta' };
  let groups = [];
  let roles = [];
  let resources = {};
  async function loadRoles() {
    const r = await API.get('/api/roles');
    roles = r.roles;
    resources = r.resources;
  }
  async function loadGroups() {
    try { const g = await API.get('/api/groups'); groups = Array.isArray(g) ? g : (g.groups || []); } catch (e) { groups = []; }
  }
  async function load() {
    try {
      await Promise.all([loadGroups(), loadRoles()]);
      const users = await API.get('/api/users');
      const box = document.getElementById('users-table');
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>Username</th><th>Email</th><th>Role</th><th>Group</th><th>2FA</th><th>Last Login</th><th>Created</th>' + (window.APP.isSuperAdmin ? '<th>Super-admin</th>' : '') + '<th style="text-align:right">Actions</th></tr></thead><tbody>';
      users.forEach(u => {
        html += `<tr>
          <td style="font-weight:600"><i class="fa-solid fa-user muted" style="margin-right:8px"></i>${esc(u.username)}</td>
          <td class="nowrap">${emailCell(u)}</td>
          <td><span class="badge ${ROLE_BADGE[u.role] || 'badge-gray'}" title="${esc(u.role)}">${esc(u.role_label)}</span></td>
          <td class="muted">${esc(u.group_name || '-')}</td>
          <td class="nowrap">${twoFa(u)}</td>
          <td class="muted mono nowrap" style="font-size:12px">${u.last_login_at ? fmtRel(u.last_login_at) : 'never'}</td>
          <td class="muted mono nowrap" style="font-size:12px">${fmtDate(u.created_at)}</td>
          ${window.APP.isSuperAdmin ? `<td><label class="switch" title="Super-admins act as admin in every tenant"><input type="checkbox" data-super="${u.id}" data-name="${esc(u.username)}" ${u.is_super_admin ? 'checked' : ''}><span class="track"></span><span>${u.is_super_admin ? 'yes' : 'no'}</span></label></td>` : ''}
          <td style="text-align:right"><div class="cell-actions">
            <button class="btn btn-sm btn-ghost btn-icon" title="Edit" data-edit="${u.id}"><i class="fa-solid fa-pen"></i></button>
            ${window.APP.isAdmin && (u.totp || u.passkeys || u.email_2fa) ? `<button class="btn btn-sm btn-ghost btn-icon" title="Reset 2FA" aria-label="Reset 2FA for ${esc(u.username)}" data-reset2fa="${u.id}" data-name="${esc(u.username)}"><i class="fa-solid fa-user-lock"></i></button>` : ''}
            ${window.APP.isAdmin && (!u.is_super_admin || window.APP.isSuperAdmin) ? `<button class="btn btn-sm btn-ghost btn-icon" title="Sessions" aria-label="Sessions of ${esc(u.username)}" ${act('userSessions', u.id, u.username)}><i class="fa-solid fa-laptop"></i></button>` : ''}
            <button class="btn btn-sm btn-danger btn-icon" title="Delete" ${act('delUser', u.id, u.username)}><i class="fa-solid fa-trash"></i></button>
          </div></td>
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
      box.querySelectorAll('[data-super]').forEach(c => { c.onchange = () => toggleSuper(c); });
      const byId = new Map(users.map(u => [String(u.id), u]));
      box.querySelectorAll('[data-edit]').forEach(b => { b.onclick = () => editUser(byId.get(b.dataset.edit)); });
      box.querySelectorAll('[data-reset2fa]').forEach(b => { b.onclick = () => reset2fa(b.dataset.reset2fa, b.dataset.name); });
    } catch (e) { toast(e.message, 'err'); }
  }
  function emailCell(u) {
    if (!u.email) return '<span class="muted" style="font-size:12px">none</span>';
    const badge = u.email_verified
      ? '<span class="badge badge-green" title="Verified: the owner opened the link sent to it"><i class="fa-solid fa-circle-check"></i> verified</span>'
      : '<span class="badge badge-amber" title="Not verified yet: it cannot receive sign-in codes"><i class="fa-solid fa-clock"></i> unverified</span>';
    return `<span class="mono" style="font-size:12px">${esc(u.email)}</span> ${badge}`;
  }
  function twoFa(u) {
    const bits = [];
    if (u.email_2fa) bits.push('<span class="badge badge-magenta" title="Emailed sign-in codes on"><i class="fa-solid fa-envelope"></i> email</span>');
    if (u.totp) bits.push('<span class="badge badge-green" title="Authenticator app on"><i class="fa-solid fa-mobile-screen-button"></i> TOTP</span>');
    if (u.passkeys) bits.push(`<span class="badge badge-cyan" title="${u.passkeys} passkey(s)"><i class="fa-solid fa-fingerprint"></i> ${u.passkeys}</span>`);
    if (u.two_factor_missing) bits.push('<span class="badge badge-amber" title="The sign-in policy requires a second step and this account has none that counts"><i class="fa-solid fa-triangle-exclamation"></i> required</span>');
    return bits.length ? bits.join(' ') : '<span class="muted" style="font-size:12px">password only</span>';
  }
  async function reset2fa(id, name) {
    if (!await confirmAction('Reset 2FA', `Remove ${name}'s authenticator app, recovery codes and every passkey, and turn off their emailed sign-in codes? They can then sign in with their password alone and set 2FA up again. Use this when they lost their phone or security key.`, 'Reset 2FA')) return;
    try { const r = await API.post(`/api/users/${id}/reset-2fa`, {}); toast(`2FA reset: ${r.removed.passkeys} passkey(s) removed${r.removed.totp ? ', authenticator app off' : ''}`, 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  }
  async function toggleSuper(c) {
    const on = c.checked;
    const msg = on
      ? `Make ${c.dataset.name} a super-admin? They can then open every tenant and manage tenants, domains and system settings.`
      : `Remove ${c.dataset.name}'s super-admin rights? They keep their role here.`;
    if (!await confirmAction(on ? 'Promote to super-admin' : 'Demote super-admin', msg, on ? 'Promote' : 'Demote', !on)) { c.checked = !on; return; }
    try { await API.put(`/api/platform/users/${c.dataset.super}/super-admin`, { is_super_admin: on }); toast('Saved', 'ok'); } catch (e) { toast(e.message, 'err'); }
    load();
  }
  function roleOpts(sel) {
    const list = roles.filter(r => r.assignable || r.name === sel);
    if (sel && !list.some(r => r.name === sel)) list.unshift({ name: sel, label: sel + ' (no longer exists)' });
    return list.map(r => `<option value="${esc(r.name)}"${sel === r.name ? ' selected' : ''}>${esc(r.label)}${r.is_system === false ? ' (custom)' : ''}</option>`).join('');
  }
  /* What the chosen role may do, in words, under the Role field. */
  function roleHint() {
    const r = roles.find(x => x.name === document.getElementById('u-role').value);
    const box = document.getElementById('u-role-hint');
    if (!r) { box.textContent = ''; return; }
    if (r.name === 'admin') { box.textContent = 'Everything in this organisation.'; return; }
    if (r.name === 'client') { box.textContent = 'Only the addresses of their group, with hostname and notes.'; return; }
    const by = (action) => Object.keys(resources).filter(k => r.permissions[k][action]).map(k => resources[k]);
    const parts = [['read', 'Reads'], ['write', 'Changes'], ['execute', 'Runs']].map(([a, label]) => [label, by(a)]).filter(([, l]) => l.length).map(([label, l]) => `${label}: ${l.join(', ')}.`);
    box.textContent = parts.length ? parts.join(' ') : 'No permissions yet: set them on the Permissions page.';
  }
  const roleField = (sel) => `<div class="field"><label for="u-role">Role</label><select class="select" id="u-role">${roleOpts(sel)}</select><small id="u-role-hint"></small></div>`;
  function wireRole() { document.getElementById('u-role').onchange = roleHint; roleHint(); }
  function groupOpts(sel) {
    const none = `<option value="" ${!sel ? 'selected' : ''}>None</option>`;
    return none + groups.map(g => `<option value="${g.id}" ${String(sel) === String(g.id) ? 'selected' : ''}>${esc(g.name)}</option>`).join('');
  }
  window.newUser = function () {
    Modal.open('Add User', `
      <div class="field"><label>Username <span class="req">*</span></label><input class="input" id="u-name" name="new-user-name" autocomplete="off" autocapitalize="none" spellcheck="false"></div>
      <div class="field"><label>Password <span class="req">*</span></label><input class="input" type="password" id="u-pass" name="new-user-password" autocomplete="new-password"><small>Minimum 6 characters. Share it with them safely; they can change it on their Security page.</small></div>
      <div class="field"><label>Email</label><input class="input mono" type="email" id="u-email" autocomplete="off" spellcheck="false" autocapitalize="none" maxlength="191"><small>Optional. It starts unverified: we email a link the user opens while signed in.</small></div>
      ${roleField('viewer')}
      <div class="field"><label>Group</label><select class="select" id="u-group">${groupOpts('')}</select><small>Assigns which IP group this user can see (used for client accounts).</small></div>`,
      '<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="u-save">Create</button>');
    wireRole();
    document.getElementById('u-save').onclick = async () => {
      const body = { username: document.getElementById('u-name').value.trim(), password: document.getElementById('u-pass').value, email: document.getElementById('u-email').value.trim(), role: document.getElementById('u-role').value, group_id: document.getElementById('u-group').value || null };
      if (!body.username || !body.password) { toast('Username and password required', 'warn'); return; }
      try { await API.post('/api/users', body); Modal.close(); toast('User created', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.editUser = function (u) {
    Modal.open('Edit ' + u.username, `
      <div class="field"><label>Email</label><input class="input mono" type="email" id="u-email" value="${esc(u.email || '')}" autocomplete="off" spellcheck="false" autocapitalize="none" maxlength="191"><small>A new address starts unverified and turns their email sign-in codes off until they confirm it.</small></div>
      ${roleField(u.role)}
      <div class="field"><label>Group</label><select class="select" id="u-group">${groupOpts(u.group_id)}</select><small>Assigns which IP group this user can see (used for client accounts).</small></div>
      <div class="field"><label>New Password</label><input class="input" type="password" id="u-pass" name="new-user-password" autocomplete="new-password" placeholder="Leave blank to keep current"></div>
      <div class="field"><label for="u-uuid">UUID</label><input class="input mono" id="u-uuid" value="${esc(u.uuid)}" readonly><small>Identifies this account for good, whatever else changes. It cannot be edited.</small></div>`,
      '<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="u-save">Save</button>');
    wireRole();
    document.getElementById('u-save').onclick = async () => {
      const body = { group_id: document.getElementById('u-group').value || null };
      const role = document.getElementById('u-role').value; if (role !== u.role) body.role = role;
      const pw = document.getElementById('u-pass').value; if (pw) body.password = pw;
      const em = document.getElementById('u-email').value.trim(); if (em !== (u.email || '')) body.email = em;
      try { await API.put('/api/users/' + u.id, body); Modal.close(); toast('Saved', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.delUser = async function (uid, name) {
    if (!await confirmAction('Delete User', `Delete user "${name}"?`, 'Delete')) return;
    try { await API.del('/api/users/' + uid); toast('Deleted', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };
  load();
  onAction('delUser', (...a) => window.delUser(...a));
  onAction('userSessions', (id, name) => {
    const m = Modal.open('Sessions of ' + name, '<div id="us-list"><div class="loading"><span class="spinner"></span> Loading</div></div>',
      '<button class="btn btn-ghost" data-action="closeModal">Close</button><button class="btn btn-danger" type="button" id="us-all" hidden><i class="fa-solid fa-right-from-bracket"></i> Sign out everywhere</button>', { large: true });
    const list = SessionList(m.querySelector('#us-list'), {
      path: `/api/users/${Number(id)}/sessions`,
      ask: false,
      onLoad: (all) => { m.querySelector('#us-all').hidden = all.filter(s => !s.current).length === 0; },
    });
    m.querySelector('#us-all').onclick = () => list.revokeAll();
    list.load();
  });
  onAction('newUser', () => window.newUser());
})();
