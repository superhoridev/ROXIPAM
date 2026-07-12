'use strict';
(function () {
  const ROLE_BADGE = { admin: 'badge-red', operator: 'badge-amber', viewer: 'badge-cyan', client: 'badge-magenta' };
  let groups = [];
  async function loadGroups() {
    try { const g = await API.get('/api/groups'); groups = Array.isArray(g) ? g : (g.groups || []); } catch (e) { groups = []; }
  }
  async function load() {
    try {
      await loadGroups();
      const users = await API.get('/api/users');
      const box = document.getElementById('users-table');
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>Username</th><th>Role</th><th>Group</th><th>Last Login</th><th>Created</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
      users.forEach(u => {
        html += `<tr>
          <td style="font-weight:600"><i class="fa-solid fa-user muted" style="margin-right:8px"></i>${esc(u.username)}</td>
          <td><span class="badge ${ROLE_BADGE[u.role] || 'badge-gray'}">${esc(u.role)}</span></td>
          <td class="muted">${esc(u.group_name || '-')}</td>
          <td class="muted mono nowrap" style="font-size:12px">${u.last_login_at ? fmtRel(u.last_login_at) : 'never'}</td>
          <td class="muted mono nowrap" style="font-size:12px">${fmtDate(u.created_at)}</td>
          <td style="text-align:right"><div class="cell-actions">
            <button class="btn btn-sm btn-ghost btn-icon" title="Edit" onclick='editUser(${JSON.stringify(u)})'><i class="fa-solid fa-pen"></i></button>
            <button class="btn btn-sm btn-danger btn-icon" title="Delete" onclick="delUser(${u.id},'${esc(u.username)}')"><i class="fa-solid fa-trash"></i></button>
          </div></td>
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
    } catch (e) { toast(e.message, 'err'); }
  }
  function roleOpts(sel) { return ['admin', 'operator', 'viewer', 'client'].map(r => `<option value="${r}" ${sel === r ? 'selected' : ''}>${r}</option>`).join(''); }
  function groupOpts(sel) {
    const none = `<option value="" ${!sel ? 'selected' : ''}>None</option>`;
    return none + groups.map(g => `<option value="${g.id}" ${String(sel) === String(g.id) ? 'selected' : ''}>${esc(g.name)}</option>`).join('');
  }
  window.newUser = function () {
    Modal.open('Add User', `
      <div class="field"><label>Username <span class="req">*</span></label><input class="input" id="u-name"></div>
      <div class="field"><label>Password <span class="req">*</span></label><input class="input" type="password" id="u-pass"><small>Minimum 6 characters.</small></div>
      <div class="field"><label>Role</label><select class="select" id="u-role">${roleOpts('viewer')}</select></div>
      <div class="field"><label>Group</label><select class="select" id="u-group">${groupOpts('')}</select><small>Assigns which IP group this user can see (used for client accounts).</small></div>`,
      '<button class="btn btn-ghost" onclick="Modal.close()">Cancel</button><button class="btn btn-primary" id="u-save">Create</button>');
    document.getElementById('u-save').onclick = async () => {
      const body = { username: document.getElementById('u-name').value.trim(), password: document.getElementById('u-pass').value, role: document.getElementById('u-role').value, group_id: document.getElementById('u-group').value || null };
      if (!body.username || !body.password) { toast('Username and password required', 'warn'); return; }
      try { await API.post('/api/users', body); Modal.close(); toast('User created', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.editUser = function (u) {
    Modal.open('Edit ' + u.username, `
      <div class="field"><label>Role</label><select class="select" id="u-role">${roleOpts(u.role)}</select></div>
      <div class="field"><label>Group</label><select class="select" id="u-group">${groupOpts(u.group_id)}</select><small>Assigns which IP group this user can see (used for client accounts).</small></div>
      <div class="field"><label>New Password</label><input class="input" type="password" id="u-pass" placeholder="Leave blank to keep current"></div>`,
      '<button class="btn btn-ghost" onclick="Modal.close()">Cancel</button><button class="btn btn-primary" id="u-save">Save</button>');
    document.getElementById('u-save').onclick = async () => {
      const body = { role: document.getElementById('u-role').value, group_id: document.getElementById('u-group').value || null };
      const pw = document.getElementById('u-pass').value; if (pw) body.password = pw;
      try { await API.put('/api/users/' + u.id, body); Modal.close(); toast('Saved', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.delUser = async function (uid, name) {
    if (!await confirmAction('Delete User', `Delete user "${name}"?`, 'Delete')) return;
    try { await API.del('/api/users/' + uid); toast('Deleted', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };
  load();
})();
