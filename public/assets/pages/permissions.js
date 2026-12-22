'use strict';
(function () {
  let data = null;
  let currentRole = null;
  const g = (id) => document.getElementById(id);

  async function load() {
    try {
      data = await API.get('/api/acl');
      if (!currentRole || !data.matrix[currentRole]) {
        const firstEditable = data.roles.find(r => r.name !== 'admin');
        currentRole = firstEditable ? firstEditable.name : data.roles[0].name;
      }
      renderRoleSelect();
      renderMatrix();
    } catch (e) { toast(e.message, 'err'); }
  }

  /* One row per role: who has it and what it grants, R/W/X per resource. */
  function renderRoles() {
    const L = { read: 'R', write: 'W', execute: 'X' };
    g('perm-roles').innerHTML = data.roles.map(r => {
      const n = Number(data.users[r.name] || 0);
      const grants = r.name === 'admin' ? '<span class="role-grant">Everything <b>RWX</b></span>' : Object.entries(data.resources)
        .map(([res, label]) => [label, data.actions.filter(a => data.matrix[r.name][res][a]).map(a => L[a]).join('')])
        .filter(([, on]) => on).map(([label, on]) => `<span class="role-grant">${esc(label)} <b>${on}</b></span>`).join('');
      return `<button type="button" class="role-row${r.name === currentRole ? ' is-current' : ''}" data-role="${esc(r.name)}" aria-pressed="${r.name === currentRole}">
        <span class="role-name">${esc(r.label)}${r.is_system ? '' : ' <span class="badge badge-gray">custom</span>'}<small>${n} user${n === 1 ? '' : 's'}</small></span>
        <span class="role-grants">${grants || '<span class="muted">No permissions</span>'}</span></button>`;
    }).join('');
    g('perm-roles').querySelectorAll('[data-role]').forEach(b => { b.onclick = () => {
      currentRole = b.dataset.role;
      renderRoleSelect();
      renderMatrix();
      g('perm-edit').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }; });
  }

  function renderRoleSelect() {
    renderRoles();
    const sel = g('perm-role');
    sel.innerHTML = data.roles.map(r => `<option value="${esc(r.name)}"${r.name === currentRole ? ' selected' : ''}>${esc(r.label)}${r.name === 'admin' ? ' (locked)' : ''}</option>`).join('');
    const role = data.roles.find(r => r.name === currentRole);
    const delBtn = g('perm-del-role');
    delBtn.style.display = (role && !role.is_system) ? '' : 'none';
  }

  function renderMatrix() {
    const box = g('perm-matrix');
    const locked = currentRole === 'admin';
    const perms = data.matrix[currentRole] || {};
    let html = '<table class="grid"><thead><tr><th>Resource</th>';
    data.actions.forEach(a => { html += `<th style="text-align:center;text-transform:capitalize">${esc(a)}</th>`; });
    html += '</tr></thead><tbody>';
    Object.entries(data.resources).forEach(([res, label]) => {
      html += `<tr><td>${esc(label)}</td>`;
      data.actions.forEach(a => {
        const on = !!(perms[res] && perms[res][a]);
        html += `<td style="text-align:center"><input type="checkbox" data-res="${esc(res)}" data-act="${esc(a)}"${on ? ' checked' : ''}${locked ? ' disabled' : ''} style="width:17px;height:17px;cursor:${locked ? 'not-allowed' : 'pointer'};accent-color:var(--magenta)"></td>`;
      });
      html += '</tr>';
    });
    html += '</tbody></table>';
    if (locked) html += '<p class="muted" style="margin:12px 0 0;font-size:13px"><i class="fa-solid fa-lock" style="margin-right:6px"></i>The Admin role always has full access.</p>';
    box.innerHTML = html;
  }

  g('perm-role').addEventListener('change', () => {
    currentRole = g('perm-role').value;
    renderRoleSelect();
    renderMatrix();
  });

  g('perm-save').addEventListener('click', async () => {
    if (currentRole === 'admin') { toast('The Admin role cannot be changed', 'warn'); return; }
    const permissions = {};
    g('perm-matrix').querySelectorAll('input[type=checkbox]').forEach(cb => {
      const res = cb.dataset.res, act = cb.dataset.act;
      if (!permissions[res]) permissions[res] = {};
      permissions[res][act] = cb.checked;
    });
    const btn = g('perm-save');
    btn.disabled = true;
    try {
      const r = await API.post('/api/acl/save', { role: currentRole, permissions });
      data.matrix = r.matrix;
      renderRoles();
      toast('Permissions saved for ' + currentRole, 'ok');
    } catch (e) { toast(e.message, 'err'); }
    btn.disabled = false;
  });

  function promptRoleName() {
    return new Promise(resolve => {
      const m = Modal.open('New Role',
        `<p style="color:var(--paper-dim);font-size:14px;margin-top:0">Give the role a name. You will set its permissions next.</p>
         <input class="input" id="pr-name" placeholder="e.g. Auditor" style="width:100%" autofocus>`,
        `<button class="btn btn-ghost" id="pr-cancel">Cancel</button><button class="btn btn-primary" id="pr-ok">Create</button>`);
      const input = m.querySelector('#pr-name');
      input.focus();
      const done = (v) => { Modal.close(); resolve(v); };
      m.querySelector('#pr-cancel').onclick = () => done(null);
      m.querySelector('#pr-ok').onclick = () => done(input.value.trim());
      input.addEventListener('keydown', e => { if (e.key === 'Enter') done(input.value.trim()); });
    });
  }

  g('perm-add-role').addEventListener('click', async () => {
    const label = await promptRoleName();
    if (!label) return;
    try {
      const r = await API.post('/api/acl/roles', { label });
      data.roles = r.roles;
      data.matrix = r.matrix;
      currentRole = r.name;
      renderRoleSelect();
      renderMatrix();
      toast('Role "' + r.label + '" created. Set its permissions and save.', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });

  g('perm-del-role').addEventListener('click', async () => {
    const role = data.roles.find(r => r.name === currentRole);
    if (!role || role.is_system) return;
    if (!await confirmAction('Delete Role', `Delete the "${role.label}" role? This cannot be undone.`, 'Delete')) return;
    try {
      const r = await API.del('/api/acl/roles/' + currentRole);
      data.roles = r.roles;
      data.matrix = r.matrix;
      currentRole = null;
      await load();
      toast('Role deleted', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });

  load();
})();
