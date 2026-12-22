'use strict';
/* A list of signed-in sessions with sign-out buttons: the user's own on Security, and any user's for
   an admin on Users. opts.path is the API path, opts.onLoad gets the list after every load, and
   opts.ask = false skips the confirmation (inside another dialog, which a confirmation would replace). */
function SessionList(box, opts) {
  const METHODS = {
    password: 'password', 'password+totp': 'password and app code', 'password+email': 'password and email code',
    'password+recovery': 'password and recovery code', passkey: 'passkey',
  };
  const STEPS = { totp: 'app code', email: 'email code', recovery: 'recovery code', passkey: 'passkey' };
  function method(m) {
    if (!m || !m.startsWith('sso:')) return METHODS[m] || '';
    const [slug, step] = m.slice(4).split('+');
    return `single sign-on (${slug})${STEPS[step] ? ` and ${STEPS[step]}` : ''}`;
  }
  const ask = (title, text, label) => (opts.ask === false ? Promise.resolve(true) : confirmAction(title, text, label));
  async function load() {
    let list;
    try { list = (await API.get(opts.path)).sessions; } catch (e) { box.innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
    box.innerHTML = list.length ? `<div class="table-wrap"><table class="grid pk-table"><thead><tr><th>Device</th><th>Address</th><th>Signed in</th><th>Last seen</th><th style="text-align:right">Actions</th></tr></thead><tbody>${list.map(s => `
      <tr>
        <td class="pk-c-name" title="${esc(s.user_agent || '')}"><div class="pk-name">${esc(s.device)}</div>${method(s.method) ? `<div class="pk-sub">${esc(method(s.method))}</div>` : ''}</td>
        <td class="pk-c-domain mono" style="overflow-wrap:anywhere">${esc(s.ip || '-')}</td>
        <td class="pk-c-created muted mono" data-label="signed in" style="font-size:12px">${fmtDate(s.created_at)}</td>
        <td class="pk-c-used muted mono" data-label="last seen" style="font-size:12px">${s.current ? 'now' : fmtRel(s.last_seen_at)}</td>
        <td class="pk-c-actions" style="text-align:right">${s.current ? '<span class="badge badge-green">This browser</span>' : `<button class="btn btn-sm btn-danger" type="button" data-session="${Number(s.id)}" data-device="${esc(s.device)}"><i class="fa-solid fa-right-from-bracket"></i> Sign out</button>`}</td>
      </tr>`).join('')}</tbody></table></div>` : '<div class="empty"><i class="fa-solid fa-laptop"></i>Not signed in anywhere.</div>';
    box.querySelectorAll('[data-session]').forEach((b) => { b.onclick = async () => {
      if (!await ask('Sign out this session', `Sign out ${b.dataset.device}? It stops working at once.`, 'Sign out')) return;
      try { await API.del(`${opts.path}/${b.dataset.session}`); toast('Signed out', 'ok'); } catch (e) { toast(e.message, 'err'); }
      load();
    }; });
    if (opts.onLoad) opts.onLoad(list);
  }
  async function revokeAll(title, text) {
    if (!await ask(title, text, 'Sign out')) return;
    try { const r = await API.del(opts.path); toast(`${r.revoked} session${r.revoked === 1 ? '' : 's'} signed out`, 'ok'); } catch (e) { toast(e.message, 'err'); }
    load();
  }
  return { load, revokeAll };
}
