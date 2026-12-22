'use strict';
/* Settings > Single sign-on (admins only): the organisation's identity providers and the password sign-in switch. */
(function () {
  const g = (id) => document.getElementById(id);
  if (!g('sso')) return;
  const ICON = { google: 'fa-brands fa-google', microsoft: 'fa-brands fa-microsoft', github: 'fa-brands fa-github', oidc: 'fa-solid fa-id-badge' };
  const WHERE = {
    google: 'Google Cloud console > APIs & Services > Credentials > OAuth client ID (Web application).',
    microsoft: 'Entra admin center > App registrations > New registration (single tenant), then Certificates & secrets.',
    github: 'GitHub > Settings > Developer settings > OAuth Apps. An OAuth App takes one callback address.',
    oidc: 'Keycloak, Authentik, Okta, Auth0, Zitadel and others: create a confidential web client that uses the authorization code flow.',
  };
  let S = null;
  let me = { confirm_with: 'password', confirmed: false };

  async function load() {
    try {
      [S, me] = await Promise.all([API.get('/api/settings/sso'), API.get('/api/auth/sso')]);
      render();
      if (location.hash === '#sso') g('sso').scrollIntoView();
    } catch (e) { toast(e.message, 'err'); }
  }

  function facts(p) {
    const out = [];
    out.push(p.auto_provision ? `New people get an account as ${p.default_role}` : 'Existing accounts only');
    out.push(p.allowed_domains.length ? 'Domains: ' + p.allowed_domains.join(', ') : 'Any email domain');
    if (!p.require_verified_email && !p.allowed_domains.length) out.push('Unverified addresses accepted');
    if (p.trust_email) out.push('Addresses treated as verified');
    if (p.require_2fa) out.push('Asks for a second step');
    return out;
  }

  function render() {
    const on = S.providers.filter(p => p.enabled).length;
    g('sso-state').innerHTML = on ? `<span class="badge badge-green">${on} enabled</span>` : '<span class="badge badge-gray">Off</span>';
    g('sso-warn').hidden = !S.sealing_problem;
    g('sso-warn').textContent = S.sealing_problem ? 'Client secrets cannot be stored: ' + S.sealing_problem : '';
    g('sso-list').innerHTML = S.providers.length ? S.providers.map(p => `
      <article class="sso-card" data-provider="${p.id}">
        <div class="sso-card-head">
          <i class="${ICON[p.type]}" aria-hidden="true"></i>
          <div class="sso-card-name"><b>${esc(p.label)}</b><span class="mono muted">${esc(p.issuer || 'no issuer yet')}</span></div>
          <span class="badge ${p.enabled ? 'badge-green' : 'badge-gray'}">${p.enabled ? 'Enabled' : 'Disabled'}</span>
        </div>
        ${p.secret_problem ? `<div class="mail-warn">${esc(p.secret_problem)}</div>` : ''}
        <ul class="sso-facts">${facts(p).map(f => `<li>${esc(f)}</li>`).join('')}</ul>
        <div class="sso-callbacks"><span class="muted">Callback address${p.redirect_uris.length === 1 ? '' : 'es'} to register at the provider</span>${callbacks(p.redirect_uris)}</div>
        <div class="sso-actions">
          <button class="btn btn-sm btn-ghost" type="button" data-act="edit"><i class="fa-solid fa-pen"></i> Edit</button>
          <button class="btn btn-sm btn-ghost" type="button" data-act="test"><i class="fa-solid fa-plug-circle-check"></i> Test</button>
          <button class="btn btn-sm btn-ghost" type="button" data-act="links"><i class="fa-solid fa-link"></i> ${p.links} linked account${p.links === 1 ? '' : 's'}</button>
          <button class="btn btn-sm btn-danger" type="button" data-act="delete"><i class="fa-solid fa-trash"></i> Delete</button>
        </div>
        <div class="mail-result" data-result hidden role="status"></div>
      </article>`).join('') : '<div class="empty"><i class="fa-solid fa-right-to-bracket"></i>No provider yet. People sign in with a password or passkey.</div>';
    g('sso-add').hidden = false;
    g('sso-add-buttons').innerHTML = S.types.map(t => `<button class="btn btn-sm btn-ghost" type="button" data-add="${esc(t.type)}"><i class="${ICON[t.type]}"></i> ${esc(t.name)}</button>`).join('');
    const pw = g('sso-password-login');
    pw.checked = S.password_login;
    pw.disabled = !on && S.password_login;
    g('sso-password-hint').textContent = !on && S.password_login ? 'Enable a provider first to make single sign-on the only way in.'
      : S.password_login ? 'Turn off to make single sign-on the only way in. Super-admins can always use their password.'
      : S.password_login_effective ? 'Off, but passwords still work because no provider is enabled.'
      : 'Off: everyone except super-admins signs in through a provider. API keys keep working.';
  }

  function callbacks(list) {
    if (!list.length) return '<small>Map a domain to this organisation first: single sign-on works only on its own domains.</small>';
    return list.map(u => `<div class="sso-uri"><code>${esc(u)}</code><button class="btn btn-sm btn-ghost btn-icon" type="button" data-copy="${esc(u)}" title="Copy" aria-label="Copy ${esc(u)}"><i class="fa-solid fa-copy"></i></button></div>`).join('');
  }

  document.addEventListener('click', async (e) => {
    const b = e.target instanceof Element ? e.target.closest('[data-copy]') : null;
    if (!b) return;
    try { await navigator.clipboard.writeText(b.dataset.copy); toast('Copied', 'ok'); } catch (err) { toast('Copy failed: select the address instead', 'warn'); }
  });

  /* Every change needs the admin to prove themselves: the password, or a recent sign-in at the provider. */
  function proofField() {
    if (me.confirm_with === 'password') {
      return '<div class="field"><label for="sso-pass">Your current password</label><input class="input" type="password" id="sso-pass" autocomplete="current-password" required><small>Needed for every change here, because a provider decides who can sign in.</small></div>';
    }
    return '<p class="muted sso-proof">Changes here need a sign-in from the last 5 minutes. If this is refused, <a href="/security#sso">confirm on your Security page</a> and come back.</p>';
  }
  const proof = () => { const f = g('sso-pass'); return f ? { password: f.value } : {}; };

  function askProof(title, why, label, danger, run) {
    const m = Modal.open(title, `<form id="sso-proof"><p class="muted sso-proof">${esc(why)}</p>${proofField()}</form>`,
      `<button class="btn btn-ghost" type="button" id="sso-no">Cancel</button><button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" type="submit" form="sso-proof" id="sso-yes">${esc(label)}</button>`);
    m.querySelector('#sso-no').onclick = () => Modal.close();
    if (g('sso-pass')) g('sso-pass').focus();
    g('sso-proof').onsubmit = async (e) => {
      e.preventDefault();
      g('sso-yes').disabled = true;
      try { S = await run(proof()); Modal.close(); render(); } catch (err) { toast(err.message, 'err'); if (g('sso-yes')) g('sso-yes').disabled = false; }
    };
  }

  const check = (id, on, label, hint) => `<div class="field"><label class="check-opt"><input type="checkbox" id="${id}" ${on ? 'checked' : ''}> ${label}</label>${hint ? `<small>${hint}</small>` : ''}</div>`;
  const options = (list, sel) => list.map(([v, l]) => `<option value="${esc(v)}" ${v === sel ? 'selected' : ''}>${esc(l)}</option>`).join('');

  function edit(type, p) {
    const t = S.types.find(x => x.type === type);
    const isNew = !p;
    p = p || { label: type === 'oidc' ? 'Sign in with SSO' : 'Sign in with ' + t.name, slug: '', issuer: '', directory_id: '', client_id: '', scopes: t.scopes, enabled: false,
      require_verified_email: true, trust_email: false, link_policy: 'verified', auto_provision: false, default_role: 'viewer', allowed_domains: [], require_2fa: false, has_secret: false };
    const selfVerifies = type === 'google' || type === 'github';
    const m = Modal.open(isNew ? 'Add ' + t.name : 'Edit ' + p.label, `
      <form id="sso-form" autocomplete="off" novalidate>
        <p class="muted sso-proof">${esc(WHERE[type])}</p>
        ${isNew ? `<div class="sso-callbacks"><span class="muted">Register this callback address there</span><div id="sso-new-uris"></div></div>` : ''}
        <div class="sso-form-grid">
          ${isNew ? `<div class="field"><label for="sso-slug">Name in the callback address</label><input class="input mono" id="sso-slug" maxlength="32" value="${esc(freeSlug(type))}" spellcheck="false" autocapitalize="none"><small>Cannot be changed later.</small></div>` : ''}
          <div class="field"><label for="sso-label">Button text</label><input class="input" id="sso-label" maxlength="60" value="${esc(p.label)}"></div>
          ${type === 'oidc' ? `<div class="field sso-wide"><label for="sso-issuer">Issuer URL</label><input class="input mono" id="sso-issuer" type="url" maxlength="255" value="${esc(p.issuer)}" placeholder="https://id.example.com/realms/main" spellcheck="false" autocapitalize="none"><small>The address before <code>/.well-known/openid-configuration</code>.</small></div>` : ''}
          ${type === 'microsoft' ? `<div class="field sso-wide"><label for="sso-directory">Directory (tenant) ID</label><input class="input mono" id="sso-directory" maxlength="36" value="${esc(p.directory_id || '')}" placeholder="00000000-0000-0000-0000-000000000000" spellcheck="false" autocapitalize="none"><small>Only people in this directory can sign in.</small></div>` : ''}
          <div class="field"><label for="sso-client">Client ID</label><input class="input mono" id="sso-client" maxlength="255" value="${esc(p.client_id)}" spellcheck="false" autocapitalize="none"></div>
          <div class="field"><label for="sso-secret">Client secret</label><input class="input mono" id="sso-secret" type="password" autocomplete="new-password" placeholder="${p.has_secret ? '•••••••• stored — type to replace' : ''}"><small>Stored encrypted; never shown again.${type === 'oidc' ? ' Leave empty for a public client.' : ''}</small></div>
          <div class="field sso-wide"><label for="sso-scopes">Scopes</label><input class="input mono" id="sso-scopes" maxlength="255" value="${esc(p.scopes)}" spellcheck="false" autocapitalize="none"></div>
        </div>
        <h3 class="em-sub">Who can sign in</h3>
        <div class="field"><label for="sso-domains">Allowed email domains</label><input class="input mono" id="sso-domains" value="${esc(p.allowed_domains.join(', '))}" placeholder="example.com, example.net" spellcheck="false" autocapitalize="none"><small>Checked at every sign-in. Empty allows any domain.</small></div>
        ${check('sso-verified', p.require_verified_email, 'Require a verified email address', 'The provider must confirm the address. Always required when domains are listed.')}
        ${selfVerifies ? '' : check('sso-trust', p.trust_email, "Treat this provider's addresses as verified", type === 'microsoft'
          ? 'Entra ID does not say whether an address is verified unless you add the optional claim <code>xms_edov</code>. Turn this on only if your administrators control every address in the directory. Needs allowed domains.'
          : 'For a provider that sends no <code>email_verified</code> claim but manages these domains itself. Needs allowed domains.')}
        <div class="field"><label for="sso-link">Link existing accounts by email at the first sign-in</label><select class="select" id="sso-link">${options([['verified', 'When the address is verified on both sides'], ['any', "Also when the account's own address is not verified here"], ['off', 'Never: people link on their Security page']], p.link_policy)}</select><small>Super-admins are never linked by email.</small></div>
        ${check('sso-provision', p.auto_provision, 'Create accounts for new people', 'Off: only people who already have an account here can sign in.')}
        <div class="field" id="sso-role-wrap"><label for="sso-role">Role of new accounts</label><select class="select" id="sso-role">${options(S.roles.map(r => [r, r]), p.default_role)}</select></div>
        ${check('sso-2fa', p.require_2fa, 'Ask for a second step after single sign-on', "Off: the provider's own two-factor check is trusted, unless Sign-in Policy requires a second step here. On: everyone who signs in with this provider needs one, and sets it up at their first sign-in.")}
        ${check('sso-enabled', p.enabled, 'Show the button on the sign-in page', '')}
        ${proofField()}
      </form>`,
      '<button class="btn btn-ghost" type="button" id="sso-no">Cancel</button><button class="btn btn-primary" type="submit" form="sso-form" id="sso-yes"><i class="fa-solid fa-floppy-disk"></i> Save provider</button>', { large: true });
    m.querySelector('#sso-no').onclick = () => Modal.close();
    const role = () => { g('sso-role-wrap').hidden = !g('sso-provision').checked; };
    g('sso-provision').onchange = role;
    role();
    if (isNew) {
      const uris = () => { g('sso-new-uris').innerHTML = callbacks(S.callbacks.map(u => u.replace('{name}', g('sso-slug').value.trim().toLowerCase() || type))); };
      g('sso-slug').oninput = uris;
      uris();
    }
    g('sso-form').onsubmit = async (e) => {
      e.preventDefault();
      const body = {
        label: g('sso-label').value, client_id: g('sso-client').value, scopes: g('sso-scopes').value, allowed_domains: g('sso-domains').value,
        require_verified_email: g('sso-verified').checked, link_policy: g('sso-link').value, auto_provision: g('sso-provision').checked,
        default_role: g('sso-role').value, require_2fa: g('sso-2fa').checked, enabled: g('sso-enabled').checked, ...proof(),
      };
      if (g('sso-secret').value) body.client_secret = g('sso-secret').value;
      if (g('sso-issuer')) body.issuer = g('sso-issuer').value;
      if (g('sso-directory')) body.directory_id = g('sso-directory').value;
      if (g('sso-trust')) body.trust_email = g('sso-trust').checked;
      if (isNew) Object.assign(body, { type, slug: g('sso-slug').value });
      const moved = !isNew && p.links > 0 && (body.client_id.trim() !== p.client_id || (body.issuer !== undefined && body.issuer.trim().replace(/\/+$/, '') !== p.issuer) || (body.directory_id !== undefined && body.directory_id.trim().toLowerCase() !== p.directory_id));
      if (moved && !window.confirm(`Changing the issuer or client ID unlinks ${p.links} account(s). Continue?`)) return;
      g('sso-yes').disabled = true;
      try {
        S = isNew ? await API.post('/api/settings/sso/providers', body) : await API.put('/api/settings/sso/providers/' + p.id, body);
        Modal.close();
        render();
        toast('Provider saved', 'ok');
      } catch (err) { toast(err.message, 'err'); if (g('sso-yes')) g('sso-yes').disabled = false; }
    };
  }

  function freeSlug(type) {
    const taken = S.providers.map(p => p.slug);
    let slug = type;
    for (let n = 2; taken.includes(slug); n++) slug = `${type}-${n}`;
    return slug;
  }

  async function test(p, card) {
    const out = card.querySelector('[data-result]');
    out.hidden = false;
    out.className = 'mail-result';
    out.textContent = 'Asking the provider…';
    try {
      const r = await API.post(`/api/settings/sso/providers/${p.id}/test`, {});
      out.className = 'mail-result ok';
      out.textContent = r.keys === null ? "GitHub's addresses are built in, so there is nothing to look up. Sign in once in a private window to check the client ID and secret."
        : `Found the provider and ${r.keys} signing key(s). Sign in once in a private window to check the client ID and secret.`;
    } catch (e) { out.className = 'mail-result err'; out.textContent = e.message; }
  }

  async function links(p) {
    let r;
    try { r = await API.get(`/api/settings/sso/providers/${p.id}/links`); } catch (e) { toast(e.message, 'err'); return; }
    const m = Modal.open('Accounts linked to ' + p.label, r.links.length ? `<ul class="sso-links">${r.links.map(l => `
      <li><div><b>${esc(l.username)}</b> <span class="badge badge-gray">${esc(l.role)}</span>${l.has_password ? '' : ' <span class="badge badge-amber" title="Created by single sign-on: without the link they cannot sign in until you set a password on the Users page">no password</span>'}
        <div class="muted">${esc([l.name, l.email].filter(Boolean).join(' · ') || 'no name or address')} · last sign-in ${esc(l.last_login_at ? fmtRel(l.last_login_at) : 'never')}</div></div>
        <button class="btn btn-sm btn-danger" type="button" data-unlink="${l.id}" data-name="${esc(l.username)}">Unlink</button></li>`).join('')}</ul>`
      : '<div class="empty"><i class="fa-solid fa-link-slash"></i>Nobody has signed in through this provider yet.</div>', '<button class="btn btn-primary" data-action="closeModal">Close</button>', { large: true });
    m.querySelectorAll('[data-unlink]').forEach(b => { b.onclick = async () => {
      if (!await confirmAction('Unlink account', `Unlink ${b.dataset.name}? They are signed out of sessions opened through this provider.`, 'Unlink')) return;
      try { await API.del(`/api/settings/sso/providers/${p.id}/links/${b.dataset.unlink}`); toast('Unlinked', 'ok'); await load(); } catch (e) { toast(e.message, 'err'); }
    }; });
  }

  g('sso-list').addEventListener('click', (e) => {
    const b = e.target.closest('[data-act]');
    if (!b) return;
    const card = b.closest('[data-provider]');
    const p = S.providers.find(x => String(x.id) === card.dataset.provider);
    if (b.dataset.act === 'edit') edit(p.type, p);
    if (b.dataset.act === 'test') test(p, card);
    if (b.dataset.act === 'links') links(p);
    if (b.dataset.act === 'delete') {
      askProof('Delete ' + p.label, `${p.links} account(s) lose this way to sign in and are signed out of sessions opened through it. The accounts themselves stay.`, 'Delete', true, (body) => API.del('/api/settings/sso/providers/' + p.id, body));
    }
  });
  g('sso-add-buttons').addEventListener('click', (e) => { const b = e.target.closest('[data-add]'); if (b) edit(b.dataset.add, null); });
  g('sso-password-login').addEventListener('change', (e) => {
    const on = e.target.checked;
    e.target.checked = !on;
    askProof(on ? 'Allow passwords and passkeys' : 'Single sign-on only', on ? 'Everyone can sign in with their password or passkey again.' : 'Everyone except super-admins must sign in through a provider. People who are signed in stay signed in.', on ? 'Allow' : 'Turn passwords off', !on,
      (body) => API.put('/api/settings/sso', { password_login: on, ...body }));
  });
  load();
})();
