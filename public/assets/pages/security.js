'use strict';
(function () {
  const g = (id) => document.getElementById(id);
  const me = g('pw-username').value;
  let status = null;
  let sso = null;

  /* ---------- password ---------- */
  g('pw-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const cur = g('pw-current').value, nw = g('pw-new').value, cf = g('pw-confirm').value;
    if (nw !== cf) { toast('The new passwords do not match', 'warn'); g('pw-confirm').focus(); return; }
    const btn = g('pw-save');
    btn.disabled = true;
    try {
      await API.put('/api/auth/password', { currentPassword: cur, newPassword: nw });
      g('pw-form').hidden = true;
      g('pw-done').hidden = false;
      g('pw-form').reset();
      toast('Password changed', 'ok');
    } catch (err) { toast(err.message, 'err'); }
    btn.disabled = false;
  });
  g('pw-again').onclick = () => { g('pw-done').hidden = true; g('pw-form').hidden = false; g('pw-current').focus(); };

  /* Asks for the current password (re-authentication) and resolves with it, or null. An account that
     confirms with single sign-on instead gets '' once confirmed, or is sent to its provider. */
  function askPassword(title, why, label, danger) {
    if (sso && sso.confirm_with === 'sso') return askSso(title, why, label, danger);
    return new Promise((resolve) => {
      const m = Modal.open(title, `
        <form id="ra-form" autocomplete="on">
          <p class="muted" style="margin:0 0 14px;font-size:13px;line-height:1.6">${esc(why)}</p>
          <input type="text" class="sr-only" name="username" value="${esc(me)}" autocomplete="username" readonly tabindex="-1" aria-hidden="true">
          <div class="field"><label for="ra-pass">Current password</label><input class="input" type="password" id="ra-pass" name="password" autocomplete="current-password" required></div>
        </form>`,
        `<button class="btn btn-ghost" type="button" id="ra-no">Cancel</button><button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" type="submit" form="ra-form" id="ra-yes">${esc(label)}</button>`);
      setTimeout(() => g('ra-pass').focus(), 30);
      m.querySelector('#ra-no').onclick = () => { Modal.close(); resolve(null); };
      m.querySelector('#ra-form').onsubmit = (e) => { e.preventDefault(); const v = g('ra-pass').value; Modal.close(); resolve(v); };
    });
  }

  /* ---------- single sign-on ---------- */
  const SSO_ICON = { google: 'fa-brands fa-google', microsoft: 'fa-brands fa-microsoft', github: 'fa-brands fa-github', oidc: 'fa-solid fa-id-badge' };

  async function askSso(title, why, label, danger) {
    try { sso = await API.get('/api/auth/sso'); } catch (e) { toast(e.message, 'err'); return null; }
    const text = why.replace(/ ?(Confirm with your password\.|Continue with your password\.)/, '');
    if (sso.confirmed) return await confirmAction(title, text, label, danger) ? '' : null;
    const p = sso.providers.find(x => x.linked && x.usable_here);
    if (!p) { toast("Sign in again on your organisation's own domain to confirm this", 'warn'); return null; }
    if (await confirmAction(title, `First confirm it is you: you go to your provider ("${p.label}") and come back here, then repeat this step within 5 minutes.`, 'Continue', false)) goSso(p.slug, 'confirm', {});
    return null;
  }

  async function goSso(slug, step, body) {
    try { window.location.assign((await API.post(`/api/auth/sso/${encodeURIComponent(slug)}/${step}`, body)).url); } catch (e) { toast(e.message, 'err'); }
  }

  async function loadSso() {
    try { sso = await API.get('/api/auth/sso'); } catch (e) { toast(e.message, 'err'); return; }
    if (sso.notice) toast(sso.notice.text, sso.notice.ok ? 'ok' : 'err');
    if (!sso.has_password) {
      g('pw-form').hidden = true;
      g('pw-none').hidden = false;
    }
    g('sso').hidden = !sso.providers.length;
    g('sso-body').innerHTML = (sso.must_enrol ? '<div class="mail-warn sso-enrol" role="alert">Your organisation asks for a second factor after single sign-on. Set up an authenticator app or email codes on this page to continue.</div>' : '')
      + `<p class="muted sec-lead">Sign in through your organisation's provider. Link it here once, then use its button on the sign-in page.${sso.confirm_with === 'sso' ? ' Sensitive changes on this page are confirmed there too.' : ''}</p>
      <ul class="sso-links">${sso.providers.map(p => `<li><div><i class="${SSO_ICON[p.type] || SSO_ICON.oidc}" aria-hidden="true"></i> <b>${esc(p.label)}</b>${p.enabled ? '' : ' <span class="badge badge-gray">off</span>'}
        <div class="muted">${p.linked ? esc([p.linked.name, p.linked.email].filter(Boolean).join(' · ') || 'Linked') + ' · linked ' + esc(fmtDate(p.linked.created_at)) : 'Not linked'}${p.linked || p.usable_here ? '' : ". Open your organisation's own domain to link it"}</div></div>
        ${p.linked ? `<button class="btn btn-sm btn-danger" type="button" data-sso-unlink="${esc(p.slug)}" data-label="${esc(p.label)}">Unlink</button>`
          : p.usable_here ? `<button class="btn btn-sm btn-primary" type="button" data-sso-link="${esc(p.slug)}" data-label="${esc(p.label)}">Link</button>` : ''}</li>`).join('')}</ul>`;
    g('sso-body').querySelectorAll('[data-sso-link]').forEach(b => { b.onclick = async () => {
      const pw = await askPassword('Link ' + b.dataset.label, 'You go to the provider to sign in and come back here. Linking adds a way into your account, so it needs your current password.', 'Continue', false);
      if (pw !== null) goSso(b.dataset.ssoLink, 'link', { password: pw });
    }; });
    g('sso-body').querySelectorAll('[data-sso-unlink]').forEach(b => { b.onclick = async () => {
      const pw = await askPassword('Unlink ' + b.dataset.label, 'You can no longer sign in to this account through it, and sessions opened that way end. Confirm with your password.', 'Unlink', true);
      if (pw === null) return;
      try { await API.del('/api/auth/sso/' + encodeURIComponent(b.dataset.ssoUnlink), { password: pw }); toast('Unlinked', 'ok'); loadSso(); } catch (e) { toast(e.message, 'err'); }
    }; });
    if (location.hash === '#sso') g('sso').scrollIntoView();
  }

  function showCodes(codes, title) {
    const text = `${document.title.split(' - ').pop()} recovery codes for ${me}\nEach code works once.\n\n${codes.join('\n')}\n`;
    const m = Modal.open(title, `
      <p style="margin:0 0 6px;font-size:13px;line-height:1.6">Save these somewhere safe, such as your password manager. Each code signs you in once if you lose your phone. <b>They are shown only now.</b></p>
      <div class="codes-grid" id="codes">${codes.map(c => `<span>${esc(c)}</span>`).join('')}</div>`,
      `<button class="btn btn-ghost" type="button" id="cd-copy"><i class="fa-solid fa-copy"></i> Copy</button><button class="btn btn-ghost" type="button" id="cd-dl"><i class="fa-solid fa-download"></i> Download</button><button class="btn btn-primary" type="button" id="cd-ok">I saved them</button>`);
    m.querySelector('#cd-copy').onclick = async () => { try { await navigator.clipboard.writeText(text); toast('Copied', 'ok'); } catch (e) { toast('Copy failed: select the codes instead', 'warn'); } };
    m.querySelector('#cd-dl').onclick = () => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
      a.download = `recovery-codes-${me}.txt`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
    m.querySelector('#cd-ok').onclick = () => Modal.close();
  }

  /* ---------- authenticator app ---------- */
  async function loadStatus() {
    try { status = await API.get('/api/auth/2fa'); } catch (e) { toast(e.message, 'err'); return; }
    renderTotp();
    renderEmail();
  }

  /* ---------- email address and emailed sign-in codes ---------- */
  function renderEmail() {
    const em = status.email;
    const addr = g('em-address');
    if (document.activeElement !== addr) addr.value = em.address || '';
    g('em-badge').innerHTML = !em.address ? '<span class="badge badge-gray">No address</span>'
      : em.verified ? '<span class="badge badge-green"><i class="fa-solid fa-circle-check"></i> Verified</span>'
      : '<span class="badge badge-amber"><i class="fa-solid fa-clock"></i> Unverified</span>';
    g('em-resend').hidden = !em.address || em.verified;
    g('em-hint').textContent = !em.address ? 'Add an address to receive sign-in codes. We send a link to confirm it first.'
      : em.verified ? 'Confirmed. Changing it needs a new confirmation and turns email codes off until then.'
      : 'Not confirmed yet: open the link we sent while signed in. Until then it receives nothing else.';
    const box = g('em-2fa');
    const head = '<h3 class="em-sub"><i class="fa-solid fa-key"></i> Email sign-in codes</h3>';
    if (em.enabled && em.active) {
      box.innerHTML = head + `<div class="sec-state"><i class="fa-solid fa-shield-halved" style="color:var(--green)"></i><div>After your password, sign-in emails a 6-digit code to <b>${esc(em.address)}</b>.<br><span class="muted"><b>${em.recovery_left}</b> of 10 recovery codes left.</span></div></div>
        <div class="sec-actions"><button class="btn btn-ghost" type="button" id="em-rc"><i class="fa-solid fa-rotate"></i> New recovery codes</button><button class="btn btn-danger" type="button" id="em-off"><i class="fa-solid fa-power-off"></i> Turn off</button></div>`;
      g('em-rc').onclick = async () => {
        const pw = await askPassword('New recovery codes', 'Your old recovery codes stop working and you get 10 new ones. Confirm with your password.', 'Make new codes', false);
        if (pw === null) return;
        try { const r = await API.post('/api/auth/recovery-codes', { password: pw }); showCodes(r.recovery_codes, 'New recovery codes'); loadStatus(); } catch (e) { toast(e.message, 'err'); }
      };
      g('em-off').onclick = async () => {
        const pw = await askPassword('Turn off email codes', 'Sign-in will no longer ask for an emailed code, and your recovery codes are deleted. Confirm with your password.', 'Turn off', true);
        if (pw === null) return;
        try { await API.post('/api/auth/email-2fa/disable', { password: pw }); toast('Email sign-in codes turned off', 'ok'); loadStatus(); } catch (e) { toast(e.message, 'err'); }
      };
      return;
    }
    const why = em.refusal;
    box.innerHTML = head + `<div class="sec-state"><i class="fa-solid fa-envelope-open-text muted"></i><div>A second step for accounts without an authenticator app or a passkey: after your password, a 6-digit code is emailed to your confirmed address.${why ? `<br><span class="em-why" id="em-why">${esc(why)}.</span>` : ''}</div></div>
      <button class="btn btn-primary" type="button" id="em-on"${why ? ' disabled aria-describedby="em-why"' : ''}><i class="fa-solid fa-toggle-on"></i> Turn on</button>`;
    g('em-on').onclick = async () => {
      const pw = await askPassword('Turn on email codes', `Sign-in will email a code to ${em.address} after your password. You also get recovery codes for when you cannot reach your inbox. Confirm with your password.`, 'Turn on', false);
      if (pw === null) return;
      try { const r = await API.post('/api/auth/email-2fa/enable', { password: pw }); toast('Email sign-in codes turned on', 'ok'); await loadStatus(); showCodes(r.recovery_codes, 'Your recovery codes'); } catch (e) { toast(e.message, 'err'); }
    };
  }

  g('em-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = g('em-address').value.trim();
    const cur = (status && status.email.address) || '';
    if (email === cur) { toast('That is already your address', 'warn'); return; }
    const warn = status && status.email.active ? ' Email sign-in codes turn off until the new address is confirmed and you turn them on again.' : '';
    const pw = await askPassword(email ? 'Change your email address' : 'Remove your email address', (email ? `We send a link to ${email} to confirm it.` : 'Your account will have no email address.') + warn + ' Confirm with your password.', 'Save', false);
    if (pw === null) return;
    try {
      const r = await API.put('/api/auth/email', { email, password: pw });
      toast(r.verification ? r.verification.message : 'Saved', r.verification && r.verification.status !== 'sent' ? 'warn' : 'ok');
      loadStatus();
    } catch (err) { toast(err.message, 'err'); }
  });
  g('em-resend').onclick = async () => {
    try { const r = await API.post('/api/auth/email/verify', {}); toast(r.message, 'ok'); } catch (e) { toast(e.message, 'err'); }
  };

  function renderTotp() {
    const body = g('totp-body');
    g('totp-badge').innerHTML = status.totp ? '<span class="badge badge-green">On</span>' : '<span class="badge badge-gray">Off</span>';
    if (status.totp) {
      const low = status.recovery_left <= 3;
      body.innerHTML = `
        <div class="sec-state"><i class="fa-solid fa-shield-halved" style="color:var(--green)"></i><div>
          After your password, sign-in asks for the 6-digit code from your app. On since ${esc(fmtDate(status.totp_enabled_at))}.<br>
          <span class="${low ? '' : 'muted'}" style="${low ? 'color:var(--amber)' : ''}"><b>${status.recovery_left}</b> of 10 recovery codes left${low ? ': make new ones soon' : ''}.</span>
          ${status.key ? '' : '<br><span style="color:var(--red)">The server cannot read authenticator secrets right now (APP_KEY missing). Sign in with a recovery code or a passkey until an administrator fixes it.</span>'}
        </div></div>
        <div class="sec-actions">
          <button class="btn btn-ghost" type="button" id="rc-new"><i class="fa-solid fa-rotate"></i> New recovery codes</button>
          <button class="btn btn-danger" type="button" id="totp-off"><i class="fa-solid fa-power-off"></i> Turn off</button>
        </div>`;
      g('rc-new').onclick = async () => {
        const pw = await askPassword('New recovery codes', 'Your old recovery codes stop working and you get 10 new ones. Confirm with your password.', 'Make new codes', false);
        if (pw === null) return;
        try { const r = await API.post('/api/auth/recovery-codes', { password: pw }); showCodes(r.recovery_codes, 'New recovery codes'); loadStatus(); } catch (e) { toast(e.message, 'err'); }
      };
      g('totp-off').onclick = async () => {
        const pw = await askPassword('Turn off the authenticator app', 'Sign-in will no longer ask for a code, and your recovery codes are deleted. Confirm with your password.', 'Turn off', true);
        if (pw === null) return;
        try { await API.post('/api/auth/totp/disable', { password: pw }); toast('Authenticator app turned off', 'ok'); loadStatus(); } catch (e) { toast(e.message, 'err'); }
      };
      return;
    }
    if (!status.key) {
      body.innerHTML = `<div class="sec-state"><i class="fa-solid fa-triangle-exclamation" style="color:var(--amber)"></i><div>Authenticator apps are not available yet: the server has no encryption key (APP_KEY). Ask the administrator to run <span class="mono">php database/migrate.php</span>.</div></div>`;
      return;
    }
    body.innerHTML = `
      <div class="sec-state"><i class="fa-solid fa-mobile-screen-button muted"></i><div>Add a second step to password sign-in: a 6-digit code from an app such as 1Password, Bitwarden, Google Authenticator, Microsoft Authenticator or Aegis.</div></div>
      <button class="btn btn-primary" type="button" id="totp-setup"><i class="fa-solid fa-qrcode"></i> Set up</button>`;
    g('totp-setup').onclick = startSetup;
  }

  async function startSetup() {
    let s;
    const pw = await askPassword('Set up an authenticator app', 'Adding a sign-in factor needs your current password, so a session left open somewhere cannot add one.', 'Continue', false);
    if (pw === null) return;
    try { s = await API.post('/api/auth/totp/setup', { password: pw }); } catch (e) { toast(e.message, 'err'); return; }
    const body = g('totp-body');
    body.innerHTML = `
      <div class="totp-enrol">
        <div class="totp-qr"><img src="${esc(s.qr)}" alt="QR code to scan with your authenticator app"></div>
        <div>
          <ol class="totp-steps"><li>Scan the QR code with your app.</li><li>Or enter this key by hand (time-based, 6 digits):</li></ol>
          <div class="totp-secret" id="totp-secret">${esc(s.secret)}</div>
          <form id="totp-confirm" autocomplete="off">
            <div class="field"><label for="totp-code">Code from the app</label><input class="input otp-field" type="text" id="totp-code" name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" required></div>
            <div class="sec-actions"><button class="btn btn-primary" type="submit" id="totp-verify"><i class="fa-solid fa-check"></i> Verify and turn on</button><button class="btn btn-ghost" type="button" id="totp-cancel">Cancel</button></div>
          </form>
        </div>
      </div>`;
    g('totp-code').focus();
    g('totp-cancel').onclick = renderTotp;
    g('totp-confirm').onsubmit = async (e) => {
      e.preventDefault();
      g('totp-verify').disabled = true;
      try {
        const r = await API.post('/api/auth/totp/enable', { code: g('totp-code').value });
        toast('Authenticator app turned on', 'ok');
        await loadStatus();
        showCodes(r.recovery_codes, 'Your recovery codes');
      } catch (err) { toast(err.message, 'err'); g('totp-verify').disabled = false; g('totp-code').select(); }
    };
  }

  /* ---------- passkeys ---------- */
  function guessName() {
    const ua = navigator.userAgent;
    const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
    const os = /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : '';
    return os ? `${browser} on ${os}` : browser;
  }

  function askName(title, value, label) {
    return new Promise((resolve) => {
      const m = Modal.open(title, `<form id="pn-form" autocomplete="off"><div class="field"><label for="pn-name">Name</label><input class="input" id="pn-name" maxlength="100" value="${esc(value)}" required><small>So you can tell your passkeys apart, e.g. "Work laptop" or "YubiKey".</small></div></form>`,
        `<button class="btn btn-ghost" type="button" id="pn-no">Cancel</button><button class="btn btn-primary" type="submit" form="pn-form">${esc(label)}</button>`);
      setTimeout(() => { g('pn-name').focus(); g('pn-name').select(); }, 30);
      m.querySelector('#pn-no').onclick = () => { Modal.close(); resolve(null); };
      m.querySelector('#pn-form').onsubmit = (e) => { e.preventDefault(); const v = g('pn-name').value.trim(); Modal.close(); resolve(v); };
    });
  }

  async function loadPasskeys() {
    let r;
    try { r = await API.get('/api/auth/passkeys'); } catch (e) { toast(e.message, 'err'); return; }
    g('pk-domain').textContent = r.domain;
    const canAdd = r.supported && Passkeys.supported();
    g('pk-add').hidden = !canAdd;
    const box = g('pk-list');
    const note = !r.supported ? '<p class="muted" style="font-size:12px">Passkeys need HTTPS; open this page over https:// to add one.</p>' : '';
    if (!r.passkeys.length) {
      box.innerHTML = note + `<div class="empty"><i class="fa-solid fa-fingerprint"></i>No passkeys yet.</div>`;
      return;
    }
    box.innerHTML = note + `<div class="table-wrap"><table class="grid pk-table"><thead><tr><th>Name</th><th>Domain</th><th>Created</th><th>Last used</th><th style="text-align:right">Actions</th></tr></thead><tbody>${r.passkeys.map(p => `
      <tr>
        <td class="pk-c-name"><div class="pk-name">${esc(p.name)}</div><div class="pk-sub">${p.synced ? 'synced passkey' : 'device-bound'}${p.clone_warning_at ? ` · <span style="color:var(--red)" title="The signature counter went backwards on ${esc(fmtDate(p.clone_warning_at))}: the key may have been copied. Sign-in with it was refused.">possible clone, delete it</span>` : ''}</div></td>
        <td class="pk-c-domain"><span class="domain-tag${p.this_domain ? ' here' : ''}" title="${p.this_domain ? 'This domain' : 'Works only on ' + esc(p.domain)}"><i class="fa-solid fa-globe"></i>${esc(p.domain)}</span></td>
        <td class="pk-c-created muted mono" data-label="Created" style="font-size:12px">${esc(fmtDate(p.created_at))}</td>
        <td class="pk-c-used muted mono" data-label="Last used" style="font-size:12px">${p.last_used_at ? fmtRel(p.last_used_at) : 'never'}</td>
        <td class="pk-c-actions" style="text-align:right"><div class="cell-actions">
          <button class="btn btn-sm btn-ghost btn-icon" type="button" title="Rename" aria-label="Rename ${esc(p.name)}" data-rename="${p.id}" data-name="${esc(p.name)}"><i class="fa-solid fa-pen"></i></button>
          <button class="btn btn-sm btn-danger btn-icon" type="button" title="Delete" aria-label="Delete ${esc(p.name)}" data-del="${p.id}" data-name="${esc(p.name)}" data-domain="${esc(p.domain)}"><i class="fa-solid fa-trash"></i></button>
        </div></td>
      </tr>`).join('')}</tbody></table></div>`;
    box.querySelectorAll('[data-rename]').forEach(b => { b.onclick = async () => {
      const name = await askName('Rename passkey', b.dataset.name, 'Save');
      if (!name) return;
      try { await API.put('/api/auth/passkeys/' + b.dataset.rename, { name }); loadPasskeys(); } catch (e) { toast(e.message, 'err'); }
    }; });
    box.querySelectorAll('[data-del]').forEach(b => { b.onclick = async () => {
      if (!await confirmAction('Delete passkey', `Delete "${b.dataset.name}" (${b.dataset.domain})? Also remove it from your device or password manager, it will no longer work here.`, 'Delete')) return;
      try { await API.del('/api/auth/passkeys/' + b.dataset.del); toast('Passkey deleted', 'ok'); loadPasskeys(); loadStatus(); } catch (e) { toast(e.message, 'err'); }
    }; });
  }

  g('pk-add').onclick = async () => {
    const name = await askName('Add a passkey', guessName(), 'Continue');
    if (!name) return;
    const pw = await askPassword('Add a passkey', 'A passkey signs you in without your password, so adding one needs your current password.', 'Continue', false);
    if (pw === null) return;
    try {
      await Passkeys.register(name, pw);
      toast(status && status.email.active ? 'Passkey added. Email sign-in codes are now off: they are only for accounts without a passkey.' : 'Passkey added', 'ok');
      loadPasskeys();
      loadStatus();
    } catch (e) {
      if (e && e.name === 'InvalidStateError') toast('This device already has a passkey for your account on this domain', 'warn');
      else if (e && e.name === 'NotAllowedError') toast('Passkey creation was cancelled', 'warn');
      else toast(e.message || 'Could not add the passkey', 'err');
    }
  };

  loadStatus();
  loadPasskeys();
  loadSso();
  if (location.hash === '#password') setTimeout(() => g('pw-current').focus(), 100);
  if (location.hash === '#email') setTimeout(() => g('email').scrollIntoView(), 100);
})();
