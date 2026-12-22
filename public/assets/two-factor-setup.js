'use strict';
/* /two-factor-setup: a signed-in user whose organisation requires a second step sets one up here before
   anything else. The same API calls as the Security page. */
(function () {
  const g = (id) => document.getElementById(id);
  const root = g('tfs');
  const PARTS = ['tfs-choose', 'tfs-password', 'tfs-code-form', 'tfs-email-form', 'tfs-codes'];
  let status = null;
  let password = '';
  let codes = [];

  async function call(method, path, body) {
    const res = await fetch(path, {
      method, credentials: 'same-origin',
      headers: { 'X-Requested-With': 'XMLHttpRequest', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401) { window.location = '/login'; throw new Error('Signed out'); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { const e = new Error(data.error || `Request failed (${res.status})`); e.status = res.status; throw e; }
    return data;
  }
  const go = () => { window.location = root.dataset.next; };
  function fail(message) { g('tfs-err').textContent = message || ''; g('tfs-err').classList.toggle('show', !!message); }
  function note(message) { g('tfs-note').textContent = message || ''; g('tfs-note').hidden = !message; }
  function show(part) {
    PARTS.forEach((id) => { g(id).hidden = id !== part; });
    const back = part !== 'tfs-choose' && part !== 'tfs-codes';
    g('tfs-back').hidden = !back;
    g('tfs-sep').hidden = !back;
    fail('');
    note('');
  }

  /* Runs step(password), asking for the password first when the server wants it again. */
  async function withPassword(step) {
    try {
      const s = await call('GET', '/api/auth/2fa');
      if (s.password_needed && !password) throw Object.assign(new Error(''), { status: 403 });
      await step();
    } catch (e) {
      if (e.status !== 403) { fail(e.message); return; }
      if (status.sso_session) { show('tfs-choose'); fail('To confirm it is you, sign out and sign in again, then choose within 5 minutes.'); return; }
      show('tfs-password');
      if (password) fail(e.message);
      password = '';
      g('tfs-pass').value = '';
      g('tfs-pass').focus();
      g('tfs-password').onsubmit = (ev) => { ev.preventDefault(); password = g('tfs-pass').value; withPassword(step); };
    }
  }

  function showCodes(list) {
    codes = list;
    show('tfs-codes');
    g('tfs-code-list').replaceChildren(...list.map((c) => { const s = document.createElement('span'); s.textContent = c; return s; }));
  }

  async function totp() {
    const s = await call('POST', '/api/auth/totp/setup', { password });
    show('tfs-code-form');
    g('tfs-qr').src = s.qr;
    g('tfs-secret').textContent = s.secret;
    g('tfs-code').value = '';
    g('tfs-code').focus();
  }
  g('tfs-totp').onclick = () => withPassword(totp);
  g('tfs-code-form').onsubmit = async (e) => {
    e.preventDefault();
    g('tfs-verify').disabled = true;
    try { showCodes((await call('POST', '/api/auth/totp/enable', { code: g('tfs-code').value })).recovery_codes); } catch (err) { fail(err.message); g('tfs-code').select(); }
    g('tfs-verify').disabled = false;
  };

  if (g('tfs-passkey')) {
    g('tfs-passkey').onclick = () => withPassword(async () => {
      try { await Passkeys.register('My passkey', password); } catch (e) {
        if (e.status === undefined) { fail('The passkey was not created. Try again, or choose another way.'); return; }
        throw e;
      }
      go();
    });
  }

  function emailStep() {
    show('tfs-email-form');
    g('tfs-address').value = status.email.address || '';
    if (status.email.address && !status.email.verified) note(`Open the link we sent to ${status.email.address} in this browser, then come back here. Or send it again.`);
    g('tfs-address').focus();
  }
  if (g('tfs-email')) {
    g('tfs-email').onclick = () => {
      if (!status.email.verified) { emailStep(); return; }
      withPassword(async () => showCodes((await call('POST', '/api/auth/email-2fa/enable', { password })).recovery_codes));
    };
    g('tfs-email-form').onsubmit = (e) => {
      e.preventDefault();
      const email = g('tfs-address').value.trim();
      if (!email) return;
      withPassword(async () => {
        let sent;
        if (email === status.email.address) sent = await call('POST', '/api/auth/email/verify', {});
        else sent = (await call('PUT', '/api/auth/email', { email, password })).verification;
        await load();
        emailStep();
        note(sent ? sent.message : '');
      });
    };
  }

  async function load() {
    status = await call('GET', '/api/auth/2fa');
    if (!status.policy.setup_required) { go(); return; }
    g('tfs-totp').disabled = !status.key;
    if (g('tfs-passkey')) g('tfs-passkey').hidden = !(status.passkeys_here && Passkeys.supported());
    if (g('tfs-email')) {
      g('tfs-email').hidden = !status.email.mail_ready;
      g('tfs-email').lastChild.textContent = status.email.verified ? ` Codes by email to ${status.email.address}` : ' Codes by email';
    }
  }

  g('tfs-back').onclick = () => show('tfs-choose');
  g('tfs-done').onclick = go;
  g('tfs-copy').onclick = async () => {
    try { await navigator.clipboard.writeText(`Recovery codes for ${root.dataset.user}\nEach code works once.\n\n${codes.join('\n')}\n`); note('Copied.'); } catch (e) { fail('Copy failed: select the codes instead.'); }
  };
  g('tfs-out').onclick = async () => { try { await call('POST', '/api/auth/logout', {}); } catch (e) { /* signed out either way */ } window.location = '/login'; };
  /* Coming back from the emailed link in another tab: the address may be confirmed now. */
  document.addEventListener('visibilitychange', async () => {
    if (document.hidden || g('tfs-email-form').hidden) return;
    try { await load(); if (status.email.verified) { show('tfs-choose'); note('Your address is confirmed: choose Codes by email to finish.'); } } catch (e) { /* the next click reports it */ }
  });
  load().catch((e) => fail(e.message));
})();
