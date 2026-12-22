'use strict';
/* Settings > Sign-in Policy (src/views/app/sign-in-policy.php). */
(function () {
  const g = (id) => document.getElementById(id);
  if (!g('sign-in-policy')) return;
  const LABEL = { off: 'Two-factor optional', admins: 'Required for admins', all: 'Required for everyone' };
  let policy = null;

  /* How many accounts the chosen settings would ask to set something up, from the last saved state. */
  function missing() {
    const a = policy.accounts;
    const mode = g('sip-mode').value;
    if (mode === 'off') return 0;
    return a.admins.missing + (mode === 'all' ? a.members.missing + (g('sip-clients').checked ? a.clients.missing : 0) : 0);
  }
  function hints() {
    const n = missing();
    g('sip-missing').textContent = g('sip-mode').value === 'off' ? 'Nobody has to use a second step.'
      : (n ? `${n} account${n === 1 ? ' has' : 's have'} no second step yet and will be asked to set one up.` : 'Every account it covers already has a second step.');
    g('sip-clients-wrap').hidden = g('sip-mode').value !== 'all';
    ['sip-email', 'sip-grace'].forEach((id) => { g(id).disabled = g('sip-mode').value === 'off'; });
  }
  function render() {
    g('sip-mode').value = policy.require_2fa;
    g('sip-grace').value = policy.require_2fa_grace_days;
    g('sip-grace').max = policy.max_grace_days;
    g('sip-hours').value = policy.session_lifetime_hours;
    g('sip-hours').max = policy.max_session_lifetime_hours;
    g('sip-hours-hint').textContent = `0 uses the server's limit (${policy.max_session_lifetime_hours} h). Shorter applies at once, to open sessions too.`;
    g('sip-email').checked = policy.require_2fa_email;
    g('sip-clients').checked = policy.require_2fa_clients;
    const label = policy.require_2fa === 'all' && !policy.require_2fa_clients ? 'Required except for clients' : LABEL[policy.require_2fa];
    g('sip-state').innerHTML = `<span class="badge ${policy.require_2fa === 'off' ? 'badge-gray' : 'badge-green'}">${esc(label)}</span>`;
    hints();
  }
  g('sip-mode').onchange = hints;
  g('sip-clients').onchange = hints;
  g('sip-form').onsubmit = async (e) => {
    e.preventDefault();
    const n = missing();
    const body = {
      require_2fa: g('sip-mode').value, require_2fa_clients: g('sip-clients').checked, require_2fa_email: g('sip-email').checked,
      require_2fa_grace_days: g('sip-grace').value, session_lifetime_hours: g('sip-hours').value,
    };
    if (body.require_2fa !== 'off' && body.require_2fa !== policy.require_2fa && !await confirmAction('Require two-factor sign-in',
      `${n} account${n === 1 ? '' : 's'} without a second step will be asked to set one up${Number(body.require_2fa_grace_days) ? ` within ${body.require_2fa_grace_days} day(s)` : ' straight away'}, and sessions opened with a password alone must sign in again. The same goes for your own account.`, 'Require it', false)) return;
    try { policy = await API.put('/api/settings/sign-in-policy', body); toast('Sign-in policy saved', 'ok'); render(); } catch (err) { toast(err.message, 'err'); }
  };
  API.get('/api/settings/sign-in-policy').then((p) => {
    policy = p;
    render();
    if (location.hash === '#sign-in-policy') g('sign-in-policy').scrollIntoView();
  }).catch((e) => toast(e.message, 'err'));
})();
