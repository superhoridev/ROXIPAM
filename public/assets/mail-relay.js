'use strict';
/* The SMTP relay form: the Main SMTP on System settings and an organisation's own SMTP on Settings.
   The section (src/views/app/mail-relay.php) names its API in data-mail-api and its scope in data-mail-scope. */
(function () {
  const g = (id) => document.getElementById(id);
  const box = g('mail');
  if (!box || !box.dataset.mailApi) return;
  const api = box.dataset.mailApi;
  const tenant = box.dataset.mailScope === 'tenant';
  const canWrite = box.dataset.canWrite === '1';
  const CATEGORY = {
    not_configured: 'Not set up', config: 'Settings', connect: 'Connection', tls: 'TLS', timeout: 'Timeout',
    auth: 'Sign-in refused', sender: 'Sender refused', recipient: 'Recipient refused', data: 'Message refused', other: 'Failed',
  };
  let mail = null;

  function badge() {
    if (!tenant) {
      return mail.configured ? '<span class="badge badge-green">Configured</span>' : '<span class="badge badge-gray">Not set up</span>';
    }
    if (mail.configured) return '<span class="badge badge-green">Own SMTP in use</span>';
    return mail.main_configured ? '<span class="badge badge-gray">Using the Main SMTP</span>' : '<span class="badge badge-gray">Not set up</span>';
  }

  function render() {
    g('mail-host').value = mail.host;
    g('mail-port').value = mail.port;
    g('mail-encryption').value = mail.encryption;
    g('mail-username').value = mail.username;
    g('mail-password').value = '';
    g('mail-password').placeholder = mail.has_password ? '•••••••• stored — type to replace' : '';
    g('mail-from-address').value = mail.from_address;
    g('mail-from-name').value = mail.from_name;
    g('mail-verify').checked = !!mail.verify_tls;
    g('mail-clear').checked = false;
    g('mail-clear-wrap').hidden = !mail.has_password;
    g('mail-state').innerHTML = badge();
    if (g('mail-remove')) g('mail-remove').hidden = !(mail.configured || mail.host || mail.has_password);
    const warn = mail.password_problem || (mail.sealing_problem ? 'Passwords cannot be stored: ' + mail.sealing_problem : '');
    g('mail-warn').hidden = !warn;
    g('mail-warn').textContent = warn || '';
    authState();
  }

  function authState() {
    const none = g('mail-encryption').value === 'none';
    g('mail-username').disabled = none;
    g('mail-password').disabled = none;
    g('mail-password-hint').textContent = none
      ? 'A username and password are only sent over STARTTLS or TLS.'
      : 'Stored encrypted; never shown again.';
  }

  g('mail-encryption').addEventListener('change', () => {
    const port = g('mail-port');
    const defaults = (mail && mail.default_ports) || { none: 25, starttls: 587, tls: 465 };
    if (!port.value || Object.values(defaults).map(String).includes(port.value)) port.value = defaults[g('mail-encryption').value];
    authState();
  });

  async function load() {
    try { mail = await API.get(api); render(); } catch (e) { toast(e.message, 'err'); }
  }

  g('mail-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!canWrite) return;
    const none = g('mail-encryption').value === 'none';
    const body = {
      host: g('mail-host').value.trim(),
      port: g('mail-port').value.trim(),
      encryption: g('mail-encryption').value,
      verify_tls: g('mail-verify').checked,
      username: none ? '' : g('mail-username').value.trim(),
      from_address: g('mail-from-address').value.trim(),
      from_name: g('mail-from-name').value.trim(),
      clear_password: none || g('mail-clear').checked,
    };
    const pw = g('mail-password').value;
    if (pw !== '' && !none) body.password = pw;
    g('mail-save').disabled = true;
    try { mail = await API.put(api, body); render(); toast('Mail settings saved', 'ok'); }
    catch (e) { toast(e.message, 'err'); }
    finally { g('mail-save').disabled = false; }
  });

  if (g('mail-remove')) {
    g('mail-remove').addEventListener('click', async () => {
      if (!await confirmAction("Remove this organisation's SMTP?", 'Its settings and stored password are deleted, and its mail goes through the Main SMTP again.', 'Remove')) return;
      try { mail = await API.del(api); render(); toast('Removed: mail goes through the Main SMTP', 'ok'); } catch (e) { toast(e.message, 'err'); }
    });
  }

  if (g('mail-test-form')) {
    g('mail-test-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const out = g('mail-test-result');
      const to = g('mail-test-to').value.trim();
      out.hidden = false;
      out.className = 'mail-result';
      out.textContent = 'Sending…';
      g('mail-test').disabled = true;
      try {
        const r = await API.post(api + '/test', { to });
        out.className = 'mail-result ok';
        out.textContent = `Sent to ${r.to} in ${(r.ms / 1000).toFixed(1)} s. Check that inbox (and its spam folder).`;
      } catch (e) {
        out.className = 'mail-result err';
        out.innerHTML = '';
        const cat = document.createElement('span');
        cat.className = 'cat';
        cat.textContent = (e.data && CATEGORY[e.data.category]) || (e.status === 429 ? 'Rate limited' : 'Not sent');
        out.append(cat, document.createTextNode(e.message));
      } finally { g('mail-test').disabled = false; }
    });
  }
  load();
})();
