'use strict';
(function () {
  const g = (id) => document.getElementById(id);
  const META = {
    max_concurrent_scans: ['Concurrent scans', 'How many scan jobs the worker runs at once, across all tenants. The worker reads it on every loop.', 'jobs'],
    scan_timeout: ['Scan timeout', 'How long one scan may run. Stored for the scanner; the daemons do not read it yet.', 'min'],
  };
  let d = null;

  function render() {
    g('sys-body').innerHTML = Object.keys(d.settings).map(k => {
      const [title, help, unit] = META[k] || [k, '', ''];
      const [min, max] = d.limits[k] || [0, 999999];
      return `<div class="sys-row"><div><h3>${esc(title)}</h3><p>${esc(help)}</p><div class="sys-key">${esc(k)} · default ${esc(d.defaults[k])} · ${min}–${max}</div></div>
        <div class="sys-input"><input class="input" type="number" inputmode="numeric" data-key="${esc(k)}" min="${min}" max="${max}" value="${esc(d.settings[k])}"><span>${esc(unit)}</span></div></div>`;
    }).join('');
  }

  async function load() {
    try { d = await API.get('/api/system/settings'); render(); } catch (e) { toast(e.message, 'err'); }
  }

  g('sys-save').onclick = async () => {
    const body = {};
    g('sys-body').querySelectorAll('[data-key]').forEach(i => { body[i.dataset.key] = i.value.trim(); });
    try { d = await API.put('/api/system/settings', body); render(); toast('System settings saved', 'ok'); } catch (e) { toast(e.message, 'err'); }
  };
  load();

  const CATEGORY = {
    not_configured: 'Not set up', config: 'Settings', connect: 'Connection', tls: 'TLS', timeout: 'Timeout',
    auth: 'Sign-in refused', sender: 'Sender refused', recipient: 'Recipient refused', data: 'Message refused', other: 'Failed',
  };
  let mail = null;

  function mailRender() {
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
    g('mail-state').innerHTML = mail.configured
      ? '<span class="badge badge-green">Configured</span>'
      : '<span class="badge badge-gray">Not set up</span>';
    const warn = mail.password_problem || (mail.sealing_problem ? 'Passwords cannot be stored: ' + mail.sealing_problem : '');
    g('mail-warn').hidden = !warn;
    g('mail-warn').textContent = warn || '';
    mailAuthState();
  }

  function mailAuthState() {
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
    mailAuthState();
  });

  async function mailLoad() {
    try { mail = await API.get('/api/system/mail'); mailRender(); } catch (e) { toast(e.message, 'err'); }
  }

  g('mail-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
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
    try { mail = await API.put('/api/system/mail', body); mailRender(); toast('Mail settings saved', 'ok'); }
    catch (e) { toast(e.message, 'err'); }
    finally { g('mail-save').disabled = false; }
  });

  g('mail-test-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const out = g('mail-test-result');
    const to = g('mail-test-to').value.trim();
    out.hidden = false;
    out.className = 'mail-result';
    out.textContent = 'Sending…';
    g('mail-test').disabled = true;
    try {
      const r = await API.post('/api/system/mail/test', { to });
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
  mailLoad();
})();
