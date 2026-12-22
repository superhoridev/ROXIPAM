'use strict';
/* Settings > Notification delivery (src/views/app/notification-delivery.php): email and webhook delivery, tests and the log. */
(function () {
  const g = (id) => document.getElementById(id);
  const box = g('notification-delivery');
  if (!box) return;
  const api = '/api/settings/notification-delivery';
  const canWrite = box.dataset.canWrite === '1';
  const STATUS = { sent: ['green', 'Sent'], failed: ['red', 'Failed'], pending: ['amber', 'Waiting'], sending: ['cyan', 'Sending'], cancelled: ['gray', 'Cancelled'], dropped: ['amber', 'Dropped'] };
  const KIND = { alert: 'Notifications', digest: 'Daily digest', test: 'Test' };
  let D = null;
  let page = 1;

  function toggles() {
    [['nd-email-enabled', 'nd-email-options'], ['nd-webhook-enabled', 'nd-webhook-options'], ['nd-quiet-enabled', 'nd-quiet-options']]
      .forEach(([on, part]) => { g(part).hidden = !g(on).checked; });
    const digest = g('nd-email-mode').value === 'digest';
    g('nd-digest-wrap').hidden = !digest;
    g('nd-email-mode-hint').textContent = digest ? 'Nothing is sent on a day without notifications.' : 'What happens within a minute shares one email.';
  }

  function render() {
    const { email: e, webhook: w, quiet: q } = D;
    const on = [e.enabled && 'Email', w.enabled && 'Webhook'].filter(Boolean);
    g('nd-state').innerHTML = on.length ? `<span class="badge badge-green">${on.join(' + ')} on</span>` : '<span class="badge badge-gray">In the app only</span>';
    g('nd-email-enabled').checked = e.enabled;
    g('nd-email-hint').textContent = !e.mail_ready ? 'No mail server is set up yet: enter one under Mail below, or ask the server administrator for a Main SMTP.'
      : `Sent through ${e.relay === 'tenant' ? "this organisation's own SMTP" : "the server's Main SMTP"}, in your branding.` + (e.enabled ? ` ${e.recipient_count === 1 ? '1 address gets' : e.recipient_count + ' addresses get'} them now.` : '');
    g('nd-email-mode').value = e.mode;
    g('nd-digest-time').value = e.digest_time;
    g('nd-email-severity').value = e.min_severity;
    g('nd-email-cap').value = e.max_per_hour;
    g('nd-admins').checked = e.admins;
    g('nd-addresses').value = e.addresses.join('\n');
    g('nd-users').innerHTML = D.users.map(u => `<label class="check-opt"><input type="checkbox" data-nd-user="${esc(String(u.id))}" ${e.users.includes(u.id) ? 'checked' : ''}><span>${esc(u.username)} <span class="muted">${esc(u.role)}</span>${u.verified ? '' : ' <span class="badge badge-gray">No verified address</span>'}</span></label>`).join('');

    g('nd-webhook-enabled').checked = w.enabled;
    g('nd-format').value = w.format;
    g('nd-url').value = '';
    g('nd-url').placeholder = w.has_url ? '•••••••• stored — type to replace' : 'https://';
    g('nd-url-hint').textContent = (w.has_url ? `Stored: ${w.url_hint}. ` : '') + 'Kept encrypted; never shown again.';
    g('nd-secret').value = '';
    g('nd-secret').type = 'password';
    g('nd-secret').placeholder = w.has_secret ? '•••••••• stored — type to replace' : '';
    g('nd-secret-hint').textContent = 'Signs every request (HMAC-SHA256) so your service can check it came from here. At least 16 characters.';
    g('nd-webhook-severity').value = w.min_severity;
    g('nd-timeout').value = w.timeout;
    g('nd-retries').value = w.retries;
    g('nd-webhook-cap').value = w.max_per_hour;
    g('nd-clear-url').checked = false;
    g('nd-clear-secret').checked = false;
    g('nd-clear-url-wrap').hidden = !w.has_url;
    g('nd-clear-secret-wrap').hidden = !w.has_secret;

    const cell = (id, name, checked, label) => `<td class="nd-tick"><label><input type="checkbox" ${id} aria-label="${esc(label)}: ${name}" ${checked ? 'checked' : ''}><span>${name}</span></label></td>`;
    g('nd-types').innerHTML = `<table class="grid nd-types"><thead><tr><th>Event</th><th>Email</th><th>Webhook</th></tr></thead><tbody>${D.types.map(t => `<tr>
        <td>${esc(t.label)}<div class="muted mono nd-key">${esc(t.type)}</div></td>
        ${cell(`data-nd-type="${esc(t.type)}" data-ch="email"`, 'Email', t.email, t.label)}${cell(`data-nd-type="${esc(t.type)}" data-ch="webhook"`, 'Webhook', t.webhook, t.label)}</tr>`).join('')}
      <tr><td>Any other event<div class="muted nd-key">Kinds of notification a later version adds</div></td>${cell('id="nd-email-new"', 'Email', e.new_types, 'Any other event')}${cell('id="nd-webhook-new"', 'Webhook', w.new_types, 'Any other event')}</tr></tbody></table>`;
    g('nd-scan-alerts').value = D.scan_alerts;

    g('nd-quiet-enabled').checked = q.enabled;
    g('nd-quiet-start').value = q.start;
    g('nd-quiet-end').value = q.end;
    g('nd-quiet-email').checked = q.email;
    g('nd-quiet-webhook').checked = q.webhook;
    g('nd-quiet-danger').checked = q.danger_bypass;

    const zones = new Set(['UTC', D.timezone]);
    try { Intl.supportedValuesOf('timeZone').forEach(z => zones.add(z)); } catch (err) { /* an old browser keeps the current zone and UTC */ }
    g('nd-timezone').innerHTML = [...zones].map(z => `<option ${z === D.timezone ? 'selected' : ''}>${esc(z)}</option>`).join('');
    g('nd-log-days').value = D.log_days;

    const warn = w.problem || (D.sealing_problem ? 'A webhook URL cannot be stored: ' + D.sealing_problem : '')
      || (e.enabled && e.recipient_count === 0 ? 'Email is on, but nobody gets it: no chosen user has a verified address and there is no other address.' : '');
    g('nd-warn').hidden = !warn;
    g('nd-warn').textContent = warn;
    toggles();
  }

  function body() {
    const types = {};
    const shown = Object.fromEntries(D.types.map(t => [t.type, t]));
    box.querySelectorAll('[data-nd-type]').forEach(i => {
      if (i.checked !== shown[i.dataset.ndType][i.dataset.ch]) (types[i.dataset.ndType] = types[i.dataset.ndType] || {})[i.dataset.ch] = i.checked;
    });
    return {
      email: {
        enabled: g('nd-email-enabled').checked, mode: g('nd-email-mode').value, digest_time: g('nd-digest-time').value,
        min_severity: g('nd-email-severity').value, max_per_hour: g('nd-email-cap').value, new_types: g('nd-email-new').checked,
        admins: g('nd-admins').checked, users: [...box.querySelectorAll('[data-nd-user]:checked')].map(i => Number(i.dataset.ndUser)), addresses: g('nd-addresses').value,
      },
      webhook: {
        enabled: g('nd-webhook-enabled').checked, format: g('nd-format').value, url: g('nd-url').value, secret: g('nd-secret').value,
        clear_url: g('nd-clear-url').checked, clear_secret: g('nd-clear-secret').checked, min_severity: g('nd-webhook-severity').value,
        timeout: g('nd-timeout').value, retries: g('nd-retries').value, max_per_hour: g('nd-webhook-cap').value, new_types: g('nd-webhook-new').checked,
      },
      quiet: {
        enabled: g('nd-quiet-enabled').checked, start: g('nd-quiet-start').value, end: g('nd-quiet-end').value,
        email: g('nd-quiet-email').checked, webhook: g('nd-quiet-webhook').checked, danger_bypass: g('nd-quiet-danger').checked,
      },
      types,
      scan_alerts: g('nd-scan-alerts').value,
      timezone: g('nd-timezone').value,
      log_days: g('nd-log-days').value,
    };
  }

  async function loadLog() {
    const q = new URLSearchParams({ page, limit: 15 });
    if (g('nd-log-channel').value) q.set('channel', g('nd-log-channel').value);
    if (g('nd-log-status').value) q.set('status', g('nd-log-status').value);
    try {
      const d = await API.get(`${api}/log?${q}`);
      const wait = [d.waiting.email && `${d.waiting.email} by email`, d.waiting.webhook && `${d.waiting.webhook} by webhook`].filter(Boolean);
      g('nd-waiting').textContent = wait.length ? `Waiting to go out: ${wait.join(', ')}.` : 'Nothing is waiting to go out.';
      g('nd-log').innerHTML = !d.deliveries.length ? '<div class="empty"><i class="fa-solid fa-inbox"></i>Nothing sent yet</div>'
        : `<table class="grid stack nd-log"><thead><tr><th>Time</th><th>To</th><th>What</th><th>Status</th></tr></thead><tbody>${d.deliveries.map(r => {
          const [color, word] = STATUS[r.status] || ['gray', r.status];
          const notes = [r.http_status && `HTTP ${r.http_status}`, r.attempts > 1 && `${r.attempts} attempts`, r.status === 'pending' && r.next_attempt_at && `next ${fmtDate(r.next_attempt_at)}`].filter(Boolean).join(', ');
          return `<tr><td class="muted mono nowrap" data-label="Time">${fmtDate(r.created_at)}</td>
            <td class="mono nd-wrap" data-label="To"><i class="fa-solid ${r.channel === 'email' ? 'fa-envelope' : 'fa-plug'}" title="${esc(r.channel)}"></i> ${esc(r.target)}</td>
            <td class="nd-wrap" data-label="What">${esc(r.summary)}<div class="muted mono nd-key">${esc(KIND[r.kind] || r.kind)}${r.types && r.kind !== 'test' ? ': ' + esc(r.types) : ''}</div></td>
            <td class="nd-wrap" data-label="Status"><span class="badge badge-${color}">${esc(word)}</span> <span class="muted mono nd-key">${esc(notes)}</span>${r.error ? `<div class="nd-error">${esc(r.error)}</div>` : ''}</td></tr>`;
        }).join('')}</tbody></table>`;
      const pages = d.pagination.totalPages;
      g('nd-log-pager').innerHTML = pages > 1 ? `<button class="btn btn-sm btn-ghost" type="button" aria-label="Previous page" ${act('ndPage', page - 1)} ${page <= 1 ? 'disabled' : ''}><i class="fa-solid fa-chevron-left"></i></button><span class="mono muted">Page ${page} of ${pages}</span><button class="btn btn-sm btn-ghost" type="button" aria-label="Next page" ${act('ndPage', page + 1)} ${page >= pages ? 'disabled' : ''}><i class="fa-solid fa-chevron-right"></i></button>` : '';
    } catch (e) { toast(e.message, 'err'); }
  }

  async function test(channel, button) {
    const out = g('nd-test-result');
    out.hidden = false;
    out.className = 'mail-result';
    out.textContent = 'Sending…';
    button.disabled = true;
    try {
      const r = await API.post(api + '/test', { channel, to: g('nd-test-to').value.trim() });
      out.className = 'mail-result ok';
      out.textContent = channel === 'email' ? `Sent to ${r.target}. Check that inbox (and its spam folder).` : `${r.target} accepted the test (HTTP ${r.http_status}).`;
    } catch (e) {
      out.className = 'mail-result err';
      out.textContent = e.message;
    } finally { button.disabled = false; page = 1; loadLog(); }
  }

  g('nd-form').addEventListener('change', toggles);
  g('nd-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!canWrite || !D) return;
    g('nd-save').disabled = true;
    try { D = await API.put(api, body()); render(); toast('Notification delivery saved', 'ok'); loadLog(); } catch (e) { toast(e.message, 'err'); } finally { g('nd-save').disabled = false; }
  });
  g('nd-secret-new').addEventListener('click', () => {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    g('nd-secret').value = [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
    g('nd-secret').type = 'text';
    g('nd-secret-hint').textContent = 'Copy it into your service now: after saving it is never shown again.';
  });
  if (canWrite) {
    g('nd-test-form').addEventListener('submit', (ev) => { ev.preventDefault(); test('email', g('nd-test-email')); });
    g('nd-test-webhook').addEventListener('click', () => test('webhook', g('nd-test-webhook')));
  }
  ['nd-log-channel', 'nd-log-status'].forEach(id => g(id).addEventListener('change', () => { page = 1; loadLog(); }));
  g('nd-log-refresh').addEventListener('click', loadLog);
  onAction('ndPage', (p) => { page = p; loadLog(); });

  (async () => {
    try { D = await API.get(api); render(); } catch (e) { toast(e.message, 'err'); }
    await loadLog();
    if (location.hash === '#notification-delivery') {
      box.scrollIntoView();
      const above = g('settings-body');
      if (above) new MutationObserver((m, o) => { o.disconnect(); box.scrollIntoView(); }).observe(above, { childList: true });
    }
  })();
})();
