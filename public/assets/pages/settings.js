'use strict';
(function () {
  let S = {};
  let N = { window_hours: 24, dedupe: {}, defaults: { dedupe: {} }, types: [] };
  const bool = (v) => v === 'true' || v === true;
  const on = (v) => v === undefined || bool(v);
  function sel(id, val, opts) { return `<select class="select" id="${id}">${opts.map(o => `<option value="${o[0]}" ${val === o[0] ? 'selected' : ''}>${o[1]}</option>`).join('')}</select>`; }

  const PING = { def: 30, min: 10, max: 3600 };
  let pingShown = { value: PING.def, unit: 's' };
  const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  const spell = (sec) => sec % 60 === 0 ? plural(sec / 60, 'minute') : plural(sec, 'second');
  function pingSeconds() {
    const v = Number(document.getElementById('s_ping_interval').value);
    const mult = document.getElementById('s_ping_interval_unit').value === 'm' ? 60 : 1;
    return Number.isFinite(v) && v > 0 ? Math.round(v * mult) : NaN;
  }
  function pingHint() {
    const sec = pingSeconds();
    const ok = sec >= PING.min && sec <= PING.max;
    const hint = document.getElementById('s_ping_interval_hint');
    hint.textContent = (ok ? `Every monitored address in this tenant is pinged once every ${spell(sec)}.` : 'Choose 10 seconds to 60 minutes.')
      + ` Default ${spell(PING.def)}. A change applies within a few seconds, without restarting the monitor.`;
    hint.style.color = ok ? '' : 'var(--red)';
  }

  async function load() {
    try {
      [S, N] = await Promise.all([API.get('/api/settings'), API.get('/api/notifications/settings')]);
      const pingSec = Number(S.ping_monitor_interval) || PING.def;
      pingShown = pingSec >= 60 && pingSec % 60 === 0 ? { value: pingSec / 60, unit: 'm' } : { value: pingSec, unit: 's' };
      document.getElementById('settings-body').innerHTML = `
        <div class="grid-2">
          <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-terminal"></i> Scanning</div></div><div class="panel-body">
            <div class="field"><label>Default Scan Type</label>${sel('s_default_scan_type', S.default_scan_type || 'standard', [['quick', 'Quick'], ['standard', 'Standard'], ['deep', 'Deep']])}</div>
            <div class="field"><label>Multi-node Consensus</label>${sel('s_scanner_consensus', S.scanner_consensus || 'majority', [['majority', 'Majority (local breaks ties)'], ['any', 'Any node sees it up'], ['local_authoritative', 'Local authoritative (others annotate)']])}<small>How results from several scanner nodes become the final IP status.</small></div>
            <div class="field"><label class="check-opt"><input type="checkbox" id="s_scan_nse_metadata" ${S.scan_nse_metadata === undefined || bool(S.scan_nse_metadata) ? 'checked' : ''}> Collect service metadata</label><small>Standard and Deep scans run a fixed set of read-only nmap scripts on open ports (HTTP titles and headers, TLS certificates, SSH host keys, SMB/RDP names, database and mail server info). Turn off to scan without them.</small></div>
            ${window.APP.isSuperAdmin ? '<small class="muted mono" style="display:block"><i class="fa-solid fa-server" style="margin-right:6px"></i>Concurrent scans and timeouts apply to every tenant: <a href="/system">System settings</a></small>' : ''}
          </div></div>
          <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-clock"></i> Automation</div></div><div class="panel-body">
            <div class="field"><label class="check-opt"><input type="checkbox" id="s_auto_scan_enabled" ${bool(S.auto_scan_enabled) ? 'checked' : ''}> Enable automatic scans</label></div>
            <div class="field"><label>Auto-scan Interval</label>${sel('s_auto_scan_interval', S.auto_scan_interval || 'disabled', [['disabled', 'Disabled'], ['1h', 'Every hour'], ['6h', 'Every 6 hours'], ['12h', 'Every 12 hours'], ['24h', 'Daily']])}<small>The schedule of every subnet that has none of its own. Edit a subnet to give it its own interval or scan type, or to never scan it.</small></div>
            <div class="field"><label>Daily Scan Time</label><input class="input" type="time" id="s_auto_scan_time" value="${esc(S.auto_scan_time || '03:00')}"></div>
            <div class="field"><label>Subnet Alert Threshold (%)</label><input class="input" type="number" id="s_alert_subnet_threshold" value="${esc(S.alert_subnet_threshold || '80')}"></div>
          </div></div>
          <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-heart-pulse"></i> Ping Monitor</div><button class="btn btn-sm btn-danger" type="button" id="prune-ping-history"><i class="fa-solid fa-broom"></i> Prune now</button></div><div class="panel-body">
            <div class="field"><label class="check-opt"><input type="checkbox" id="s_ping_monitor_enabled" ${bool(S.ping_monitor_enabled) ? 'checked' : ''}> Enable ping monitoring</label><small>Requires the ping-monitor worker to be running.</small></div>
            <div class="field"><label for="s_ping_interval">Ping interval</label>
              <div style="display:flex;gap:8px;align-items:center;max-width:320px">
                <input class="input" type="number" id="s_ping_interval" inputmode="numeric" min="1" step="1" aria-describedby="s_ping_interval_hint" value="${esc(String(pingShown.value))}" style="flex:0 0 110px;width:110px">
                ${sel('s_ping_interval_unit', pingShown.unit, [['s', 'seconds'], ['m', 'minutes']])}
              </div>
              <small id="s_ping_interval_hint"></small></div>
            <div class="field"><label class="check-opt"><input type="checkbox" id="s_ping_history_prune_enabled" ${S.ping_history_prune_enabled === undefined || bool(S.ping_history_prune_enabled) ? 'checked' : ''}> Automatic ping history pruning</label><small>While on, the worker prunes this organisation's ping history every 5 minutes using the limits below.</small></div>
            <div class="form-row">
              <div class="field"><label for="s_ping_history_keep_days">Keep ping history (days)</label><input class="input" type="number" inputmode="numeric" min="1" max="3650" id="s_ping_history_keep_days" value="${esc(S.ping_history_keep_days || '30')}"><small>Rows older than this are deleted. Default 30 days.</small></div>
              <div class="field"><label for="s_ping_history_max_rows">Max rows (0 = no limit)</label><input class="input" type="number" inputmode="numeric" min="0" max="10000000" id="s_ping_history_max_rows" value="${esc(S.ping_history_max_rows || '0')}"><small>When above 0, the oldest rows beyond the newest this many are deleted too.</small></div>
            </div>
            <small>Prune now uses the saved limits immediately, even when automatic pruning is off, and asks you to save unsaved edits first. The prune is recorded in the audit log.</small>
          </div></div>
          <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-heart-pulse"></i> Health</div></div><div class="panel-body">
            <p class="muted" style="margin-top:0">The <a href="/health">Health</a> page warns when a background service has not run for longer than its threshold.</p>
            <div class="form-row">
              <div class="field"><label for="s_health_worker_stale_seconds">Worker stale after (seconds)</label><input class="input" type="number" inputmode="numeric" min="10" max="3600" id="s_health_worker_stale_seconds" value="${esc(S.health_worker_stale_seconds || '60')}"><small>10 to 3600. Default 60.</small></div>
              <div class="field"><label for="s_health_ping_stale_seconds">Ping monitor stale after (seconds)</label><input class="input" type="number" inputmode="numeric" min="10" max="3600" id="s_health_ping_stale_seconds" value="${esc(S.health_ping_stale_seconds || '60')}"><small>10 to 3600. Default 60.</small></div>
            </div>
          </div></div>
          <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-globe"></i> RIPE Atlas</div></div><div class="panel-body">
            <div class="field"><label class="check-opt"><input type="checkbox" id="s_ripe_atlas_enabled" ${bool(S.ripe_atlas_enabled) ? 'checked' : ''}> Enable external verification</label></div>
            <div class="field"><label>API Key</label><input class="input mono" id="s_ripe_atlas_api_key" value="${esc(S.ripe_atlas_api_key || '')}" placeholder="RIPE Atlas API key"></div>
            <div class="form-row">
              <div class="field"><label>Probe Count</label><input class="input" type="number" id="s_ripe_atlas_probe_count" value="${esc(S.ripe_atlas_probe_count || '5')}"></div>
              <div class="field"><label>Min Confirmations</label><input class="input" type="number" id="s_ripe_atlas_min_confirm" value="${esc(S.ripe_atlas_min_confirm || '3')}"></div>
            </div>
          </div></div>
        </div>

        <div class="panel" id="ignored-ranges" style="margin-top:18px"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-filter-circle-xmark"></i> Ignored Address Ranges</div>
          <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center"><span class="muted" id="ir-state" style="font-size:12px"></span>
            <button class="btn btn-sm btn-ghost" id="ir-reset"><i class="fa-solid fa-rotate-left"></i> Reset to defaults</button>
            <button class="btn btn-sm btn-primary" id="ir-save"><i class="fa-solid fa-floppy-disk"></i> Save ranges</button></div></div><div class="panel-body">
          <p class="muted" style="margin-top:0">An address inside one of these ranges is dropped as soon as it is read from a Proxmox guest: the guest agent, LXC config and interfaces, and cloud-init. Dropped addresses are never shown, linked or counted as "not in IPAM". Virtualizor's API-declared primary address is never filtered.</p>
          <div id="ir-classes"><div class="loading"><span class="spinner"></span> Loading ranges</div></div>
          <div class="field" style="margin-top:12px"><label>Custom ranges, one CIDR per line</label>
            <textarea class="input mono" id="ir-custom" rows="4" placeholder="203.0.113.0/24 or 2001:db8:99::/48"></textarea>
            <small>IPv4 and IPv6 CIDRs. Blank lines and <code>#</code> comments are skipped; anything that is not a CIDR is refused.</small></div>
        </div></div>
        <div class="panel" id="notifications" style="margin-top:18px"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-layer-group"></i> Notification Grouping</div></div><div class="panel-body">
          <p class="muted" style="margin-top:0">Notifications about the same subject are shown as one group on Alerts and in the bell. Every notification is still stored individually.</p>
          <div class="form-row" style="align-items:flex-start">
            <div class="field" style="flex:0 0 240px"><label>Burst Window (hours)</label><input class="input" type="number" id="s_notify_group_window_hours" min="1" max="720" value="${esc(String(N.window_hours))}"><small>A new event joins its group's current entry when the group's last event was within this window; later it starts a new entry. Default ${esc(String(N.defaults.window_hours || 24))}h.</small></div>
            <div class="field" style="min-width:0">
              <label>Repeat Suppression (minutes, per type)</label>
              <div class="table-wrap"><table class="grid"><thead><tr><th>Type</th><th style="width:150px">At most one per group every</th><th>Default</th></tr></thead><tbody>
                ${N.types.map(t => `<tr><td class="mono">${esc(t)}</td><td><input class="input" type="number" min="0" max="1440" data-dedupe="${esc(t)}" value="${esc(String(N.dedupe[t] || 0))}" style="padding:5px 8px"></td><td class="muted mono" style="font-size:11px">${N.defaults.dedupe[t] ? N.defaults.dedupe[t] + ' min' : 'off'}</td></tr>`).join('')}
              </tbody></table></div>
              <small>0 = off. An identical repeat (same group, type and title) inside this many minutes is counted on the existing notification instead of creating a new one; the group's state, count and time still update.</small>
            </div>
          </div>
        </div></div>
        <div class="panel" id="guest-alerts" style="margin-top:18px"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-power-off"></i> Stopped Guests</div></div><div class="panel-body">
          <p class="muted" style="margin-top:0">When an address belongs to a Virtualizor or Proxmox guest that the last sync saw stopped, the address not answering is expected: it raises no outage and no flap count. A stopped guest whose address answers always raises one warning per change. A guest whose state is unknown (failing sync, stale, locked) is alerted on as usual.</p>
          <div class="field" style="max-width:420px"><label>Stopped guest, address unreachable</label>${sel('s_guest_stopped_alerts', N.guest_stopped_alerts || 'suppress', [['suppress', 'Suppress (mark the address expected offline)'], ['notify', 'Notify and mark (one info alert per change)']])}<small>Either way the address shows an Expected offline badge. Notify adds one info-level alert each time a guest's address goes expected offline, never one per probe.</small></div>
        </div></div>
        <div class="grid-2" style="margin-top:18px">
          <div class="panel" id="reservations"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-calendar-xmark"></i> Reservations</div></div><div class="panel-body">
            <div class="field"><label for="s_reservation_default_days">New reservations last (days)</label><input class="input" type="number" min="0" max="3650" id="s_reservation_default_days" value="${esc(S.reservation_default_days || '0')}"><small>The end date filled in when an address is reserved; it can be changed each time. 0 = no end date.</small></div>
            <div class="field"><label class="check-opt"><input type="checkbox" id="s_reservation_reminders" ${on(S.reservation_reminders) ? 'checked' : ''}> Remind before a reservation ends</label></div>
            <div class="field"><label for="s_reservation_reminder_days">Remind this many days before</label><input class="input" type="number" min="1" max="90" id="s_reservation_reminder_days" value="${esc(S.reservation_reminder_days || '3')}"></div>
            <div class="field"><label for="s_reservation_expiry_action">When a reservation has ended</label>${sel('s_reservation_expiry_action', S.reservation_expiry_action || 'alert', [['alert', 'Keep the address reserved'], ['free', 'Set the address free']])}<small>An address a hypervisor guest uses, or may use, is never freed, even while the guest is stopped: it stays reserved and an alert says why. Reservations that have already ended are freed as soon as this is on.</small></div>
            <div class="field"><label class="check-opt"><input type="checkbox" id="s_reservation_notify_expired" ${on(S.reservation_notify_expired) ? 'checked' : ''}> Alert when a reservation has ended</label></div>
          </div></div>
          <div class="panel" id="ip-requests"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-inbox"></i> IP Requests</div></div><div class="panel-body">
            <div class="field"><label class="check-opt"><input type="checkbox" id="s_ip_requests_enabled" ${bool(S.ip_requests_enabled) ? 'checked' : ''}> Let client users request addresses</label><small>Clients pick one of the subnets you opened for requests (edit it on <a href="/subnets">Subnets</a>). Staff who may edit IPs approve or reject on <a href="/ip-requests">IP Requests</a>.</small></div>
            <div class="field"><label for="s_ip_request_max_pending">Open requests per client user</label><input class="input" type="number" min="1" max="50" id="s_ip_request_max_pending" value="${esc(S.ip_request_max_pending || '3')}"></div>
          </div></div>
        </div>
        <div class="panel" style="margin-top:18px"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-plug"></i> Custom Ports</div></div><div class="panel-body">
          <p class="muted" style="margin-top:0">Define port to service mappings the scanner uses to label open ports. Accepts a single port (80) or a range (22005-22006).</p>
          <div class="form-row" style="align-items:flex-end">
            <div class="field" style="flex:0 0 140px"><label>Port / Range</label><input class="input mono" id="cp-port" placeholder="8006 or 22005-22006"></div>
            <div class="field" style="flex:0 0 160px"><label>Service</label><input class="input" id="cp-service" placeholder="proxmox"></div>
            <div class="field"><label>Product (optional)</label><input class="input" id="cp-product" placeholder="Proxmox VE"></div>
            <div class="field" style="flex:0 0 auto"><button class="btn btn-primary" id="cp-add"><i class="fa-solid fa-plus"></i> Add</button></div>
          </div>
          <div id="cp-list"><div class="loading"><span class="spinner"></span> Loading ports</div></div>
        </div></div>`;
      loadPorts();
      loadIgnored();
      if (['#ignored-ranges', '#notifications', '#guest-alerts', '#reservations', '#ip-requests'].includes(location.hash)) document.getElementById(location.hash.slice(1)).scrollIntoView();
      document.getElementById('cp-add').onclick = addPort;
      document.getElementById('s_ping_interval').oninput = pingHint;
      document.getElementById('s_ping_interval_unit').onchange = pingHint;
      pingHint();
      document.getElementById('ir-save').onclick = saveIgnored;
      document.getElementById('ir-reset').onclick = resetIgnored;
      document.getElementById('prune-ping-history').onclick = prunePingHistory;
    } catch (e) { toast(e.message, 'err'); }
  }

  async function prunePingHistory() {
    let fresh;
    try {
      fresh = await API.get('/api/settings');
    } catch (e) {
      toast(e.message, 'err');
      return;
    }
    S = fresh;
    const savedKeep = S.ping_history_keep_days === undefined ? '30' : String(S.ping_history_keep_days);
    const savedMax = S.ping_history_max_rows === undefined ? '0' : String(S.ping_history_max_rows);
    const keepInput = document.getElementById('s_ping_history_keep_days');
    const maxInput = document.getElementById('s_ping_history_max_rows');
    if (keepInput.value.trim() !== savedKeep || maxInput.value.trim() !== savedMax) {
      toast('Save Changes before pruning: Prune now uses the saved retention limits', 'err');
      keepInput.focus();
      return;
    }
    const limits = `keep ${savedKeep} day${savedKeep === '1' ? '' : 's'}` + (savedMax === '0' ? ', no row limit' : `, max ${savedMax} rows`);
    if (!await confirmAction('Prune ping history?', `Prune now uses the saved limits (${limits}). Ping results older than the keep-days limit, and the oldest beyond the max-rows cap, are deleted now. This cannot be undone.`, 'Prune now')) return;
    try {
      const r = await API.post('/api/ping/history/prune', {});
      toast(`Pruned ${r.deleted} ping result${r.deleted === 1 ? '' : 's'}; ${r.remaining} remaining`, 'ok');
    } catch (e) { toast(e.message, 'err'); }
  }

  async function loadIgnored() {
    try { renderIgnored(await API.get('/api/settings/ignored-ranges')); } catch (e) { toast(e.message, 'err'); }
  }

  function renderIgnored(ir) {
    document.getElementById('ir-classes').innerHTML = (ir.classes || []).map(c => `
      <div class="field" style="display:flex;flex-wrap:wrap;gap:4px 12px;align-items:flex-start;margin-bottom:10px">
        <label class="check-opt" style="flex:0 0 220px;margin:0"><input type="checkbox" data-ir-class="${esc(c.key)}" ${c.enabled ? 'checked' : ''}> ${esc(c.label)}</label>
        <div class="mono muted" style="font-size:12px;padding-top:2px">${(c.ranges || []).map(r => `<span class="pill-tag">${esc(r)}</span>`).join(' ')}</div>
      </div>`).join('');
    document.getElementById('ir-custom').value = (ir.custom || []).join('\n');
    document.getElementById('ir-state').textContent = ir.default ? 'using the defaults' : 'customized for this tenant';
  }

  async function saveIgnored() {
    const classes = {};
    document.querySelectorAll('[data-ir-class]').forEach(i => { classes[i.dataset.irClass] = i.checked; });
    try {
      renderIgnored(await API.put('/api/settings/ignored-ranges', { classes, custom: document.getElementById('ir-custom').value }));
      toast('Ignored address ranges saved', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  }

  async function resetIgnored() {
    if (!await confirmAction('Reset ignored address ranges?', 'Every built-in class goes back on and the custom ranges are cleared.', 'Reset')) return;
    try {
      renderIgnored(await API.del('/api/settings/ignored-ranges'));
      toast('Ignored address ranges reset to the defaults', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  }

  async function loadPorts() {
    try {
      const ports = await API.get('/api/ports');
      const box = document.getElementById('cp-list');
      if (!ports.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-plug"></i>No custom ports defined.</div>'; return; }
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>Port</th><th>Service</th><th>Product</th><th style="text-align:right">Actions</th></tr></thead><tbody>';
      ports.forEach(p => {
        html += `<tr>
          <td class="mono" style="color:var(--cyan)">${esc(p.port)}</td>
          <td>${esc(p.service)}</td>
          <td class="muted">${esc(p.product || '-')}</td>
          <td style="text-align:right"><button class="btn btn-sm btn-danger btn-icon" title="Delete" ${act('delPort', p.id, p.port)}><i class="fa-solid fa-trash"></i></button></td>
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
    } catch (e) { toast(e.message, 'err'); }
  }

  async function addPort() {
    const port = document.getElementById('cp-port').value.trim();
    const service = document.getElementById('cp-service').value.trim();
    const product = document.getElementById('cp-product').value.trim();
    if (!port || !service) { toast('Port and service are required', 'warn'); return; }
    try {
      await API.post('/api/ports', { port, service, product });
      document.getElementById('cp-port').value = '';
      document.getElementById('cp-service').value = '';
      document.getElementById('cp-product').value = '';
      toast('Custom port added', 'ok');
      loadPorts();
    } catch (e) { toast(e.message, 'err'); }
  }

  window.delPort = async function (id, port) {
    if (!await confirmAction('Delete Custom Port', `Delete custom port "${port}"?`, 'Delete')) return;
    try { await API.del('/api/ports/' + id); toast('Deleted', 'ok'); loadPorts(); } catch (e) { toast(e.message, 'err'); }
  };

  document.getElementById('save-settings').onclick = async () => {
    const g = (id) => document.getElementById(id);
    const body = {
      default_scan_type: g('s_default_scan_type').value,
      scanner_consensus: g('s_scanner_consensus').value,
      scan_nse_metadata: g('s_scan_nse_metadata').checked,
      auto_scan_enabled: g('s_auto_scan_enabled').checked,
      auto_scan_interval: g('s_auto_scan_interval').value,
      auto_scan_time: g('s_auto_scan_time').value,
      alert_subnet_threshold: g('s_alert_subnet_threshold').value,
      ping_monitor_enabled: g('s_ping_monitor_enabled').checked,
      ping_monitor_interval: pingSeconds(),
      ping_history_prune_enabled: g('s_ping_history_prune_enabled').checked,
      ping_history_keep_days: g('s_ping_history_keep_days').value,
      ping_history_max_rows: g('s_ping_history_max_rows').value,
      health_worker_stale_seconds: g('s_health_worker_stale_seconds').value,
      health_ping_stale_seconds: g('s_health_ping_stale_seconds').value,
      ripe_atlas_enabled: g('s_ripe_atlas_enabled').checked,
      ripe_atlas_api_key: g('s_ripe_atlas_api_key').value,
      ripe_atlas_probe_count: g('s_ripe_atlas_probe_count').value,
      ripe_atlas_min_confirm: g('s_ripe_atlas_min_confirm').value,
      notify_group_window_hours: g('s_notify_group_window_hours').value,
      guest_stopped_alerts: g('s_guest_stopped_alerts').value,
      reservation_default_days: g('s_reservation_default_days').value,
      reservation_reminders: g('s_reservation_reminders').checked,
      reservation_reminder_days: g('s_reservation_reminder_days').value,
      reservation_expiry_action: g('s_reservation_expiry_action').value,
      reservation_notify_expired: g('s_reservation_notify_expired').checked,
      ip_requests_enabled: g('s_ip_requests_enabled').checked,
      ip_request_max_pending: g('s_ip_request_max_pending').value,
      notify_dedupe_minutes: Object.fromEntries([...document.querySelectorAll('[data-dedupe]')].map(i => [i.dataset.dedupe, Number(i.value) || 0])),
    };
    if (!(body.ping_monitor_interval >= PING.min && body.ping_monitor_interval <= PING.max)) { toast('Ping interval: choose 10 seconds to 60 minutes', 'err'); g('s_ping_interval').focus(); return; }
    try { S = await API.put('/api/settings', body); toast('Settings saved', 'ok'); } catch (e) { toast(e.message, 'err'); }
  };
  load();
  onAction('delPort', (...a) => window.delPort(...a));
})();
