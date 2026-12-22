'use strict';
/** A subnet's own automatic scan schedule: the form shared by the subnet edit dialog and the subnet page. */
const ScanSchedule = (function () {
  const INTERVALS = { '1h': 'Every hour', '6h': 'Every 6 hours', '12h': 'Every 12 hours', '24h': 'Daily', '168h': 'Weekly' };
  const TYPES = { quick: 'Quick', standard: 'Standard', deep: 'Deep' };
  const name = (map, key) => (Object.prototype.hasOwnProperty.call(map, key) ? map[key] : String(key));
  const options = (map, val) => Object.entries(map).map(([v, l]) => `<option value="${v}" ${v === val ? 'selected' : ''}>${l}</option>`).join('');

  /** "Daily at 03:00 UTC, Standard" for the schedule really in effect (the API's auto_scan). */
  function text(a) {
    if (!a || !a.enabled) return a && a.mode === 'off' ? 'Never' : 'Off';
    return `${name(INTERVALS, a.interval)}${a.interval === '24h' ? ` at ${a.time} UTC` : ''}, ${name(TYPES, a.type)}`;
  }
  function summary(a) {
    const src = a.mode === 'custom' ? 'its own schedule' : (a.mode === 'off' ? 'turned off for this subnet' : 'the schedule in Settings');
    return `Now: <b>${esc(text(a))}</b> (${src}).` + (a.next_at ? ` Next scan ${new Date(a.next_at) <= new Date() ? 'as soon as the worker is free' : esc(fmtDate(a.next_at))}.` : '');
  }
  function form(s, disabled) {
    const dis = disabled ? 'disabled' : '';
    const mode = s.auto_scan_mode || 'inherit';
    return `<div class="scan-schedule">
      <div class="form-row">
        <div class="field"><label for="ss-mode">Automatic scans</label><select class="select" id="ss-mode" ${dis}>${options({ inherit: 'Follow Settings', custom: 'Own schedule', off: 'Never' }, mode)}</select></div>
        <div class="field"><label for="ss-type">Scan type</label><select class="select" id="ss-type" ${dis}><option value="">Default from Settings</option>${options(TYPES, s.auto_scan_type)}</select></div>
      </div>
      <div class="form-row" id="ss-own" ${mode === 'custom' ? '' : 'hidden'}>
        <div class="field"><label for="ss-interval">Interval</label><select class="select" id="ss-interval" ${dis}>${options(INTERVALS, s.auto_scan_interval || '24h')}</select></div>
        <div class="field" id="ss-time-f"><label for="ss-time">Daily scan time (UTC)</label><input class="input" type="time" id="ss-time" value="${esc(s.auto_scan_time || s.auto_scan.time)}" ${dis}></div>
      </div>
      <div class="cell-meta" id="ss-now">${summary(s.auto_scan)}</div>
    </div>`;
  }
  function bind(root) {
    const g = id => root.querySelector('#' + id);
    const sync = () => {
      g('ss-own').hidden = g('ss-mode').value !== 'custom';
      g('ss-time-f').hidden = g('ss-interval').value !== '24h';
    };
    g('ss-mode').onchange = sync;
    g('ss-interval').onchange = sync;
    sync();
  }
  function value(root) {
    const g = id => root.querySelector('#' + id).value;
    const body = { mode: g('ss-mode'), type: g('ss-type') };
    if (body.mode === 'custom') {
      body.interval = g('ss-interval');
      if (body.interval === '24h') body.time = g('ss-time');
    }
    return body;
  }
  return { text, form, bind, value, save: (id, body) => API.put('/api/subnets/' + id + '/schedule', body) };
})();
