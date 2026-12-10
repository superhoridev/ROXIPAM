'use strict';
(function () {
  const g = (id) => document.getElementById(id);
  const META = {
    max_concurrent_scans: ['Concurrent scans', 'How many scan jobs the worker runs at once, across all tenants. The worker reads it on every loop.', 'jobs'],
    scan_timeout: ['Scan timeout', 'How long one scan may run. Stored for the scanner; the daemons do not read it yet.', 'min'],
    ping_monitor_interval: ['Ping interval', 'Seconds between ping rounds. Stored for the ping monitor; it still runs every 30 s and does not read it yet.', 's'],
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
})();
