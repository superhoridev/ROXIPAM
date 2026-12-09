'use strict';
(function () {
  let S = {};
  const bool = (v) => v === 'true' || v === true;
  function sel(id, val, opts) { return `<select class="select" id="${id}">${opts.map(o => `<option value="${o[0]}" ${val === o[0] ? 'selected' : ''}>${o[1]}</option>`).join('')}</select>`; }

  async function load() {
    try {
      S = await API.get('/api/settings');
      document.getElementById('settings-body').innerHTML = `
        <div class="grid-2">
          <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-terminal"></i> Scanning</div></div><div class="panel-body">
            <div class="field"><label>Default Scan Type</label>${sel('s_default_scan_type', S.default_scan_type || 'standard', [['quick', 'Quick'], ['standard', 'Standard'], ['deep', 'Deep']])}</div>
            <div class="field"><label>Max Concurrent Scans</label><input class="input" type="number" id="s_max_concurrent_scans" value="${esc(S.max_concurrent_scans || '3')}" min="1" max="20"></div>
            <div class="field"><label>Scan Timeout (minutes)</label><input class="input" type="number" id="s_scan_timeout" value="${esc(S.scan_timeout || '30')}"></div>
            <div class="field"><label>Multi-node Consensus</label>${sel('s_scanner_consensus', S.scanner_consensus || 'majority', [['majority', 'Majority (local breaks ties)'], ['any', 'Any node sees it up'], ['local_authoritative', 'Local authoritative (others annotate)']])}<small>How results from several scanner nodes become the final IP status.</small></div>
          </div></div>
          <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-clock"></i> Automation</div></div><div class="panel-body">
            <div class="field"><label class="check-opt"><input type="checkbox" id="s_auto_scan_enabled" ${bool(S.auto_scan_enabled) ? 'checked' : ''}> Enable automatic scans</label></div>
            <div class="field"><label>Auto-scan Interval</label>${sel('s_auto_scan_interval', S.auto_scan_interval || 'disabled', [['disabled', 'Disabled'], ['1h', 'Every hour'], ['6h', 'Every 6 hours'], ['12h', 'Every 12 hours'], ['24h', 'Daily']])}</div>
            <div class="field"><label>Daily Scan Time</label><input class="input" type="time" id="s_auto_scan_time" value="${esc(S.auto_scan_time || '03:00')}"></div>
            <div class="field"><label>Subnet Alert Threshold (%)</label><input class="input" type="number" id="s_alert_subnet_threshold" value="${esc(S.alert_subnet_threshold || '80')}"></div>
          </div></div>
          <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-heart-pulse"></i> Ping Monitor</div></div><div class="panel-body">
            <div class="field"><label class="check-opt"><input type="checkbox" id="s_ping_monitor_enabled" ${bool(S.ping_monitor_enabled) ? 'checked' : ''}> Enable ping monitoring</label><small>Requires the ping-monitor worker to be running.</small></div>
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
      document.getElementById('cp-add').onclick = addPort;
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
          <td style="text-align:right"><button class="btn btn-sm btn-danger btn-icon" title="Delete" onclick="delPort(${p.id},'${esc(p.port)}')"><i class="fa-solid fa-trash"></i></button></td>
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
      max_concurrent_scans: g('s_max_concurrent_scans').value,
      scan_timeout: g('s_scan_timeout').value,
      scanner_consensus: g('s_scanner_consensus').value,
      auto_scan_enabled: g('s_auto_scan_enabled').checked,
      auto_scan_interval: g('s_auto_scan_interval').value,
      auto_scan_time: g('s_auto_scan_time').value,
      alert_subnet_threshold: g('s_alert_subnet_threshold').value,
      ping_monitor_enabled: g('s_ping_monitor_enabled').checked,
      ripe_atlas_enabled: g('s_ripe_atlas_enabled').checked,
      ripe_atlas_api_key: g('s_ripe_atlas_api_key').value,
      ripe_atlas_probe_count: g('s_ripe_atlas_probe_count').value,
      ripe_atlas_min_confirm: g('s_ripe_atlas_min_confirm').value,
    };
    try { await API.put('/api/settings', body); toast('Settings saved', 'ok'); } catch (e) { toast(e.message, 'err'); }
  };
  load();
})();
