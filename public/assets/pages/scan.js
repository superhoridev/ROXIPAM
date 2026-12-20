'use strict';
(function () {
  let refreshTimer = null;

  const SCAN_STATUS = {
    pending: '<span class="badge badge-gray"><i class="fa-solid fa-hourglass-half"></i>Pending</span>',
    running: '<span class="badge badge-cyan"><span class="spinner" style="width:11px;height:11px"></span>Running</span>',
    completed: '<span class="badge badge-green"><i class="fa-solid fa-check"></i>Completed</span>',
    failed: '<span class="badge badge-red"><i class="fa-solid fa-xmark"></i>Failed</span>',
    reconciling: '<span class="badge badge-magenta"><span class="spinner" style="width:11px;height:11px"></span>Reconciling</span>',
    timeout: '<span class="badge badge-amber"><i class="fa-solid fa-clock"></i>Timeout</span>',
    cancelled: '<span class="badge badge-gray"><i class="fa-solid fa-ban"></i>Cancelled</span>',
  };
  const TYPE_BADGE = {
    quick: '<span class="badge badge-magenta">Quick</span>',
    standard: '<span class="badge badge-blue">Standard</span>',
    deep: '<span class="badge badge-amber">Deep</span>',
    custom: '<span class="badge badge-green">Custom</span>',
  };
  const HINTS = {
    quick: 'Quick: common ports only, fast sweep.',
    standard: 'Standard: common + service ports, deeper version detection and read-only service metadata (HTTP titles, TLS certificates, SSH keys, SMB names).',
    deep: 'Deep: nmap\'s top 1000 TCP ports plus the service set, the most thorough version detection, service metadata, and on privileged nodes OS detection and a UDP scan.',
    custom: 'Custom: full control over technique, ports, timing, and flags.',
  };
  const PORT_PRESETS = {
    common: '21,22,25,53,80,110,143,443,465,993,995,3306,5432,27017',
    service: '135,139,445,3389,4085,8006,8080,9090',
    web: '80,443,8080,8443,8000,8888',
    db: '3306,5432,1433,1521,6379,27017,5984,9200',
    game: '25565,19132,27015,7777,30120,28015,2456,2457',
    top100: '--top-ports 100',
    top1000: '--top-ports 1000',
    full: '1-65535',
  };

  async function loadSubnets() {
    try {
      const subs = await API.get('/api/subnets');
      const sel = document.getElementById('subnet-select');
      if (!subs.length) { sel.innerHTML = '<option value="">No subnets available</option>'; return; }
      sel.innerHTML = subs.map(s => `<option value="${esc(s.cidr)}">${esc(s.name)} (${esc(s.cidr)})</option>`).join('');
    } catch (e) { toast(e.message, 'err'); }
  }

  async function loadNodes() {
    const field = document.getElementById('nodes-field');
    if (!field) return;
    try {
      const nodes = (await API.get('/api/scanners')).filter(n => n.enabled && n.has_token);
      const hasLocal = nodes.some(n => n.is_local);
      if (!nodes.length || (hasLocal && nodes.length < 2)) return;
      document.getElementById('node-picks').innerHTML = nodes.map(n => `
        <label class="check-opt" style="display:inline-flex;margin:0 16px 6px 0" title="${esc(n.owned === false ? 'Shared by ' + (n.owner || 'another tenant') + ': results land in your tenant' : (n.allowed_subnets.length ? 'Allowlist: ' + n.allowed_subnets.join(', ') : 'Any target'))}">
          <input type="checkbox" class="node-pick" value="${n.id}" ${n.is_local || (!hasLocal && nodes.length === 1) ? 'checked' : ''}>
          <span class="dot-status ${n.online ? 'up' : 'down'}"></span>${esc(n.name)}
          <span class="muted mono" style="font-size:10px">${esc(n.kind)}</span>
          ${n.owned === false ? `<span class="mono" style="font-size:10px;color:var(--cyan)"><i class="fa-solid fa-share-nodes"></i> ${esc(n.owner || 'shared')}</span>` : ''}
        </label>`).join('');
      field.style.display = '';
    } catch (e) { /* no scanner access: keep the classic form */ }
  }

  function selectedNodes() {
    const picks = document.querySelectorAll('.node-pick');
    if (!picks.length) return null;
    return Array.from(picks).filter(p => p.checked).map(p => Number(p.value));
  }

  function target() {
    const type = document.querySelector('input[name=ttype]:checked').value;
    return type === 'subnet' ? document.getElementById('subnet-select').value : document.getElementById('ip-input').value.trim();
  }

  const scanTypeSel = document.getElementById('scan-type');
  if (scanTypeSel) {
  document.querySelectorAll('input[name=ttype]').forEach(r => r.addEventListener('change', () => {
    const isSubnet = document.querySelector('input[name=ttype]:checked').value === 'subnet';
    document.getElementById('subnet-field').style.display = isSubnet ? '' : 'none';
    document.getElementById('ip-field').style.display = isSubnet ? 'none' : '';
  }));

  scanTypeSel.addEventListener('change', () => {
    const isCustom = scanTypeSel.value === 'custom';
    document.getElementById('custom-builder').style.display = isCustom ? '' : 'none';
    document.getElementById('scan-type-hint').textContent = HINTS[scanTypeSel.value] || '';
    if (isCustom) updatePreview();
  });
  }

  function customParams() {
    return {
      technique: document.getElementById('c-technique').value,
      timing: document.getElementById('c-timing').value,
      ping: document.getElementById('c-ping').value,
      port_preset: document.getElementById('c-port-preset').value,
      custom_ports: document.getElementById('c-custom-ports').value.trim(),
      service_detection: document.getElementById('c-service').checked,
      os_detection: document.getElementById('c-os').checked,
      no_dns: document.getElementById('c-nodns').checked,
      version_intensity: Number(document.getElementById('c-intensity').value),
      host_timeout: Number(document.getElementById('c-timeout').value),
      max_retries: Number(document.getElementById('c-retries').value),
    };
  }

  function updatePreview() {
    const p = customParams();
    const parts = ['nmap', p.technique, '-T' + p.timing];
    parts.push({ none: '-Pn', icmp: '-PE', 'tcp-syn': '-PS', 'tcp-ack': '-PA' }[p.ping] || '-Pn');
    if (p.service_detection) parts.push('-sV', '--version-intensity', p.version_intensity);
    if (p.os_detection) parts.push('-O');
    if (p.no_dns) parts.push('-n');
    if (p.custom_ports) parts.push('-p', p.custom_ports);
    else if (PORT_PRESETS[p.port_preset]) parts.push(p.port_preset.startsWith('top') ? PORT_PRESETS[p.port_preset] : '-p ' + PORT_PRESETS[p.port_preset]);
    parts.push('--host-timeout', p.host_timeout + 'm', '--max-retries', p.max_retries);
    parts.push('<target>');
    document.getElementById('cmd-preview').textContent = parts.join(' ');
  }

  if (scanTypeSel) {
  document.querySelectorAll('.cust').forEach(el => {
    el.addEventListener('input', updatePreview);
    el.addEventListener('change', updatePreview);
  });
  document.getElementById('c-intensity').addEventListener('input', () => {
    document.getElementById('c-intensity-val').textContent = document.getElementById('c-intensity').value;
  });

  document.getElementById('start-scan').onclick = async () => {
    const t = target();
    if (!t) { toast('Please choose a target', 'warn'); return; }
    const btn = document.getElementById('start-scan');
    btn.disabled = true;
    try {
      const body = { target: t, scan_type: scanTypeSel.value };
      if (scanTypeSel.value === 'custom') body.scan_params = customParams();
      const nodes = selectedNodes();
      if (nodes !== null) {
        if (!nodes.length) { toast('Pick at least one scanner node', 'warn'); btn.disabled = false; return; }
        body.nodes = nodes;
      }
      await API.post('/api/scans', body);
      toast('Scan queued for ' + t, 'ok');
      loadScans();
    } catch (e) { toast(e.message, 'err'); }
    btn.disabled = false;
  };
  }

  const refreshBtn = document.getElementById('refresh-scans');
  if (refreshBtn) refreshBtn.onclick = loadScans;

  async function loadScans() {
    try {
      const scans = await API.get('/api/scans?limit=50');
      const box = document.getElementById('scans-table');
      if (!scans.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-terminal"></i>No scans yet. Start one above.</div>'; return; }
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>ID</th><th>Target</th><th>Type</th><th>Status</th><th style="min-width:220px">Progress</th><th>Started</th><th style="text-align:right">Info</th></tr></thead><tbody>';
      let active = false;
      scans.forEach(s => {
        if (s.status === 'running' || s.status === 'pending' || s.status === 'reconciling') active = true;
        const barCls = s.status === 'completed' ? 'done' : (s.status === 'failed' ? 'failed' : '');
        html += `<tr>
          <td class="mono">#${s.id}</td>
          <td class="ip-cell">${esc(s.target)}</td>
          <td>${TYPE_BADGE[s.scan_type] || esc(s.scan_type)}${Number(s.multi_node) ? ' <span class="badge badge-cyan" title="Multi-node scan"><i class="fa-solid fa-satellite-dish"></i>Multi</span>' : ''}</td>
          <td>${SCAN_STATUS[s.status] || esc(s.status)}</td>
          <td>
            <div class="progress"><div class="progress-bar ${barCls}" style="width:${s.progress || 0}%"></div></div>
            <div class="progress-text">${esc(s.progress_text || '')}</div>
          </td>
          <td class="muted mono nowrap" style="font-size:12px">${s.started_at ? fmtDate(s.started_at) : '-'}</td>
          <td style="text-align:right"><button class="btn btn-sm btn-ghost btn-icon" title="Scan details" ${act('scanDetails', s.id)}><i class="fa-solid fa-circle-info"></i></button></td>
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
      clearTimeout(refreshTimer);
      if (active) refreshTimer = setTimeout(loadScans, 3000);
    } catch (e) { toast(e.message, 'err'); }
  }

  function paramTable(p) {
    if (!p) return '';
    const rows = [
      ['Technique', p.technique],
      ['Timing', 'T' + p.timing],
      ['Host discovery', p.ping],
      ['Ports', p.custom_ports || p.port_preset],
      ['Service detection', p.service_detection ? 'yes (intensity ' + p.version_intensity + ')' : 'no'],
      ['OS detection', p.os_detection ? 'yes' : 'no'],
      ['DNS resolution', p.no_dns ? 'disabled' : 'enabled'],
      ['Host timeout', p.host_timeout + 'm'],
      ['Max retries', p.max_retries],
    ];
    return '<dl class="kv">' + rows.map(r => `<dt>${esc(r[0])}</dt><dd>${esc(String(r[1]))}</dd>`).join('') + '</dl>';
  }

  function resultsTable(r) {
    if (!r) return '';
    let head = `<div class="stat-grid" style="margin-bottom:16px">
      <div class="stat"><div class="stat-label"><i class="fa-solid fa-crosshairs"></i> Scanned</div><div class="stat-value sm">${r.scanned}</div></div>
      <div class="stat accent-green"><div class="stat-label"><i class="fa-solid fa-circle-check"></i> Hosts Up</div><div class="stat-value sm">${r.hosts_up}</div></div>
      <div class="stat accent-cyan"><div class="stat-label"><i class="fa-solid fa-plug"></i> Open Ports</div><div class="stat-value sm">${r.total_open_ports}</div></div>
    </div>`;
    if (!r.hosts || !r.hosts.length) return head + '<div class="empty" style="padding:20px"><i class="fa-solid fa-ghost"></i>No live hosts found</div>';
    let rows = r.hosts.map(h => {
      const ports = (h.ports || []).map(pt => `<span class="pill-tag" style="color:${pt.proto === 'udp' ? 'var(--amber)' : 'var(--cyan)'};border-color:rgba(77,225,255,0.3)" title="${esc([pt.product, pt.detail].filter(Boolean).join(' - '))}">${Number(pt.port)}/${esc(pt.proto)}${pt.service ? ' ' + esc(pt.service) : ''}</span>`).join(' ') || '<span class="muted">-</span>';
      return `<tr>
        <td class="ip-cell clickable" data-href="/ip/detail?id=${Number(h.id)}">${esc(h.ip)}</td>
        <td>${esc(h.hostname || '') || '<span class="muted">-</span>'}</td>
        <td>${osBadge(h.os)}</td>
        <td>${ports}</td>
      </tr>`;
    }).join('');
    return head + `<div class="table-wrap"><table class="grid"><thead><tr><th>IP</th><th>Hostname</th><th>OS</th><th>Open Ports</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  function nodesTable(list) {
    const rows = list.map(a => `<tr>
      <td style="font-weight:600">${esc(a.name)} <span class="muted mono" style="font-size:10px">${esc(a.kind)}</span></td>
      <td>${SCAN_STATUS[a.status] || esc(a.status)}</td>
      <td style="min-width:160px"><div class="progress"><div class="progress-bar ${a.status === 'completed' ? 'done' : (['failed', 'timeout', 'cancelled'].includes(a.status) ? 'failed' : '')}" style="width:${a.status === 'completed' ? 100 : (a.progress || 0)}%"></div></div>
        <div class="progress-text">${esc(a.ips_done + '/' + a.ips_total + ' IPs')}</div></td>
      <td class="muted mono nowrap" style="font-size:12px">${a.started_at ? fmtDate(a.started_at) : '-'}</td>
      <td class="muted mono nowrap" style="font-size:12px">${a.completed_at ? fmtDate(a.completed_at) : '-'}</td>
      <td class="mono" style="font-size:12px;color:var(--red)">${esc(a.error || '')}</td>
    </tr>`).join('');
    return `<div class="table-wrap"><table class="grid"><thead><tr><th>Node</th><th>Status</th><th>Progress</th><th>Started</th><th>Finished</th><th>Error</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  function portKey(p) { return (p.proto || 'tcp') + '/' + p.port; }

  function cellHtml(obs, rec, allKeys, voters) {
    if (!obs) return '<td class="cell-missing">no data</td>';
    const up = obs.status === 'up';
    const diffStatus = rec && ((rec.status === 'in_use') !== up);
    const keys = (obs.ports || []).filter(p => !p.wrapped).map(portKey);
    const majority = Object.keys(allKeys).filter(k => allKeys[k] * 2 > voters).sort();
    const offMajority = majority.join(',') !== keys.slice().sort().join(',');
    const missing = Object.keys(allKeys).filter(k => !keys.includes(k));
    const ports = (obs.ports || []).map(p => {
      const k = portKey(p);
      const cls = (allKeys[k] || 0) < voters ? ' partial' : '';
      if (p.wrapped) return `<span class="port-pill partial" title="TCP handshake completed, then the connection closed with no banner (nmap: tcpwrapped). Not counted in the reconciled ports.">${esc(k)} handshake</span>`;
      return `<span class="port-pill${cls}" title="${esc([p.service, p.product, p.version].filter(Boolean).join(' ') + (p.banner ? ' | ' + p.banner : ''))}">${esc(k)}${p.service ? ' ' + esc(p.service) : ''}</span>`;
    }).join('');
    const notSeen = missing.length ? `<div class="cell-meta" style="color:var(--amber)">not open here: ${esc(missing.join(', '))}</div>` : '';
    const meta = [obs.latency !== null && obs.latency !== undefined ? obs.latency + ' ms' : null, obs.os && obs.os !== 'unknown' ? obs.os : null, obs.reason || null].filter(Boolean).join(' · ');
    return `<td class="${diffStatus || offMajority ? 'cell-diff' : ''}">
      ${up ? '<span class="badge badge-green"><span class="dot-status up"></span>Up</span>' : '<span class="badge badge-gray">Down</span>'}
      <div>${ports}</div>${notSeen}
      <div class="cell-meta">${esc(meta)}</div></td>`;
  }

  function matrixHtml(c, onlyDiff) {
    const nodes = c.nodes;
    const rows = c.rows.filter(r => !onlyDiff || r.disagree);
    const head = '<th>IP</th>' + nodes.map(n => {
      const p = n.perspective || n.kind;
      const tip = `${p} view of this target (${n.perspective_source || 'kind'}): ${n.perspective_why || ''} · fallback kind ${n.kind}`;
      return `<th class="node-col">${esc(n.name)} <span class="badge ${PERSPECTIVE_BADGE[p] || 'badge-gray'}" style="font-size:9px;padding:1px 5px" title="${esc(tip)}">${esc(p)}${n.perspective_source === 'override' ? ' *' : ''}</span><div class="cell-meta">${esc(n.status)}</div></th>`;
    }).join('')
      + `<th class="node-col">Reconciled<div class="cell-meta">${esc(c.consensus)}${c.provisional ? ' · provisional' : ''}</div></th>`;
    if (!rows.length) {
      return `<div class="empty" style="padding:24px"><i class="fa-solid ${onlyDiff ? 'fa-handshake' : 'fa-ghost'}"></i>${onlyDiff ? 'All nodes agree on every IP.' : 'No node saw any host up.'}</div>`;
    }
    const body = rows.map(r => {
      const allKeys = {};
      Object.values(r.cells).forEach(o => (o.ports || []).filter(p => !p.wrapped).forEach(p => { allKeys[portKey(p)] = (allKeys[portKey(p)] || 0) + 1; }));
      const voters = Object.keys(r.cells).length;
      const rec = r.reconciled;
      const recPorts = rec ? (rec.ports || []).map(p => `<span class="port-pill${p.seen_by < p.nodes ? ' partial' : ''}">${esc(portKey(p))} <span class="seen">${p.seen_by}/${p.nodes}</span></span>`).join('') : '';
      const recCell = rec ? `<td class="reconciled">${statusBadge(rec.status)}<div class="cell-meta">up on ${rec.up}/${rec.total} · ${esc(rec.rule)}</div><div>${recPorts}</div></td>` : '<td class="reconciled cell-missing">pending</td>';
      return `<tr class="${r.disagree ? 'row-diff' : ''}"><td class="ip-cell">${esc(r.ip)}${r.disagree ? '<div class="cell-meta" style="color:var(--magenta)"><i class="fa-solid fa-code-compare"></i> disagreement</div>' : ''}</td>`
        + nodes.map(n => cellHtml(r.cells[String(n.node_id)], rec, allKeys, voters)).join('') + recCell + '</tr>';
    }).join('');
    return `<div class="table-wrap"><table class="grid matrix"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
  }

  async function loadComparison(m, id) {
    const box = m.querySelector('[data-panel="cmp"]');
    try {
      const c = await API.get('/api/scans/' + id + '/comparison');
      const render = () => {
        const only = box.querySelector('#cmp-only') ? box.querySelector('#cmp-only').checked : c.disagreements > 0;
        box.innerHTML = `
          <div class="flex-between" style="margin-bottom:12px;flex-wrap:wrap;gap:10px">
            <div class="matrix-legend">
              <span><span class="swatch" style="background:var(--magenta)"></span>${c.disagreements} IP${c.disagreements === 1 ? '' : 's'} with disagreements</span>
              <span><span class="swatch" style="background:rgba(255,138,85,0.35)"></span>node differs from the majority</span>
              <span><span class="swatch" style="border:1px solid var(--amber)"></span>port not open from every node</span>
              <span>${c.rows.length} IPs shown${c.quiet ? ', ' + c.quiet + ' down everywhere hidden' : ''}</span>
            </div>
            <label class="check-opt"><input type="checkbox" id="cmp-only" ${only ? 'checked' : ''}> Disagreements only</label>
          </div>
          ${matrixHtml(c, only)}`;
        box.querySelector('#cmp-only').onchange = render;
      };
      render();
    } catch (e) {
      box.innerHTML = `<div class="empty" style="padding:24px"><i class="fa-solid fa-lock"></i>${esc(e.message)}</div>`;
    }
  }

  window.scanDetails = async function (id, tab) {
    try {
      const s = await API.get('/api/scans/' + id);
      const dur = (s.started_at && s.completed_at)
        ? Math.max(0, Math.round((new Date(s.completed_at.replace(' ', 'T') + 'Z') - new Date(s.started_at.replace(' ', 'T') + 'Z')) / 1000)) + 's'
        : (s.started_at ? 'in progress' : '-');
      const overview = `
        <dl class="kv">
          <dt>Scan ID</dt><dd>#${s.id}</dd>
          <dt>Target</dt><dd>${esc(s.target)}</dd>
          <dt>Type</dt><dd>${esc(s.scan_type)}</dd>
          <dt>Status</dt><dd>${SCAN_STATUS[s.status] || esc(s.status)}</dd>
          <dt>Progress</dt><dd>${s.progress || 0}%</dd>
          <dt>Duration</dt><dd>${dur}</dd>
          <dt>Started</dt><dd>${s.started_at ? fmtDate(s.started_at) : '-'}</dd>
          <dt>Completed</dt><dd>${s.completed_at ? fmtDate(s.completed_at) : '-'}</dd>
        </dl>
        <div class="field mt-16"><label>Latest Progress</label>
          <div class="input mono" style="min-height:auto;white-space:pre-wrap">${esc(s.progress_text || '(none)')}</div></div>
        ${s.error_message ? `<div class="field"><label>Error</label><div class="input mono" style="color:var(--red);white-space:pre-wrap">${esc(s.error_message)}</div></div>` : ''}`;

      const hasResults = s.result_summary && s.result_summary.hosts !== undefined;
      const hasParams = s.scan_params && typeof s.scan_params === 'object';
      const nmapOut = (s.result_summary && s.result_summary.nmap_output) ? s.result_summary.nmap_output : '';
      const hasNmap = nmapOut.trim() !== '';

      const multi = Number(s.multi_node) === 1;
      let body = '<div class="tabs">';
      body += '<div class="tab active" data-tab="ov">Overview</div>';
      if (multi) body += '<div class="tab" data-tab="nodes">Nodes</div><div class="tab" data-tab="cmp">Comparison</div>';
      if (hasResults) body += '<div class="tab" data-tab="res">Results</div>';
      if (hasParams) body += '<div class="tab" data-tab="par">Parameters</div>';
      if (hasNmap) body += '<div class="tab" data-tab="raw">Nmap Output</div>';
      body += '</div>';
      body += `<div data-panel="ov">${overview}</div>`;
      if (multi) {
        body += `<div data-panel="nodes" style="display:none">${s.consensus ? `<div class="matrix-legend">Consensus mode: <span class="badge badge-magenta">${esc(s.consensus)}</span></div>` : ''}${nodesTable(s.assignments || [])}</div>`;
        body += '<div data-panel="cmp" style="display:none"><div class="loading"><span class="spinner"></span> Loading comparison</div></div>';
      }
      if (hasResults) body += `<div data-panel="res" style="display:none">${resultsTable(s.result_summary)}</div>`;
      if (hasParams) body += `<div data-panel="par" style="display:none">${paramTable(s.scan_params)}</div>`;
      if (hasNmap) body += `<div data-panel="raw" style="display:none"><pre class="nmap-output">${esc(nmapOut)}</pre></div>`;

      const m = Modal.open('Scan #' + s.id + ' Details', body,
        `<button class="btn btn-ghost" data-action="closeModal">Close</button>`, multi ? { xl: true } : { large: true });
      const show = (name) => {
        m.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.getAttribute('data-tab') === name));
        m.querySelectorAll('[data-panel]').forEach(p => p.style.display = p.getAttribute('data-panel') === name ? '' : 'none');
      };
      m.querySelectorAll('.tab').forEach(t => t.onclick = () => show(t.getAttribute('data-tab')));
      if (multi) loadComparison(m, s.id);
      if (tab && m.querySelector(`.tab[data-tab="${tab}"]`)) show(tab);
    } catch (e) { toast(e.message, 'err'); }
  };

  if (scanTypeSel) { loadSubnets(); loadNodes(); }
  loadScans();
  const deep = new URLSearchParams(window.location.search);
  if (deep.get('id')) window.scanDetails(Number(deep.get('id')), deep.get('tab') || undefined);
  onAction('scanDetails', (...a) => window.scanDetails(...a));
})();
