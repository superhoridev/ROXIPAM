'use strict';
(function () {
  const page = document.getElementById('exposure-page');
  const canWrite = page.dataset.canWrite === '1';
  const SEV = { alert: ['badge-red', 'fa-triangle-exclamation', 'Alert'], warn: ['badge-amber', 'fa-circle-exclamation', 'Warn'], info: ['badge-cyan', 'fa-circle-info', 'Info'] };
  const KIND = { exposed_sensitive: 'Exposed sensitive', new_external: 'New external', internal_only: 'Internal only' };
  const STATE = { open: 'badge-amber', accepted: 'badge-gray', resolved: 'badge-green' };
  const CELL = { open: 'Open', not_open: 'Closed / filtered', no_result: 'No result', failed: 'Node failed', timeout: 'Node timed out', cancelled: 'Cancelled' };
  let findings = [];
  const selected = new Set();
  const BULK_MAX = 500;
  const BULK = {
    accept: { verb: 'Accept as intended', done: 'accepted', icon: 'fa-check', title: n => `Accept ${n} as intended`, lede: n => `${n === 1 ? 'is' : 'are'} accepted as intended exposure. A later service change still re-alerts.` },
    acknowledge: { verb: 'Acknowledge', done: 'acknowledged', icon: 'fa-eye', title: n => `Acknowledge ${n}`, lede: n => `${n === 1 ? 'is' : 'are'} marked acknowledged and stay${n === 1 ? 's' : ''} open.` },
  };
  const SKIP = { already_accepted: 'already accepted', already_acknowledged: 'already acknowledged', resolved: 'resolved', internal_only: 'internal only', not_found: 'no longer exists' };

  const sevBadge = s => { const x = SEV[s] || SEV.info; return `<span class="badge ${x[0]}"><i class="fa-solid ${x[1]}"></i> ${x[2]}</span>`; };
  const confBadge = c => c === 'handshake'
    ? '<span class="badge badge-magenta" title="The TCP handshake completed but nothing identified the service: the real service, a proxy or a tarpit">Handshake, no banner</span>'
    : '<span class="badge badge-green" title="nmap identified the service or it sent a banner">Service identified</span>';
  const perspBadge = perspectiveBadge;
  const byLine = (verb, user, at) => `${verb} by ${esc(user || 'deleted user')} <span title="${esc(fmtDate(at))}">${fmtRel(at)}</span>`;
  const reasonLine = t => t ? `<br><span class="muted">${esc(t)}</span>` : '';
  const when = s => s ? `<span title="${esc(fmtDate(s))}">${fmtRel(s)}</span>` : '<span class="muted">never</span>';
  const noteField = id => `<div class="field mt-16"><label for="${id}">Note or reason <span class="muted">(optional)</span></label><textarea class="input" id="${id}" rows="2" maxlength="500" placeholder="Why this is acknowledged or intended"></textarea></div>`;
  const findingsWord = n => n === 1 ? 'finding' : 'findings';

  function stats(c) {
    const cards = [
      ['Alerts', c.alert, 'fa-triangle-exclamation', 'accent-red', 'sensitive ports open from outside'],
      ['Warnings', c.warn, 'fa-circle-exclamation', 'accent-amber', 'SSH and newly external ports'],
      ['Handshake only', c.handshake, 'fa-plug-circle-exclamation', '', 'open findings with no banner'],
      ['Internal only', c.internal_only, 'fa-shield-halved', 'accent-green', 'open inside, closed outside'],
      ['Accepted', c.accepted, 'fa-check', 'accent-cyan', 'intended exposure'],
    ];
    document.getElementById('ex-stats').innerHTML = cards.map(([l, v, i, cls, foot]) => `
      <div class="stat ${cls}"><div class="stat-label"><i class="fa-solid ${i}"></i> ${l}</div><div class="stat-value">${v ?? 0}</div><div class="stat-foot">${foot}</div></div>`).join('')
      + `<div class="stat"><div class="stat-label"><i class="fa-solid fa-clock"></i> Last external check</div><div class="stat-value sm" style="font-size:18px">${c.last_external_check ? fmtRel(c.last_external_check) : 'never'}</div><div class="stat-foot">${c.last_external_check ? esc(fmtDate(c.last_external_check)) : 'no scan with an external node yet'}</div></div>`;
  }

  function outsideSummary(f) {
    const nodes = (f.evidence && f.evidence.nodes) || [];
    const ext = nodes.filter(n => n.perspective === 'external' && n.state !== 'failed' && n.state !== 'timeout' && n.state !== 'cancelled');
    const open = ext.filter(n => n.state === 'open');
    return `<span class="mono">${open.length}/${ext.length}</span> <span class="muted" style="font-size:12px">${esc(open.map(n => n.name).join(', ') || 'none')}</span>`;
  }

  async function loadFindings() {
    const q = new URLSearchParams({ state: document.getElementById('ex-state').value });
    ['ex-sev:severity', 'ex-kind:kind', 'ex-subnet:subnet_id'].forEach(p => { const [id, k] = p.split(':'); const v = document.getElementById(id).value; if (v) q.set(k, v); });
    const box = document.getElementById('ex-findings');
    try {
      const d = await API.get('/api/exposure/findings?' + q.toString());
      findings = d.findings;
      stats(d.counts);
      const visible = new Set(findings.map(f => f.id));
      [...selected].forEach(id => { if (!visible.has(id)) selected.delete(id); });
      if (!findings.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-shield-halved"></i>No findings match. Findings appear after a scan that includes at least one external node.</div>'; syncSelection(); return; }
      box.innerHTML = '<div class="table-wrap"><table class="grid ex-findings"><thead><tr>' + (canWrite ? '<th class="sel-col"><label class="sel-hit" title="Select all shown"><input type="checkbox" id="ex-sel-all" aria-label="Select all shown findings"></label></th>' : '') + '<th>Severity</th><th>Endpoint</th><th>Finding</th><th>Open from outside</th><th>Service</th><th>First seen</th><th>Last seen</th><th>State</th><th></th></tr></thead><tbody>'
        + findings.map(f => `<tr class="clickable" data-id="${f.id}">
          ${canWrite ? `<td class="sel-col"><label class="sel-hit"><input type="checkbox" class="ex-sel" data-sel="${f.id}" aria-label="Select ${esc(f.ip)}:${f.port}"></label></td>` : ''}
          <td>${sevBadge(f.severity)}</td>
          <td><div class="mono" style="font-weight:600">${esc(f.ip)}:${f.port}</div><div class="cell-meta">${esc(f.label || '')}${f.subnet_name ? ' · ' + esc(f.subnet_name) : ''}</div></td>
          <td><div>${KIND[f.kind] || esc(f.kind)}</div><div style="margin-top:4px">${f.kind === 'internal_only' ? '' : confBadge(f.confidence)}</div></td>
          <td>${outsideSummary(f)}</td>
          <td class="mono" style="font-size:12px;max-width:260px">${esc(f.service || '-')}${f.banner ? `<div class="cell-meta" title="${esc(f.banner)}">${esc(f.banner.slice(0, 60))}</div>` : ''}</td>
          <td class="nowrap">${when(f.first_seen)}</td>
          <td class="nowrap">${when(f.last_seen)}</td>
          <td><span class="badge ${STATE[f.state]}">${esc(f.state)}</span>${f.state === 'accepted' && f.accepted_at ? `<div class="cell-meta">${byLine('accepted', f.accepted_by_name, f.accepted_at)}</div>` : ''}${f.acked_at && f.state === 'open' ? `<div class="cell-meta"><i class="fa-solid fa-eye"></i> ${byLine('acknowledged', f.acked_by_name, f.acked_at)}</div>` : ''}${f.resolved_at ? `<div class="cell-meta">resolved ${fmtRel(f.resolved_at)}</div>` : ''}</td>
          <td style="text-align:right"><button class="btn btn-sm btn-ghost btn-icon" data-open="${f.id}" title="Evidence" aria-label="Evidence for ${esc(f.ip)}:${f.port}"><i class="fa-solid fa-magnifying-glass"></i></button></td>
        </tr>`).join('') + '</tbody></table></div>';
      box.querySelectorAll('tr[data-id]').forEach(tr => { tr.onclick = () => openFinding(+tr.dataset.id); });
      box.querySelectorAll('.sel-hit').forEach(l => { l.onclick = e => e.stopPropagation(); });
      box.querySelectorAll('.ex-sel').forEach(cb => {
        cb.onchange = () => { if (cb.checked) selected.add(+cb.dataset.sel); else selected.delete(+cb.dataset.sel); syncSelection(); };
      });
      const all = document.getElementById('ex-sel-all');
      if (all) all.onchange = () => { findings.forEach(f => { if (all.checked) selected.add(f.id); else selected.delete(f.id); }); syncSelection(); };
      syncSelection();
    } catch (e) { findings = []; clearSelection(); box.innerHTML = `<div class="empty"><i class="fa-solid fa-lock"></i>${esc(e.message)}</div>`; }
  }

  function evidenceTable(ev) {
    if (!ev || !ev.nodes) return '<div class="empty">No evidence recorded</div>';
    const rows = ev.nodes.map(n => {
      const svc = [n.service, n.product, n.version, n.extrainfo].filter(Boolean).join(' ');
      const state = n.state === 'open'
        ? `<span class="badge ${n.perspective === 'external' ? 'badge-red' : 'badge-green'}">Open</span> ${n.confidence === 'handshake' ? '<span class="badge badge-magenta">handshake only</span>' : ''}`
        : `<span class="badge badge-gray">${esc(CELL[n.state] || n.state)}</span>`;
      return `<tr>
        <td style="font-weight:600">${esc(n.name)}</td>
        <td>${perspBadge(n.perspective, n.source)}<div class="cell-meta" style="max-width:260px">${esc(n.why || '')}</div></td>
        <td>${state}${n.host ? `<div class="cell-meta">host ${esc(n.host)}</div>` : ''}</td>
        <td class="mono" style="font-size:12px">${esc(svc || (n.state === 'open' ? 'no service identified' : '-'))}${n.banner ? `<div class="cell-meta">banner: ${esc(n.banner)}</div>` : ''}</td>
      </tr>`;
    }).join('');
    return `<div class="table-wrap"><table class="grid matrix"><thead><tr><th>Node</th><th>Perspective</th><th>State</th><th>Service / banner</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  window.openFinding = async function (id) {
    let f;
    try { f = await API.get('/api/exposure/findings/' + id); } catch (e) { toast(e.message, 'err'); return; }
    const ev = f.evidence || {};
    const pol = ev.policy || {};
    const prev = ev.previous_external;
    const policyText = pol.status === 'sensitive' ? `sensitive (${esc(pol.scope)} rule${pol.label ? ', ' + esc(pol.label) : ''})` : pol.status === 'allowed' ? `allowed public (${esc(pol.scope)} rule)` : 'not in the sensitive list';
    const body = `
      <div class="flex" style="gap:8px;flex-wrap:wrap;margin-bottom:14px">${sevBadge(f.severity)} <span class="badge badge-gray">${KIND[f.kind] || esc(f.kind)}</span> ${f.kind === 'internal_only' ? '' : confBadge(f.confidence)} <span class="badge ${STATE[f.state]}">${esc(f.state)}</span></div>
      <dl class="kv" style="margin-bottom:18px">
        <dt>Endpoint</dt><dd>${esc(f.ip)}:${f.port}/${esc(f.proto)}${f.ip_id ? ` · <a href="/ip/detail?id=${f.ip_id}">IP detail</a>` : ''}</dd>
        <dt>Subnet</dt><dd>${f.subnet_name ? esc(f.subnet_name) + ' (' + esc(f.subnet_cidr) + ')' : '-'}</dd>
        <dt>Policy</dt><dd>${policyText}</dd>
        <dt>Service</dt><dd>${esc(f.service || '-')}${f.banner ? '<br><span class="muted">banner: ' + esc(f.banner) + '</span>' : ''}</dd>
        <dt>First seen</dt><dd>${esc(fmtDate(f.first_seen))}</dd>
        <dt>Last seen</dt><dd>${esc(fmtDate(f.last_seen))}</dd>
        ${f.kind === 'new_external' && prev ? `<dt>Before</dt><dd>${prev.open ? 'open' : 'not open'} from outside at ${esc(fmtDate(prev.checked_at))}</dd>` : ''}
        ${f.resolved_at ? `<dt>Resolved</dt><dd>${esc(fmtDate(f.resolved_at))}</dd>` : ''}
        ${f.acked_at ? `<dt>Acknowledged</dt><dd>Acknowledged by ${esc(f.acked_by_name || 'deleted user')} ${esc(fmtDate(f.acked_at))}${reasonLine(f.ack_note)}</dd>` : ''}
        ${f.accepted_at ? `<dt>Accepted</dt><dd>Accepted by ${esc(f.accepted_by_name || 'deleted user')} ${esc(fmtDate(f.accepted_at))}${reasonLine(f.accept_reason)}</dd>` : ''}
        <dt>Group key</dt><dd>${esc(f.group_key)}</dd>
      </dl>
      ${f.confidence === 'handshake' && f.kind !== 'internal_only' ? '<p class="muted" style="font-size:13px;margin:0 0 12px">The connection completed but nothing identified the service. It can be the real service holding its greeting, a load balancer or proxy with no backend, or a tarpit. Treat it as reachable until you know otherwise.</p>' : ''}
      <div class="panel-title" style="margin-bottom:10px"><i class="fa-solid fa-table-cells"></i> Evidence from scan #${ev.job_id ?? '-'}<span class="muted mono" style="font-size:11px;margin-left:8px;text-transform:none">${esc(ev.scan_type || '')}${ev.version_detection === false ? ', no version detection' : ''} · ${ev.checked_at ? esc(fmtDate(ev.checked_at)) : ''}</span></div>
      ${evidenceTable(ev)}
      <div class="mt-16"><button class="btn btn-sm btn-ghost" id="fx-persp-btn"><i class="fa-solid fa-binoculars"></i> Node perspectives for ${esc(f.ip)}${canWrite ? ' and overrides' : ''}</button><div id="fx-persp" class="mt-16" style="display:none"></div></div>
      ${canWrite && f.state !== 'resolved' && f.kind !== 'internal_only' ? noteField('fx-text') : ''}`;
    let foot = '<button class="btn btn-ghost" id="fx-close">Close</button>';
    if (canWrite && f.kind !== 'internal_only') {
      if (f.state === 'open') foot += `<button class="btn btn-ghost" id="fx-ack"><i class="fa-solid fa-eye"></i> Acknowledge</button><button class="btn btn-primary" id="fx-accept"><i class="fa-solid fa-check"></i> Accept as intended</button>`;
      if (f.state === 'accepted') foot += '<button class="btn btn-danger" id="fx-reopen"><i class="fa-solid fa-rotate-left"></i> Reopen</button>';
    }
    const m = Modal.open(`${f.ip}:${f.port} ${f.label ? '· ' + f.label : ''}`, body, foot, { xl: true });
    m.querySelector('#fx-close').onclick = () => Modal.close();
    m.querySelector('#fx-persp-btn').onclick = () => {
      const box = m.querySelector('#fx-persp');
      box.style.display = '';
      box.innerHTML = '<div class="loading"><span class="spinner"></span></div>';
      PerspectivePanel.render(box, f.ip);
    };
    const act = (sel, path, key) => {
      const b = m.querySelector(sel); if (!b) return;
      b.onclick = async () => {
        const t = m.querySelector('#fx-text'); const v = t ? t.value.trim() : '';
        try { await API.post(`/api/exposure/findings/${f.id}/${path}`, key ? { [key]: v } : {}); toast('Saved', 'ok'); Modal.close(); loadFindings(); } catch (e) { toast(e.message, 'err'); }
      };
    };
    act('#fx-ack', 'acknowledge', 'note');
    act('#fx-accept', 'accept', 'reason');
    act('#fx-reopen', 'reopen', null);
  };

  function syncSelection() {
    const bar = document.getElementById('ex-bulk');
    if (!bar) return;
    const n = selected.size;
    document.querySelectorAll('#ex-findings .ex-sel').forEach(cb => {
      cb.checked = selected.has(+cb.dataset.sel);
      cb.closest('tr').classList.toggle('is-selected', cb.checked);
    });
    const all = document.getElementById('ex-sel-all');
    if (all) {
      const shown = findings.filter(f => selected.has(f.id)).length;
      all.checked = shown > 0 && shown === findings.length;
      all.indeterminate = shown > 0 && shown < findings.length;
    }
    document.getElementById('ex-bulk-count').textContent = n;
    document.getElementById('ex-bulk-noun').textContent = n === 1 ? 'finding selected' : 'findings selected';
    bar.hidden = n === 0;
    document.body.classList.toggle('has-bulk-bar', n > 0);
  }

  function clearSelection() { selected.clear(); syncSelection(); }

  function bulkSkipReason(f, action) {
    if (f.kind === 'internal_only') return 'internal_only';
    if (f.state === 'resolved') return 'resolved';
    if (f.state === 'accepted') return 'already_accepted';
    if (action === 'acknowledge' && f.acked_at) return 'already_acknowledged';
    return null;
  }

  const reasonSummary = counts => Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([r, n]) => `${n} ${SKIP[r] || r.replace(/_/g, ' ')}`).join(', ');

  const skipWhy = reasons => { const keys = Object.keys(reasons); return keys.length === 1 ? SKIP[keys[0]] || keys[0].replace(/_/g, ' ') : reasonSummary(reasons); };

  function bulkSummary(action, updated, skipped, reasons) {
    const head = `${updated} ${BULK[action].done}`;
    return skipped ? `${head}, ${skipped} skipped (${skipWhy(reasons)})` : head;
  }

  function bulkModal(action) {
    const a = BULK[action];
    const ids = [...selected];
    const byId = new Map(findings.map(f => [f.id, f]));
    const preview = {};
    ids.forEach(id => { const f = byId.get(id); const r = f ? bulkSkipReason(f, action) : 'not_found'; if (r) preview[r] = (preview[r] || 0) + 1; });
    const skipN = Object.values(preview).reduce((x, y) => x + y, 0);
    const doN = ids.length - skipN;
    const body = `
      <p class="bulk-lede">${doN ? `<b>${doN}</b> ${findingsWord(doN)} ${a.lede(doN)} The note is saved on each one, and each gets its own audit entry.` : `None of the selected findings can be ${a.done}.`}</p>
      ${skipN ? `<p class="bulk-skip"><i class="fa-solid fa-forward"></i> ${skipN} of ${ids.length} selected will be skipped (${esc(skipWhy(preview))}).</p>` : ''}
      ${noteField('bx-text')}`;
    const foot = `<button class="btn btn-ghost" id="bx-cancel">Cancel</button><button class="btn btn-primary" id="bx-go"${doN ? '' : ' disabled'}><i class="fa-solid ${a.icon}"></i> ${esc(a.title(doN))}</button>`;
    const m = Modal.open(`${a.verb}: ${ids.length} selected`, body, foot);
    m.querySelector('#bx-cancel').onclick = () => Modal.close();
    m.querySelector('#bx-go').onclick = async () => {
      const go = m.querySelector('#bx-go');
      go.disabled = true;
      const note = m.querySelector('#bx-text').value.trim();
      let updated = 0, skipped = 0;
      const reasons = {};
      try {
        for (let i = 0; i < ids.length; i += BULK_MAX) {
          const r = await API.post('/api/exposure/findings/bulk', { action, ids: ids.slice(i, i + BULK_MAX), note });
          updated += r.updated; skipped += r.skipped;
          Object.entries(r.skipped_reasons || {}).forEach(([k, v]) => { reasons[k] = (reasons[k] || 0) + v; });
        }
      } catch (e) {
        toast(e.message, 'err');
        if (updated || skipped) { Modal.close(); clearSelection(); loadFindings(); } else go.disabled = false;
        return;
      }
      Modal.close();
      toast(bulkSummary(action, updated, skipped, reasons), updated ? 'ok' : 'warn');
      clearSelection();
      loadFindings();
    };
  }

  if (canWrite) {
    const bar = el('div', 'bulk-bar');
    bar.id = 'ex-bulk';
    bar.hidden = true;
    bar.setAttribute('role', 'region');
    bar.setAttribute('aria-label', 'Bulk actions');
    bar.innerHTML = `
      <div class="bulk-count" aria-live="polite"><span class="bulk-num" id="ex-bulk-count">0</span><span id="ex-bulk-noun">findings selected</span></div>
      <div class="bulk-actions">
        <button class="btn btn-ghost" id="ex-bulk-ack"><i class="fa-solid fa-eye"></i> Acknowledge</button>
        <button class="btn btn-primary" id="ex-bulk-accept"><i class="fa-solid fa-check"></i> Accept as intended</button>
      </div>
      <button class="btn btn-ghost btn-sm bulk-clear" id="ex-bulk-clear"><i class="fa-solid fa-xmark"></i> Clear</button>`;
    document.body.appendChild(bar);
    bar.querySelector('#ex-bulk-ack').onclick = () => bulkModal('acknowledge');
    bar.querySelector('#ex-bulk-accept').onclick = () => bulkModal('accept');
    bar.querySelector('#ex-bulk-clear').onclick = clearSelection;
  }

  let subnets = [];
  async function loadSubnets() {
    try { subnets = await API.get('/api/subnets'); } catch (e) { subnets = []; }
    const sel = document.getElementById('ex-subnet');
    sel.innerHTML = '<option value="">All subnets</option>' + subnets.map(s => `<option value="${s.id}">${esc(s.name)} (${esc(s.cidr)})</option>`).join('');
  }

  async function loadPolicy() {
    const box = document.getElementById('ex-policy');
    try {
      const d = await API.get('/api/exposure/policy');
      if (!d.rules.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-list-check"></i>No rules: nothing counts as sensitive.</div>'; return; }
      box.innerHTML = '<div class="table-wrap"><table class="grid"><thead><tr><th>Scope</th><th>Applies to</th><th>Ports</th><th>Rule</th><th>Severity</th><th>Name</th><th>Note</th>' + (canWrite ? '<th style="text-align:right">Actions</th>' : '') + '</tr></thead><tbody>'
        + d.rules.map(r => `<tr>
          <td><span class="badge badge-gray">${esc(r.scope)}</span></td>
          <td class="mono" style="font-size:12px">${r.scope === 'global' ? 'everything' : r.scope === 'subnet' ? esc((r.subnet_name || '#' + r.subnet_id) + ' ' + (r.subnet_cidr || '')) : esc(r.ip)}</td>
          <td class="mono">${r.port_from === r.port_to ? r.port_from : r.port_from + '-' + r.port_to}</td>
          <td>${r.action === 'allow' ? '<span class="badge badge-green">allowed public</span>' : '<span class="badge badge-red">sensitive</span>'}</td>
          <td>${r.action === 'allow' ? '<span class="muted">-</span>' : sevBadge(r.severity)}</td>
          <td>${esc(r.custom_name || r.label || '')}${r.custom_name && r.label && r.custom_name !== r.label ? `<div class="cell-meta">rule: ${esc(r.label)}</div>` : ''}</td>
          <td class="muted" style="font-size:12px">${esc(r.note || '')}</td>
          ${canWrite ? `<td><div class="cell-actions"><button class="btn btn-sm btn-ghost btn-icon" title="Edit" data-edit="${r.id}"><i class="fa-solid fa-pen"></i></button><button class="btn btn-sm btn-danger btn-icon" title="Delete" data-del="${r.id}"><i class="fa-solid fa-trash"></i></button></div></td>` : ''}
        </tr>`).join('') + '</tbody></table></div>';
      box.querySelectorAll('[data-edit]').forEach(b => { b.onclick = () => ruleModal(d.rules.find(r => r.id === +b.dataset.edit)); });
      box.querySelectorAll('[data-del]').forEach(b => {
        b.onclick = async () => {
          if (!await confirmAction('Delete rule', 'Delete this policy rule? It applies from the next scan.', 'Delete')) return;
          try { await API.del('/api/exposure/policy/' + b.dataset.del); toast('Rule deleted', 'ok'); loadPolicy(); } catch (e) { toast(e.message, 'err'); }
        };
      });
    } catch (e) { box.innerHTML = `<div class="empty"><i class="fa-solid fa-lock"></i>${esc(e.message)}</div>`; }
  }

  function ruleModal(r) {
    r = r || { scope: 'global', action: 'sensitive', severity: 'alert', port_from: '', port_to: '', label: '', note: '', ip: '', subnet_id: '' };
    const ports = r.port_from === '' ? '' : (r.port_from === r.port_to ? String(r.port_from) : r.port_from + '-' + r.port_to);
    const body = `
      <div class="form-row">
        <div class="field"><label>Scope</label><select class="select" id="rf-scope"><option value="global">Global</option><option value="subnet">Subnet</option><option value="ip">Single IP</option></select></div>
        <div class="field" id="rf-subnet-f"><label>Subnet</label><select class="select" id="rf-subnet">${subnets.map(s => `<option value="${s.id}">${esc(s.name)} (${esc(s.cidr)})</option>`).join('')}</select></div>
        <div class="field" id="rf-ip-f"><label>IP address</label><input class="input mono" id="rf-ip" value="${esc(r.ip || '')}" placeholder="203.0.113.10"></div>
      </div>
      <div class="form-row">
        <div class="field"><label>Port or range <span class="req">*</span></label><input class="input mono" id="rf-ports" value="${esc(ports)}" placeholder="3306 or 4081-4085"></div>
        <div class="field"><label>Rule</label><select class="select" id="rf-action"><option value="sensitive">Sensitive: must not be public</option><option value="allow">Allowed public (exception)</option></select></div>
      </div>
      <div class="form-row">
        <div class="field" id="rf-sev-f"><label>Severity</label><select class="select" id="rf-sev"><option value="alert">Alert</option><option value="warn">Warn</option></select></div>
        <div class="field"><label>Name</label><input class="input" id="rf-label" value="${esc(r.label || '')}" placeholder="Shown when no custom port name exists"></div>
      </div>
      <div class="field"><label>Note</label><input class="input" id="rf-note" value="${esc(r.note || '')}" placeholder="Why this rule exists"></div>`;
    const m = Modal.open(r.id ? 'Edit rule' : 'Add rule', body, '<button class="btn btn-ghost" id="rf-cancel">Cancel</button><button class="btn btn-primary" id="rf-save">Save</button>', { large: true });
    const $ = s => m.querySelector(s);
    $('#rf-scope').value = r.scope; $('#rf-action').value = r.action; $('#rf-sev').value = r.severity || 'alert';
    if (r.subnet_id) $('#rf-subnet').value = r.subnet_id;
    const sync = () => {
      $('#rf-subnet-f').style.display = $('#rf-scope').value === 'subnet' ? '' : 'none';
      $('#rf-ip-f').style.display = $('#rf-scope').value === 'ip' ? '' : 'none';
      $('#rf-sev-f').style.visibility = $('#rf-action').value === 'allow' ? 'hidden' : '';
    };
    $('#rf-scope').onchange = sync; $('#rf-action').onchange = sync; sync();
    $('#rf-cancel').onclick = () => Modal.close();
    $('#rf-save').onclick = async () => {
      const payload = { scope: $('#rf-scope').value, subnet_id: +$('#rf-subnet').value || null, ip: $('#rf-ip').value.trim(), ports: $('#rf-ports').value.trim(), action: $('#rf-action').value, severity: $('#rf-sev').value, label: $('#rf-label').value.trim(), note: $('#rf-note').value.trim() };
      try {
        if (r.id) await API.put('/api/exposure/policy/' + r.id, payload); else await API.post('/api/exposure/policy', payload);
        toast('Rule saved', 'ok'); Modal.close(); loadPolicy();
      } catch (e) { toast(e.message, 'err'); }
    };
  }

  async function loadCoverage() {
    const box = document.getElementById('ex-coverage');
    try {
      const d = await API.get('/api/exposure/coverage');
      const sched = d.auto_scan.enabled && d.auto_scan.interval !== 'disabled' ? `every ${esc(d.auto_scan.interval)}` : 'auto-scan off';
      box.innerHTML = '<div class="table-wrap"><table class="grid"><thead><tr><th>Subnet</th><th>Scheduled scan runs on</th><th>Last scan</th><th>Last external check</th><th>Open findings</th></tr></thead><tbody>'
        + d.subnets.map(s => `<tr class="clickable" onclick="window.location='/subnets/detail?id=${s.id}#scanning'">
          <td><div style="font-weight:600">${esc(s.name)}</div><div class="cell-meta mono">${esc(s.cidr)}</div></td>
          <td>${s.auto_scan_nodes.map(n => `<span class="pill-tag">${esc(n)}</span>`).join('')}${s.auto_scan_external ? '<span class="badge badge-amber">+ external nodes</span>' : ''}<div class="cell-meta">${sched}</div></td>
          <td class="nowrap">${when(s.last_scan_at)}</td>
          <td class="nowrap">${s.last_external_scan_at ? when(s.last_external_scan_at) : '<span class="badge badge-gray">never</span>'}</td>
          <td>${s.open ? `<span class="badge badge-red">${s.open}</span>` : '<span class="muted">0</span>'}</td>
        </tr>`).join('') + '</tbody></table></div>';
    } catch (e) { box.innerHTML = `<div class="empty"><i class="fa-solid fa-lock"></i>${esc(e.message)}</div>`; }
  }

  const loaders = { findings: loadFindings, policy: loadPolicy, coverage: loadCoverage };
  function show(tab) {
    document.querySelectorAll('#ex-tabs .tab').forEach(t => t.classList.toggle('active', t.dataset.tab === tab));
    document.querySelectorAll('#exposure-page [data-panel]').forEach(p => { p.style.display = p.dataset.panel === tab ? '' : 'none'; });
    if (tab !== 'findings') clearSelection();
    loaders[tab]();
  }
  document.querySelectorAll('#ex-tabs .tab').forEach(t => { t.onclick = () => show(t.dataset.tab); });
  ['ex-state', 'ex-sev', 'ex-kind', 'ex-subnet'].forEach(id => { document.getElementById(id).onchange = () => { clearSelection(); loadFindings(); }; });
  document.getElementById('ex-refresh').onclick = () => show(document.querySelector('#ex-tabs .tab.active').dataset.tab);
  const addBtn = document.getElementById('ex-add-rule'); if (addBtn) addBtn.onclick = () => ruleModal(null);

  const params = new URLSearchParams(location.search);
  loadSubnets().then(() => {
    const sub = params.get('subnet'); if (sub) document.getElementById('ex-subnet').value = sub;
    const st = params.get('state'); if (st) document.getElementById('ex-state').value = st;
    const tab = params.get('tab') && loaders[params.get('tab')] ? params.get('tab') : 'findings';
    show(tab);
    if (tab !== 'findings') loadFindings();
    if (params.get('finding')) openFinding(+params.get('finding'));
  });
})();
