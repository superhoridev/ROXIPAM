'use strict';
(function () {
  const page = document.getElementById('scanners-page');
  const canWrite = page && page.dataset.canWrite === '1';
  let timer = null;
  let byId = {};

  function capsHtml(c, seen) {
    if (!c) return `<span class="muted mono" style="font-size:12px">${seen ? 'no capabilities reported' : 'no heartbeat yet'}</span>`;
    const tags = [];
    tags.push(c.privileged ? '<span class="pill-tag" style="color:var(--green);border-color:rgba(69,245,176,0.35)">privileged</span>'
      : '<span class="pill-tag" style="color:var(--paper-dim);border-color:var(--line-2)">unprivileged</span>');
    tags.push(c.ipv6 ? '<span class="pill-tag" style="color:var(--cyan);border-color:rgba(77,225,255,0.3)">ipv6</span>'
      : '<span class="pill-tag" style="color:var(--paper-dimmer);border-color:var(--line-2);text-decoration:line-through">ipv6</span>');
    tags.push(c.udp ? '<span class="pill-tag" style="color:var(--cyan);border-color:rgba(77,225,255,0.3)">udp</span>'
      : '<span class="pill-tag" style="color:var(--paper-dimmer);border-color:var(--line-2);text-decoration:line-through">udp</span>');
    const meta = [c.nmap ? 'nmap ' + c.nmap : 'nmap missing', c.php ? 'php ' + c.php : null, c.hostname || null].filter(Boolean);
    return tags.join(' ') + `<div class="muted mono" style="font-size:11px;margin-top:4px">${esc(meta.join(' · '))}</div>`;
  }

  function statusHtml(n) {
    if (!n.enabled) return `<span class="badge badge-red"><i class="fa-solid fa-ban"></i>${n.has_token ? 'Disabled' : 'Revoked'}</span>`;
    const dot = `<span class="dot-status ${n.online ? 'up' : 'down'}"></span>`;
    const label = n.online ? '<span class="badge badge-green">' + dot + 'Online</span>' : '<span class="badge badge-gray">' + dot + 'Offline</span>';
    return label + `<div class="muted mono" style="font-size:11px;margin-top:4px">${n.last_heartbeat_at ? 'seen ' + fmtRel(n.last_heartbeat_at) : 'never connected'}</div>`;
  }

  async function load() {
    try {
      const nodes = await API.get('/api/scanners');
      byId = {};
      nodes.forEach(n => { byId[n.id] = n; });
      const box = document.getElementById('scanners-table');
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>Node</th><th>Status</th><th>Kind</th><th>Version</th><th>Capabilities</th><th>Allowlist</th><th>Jobs</th>'
        + (canWrite ? '<th style="text-align:right">Actions</th>' : '') + '</tr></thead><tbody>';
      nodes.forEach(n => {
        const allow = n.allowed_subnets.length ? n.allowed_subnets.map(c => `<div class="mono" style="font-size:12px">${esc(c)}</div>`).join('') : '<span class="muted mono" style="font-size:12px">any target</span>';
        let actions = '';
        if (canWrite && !n.is_local) {
          actions = `<div class="cell-actions">
            <button class="btn btn-sm btn-ghost btn-icon" title="Edit" onclick="editScanner(${Number(n.id)})"><i class="fa-solid fa-pen"></i></button>
            <button class="btn btn-sm btn-ghost btn-icon" title="Rotate token" onclick="rotateScanner(${Number(n.id)})"><i class="fa-solid fa-key"></i></button>
            ${n.has_token ? `<button class="btn btn-sm btn-danger btn-icon" title="Revoke token" onclick="revokeScanner(${Number(n.id)})"><i class="fa-solid fa-ban"></i></button>` : ''}
            <button class="btn btn-sm btn-danger btn-icon" title="Remove" onclick="deleteScanner(${Number(n.id)})"><i class="fa-solid fa-trash"></i></button>
          </div>`;
        } else if (canWrite) {
          actions = '<div class="cell-actions"><span class="muted mono" style="font-size:11px">built-in</span></div>';
        }
        html += `<tr>
          <td><div style="font-weight:600"><i class="fa-solid ${n.is_local ? 'fa-house-signal' : 'fa-satellite-dish'} muted" style="margin-right:8px"></i>${esc(n.name)}</div>
            <div class="muted mono" style="font-size:11px;margin-top:2px">${n.is_local ? 'main server worker' : (n.last_ip ? 'from ' + esc(n.last_ip) : 'agent')}</div></td>
          <td>${statusHtml(n)}</td>
          <td><span class="badge ${n.kind === 'external' ? 'badge-amber' : 'badge-cyan'}">${esc(n.kind)}</span></td>
          <td class="mono" style="font-size:12px">${esc(n.version || '-')}</td>
          <td>${capsHtml(n.capabilities, n.last_heartbeat_at)}</td>
          <td>${allow}</td>
          <td class="mono" style="font-size:12px">${n.active_assignments ? `<span style="color:var(--cyan)">${n.active_assignments} active</span> / ` : ''}${n.total_assignments}</td>
          ${canWrite ? `<td style="text-align:right">${actions}</td>` : ''}
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
    } catch (e) { toast(e.message, 'err'); }
    clearTimeout(timer);
    timer = setTimeout(load, 15000);
  }

  function copyBlock(id, label, text) {
    return `<div class="field"><label>${esc(label)} <button class="btn btn-sm btn-ghost" style="float:right;margin-top:-6px" data-copy="${id}"><i class="fa-solid fa-copy"></i> Copy</button></label>
      <pre class="nmap-output copy-src" id="${id}" style="max-height:240px">${esc(text)}</pre></div>`;
  }

  function showToken(title, r) {
    const body = `
      <p style="color:var(--paper-dim);font-size:13px;line-height:1.6;margin-bottom:14px"><i class="fa-solid fa-triangle-exclamation" style="color:var(--amber)"></i>
        This token is shown <b>once</b>. Only its SHA-256 hash is stored. Install the agent on a box with <span class="mono">php-cli</span>, <span class="mono">php-xml</span> and <span class="mono">nmap</span>; it only needs outbound HTTPS to this server.</p>
      ${copyBlock('tok-token', 'Token', r.token)}
      ${copyBlock('tok-env', 'Environment (/etc/roxipam-agent.env)', r.install.env)}
      ${copyBlock('tok-cmd', 'Install (copy-paste on the node)', r.install.commands)}
      ${copyBlock('tok-unit', 'systemd unit (/etc/systemd/system/roxipam-agent.service)', r.install.unit)}`;
    const m = Modal.open(title, body, '<button class="btn btn-primary" onclick="Modal.close()">Done</button>', { large: true });
    m.querySelectorAll('[data-copy]').forEach(b => b.onclick = async () => {
      const text = document.getElementById(b.dataset.copy).textContent;
      try { await navigator.clipboard.writeText(text); toast('Copied', 'ok'); } catch (e) { toast('Copy failed; select the text manually', 'warn'); }
    });
  }

  function form(n) {
    n = n || { name: '', kind: 'internal', allowed_subnets: [], enabled: true };
    return `
      <div class="field"><label>Name <span class="req">*</span></label><input class="input" id="sn-name" value="${esc(n.name)}" placeholder="edge-1"></div>
      <div class="field"><label>Kind</label><select class="select" id="sn-kind">
        <option value="internal" ${n.kind === 'internal' ? 'selected' : ''}>Internal (inside your network)</option>
        <option value="external" ${n.kind === 'external' ? 'selected' : ''}>External (outside vantage point)</option></select></div>
      <div class="field"><label>Subnet allowlist</label><textarea class="input" id="sn-allow" placeholder="10.0.0.0/24&#10;192.168.1.0/24">${esc(n.allowed_subnets.join('\n'))}</textarea>
        <small>One CIDR or IP per line. Empty = the node may scan any target. Enforced by the server on claim and on results.</small></div>
      ${n.id ? `<div class="field"><label class="check-opt"><input type="checkbox" id="sn-enabled" ${n.enabled ? 'checked' : ''}> Enabled</label></div>` : ''}`;
  }

  function formBody() {
    const b = { name: document.getElementById('sn-name').value.trim(), kind: document.getElementById('sn-kind').value, allowed_subnets: document.getElementById('sn-allow').value };
    const en = document.getElementById('sn-enabled');
    if (en) b.enabled = en.checked;
    return b;
  }

  window.newScanner = function () {
    Modal.open('Add Scanner Node', form(), '<button class="btn btn-ghost" onclick="Modal.close()">Cancel</button><button class="btn btn-primary" id="sn-save">Create</button>');
    document.getElementById('sn-save').onclick = async () => {
      const body = formBody();
      if (!body.name) { toast('Name required', 'warn'); return; }
      try { const r = await API.post('/api/scanners', body); showToken('Node "' + r.node.name + '" created', r); load(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.editScanner = function (id) {
    const n = byId[id];
    if (!n) return;
    Modal.open('Edit ' + n.name, form(n), '<button class="btn btn-ghost" onclick="Modal.close()">Cancel</button><button class="btn btn-primary" id="sn-save">Save</button>');
    document.getElementById('sn-save').onclick = async () => {
      try { await API.put('/api/scanners/' + n.id, formBody()); Modal.close(); toast('Saved', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.rotateScanner = async function (id) {
    const name = (byId[id] || {}).name || '';
    if (!await confirmAction('Rotate Token', `Issue a new token for "${name}"? The current token stops working immediately; update /etc/roxipam-agent.env on the node.`, 'Rotate')) return;
    try { const r = await API.post('/api/scanners/' + id + '/rotate', {}); showToken('New token for "' + name + '"', r); load(); } catch (e) { toast(e.message, 'err'); }
  };
  window.revokeScanner = async function (id) {
    const name = (byId[id] || {}).name || '';
    if (!await confirmAction('Revoke Token', `Revoke the token of "${name}" and disable it? Its pending and running assignments are cancelled. You can issue a new token later with Rotate.`, 'Revoke')) return;
    try { await API.post('/api/scanners/' + id + '/revoke', {}); toast('Token revoked', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };
  window.deleteScanner = async function (id) {
    const n = byId[id] || {};
    const msg = n.total_assignments
      ? `Remove scanner node "${n.name}"? Its token stops working and its running work is cancelled. Its past results stay in old scan comparisons; adding a node with the same name later restores it with a new token.`
      : `Remove scanner node "${n.name}"? Its token stops working immediately.`;
    if (!await confirmAction('Remove Node', msg, 'Remove')) return;
    try { await API.del('/api/scanners/' + id); toast('Node removed', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };

  document.getElementById('refresh-scanners').onclick = load;
  load();
})();
