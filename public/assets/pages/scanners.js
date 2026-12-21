'use strict';
(function () {
  const page = document.getElementById('scanners-page');
  const canWrite = page && page.dataset.canWrite === '1';
  const canExecute = page && page.dataset.canExecute === '1';
  const rememberAvailable = page && page.dataset.remember === '1';
  const superAdmin = page && page.dataset.superAdmin === '1';
  const showActions = canWrite || canExecute || superAdmin;
  let timer = null;
  let byId = {};

  const TRANSPORT_BADGE = { public: 'badge-gray', tailnet: 'badge-green', custom: 'badge-amber' };
  const METHOD_LABEL = { key: 'SSH key', password: 'SSH password', tailscale: 'Tailscale SSH' };

  function transportHtml(n) {
    if (n.is_local) return '<span class="muted mono" style="font-size:12px">in-process</span>';
    const icon = n.transport === 'tailnet' ? 'fa-shield-halved' : (n.transport === 'custom' ? 'fa-route' : 'fa-globe');
    let html = `<span class="badge ${TRANSPORT_BADGE[n.transport] || 'badge-gray'}"><i class="fa-solid ${icon}"></i>${esc(n.transport)}</span>
      <div class="mono" style="font-size:11px;margin-top:4px;color:var(--paper-dim);overflow-wrap:anywhere">${esc(n.server_url || '-')}</div>`;
    if (n.last_ip) html += `<div class="muted mono" style="font-size:11px;margin-top:2px">last from ${esc(n.last_ip)}</div>`;
    if (n.url_error) {
      html += `<div class="mono" style="font-size:11px;margin-top:4px;color:var(--red)" title="${esc(n.url_error)}"><i class="fa-solid fa-triangle-exclamation"></i> ${esc(n.url_error.length > 90 ? n.url_error.slice(0, 90) + '...' : n.url_error)}</div>`;
    } else if (n.online && n.reported_url && n.server_url && n.reported_url !== n.server_url) {
      html += `<div class="mono" style="font-size:11px;margin-top:4px;color:var(--amber)">agent still on ${esc(n.reported_url)}</div>`;
    }
    return html;
  }

  function versionHtml(n) {
    let html = `<span class="mono" style="font-size:12px">${esc(n.version || '-')}</span>`;
    if (n.is_local || !n.version) return html;
    if (n.update_error) {
      html += `<div class="mono" style="font-size:11px;margin-top:4px;color:var(--amber);max-width:220px" title="${esc(n.update_error)}"><i class="fa-solid fa-triangle-exclamation"></i> ${esc(n.update_error.length > 80 ? n.update_error.slice(0, 80) + '...' : n.update_error)}</div>`;
    } else if (n.version !== n.server_version) {
      html += n.reported_url
        ? (n.online ? `<div class="muted mono" style="font-size:11px;margin-top:4px">updating to ${esc(n.server_version)}</div>` : '')
        : `<div class="mono" style="font-size:11px;margin-top:4px;color:var(--amber)" title="Agents older than 1.1.0 cannot update themselves">redeploy to update to ${esc(n.server_version)}</div>`;
    }
    return html;
  }

  function deployBadge(n) {
    const d = n.last_deploy;
    if (!d) return '';
    const click = canExecute ? ` style="cursor:pointer" ${act('showDeploy', Number(d.id))}` : '';
    if (d.status === 'pending' || d.status === 'running') {
      return `<div class="mono" style="font-size:11px;margin-top:4px;color:var(--cyan)"${click}><span class="spinner" style="width:10px;height:10px;vertical-align:-1px"></span> deploying ${Number(d.progress)}%</div>`;
    }
    if (d.status === 'failed') {
      return `<div class="mono" style="font-size:11px;margin-top:4px;color:var(--red)"${click} title="${esc(d.error || '')}"><i class="fa-solid fa-circle-xmark"></i> deploy failed ${esc(fmtRel(d.at))}</div>`;
    }
    return `<div class="muted mono" style="font-size:11px;margin-top:4px"${click}><i class="fa-solid fa-rocket"></i> deployed ${esc(fmtRel(d.at))}</div>`;
  }

  const PRIV_WARNING = 'Lets this node\'s agent send raw packets (SYN/ACK/FIN scans, ICMP discovery) and do OS fingerprinting with its own nmap copy; nothing else on the node gets extra rights.';
  const PRIV_VIA = { caps: 'capabilities', sudo: 'sudo', root: 'root' };

  function privState(n) {
    const reported = !!(n.capabilities && n.capabilities.privileged);
    const busy = n.last_deploy && (n.last_deploy.status === 'pending' || n.last_deploy.status === 'running');
    if (n.is_local) return { on: reported, pending: false, text: reported ? 'on via ' + (PRIV_VIA[n.capabilities.privilege] || 'sudo') + ' (main server setup)' : 'off (main server setup)' };
    if (!n.privileged_desired && reported && !busy && n.capabilities.privilege !== 'caps') {
      return { on: false, pending: false, text: 'off here; node is privileged via ' + (PRIV_VIA[n.capabilities.privilege] || 'a manual setup') + ' set up by hand' };
    }
    if (!!n.privileged_desired === reported) {
      return { on: reported, pending: false, text: reported ? 'on' + (n.capabilities.privilege ? ' via ' + (PRIV_VIA[n.capabilities.privilege] || n.capabilities.privilege) : '') : 'off' };
    }
    return { on: !!n.privileged_desired, pending: true, text: busy ? (n.privileged_desired ? 'turning on: deploying' : 'turning off: deploying') : (n.privileged_desired ? 'pending: will turn on at next deploy' : 'pending: will turn off at next deploy') };
  }

  function privSwitch(n) {
    const st = privState(n);
    const editable = canWrite && !n.is_local;
    const color = st.pending ? 'var(--yellow)' : (st.on ? 'var(--green)' : 'var(--paper-dim)');
    return `<div style="margin-top:8px"><label class="switch ${st.pending ? 'pending' : ''}" title="${esc(n.is_local ? 'The main server worker\'s privileges come from its own setup (file capabilities on nmap, set by the installer); see the docs.' : PRIV_WARNING)}">
      <input type="checkbox" ${st.on ? 'checked' : ''} ${editable ? `data-privileged="${Number(n.id)}"` : 'disabled'}><span class="track"></span><span>Privileged scans</span></label>
      <div class="mono" style="font-size:11px;margin-top:3px;color:${color}">${esc(st.text)}</div></div>`;
  }

  function capsHtml(c, seen, n) {
    if (!c) return `<span class="muted mono" style="font-size:12px">${seen ? 'no capabilities reported' : 'no heartbeat yet'}</span>${n ? privSwitch(n) : ''}`;
    const tags = [];
    tags.push(c.privileged ? `<span class="pill-tag" style="color:var(--green);border-color:rgba(69,245,176,0.35)" title="nmap has raw sockets via ${esc(PRIV_VIA[c.privilege] || c.privilege || 'unknown')}">privileged</span>`
      : '<span class="pill-tag" style="color:var(--paper-dim);border-color:var(--line-2)">unprivileged</span>');
    tags.push(c.ipv6 ? '<span class="pill-tag" style="color:var(--cyan);border-color:rgba(77,225,255,0.3)">ipv6</span>'
      : '<span class="pill-tag" style="color:var(--paper-dimmer);border-color:var(--line-2);text-decoration:line-through">ipv6</span>');
    tags.push(c.udp ? '<span class="pill-tag" style="color:var(--cyan);border-color:rgba(77,225,255,0.3)">udp</span>'
      : '<span class="pill-tag" style="color:var(--paper-dimmer);border-color:var(--line-2);text-decoration:line-through">udp</span>');
    const meta = [c.nmap ? 'nmap ' + c.nmap : 'nmap missing', c.php ? 'php ' + c.php : null, c.hostname || null].filter(Boolean);
    return tags.join(' ') + `<div class="muted mono" style="font-size:11px;margin-top:4px">${esc(meta.join(' · '))}</div>` + (n ? privSwitch(n) : '');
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
      let html = '<div class="table-wrap"><table class="grid"><thead><tr><th>Node</th><th>Status</th><th>Transport</th><th>Perspective</th><th>Version</th><th>Capabilities</th><th>Allowlist</th><th>Jobs</th>'
        + (showActions ? '<th style="text-align:right">Actions</th>' : '') + '</tr></thead><tbody>';
      nodes.forEach(n => {
        if (!n.owned) { html += sharedRow(n); return; }
        const allow = n.allowed_subnets.length ? n.allowed_subnets.map(c => `<div class="mono" style="font-size:12px">${esc(c)}</div>`).join('') : '<span class="muted mono" style="font-size:12px">any target</span>';
        let actions = '';
        const shareBtn = superAdmin ? `<button class="btn btn-sm btn-ghost btn-icon" title="${n.is_shared ? 'Stop sharing with other tenants' : 'Share with every tenant'}" ${act('shareScanner', Number(n.id), !n.is_shared)}><i class="fa-solid ${n.is_shared ? 'fa-link-slash' : 'fa-share-nodes'}"></i></button>` : '';
        if (showActions && !n.is_local) {
          actions = `<div class="cell-actions">${shareBtn}
            ${canExecute ? `<button class="btn btn-sm btn-ghost btn-icon" title="Deploy over SSH" ${act('deployScanner', Number(n.id))}><i class="fa-solid fa-rocket"></i></button>` : ''}
            ${canWrite ? `<button class="btn btn-sm btn-ghost btn-icon" title="Edit" ${act('editScanner', Number(n.id))}><i class="fa-solid fa-pen"></i></button>
            <button class="btn btn-sm btn-ghost btn-icon" title="Rotate token" ${act('rotateScanner', Number(n.id))}><i class="fa-solid fa-key"></i></button>
            ${n.has_token ? `<button class="btn btn-sm btn-danger btn-icon" title="Revoke token" ${act('revokeScanner', Number(n.id))}><i class="fa-solid fa-ban"></i></button>` : ''}
            <button class="btn btn-sm btn-danger btn-icon" title="Remove" ${act('deleteScanner', Number(n.id))}><i class="fa-solid fa-trash"></i></button>` : ''}
          </div>`;
        } else if (showActions) {
          actions = `<div class="cell-actions">${shareBtn}${canWrite ? `<button class="btn btn-sm btn-ghost btn-icon" title="Public addresses and fallback" ${act('editScanner', Number(n.id))}><i class="fa-solid fa-pen"></i></button>` : (shareBtn ? '' : '<span class="muted mono" style="font-size:11px">built-in</span>')}</div>`;
        }
        html += `<tr>
          <td><div style="font-weight:600"><i class="fa-solid ${n.is_local ? 'fa-house-signal' : 'fa-satellite-dish'} muted" style="margin-right:8px"></i>${esc(n.name)}</div>
            <div class="muted mono" style="font-size:11px;margin-top:2px">${n.is_local ? 'main server worker' : 'agent'}</div>${n.is_shared ? sharedBadge('Shared with every tenant', 'Other tenants can scan with this node; their results stay in their tenant and only this tenant manages it') : ''}</td>
          <td>${statusHtml(n)}${deployBadge(n)}</td>
          <td style="min-width:190px;max-width:260px">${transportHtml(n)}</td>
          <td>${kindHtml(n)}</td>
          <td>${versionHtml(n)}</td>
          <td>${capsHtml(n.capabilities, n.last_heartbeat_at, n)}</td>
          <td>${allow}</td>
          <td class="mono" style="font-size:12px">${n.active_assignments ? `<span style="color:var(--cyan)">${n.active_assignments} active</span> / ` : ''}${n.total_assignments}</td>
          ${showActions ? `<td style="text-align:right">${actions}</td>` : ''}
        </tr>`;
      });
      html += '</tbody></table></div>';
      box.innerHTML = html;
    } catch (e) { toast(e.message, 'err'); }
    clearTimeout(timer);
    timer = setTimeout(load, 15000);
  }

  function sharedBadge(text, title) {
    return `<div style="margin-top:4px"><span class="badge badge-cyan" title="${esc(title)}"><i class="fa-solid fa-share-nodes"></i>${esc(text)}</span></div>`;
  }

  function sharedRow(n) {
    const dash = '<span class="muted mono" style="font-size:12px">-</span>';
    const priv = n.capabilities && n.capabilities.privileged ? '<span class="badge badge-green">privileged</span>' : (n.capabilities ? '<span class="badge badge-gray">unprivileged</span>' : dash);
    return `<tr>
      <td><div style="font-weight:600"><i class="fa-solid ${n.is_local ? 'fa-house-signal' : 'fa-satellite-dish'} muted" style="margin-right:8px"></i>${esc(n.name)}</div>
        ${sharedBadge('Shared by ' + (n.owner || 'another tenant'), 'Scans you run on it land in your tenant. Only its owner can edit, deploy or remove it.')}</td>
      <td>${statusHtml(n)}</td>
      <td>${dash}</td>
      <td><span class="badge badge-gray">${esc(n.kind)}</span></td>
      <td>${dash}</td>
      <td>${priv}</td>
      <td><span class="muted mono" style="font-size:12px">set by owner</span></td>
      <td class="mono" style="font-size:12px">${n.active_assignments ? `<span style="color:var(--cyan)">${n.active_assignments} active</span> / ` : ''}${n.total_assignments}</td>
      ${showActions ? `<td style="text-align:right"><span class="muted mono" style="font-size:11px">${esc(n.owner || 'shared')}</span></td>` : ''}
    </tr>`;
  }

  function kindHtml(n) {
    const reports = n.reports_network;
    const pub = [...(n.public_addresses || []), ...(n.learned_addresses || [])];
    return `<span class="badge badge-gray" title="Fallback only; inside or outside is derived per target from the node's network">${reports ? 'derived' : 'fallback ' + esc(n.kind)}</span>`
      + (pub.length ? `<div class="muted mono" style="font-size:11px;margin-top:4px" title="Own public addresses">${pub.map(esc).join('<br>')}</div>` : '');
  }

  function copyBlock(id, label, text) {
    return `<div class="field"><label>${esc(label)} <button class="btn btn-sm btn-ghost" style="float:right;margin-top:-6px" data-copy="${id}"><i class="fa-solid fa-copy"></i> Copy</button></label>
      <pre class="nmap-output copy-src" id="${id}" style="max-height:240px">${esc(text)}</pre></div>`;
  }

  function showToken(title, r) {
    const body = `
      <p style="color:var(--paper-dim);font-size:13px;line-height:1.6;margin-bottom:14px"><i class="fa-solid fa-triangle-exclamation" style="color:var(--amber)"></i>
        This token is shown <b>once</b>. Only its SHA-256 hash is stored. Install the agent on a box with <span class="mono">php-cli</span>, <span class="mono">php-xml</span> and <span class="mono">nmap</span> (<span class="mono">php-mbstring</span> and <span class="mono">php-curl</span> are optional); it only needs outbound HTTPS to this server.</p>
      ${copyBlock('tok-token', 'Token', r.token)}
      ${copyBlock('tok-env', 'Environment (/etc/roxipam-agent.env)', r.install.env)}
      ${copyBlock('tok-cmd', 'Install (copy-paste on the node)', r.install.commands)}
      ${copyBlock('tok-unit', 'systemd unit (/etc/systemd/system/roxipam-agent.service)', r.install.unit)}`;
    const m = Modal.open(title, body, '<button class="btn btn-primary" data-action="closeModal">Done</button>', { large: true });
    m.querySelectorAll('[data-copy]').forEach(b => b.onclick = async () => {
      const text = document.getElementById(b.dataset.copy).textContent;
      try { await navigator.clipboard.writeText(text); toast('Copied', 'ok'); } catch (e) { toast('Copy failed; select the text manually', 'warn'); }
    });
  }

  function perspectiveFields(n) {
    const learned = (n.learned_addresses || []).length ? `<br>Learned from APP_URL: <span class="mono">${n.learned_addresses.map(esc).join(', ')}</span> (always counted).` : '';
    return `
      ${n.is_local ? '' : `<div class="field"><label>Name <span class="req">*</span></label><input class="input" id="sn-name" value="${esc(n.name)}" placeholder="edge-1"></div>`}
      <div class="field"><label>Public addresses</label><input class="input mono" id="sn-public" value="${esc((n.public_addresses || []).join(', '))}" placeholder="203.0.113.10">
        <small>Addresses that belong to this node but are not on its interfaces, such as a 1:1 NAT or floating IP. The node counts as inside them.${learned}</small></div>
      <div class="field"><label>Fallback perspective</label><select class="select" id="sn-kind">
        <option value="auto" ${n.kind === 'auto' ? 'selected' : ''}>Auto: derive; count for neither side until the node reports its network</option>
        <option value="internal" ${n.kind === 'internal' ? 'selected' : ''}>Internal, until the node reports its network</option>
        <option value="external" ${n.kind === 'external' ? 'selected' : ''}>External, until the node reports its network</option></select>
        <small>Inside or outside is derived per subnet or per IP from the addresses and routes the node reports (agent 1.3.0+). This is only used before that, so it says nothing about where the node really is.</small></div>`;
  }

  function form(n) {
    n = n || { name: '', kind: 'auto', public_addresses: [], allowed_subnets: [], enabled: true };
    return perspectiveFields(n) + `
      <div class="field"><label>Subnet allowlist</label><textarea class="input" id="sn-allow" placeholder="10.0.0.0/24&#10;192.168.1.0/24">${esc(n.allowed_subnets.join('\n'))}</textarea>
        <small>One CIDR or IP per line. Empty = the node may scan any target. Enforced by the server on claim and on results.</small></div>
      <div class="field"><label>Server URL <span class="muted mono" style="font-size:11px;text-transform:none">(the AGENT_URL this node talks to)</span></label>
        <div style="display:flex;gap:8px">
          <select class="select" id="sn-transport" style="width:150px;flex:none">
            <option value="public" ${(n.transport || 'public') === 'public' ? 'selected' : ''}>Public</option>
            <option value="tailnet" ${n.transport === 'tailnet' ? 'selected' : ''}>Tailnet</option>
            <option value="custom" ${n.transport === 'custom' ? 'selected' : ''}>Custom</option></select>
          <input class="input mono" id="sn-url" value="${esc(n.transport && n.transport !== 'public' ? (n.custom_server_url || '') : '')}" placeholder="http://ipam.tailnet-name.ts.net">
          <button class="btn btn-ghost" id="sn-detect" type="button" title="Fill in this server's tailnet address"><i class="fa-solid fa-magnifying-glass"></i> Detect</button>
        </div>
        <small id="sn-url-hint"></small></div>
      ${n.id ? `<div class="field"><label class="check-opt"><input type="checkbox" id="sn-enabled" ${n.enabled ? 'checked' : ''}> Enabled</label></div>`
        : `<div class="field"><label class="switch" style="font-size:12px"><input type="checkbox" id="sn-privileged"><span class="track"></span><span>Privileged scans</span></label>
          <small>${esc(PRIV_WARNING)} Applied by the first deploy.</small></div>`}`;
  }

  function wireTransport() {
    const sel = document.getElementById('sn-transport');
    const url = document.getElementById('sn-url');
    const hint = document.getElementById('sn-url-hint');
    const detect = document.getElementById('sn-detect');
    const appUrl = page.dataset.appUrl || '';
    const sync = () => {
      const t = sel.value;
      url.disabled = t === 'public';
      detect.style.display = t === 'tailnet' ? '' : 'none';
      if (t === 'public') { url.value = ''; url.placeholder = appUrl || 'APP_URL'; }
      else url.placeholder = t === 'tailnet' ? 'http://ipam.tailnet-name.ts.net' : 'https://scanner-gw.example.com';
      hint.innerHTML = t === 'public'
        ? 'Uses APP_URL from .env' + (appUrl ? ' (<span class="mono">' + esc(appUrl) + '</span>)' : '') + '.'
        : (t === 'tailnet'
          ? 'Agent traffic stays inside the tailnet. Plain http:// is fine here: WireGuard already encrypts it. The main server must serve /api/agent/ on its tailnet address.'
          : 'Any URL the node can reach. A running agent switches on its next heartbeat and falls back to the old URL if the new one does not answer.');
    };
    sel.onchange = async () => { sync(); if (sel.value === 'tailnet' && !url.value) detect.click(); };
    detect.onclick = async () => {
      detect.disabled = true;
      try {
        const t = await API.get('/api/scanners/tailnet');
        if (t.available) {
          url.value = t.url;
          hint.innerHTML = 'Detected <span class="mono">' + esc(t.dns_name || '') + (t.dns_name && t.ip ? ' / ' : '') + esc(t.ip || '') + '</span>. Add a port if the tailnet listener is not on 80. '
            + (t.dns_name && t.ip ? '<a href="#" id="sn-use-ip">Use the IP instead</a> if MagicDNS is off on the node.' : '');
          const useIp = document.getElementById('sn-use-ip');
          if (useIp) useIp.onclick = (e) => { e.preventDefault(); url.value = 'http://' + t.ip; };
        } else {
          toast('Tailscale not detected: ' + (t.error || 'unknown error'), 'warn');
        }
      } catch (e) { toast(e.message, 'err'); }
      detect.disabled = false;
    };
    sync();
  }

  function formBody() {
    const b = { name: document.getElementById('sn-name').value.trim(), kind: document.getElementById('sn-kind').value, public_addresses: document.getElementById('sn-public').value, allowed_subnets: document.getElementById('sn-allow').value,
      transport: document.getElementById('sn-transport').value, server_url: document.getElementById('sn-url').value.trim() };
    const en = document.getElementById('sn-enabled');
    if (en) b.enabled = en.checked;
    const pr = document.getElementById('sn-privileged');
    if (pr) b.privileged = pr.checked;
    return b;
  }

  window.newScanner = function () {
    Modal.open('Add Scanner Node', form(), '<button class="btn btn-ghost" data-action="closeModal">Cancel</button>'
      + '<button class="btn btn-ghost" id="sn-save">Create &amp; show install snippet</button>'
      + (canExecute ? '<button class="btn btn-primary" id="sn-save-deploy"><i class="fa-solid fa-rocket"></i> Create &amp; deploy</button>' : ''));
    wireTransport();
    const create = async () => {
      const body = formBody();
      if (!body.name) { toast('Name required', 'warn'); return null; }
      try { return await API.post('/api/scanners', body); } catch (e) { toast(e.message, 'err'); return null; }
    };
    document.getElementById('sn-save').onclick = async () => {
      const r = await create();
      if (r) { showToken('Node "' + r.node.name + '" created', r); load(); }
    };
    const dep = document.getElementById('sn-save-deploy');
    if (dep) dep.onclick = async () => {
      const r = await create();
      if (r) { byId[r.node.id] = r.node; load(); deployScanner(r.node.id); }
    };
  };
  window.editScanner = function (id) {
    const n = byId[id];
    if (!n) return;
    if (n.is_local) {
      Modal.open('Edit ' + n.name, perspectiveFields(n), '<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="sn-save">Save</button>');
      document.getElementById('sn-save').onclick = async () => {
        try { await API.put('/api/scanners/' + n.id, { kind: document.getElementById('sn-kind').value, public_addresses: document.getElementById('sn-public').value }); Modal.close(); toast('Saved', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
      };
      return;
    }
    Modal.open('Edit ' + n.name, form(n), '<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="sn-save">Save</button>');
    wireTransport();
    document.getElementById('sn-save').onclick = async () => {
      try { await API.put('/api/scanners/' + n.id, formBody()); Modal.close(); toast('Saved', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  function deployForm(n) {
    const d = n.deploy_defaults || {};
    const method = d.method || 'key';
    const saved = n.has_saved_credentials;
    const hk = n.host_key;
    return `
      <div class="panel" style="margin:0 0 16px;padding:12px 14px;background:var(--void-2);font-size:12px">
        <div class="flex-between"><span class="muted mono" style="text-transform:uppercase;letter-spacing:.06em;font-size:11px">Agent will report to</span>
          <span class="badge ${TRANSPORT_BADGE[n.transport] || 'badge-gray'}">${esc(n.transport)}</span></div>
        <div class="mono" style="margin-top:6px;word-break:break-all">${esc(n.server_url || 'APP_URL is not set')}</div>
        ${canWrite ? '<div class="muted" style="margin-top:4px">Change it with Edit; running agents follow on their next heartbeat.</div>' : ''}
        <div style="margin-top:8px;padding-top:8px;border-top:1px solid var(--line-2)"><span class="muted mono" style="text-transform:uppercase;letter-spacing:.06em;font-size:11px">Privileged scans</span>
          <b style="margin-left:6px;color:${n.privileged_desired ? 'var(--green)' : 'var(--paper-dim)'}">${n.privileged_desired ? 'on' : 'off'}</b>
          <span class="muted">${n.privileged_desired ? ': this deploy gives roxipam-agent its own raw-socket nmap.' : (n.capabilities && n.capabilities.privilege === 'caps' ? ': this deploy removes the raw-socket nmap copy.' : '')}</span></div>
      </div>
      <div class="tabs" id="dp-tabs" style="margin-bottom:16px">
        ${['key', 'password', 'tailscale'].map(m => `<div class="tab ${m === method ? 'active' : ''}" data-m="${m}"><i class="fa-solid ${m === 'key' ? 'fa-key' : (m === 'password' ? 'fa-lock' : 'fa-shield-halved')}"></i> ${METHOD_LABEL[m]}</div>`).join('')}
      </div>
      <div class="form-row" style="display:grid;grid-template-columns:2fr 90px 1fr;gap:12px">
        <div class="field"><label>Host <span class="req">*</span></label><input class="input mono" id="dp-host" value="${esc(d.host || '')}" placeholder="203.0.113.7 or node.tailnet.ts.net"></div>
        <div class="field"><label>Port</label><input class="input mono" id="dp-port" value="${esc(d.port || 22)}"></div>
        <div class="field"><label>User <span class="req">*</span></label><input class="input mono" id="dp-user" value="${esc(d.username || 'root')}"></div>
      </div>
      <div data-for="key">
        <div class="field"><label>Private key <span class="req">*</span></label><textarea class="input mono" id="dp-key" rows="5" style="font-size:11px" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" autocomplete="off" spellcheck="false"></textarea></div>
        <div class="form-row" style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
          <div class="field"><label>Key passphrase</label><input class="input" type="password" id="dp-passphrase" autocomplete="new-password"></div>
          <div class="field"><label>Sudo password</label><input class="input" type="password" id="dp-sudo-key" autocomplete="new-password"><small>Only if the user is not root and sudo asks for one</small></div>
        </div>
      </div>
      <div data-for="password">
        <div class="field"><label>Password <span class="req">*</span></label><input class="input" type="password" id="dp-password" autocomplete="new-password"><small>Also used for sudo when the user is not root</small></div>
      </div>
      <div data-for="tailscale">
        <p style="font-size:12px;color:var(--paper-dim);line-height:1.6;margin:0 0 12px">Connects through this server's own <span class="mono">tailscaled</span> (<span class="mono">tailscale nc</span>) to the node's Tailscale SSH server. No secret is needed: the tailnet policy decides. It needs an <span class="mono">ssh</span> rule with action <span class="mono">accept</span> from this server to the node for the chosen user.</p>
        <div class="field"><label>Sudo password</label><input class="input" type="password" id="dp-sudo-ts" autocomplete="new-password"><small>Only if the user is not root and sudo asks for one</small></div>
      </div>
      ${saved ? `<div class="field"><label class="check-opt"><input type="checkbox" id="dp-use-saved" ${n.saved_credentials_usable ? 'checked' : 'disabled'}> Use the saved credentials${n.saved_credentials_for ? ` <span class="mono">(${esc(n.saved_credentials_for.label)})</span>` : ''} ${n.saved_credentials_usable ? '' : `<span style="color:var(--amber)">(${esc(n.saved_credentials_problem || 'unusable')})</span>`}</label>
        <small>Saved credentials only go to the target and host key they were saved for.</small>
        ${canWrite ? '<small><a href="#" id="dp-forget">Forget saved credentials</a></small>' : ''}</div>` : ''}
      <div class="field"><label class="check-opt" ${rememberAvailable ? '' : 'style="opacity:.55;cursor:not-allowed"'}><input type="checkbox" id="dp-remember" ${rememberAvailable ? '' : 'disabled'}> Remember for redeploys</label>
        <small>${rememberAvailable ? 'Encrypted with DEPLOY_SECRET_KEY (XChaCha20-Poly1305). Off: the credentials are used for this deploy only and never stored.' : 'Unavailable: set DEPLOY_SECRET_KEY in .env to enable. Credentials are used for this deploy only and never stored.'}</small></div>
      <div style="border-top:1px solid var(--line);padding-top:12px;font-size:12px">
        <div class="muted mono" style="text-transform:uppercase;letter-spacing:.06em;font-size:11px;margin-bottom:6px"><i class="fa-solid fa-fingerprint"></i> Host key</div>
        ${hk ? `<div class="flex-between"><div><span class="mono">${esc(hk.type)} ${esc(hk.fingerprint)}</span><div class="muted mono" style="font-size:11px;margin-top:2px">trusted for ${esc(hk.target)}; a different key is refused</div></div>
          ${canWrite ? '<button class="btn btn-sm btn-ghost" id="dp-retrust" type="button"><i class="fa-solid fa-rotate"></i> Re-trust</button>' : ''}</div>`
          : '<span class="muted">Not pinned yet. The first deploy trusts the key it sees and refuses a different one afterwards.</span>'}
      </div>`;
  }

  window.deployScanner = function (id) {
    const n = byId[id];
    if (!n) return;
    const m = Modal.open('Deploy ' + n.name, deployForm(n), '<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="dp-go"><i class="fa-solid fa-rocket"></i> Deploy</button>', { large: true });
    let method = (n.deploy_defaults || {}).method || 'key';
    const bound = n.saved_credentials_usable ? n.saved_credentials_for : null;
    const show = () => {
      const savedBox = document.getElementById('dp-use-saved');
      const lock = !!(bound && savedBox && savedBox.checked);
      if (lock) {
        method = bound.method;
        document.getElementById('dp-host').value = bound.host;
        document.getElementById('dp-port').value = bound.port;
        document.getElementById('dp-user').value = bound.username;
      }
      ['dp-host', 'dp-port', 'dp-user'].forEach(fid => { document.getElementById(fid).disabled = lock; });
      m.querySelectorAll('#dp-tabs .tab').forEach(t => { t.style.pointerEvents = lock && t.dataset.m !== method ? 'none' : ''; t.style.opacity = lock && t.dataset.m !== method ? '.4' : ''; });
      m.querySelectorAll('#dp-tabs .tab').forEach(t => t.classList.toggle('active', t.dataset.m === method));
      m.querySelectorAll('[data-for]').forEach(b => { b.style.display = b.dataset.for === method ? '' : 'none'; });
      const saved = document.getElementById('dp-use-saved');
      const savedOn = saved && saved.checked;
      ['dp-key', 'dp-password'].forEach(fid => { const f = document.getElementById(fid); f.placeholder = savedOn ? '(saved)' : (fid === 'dp-key' ? '-----BEGIN OPENSSH PRIVATE KEY-----' : ''); });
    };
    m.querySelectorAll('#dp-tabs .tab').forEach(t => t.onclick = () => { method = t.dataset.m; show(); });
    const saved = document.getElementById('dp-use-saved');
    if (saved) saved.onchange = show;
    show();
    const forget = document.getElementById('dp-forget');
    if (forget) forget.onclick = async (e) => {
      e.preventDefault();
      try { await API.del('/api/scanners/' + id + '/credentials'); toast('Saved credentials forgotten', 'ok'); await load(); deployScanner(id); } catch (err) { toast(err.message, 'err'); }
    };
    const retrust = document.getElementById('dp-retrust');
    if (retrust) retrust.onclick = () => retrustHostKey(id, true);
    document.getElementById('dp-go').onclick = async () => {
      const v = (fid) => (document.getElementById(fid) || {}).value || '';
      const body = { method, host: v('dp-host').trim(), port: parseInt(v('dp-port'), 10) || 22, username: v('dp-user').trim(),
        remember: (document.getElementById('dp-remember') || {}).checked || false, use_saved: (document.getElementById('dp-use-saved') || {}).checked || false };
      if (method === 'key') { body.private_key = v('dp-key'); body.passphrase = v('dp-passphrase'); body.sudo_password = v('dp-sudo-key'); }
      if (method === 'password') body.password = v('dp-password');
      if (method === 'tailscale') body.sudo_password = v('dp-sudo-ts');
      if (!body.host || !body.username) { toast('Host and user are required', 'warn'); return; }
      const btn = document.getElementById('dp-go');
      btn.disabled = true;
      try {
        const r = await API.post('/api/scanners/' + id + '/deploy', body);
        showDeploy(r.deploy.id);
        load();
      } catch (e) { toast(e.message, 'err'); btn.disabled = false; }
    };
  };

  function autoDeployBody(n) {
    const b = n.saved_credentials_usable ? n.saved_credentials_for : null;
    if (b) return { body: { method: b.method, host: b.host, port: b.port, username: b.username, use_saved: true }, how: 'with the saved credentials (' + b.label + ')' };
    const d = n.deploy_defaults;
    if (d && d.method === 'tailscale') return { body: { method: 'tailscale', host: d.host, port: d.port, username: d.username }, how: 'over Tailscale SSH as ' + d.username + '@' + d.host };
    return null;
  }

  window.togglePrivileged = async function (id, input) {
    const n = byId[id];
    if (!n) return;
    const want = input.checked;
    input.checked = !want;
    const auto = canExecute ? autoDeployBody(n) : null;
    const how = !canExecute ? 'It applies at the next deploy (deploying needs scanners execute).'
      : (auto ? `It applies now: the node is redeployed ${auto.how}.` : 'It applies with a deploy: the Deploy dialog opens next so you can enter the credentials.');
    const text = want
      ? `${PRIV_WARNING} The deploy gives the roxipam-agent user its own copy of nmap with raw-socket capabilities; /usr/bin/nmap and other users are not changed. ${how}`
      : `The deploy removes the agent's raw-socket nmap copy; SYN/ACK/FIN, -O and ICMP-discovery scans are then refused for this node. ${how}`;
    if (!await confirmAction((want ? 'Turn on' : 'Turn off') + ' privileged scans on ' + n.name, text, want ? 'Turn on' : 'Turn off', want)) return;
    try {
      await API.put('/api/scanners/' + id, { privileged: want });
      await load();
    } catch (e) { toast(e.message, 'err'); return; }
    if (!canExecute) { toast('Saved; applies at the next deploy', 'ok'); return; }
    if (!auto) { deployScanner(id); return; }
    try {
      const r = await API.post('/api/scanners/' + id + '/deploy', auto.body);
      showDeploy(r.deploy.id);
      load();
    } catch (e) {
      toast(e.message + ' Opening the Deploy dialog.', 'warn');
      deployScanner(id);
    }
  };

  async function retrustHostKey(id, reopen) {
    const n = byId[id] || {};
    const hk = n.host_key || {};
    if (!await confirmAction('Re-trust host key', `Forget the trusted host key ${hk.fingerprint || ''} of "${n.name}"? The next deploy trusts whatever key the host presents. Only do this if you reinstalled the node or rotated its SSH host keys yourself.`, 'Re-trust')) {
      if (reopen) deployScanner(id);
      return;
    }
    try { await API.post('/api/scanners/' + id + '/retrust', {}); toast('Host key forgotten', 'ok'); await load(); if (reopen) deployScanner(id); } catch (e) { toast(e.message, 'err'); }
  }
  window.retrustHostKey = retrustHostKey;

  const HINTS = {
    host_key_changed: 'The host presented a different SSH host key than the one trusted on the first deploy. That is expected after a reinstall; otherwise someone may be intercepting the connection.',
    tailscale_policy: 'Fix it in the Tailscale admin console under Access controls: add an "ssh" rule whose src is this server (its tag or user), dst the node, users the chosen user, action "accept".',
    tailscale_check: 'Automated deploys cannot complete a browser check. Use action "accept" for this server in the tailnet policy.',
    auth_failed: 'Check the user, key or password. Root logins with a password are often disabled (PermitRootLogin); use a sudo user instead.',
    sudo_required: 'Give a sudo password, use the password method, or allow passwordless sudo for this user.',
    no_heartbeat: 'The agent is installed but cannot reach the Server URL from the node. Check firewalls, DNS and, for tailnet URLs, that the main server listens on its tailnet address.',
    bundle_download: 'The node could not reach the Server URL to download the agent. Check the URL and the network path from the node.',
  };

  window.showDeploy = function (deployId) {
    const body = `
      <div class="flex-between" style="margin-bottom:8px"><div id="dpv-step" style="font-weight:600">Starting...</div><span id="dpv-status" class="badge badge-cyan">pending</span></div>
      <div class="progress"><div class="progress-bar" id="dpv-bar" style="width:0%"></div></div>
      <div class="progress-text" id="dpv-meta"></div>
      <div id="dpv-error" style="display:none;margin-top:14px;padding:12px 14px;border:1px solid rgba(255,77,109,0.4);background:rgba(255,77,109,0.08);font-size:13px;line-height:1.55"></div>
      <pre class="nmap-output" id="dpv-log" style="margin-top:14px;height:340px;max-height:340px;font-size:11.5px"></pre>`;
    const m = Modal.open('Deploy #' + deployId, body, '<button class="btn btn-primary" id="dpv-close">Close</button>', { large: true });
    const controller = new AbortController();
    let done = false;
    document.getElementById('dpv-close').onclick = () => { controller.abort(); Modal.close(); load(); };
    const logEl = document.getElementById('dpv-log');
    let logText = '';
    const render = (d) => {
      if (!document.body.contains(m)) { controller.abort(); return; }
      const node = byId[d.node_id] || {};
      m.querySelector('.modal-title').textContent = 'Deploy ' + (node.name || '#' + d.node_id) + ' · ' + METHOD_LABEL[d.method];
      document.getElementById('dpv-step').textContent = d.step || (d.status === 'pending' ? 'Starting...' : '');
      const st = document.getElementById('dpv-status');
      st.textContent = d.status;
      st.className = 'badge ' + (d.status === 'succeeded' ? 'badge-green' : (d.status === 'failed' ? 'badge-red' : 'badge-cyan'));
      const bar = document.getElementById('dpv-bar');
      bar.style.width = (d.status === 'succeeded' ? 100 : d.progress) + '%';
      bar.className = 'progress-bar' + (d.status === 'succeeded' ? ' done' : (d.status === 'failed' ? ' failed' : ''));
      document.getElementById('dpv-meta').textContent = `${d.username}@${d.host}:${d.port} -> ${d.server_url}` + (d.host_key_fingerprint ? `  ·  ${d.host_key_type} ${d.host_key_fingerprint}` : '');
      if (d.log_reset) logText = '';
      if (typeof d.log === 'string') logText = d.log;
      else if (d.log_append) logText += d.log_append;
      const atBottom = logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 40;
      logEl.textContent = logText;
      if (atBottom) logEl.scrollTop = logEl.scrollHeight;
      const errBox = document.getElementById('dpv-error');
      if (d.status === 'failed') {
        const hint = HINTS[d.error_code] || '';
        errBox.style.display = '';
        errBox.innerHTML = `<div style="color:var(--red);font-weight:600;margin-bottom:4px"><i class="fa-solid fa-circle-xmark"></i> ${esc(d.error_code || 'failed')}</div><div>${esc(d.error || '')}</div>`
          + (hint ? `<div class="muted" style="margin-top:6px">${esc(hint)}</div>` : '')
          + (d.error_code === 'host_key_changed' && canWrite ? `<button class="btn btn-sm btn-ghost" style="margin-top:10px" ${act('retrustHostKey', Number(d.node_id), true)}><i class="fa-solid fa-rotate"></i> Re-trust host key</button>` : '');
      } else if (d.status === 'succeeded') {
        errBox.style.display = '';
        errBox.style.borderColor = 'rgba(69,245,176,0.4)';
        errBox.style.background = 'rgba(69,245,176,0.08)';
        errBox.innerHTML = '<span style="color:var(--green)"><i class="fa-solid fa-circle-check"></i> Agent connected.</span> It updates itself from now on when this server is upgraded; no credentials needed.';
      }
      if (d.status === 'succeeded' || d.status === 'failed') { done = true; load(); }
    };
    const poll = async () => {
      while (!done && document.body.contains(m)) {
        try { render(await API.get('/api/scanner-deploys/' + deployId)); } catch (e) { toast(e.message, 'err'); return; }
        if (!done) await new Promise(r => setTimeout(r, 2000));
      }
    };
    (async () => {
      try {
        render(await API.get('/api/scanner-deploys/' + deployId));
        if (done) return;
        logText = '';
        const resp = await fetch('/api/scanner-deploys/' + deployId + '/stream', { headers: { 'X-Requested-With': 'XMLHttpRequest' }, credentials: 'same-origin', signal: controller.signal });
        if (!resp.ok || !resp.body) throw new Error('stream unavailable');
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buf = '';
        while (true) {
          const { done: end, value } = await reader.read();
          if (end) break;
          buf += decoder.decode(value, { stream: true });
          let i;
          while ((i = buf.indexOf('\n\n')) >= 0) {
            const chunk = buf.slice(0, i);
            buf = buf.slice(i + 2);
            const line = chunk.split('\n').find(l => l.startsWith('data: '));
            if (line) render(JSON.parse(line.slice(6)));
          }
        }
        if (!done) poll();
      } catch (e) {
        if (e.name !== 'AbortError' && !done) poll();
      }
    })();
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

  window.shareScanner = async function (id, on) {
    const name = (byId[id] || {}).name || '';
    const msg = on
      ? `Share "${name}" with every tenant? They can pick it for scans and perspectives; its scans for them land in their tenant, and only this tenant can manage it.`
      : `Stop sharing "${name}"? Other tenants' queued and running work on it fails with "Node no longer shared", and their perspective overrides and auto-scan picks of it are removed.`;
    if (!await confirmAction(on ? 'Share Node' : 'Stop Sharing', msg, on ? 'Share' : 'Stop sharing')) return;
    try { await API.put('/api/scanners/' + id + '/sharing', { shared: on }); toast(on ? 'Node shared' : 'Node no longer shared', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };

  document.getElementById('refresh-scanners').onclick = load;
  load();
  document.addEventListener('change', (e) => {
    const c = e.target instanceof Element ? e.target.closest('input[data-privileged]') : null;
    if (c) window.togglePrivileged(Number(c.dataset.privileged), c);
  });
  onAction('deleteScanner', (...a) => window.deleteScanner(...a));
  onAction('deployScanner', (...a) => window.deployScanner(...a));
  onAction('editScanner', (...a) => window.editScanner(...a));
  onAction('retrustHostKey', (...a) => window.retrustHostKey(...a));
  onAction('revokeScanner', (...a) => window.revokeScanner(...a));
  onAction('rotateScanner', (...a) => window.rotateScanner(...a));
  onAction('shareScanner', (...a) => window.shareScanner(...a));
  onAction('showDeploy', (...a) => window.showDeploy(...a));
  onAction('newScanner', () => window.newScanner());
})();
