'use strict';
(function () {
  const g = (id) => document.getElementById(id);
  let data = null;
  let movable = null;
  let lastPreview = null;
  let generation = 0;
  const KINDS = [
    ['subnets', 'Subnets', 'fa-sitemap', (r) => [r.name, r.cidr || 'no CIDR', `${r.ips} IPs`]],
    ['users', 'Users', 'fa-user', (r) => [r.name, r.role + (+r.is_super_admin ? ' · super-admin' : ''), '']],
    ['nodes', 'Scanner nodes', 'fa-satellite-dish', (r) => [r.name, +r.is_local ? 'this server' : 'agent', '']],
    ['virtualizor', 'Virtualizor servers', 'fa-server', (r) => [r.name, r.host || '', '']],
    ['groups', 'IP groups', 'fa-layer-group', (r) => [r.name, '', `${r.members} members`]],
  ];

  function showTab(name) {
    document.querySelectorAll('.tab[data-tab]').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
    document.querySelectorAll('[data-pane]').forEach(p => { p.hidden = p.dataset.pane !== name; });
    if (name === 'audit') loadAudit();
    if (name === 'move') initMove();
    history.replaceState(null, '', name === 'list' ? location.pathname + location.search : '#' + name);
  }
  document.querySelectorAll('.tab[data-tab]').forEach(t => { t.onclick = () => showTab(t.dataset.tab); });

  const count = (n) => `<span class="count${n ? '' : ' zero'}">${Number(n).toLocaleString()}</span>`;

  async function load() {
    try { data = await API.get('/api/tenants'); } catch (e) { toast(e.message, 'err'); return; }
    const rows = data.tenants.map(t => {
      const acting = t.id === data.acting_tenant_id;
      const home = t.id === data.home_tenant_id;
      const badges = [];
      if (t.is_default) badges.push('<span class="badge badge-cyan" title="Hosts that match no domain land here">default</span>');
      if (acting) badges.push('<span class="badge badge-magenta">acting</span>');
      if (home) badges.push('<span class="tenant-mark" title="Your own tenant"><i class="fa-solid fa-house"></i></span>');
      const domains = t.domains.length ? t.domains.map((d, i) => `<span class="domain-chip${i === 0 ? ' primary' : ''}">${esc(d)}</span>`).join('') : '<span class="muted mono" style="font-size:11px">no domain</span>';
      const suspended = t.status === 'suspended';
      return `<tr class="${acting ? 'is-acting' : ''}${suspended ? ' is-suspended' : ''}">
        <td><div class="tenant-name">${esc(t.name)} ${badges.join(' ')}</div><div class="tenant-slug">${esc(t.slug)} · since ${esc(fmtDate(t.created_at).split(',')[0])}</div>
          <div class="counts-strip"><div><b>${t.users}</b><span>users</span></div><div><b>${t.subnets}</b><span>subnets</span></div><div><b>${t.ips.toLocaleString()}</b><span>IPs</span></div><div><b>${t.nodes}</b><span>nodes</span></div></div></td>
        <td data-label="Domains"><div class="tenant-domains">${domains}</div></td>
        <td class="hide-m" style="text-align:right">${count(t.users)}</td>
        <td class="hide-m" style="text-align:right">${count(t.subnets)}</td>
        <td class="hide-m" style="text-align:right">${count(t.ips)}</td>
        <td class="hide-m" style="text-align:right">${count(t.nodes)}</td>
        <td data-label="Scans"><label class="switch nowrap" title="Off: this tenant may only scan inside its own subnets and pools"><input type="checkbox" data-scan-any="${t.id}" ${t.scan_any_target ? 'checked' : ''}><span class="track"></span><span>${t.scan_any_target ? 'any target' : 'own ranges'}</span></label></td>
        <td data-label="Status">${suspended ? '<span class="badge badge-red">suspended</span>' : '<span class="badge badge-green">active</span>'}</td>
        <td style="text-align:right"><div class="cell-actions">
          ${acting ? '' : `<button class="btn btn-sm btn-primary" data-open="${t.id}" title="Act in this tenant"><i class="fa-solid fa-right-to-bracket"></i> Open</button>`}
          <button class="btn btn-sm btn-ghost" data-rename="${t.id}" title="Rename"><i class="fa-solid fa-pen"></i><span class="hide-d"> Rename</span></button>
          <button class="btn btn-sm btn-ghost" data-move-from="${t.id}" title="Move subnets out of this tenant"><i class="fa-solid fa-right-left"></i><span class="hide-d"> Move</span></button>
          ${t.is_default ? '' : (suspended
            ? `<button class="btn btn-sm btn-ghost" data-resume="${t.id}" title="Resume"><i class="fa-solid fa-play"></i><span class="hide-d"> Resume</span></button>`
            : `<button class="btn btn-sm btn-danger" data-suspend="${t.id}" title="Suspend"><i class="fa-solid fa-pause"></i><span class="hide-d"> Suspend</span></button>`)}
        </div></td>
      </tr>`;
    }).join('');
    g('tn-table').innerHTML = `<div class="table-wrap"><table class="grid stack"><thead><tr><th>Tenant</th><th>Domains</th><th style="text-align:right">Users</th><th style="text-align:right">Subnets</th><th style="text-align:right">IPs</th><th style="text-align:right">Nodes</th><th>Scans</th><th>Status</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  const byId = (id) => data.tenants.find(t => t.id === +id);
  g('tn-table').addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.open) { b.disabled = true; switchTenant(+b.dataset.open); }
    else if (b.dataset.rename) rename(byId(b.dataset.rename));
    else if (b.dataset.moveFrom) { showTab('move'); await initMove(); g('mv-from').value = b.dataset.moveFrom; await onRouteChange(); }
    else if (b.dataset.suspend) {
      const t = byId(b.dataset.suspend);
      if (!await confirmAction('Suspend tenant', `Suspend ${t.name}? Its ${t.users} user(s) and their API keys get "This organisation is suspended" until you resume it. Its data stays as it is, and super-admins can still open it.`, 'Suspend')) return;
      try { await API.post(`/api/tenants/${t.id}/suspend`, {}); toast(`${t.name} suspended`, 'ok'); load(); } catch (err) { toast(err.message, 'err'); }
    } else if (b.dataset.resume) {
      const t = byId(b.dataset.resume);
      try { await API.post(`/api/tenants/${t.id}/resume`, {}); toast(`${t.name} resumed`, 'ok'); load(); } catch (err) { toast(err.message, 'err'); }
    }
  });
  g('tn-table').addEventListener('change', async (e) => {
    const box = e.target.closest('[data-scan-any]');
    if (!box) return;
    const t = byId(box.dataset.scanAny);
    try {
      await API.put(`/api/tenants/${t.id}`, { scan_any_target: box.checked });
      toast(box.checked ? `${t.name} may scan any target` : `${t.name} scans only its own subnets and pools`, 'ok');
    } catch (err) { box.checked = !box.checked; toast(err.message, 'err'); }
    load();
  });

  function rename(t) {
    const m = Modal.open('Rename tenant', `<div class="field"><label>Name</label><input class="input" id="rn-name" maxlength="191" value="${esc(t.name)}"><small>The slug <span class="mono">${esc(t.slug)}</span> stays; scripts and plans keep working.</small></div>
      <div class="field"><label for="rn-uuid">UUID</label><input class="input mono" id="rn-uuid" value="${esc(t.uuid)}" readonly><small>Identifies this tenant for good, whatever else changes. It cannot be edited.</small></div>`,
      '<button class="btn btn-ghost" id="rn-cancel">Cancel</button><button class="btn btn-primary" id="rn-save">Save</button>');
    m.querySelector('#rn-cancel').onclick = () => Modal.close();
    m.querySelector('#rn-save').onclick = async () => {
      try { await API.put(`/api/tenants/${t.id}`, { name: g('rn-name').value.trim() }); Modal.close(); toast('Renamed', 'ok'); load(); } catch (err) { toast(err.message, 'err'); }
    };
    g('rn-name').focus();
  }

  g('tn-new').onclick = () => {
    const m = Modal.open('New tenant', `
      <div class="field"><label>Name <span class="req">*</span></label><input class="input" id="nt-name" maxlength="191" placeholder="Acme Hosting"></div>
      <div class="field"><label>Slug</label><input class="input mono" id="nt-slug" maxlength="64" placeholder="acme"><small>Lowercase letters, digits and dashes. Used by bin/tenant.php and X-Tenant.</small></div>
      <div class="field"><label>First domain</label><input class="input mono" id="nt-domain" placeholder="ipam.example.com"><small>Optional. Visitors on it land in this tenant. More on the Domains page.</small></div>
      <div class="field"><label class="check-opt"><input type="checkbox" id="nt-any"> May scan any target</label><small>Off: scans stay inside the tenant's own subnets and pools.</small></div>
      <p class="muted" style="font-size:13px;margin:0">It starts with the default settings, tags and exposure rules, and no users. Create its first admin from its Users page after opening it.</p>`,
      '<button class="btn btn-ghost" id="nt-cancel">Cancel</button><button class="btn btn-primary" id="nt-save"><i class="fa-solid fa-plus"></i> Create</button>');
    let slugTouched = false;
    g('nt-slug').oninput = () => { slugTouched = true; };
    g('nt-name').oninput = () => { if (!slugTouched) g('nt-slug').value = g('nt-name').value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64); };
    m.querySelector('#nt-cancel').onclick = () => Modal.close();
    m.querySelector('#nt-save').onclick = async (ev) => {
      ev.target.disabled = true;
      try {
        const r = await API.post('/api/tenants', { name: g('nt-name').value.trim(), slug: g('nt-slug').value.trim(), domain: g('nt-domain').value.trim(), scan_any_target: g('nt-any').checked });
        Modal.close(); toast(`Created ${r.tenant.name}`, 'ok'); load();
      } catch (err) { toast(err.message, 'err'); ev.target.disabled = false; }
    };
    g('nt-name').focus();
  };

  // ---- move ------------------------------------------------------------------------------
  let moveReady = false;
  async function initMove() {
    if (!data) await load();
    if (moveReady) return;
    moveReady = true;
    const opts = data.tenants.map(t => `<option value="${t.id}">${esc(t.name)}${t.status === 'suspended' ? ' (suspended)' : ''}</option>`).join('');
    g('mv-from').innerHTML = opts;
    g('mv-to').innerHTML = opts;
    const fromQ = new URLSearchParams(location.search).get('from');
    g('mv-from').value = fromQ && byId(fromQ) ? fromQ : String(data.acting_tenant_id);
    const other = data.tenants.find(t => t.id !== +g('mv-from').value);
    if (other) g('mv-to').value = String(other.id);
    g('mv-from').onchange = onRouteChange;
    g('mv-to').onchange = () => invalidate();
    await onRouteChange();
  }

  async function onRouteChange() {
    invalidate();
    if (g('mv-to').value === g('mv-from').value) {
      const other = data.tenants.find(t => t.id !== +g('mv-from').value);
      if (other) g('mv-to').value = String(other.id);
    }
    g('mv-picks').innerHTML = '<div class="loading"><span class="spinner"></span></div>';
    try { movable = await API.get(`/api/tenants/${g('mv-from').value}/movable`); } catch (e) { toast(e.message, 'err'); return; }
    g('mv-picks').innerHTML = KINDS.map(([key, label, icon, fmt], i) => {
      const rows = movable[key] || [];
      const list = rows.length ? rows.map(r => {
        const [name, sub, n] = fmt(r);
        return `<label class="pick-row"><input type="checkbox" data-kind="${key}" value="${r.id}" data-name="${esc(name)}">
          <span class="pick-main"><span class="pick-name">${esc(name)}</span>${sub ? `<div class="pick-sub">${esc(sub)}</div>` : ''}</span>${n ? `<span class="pick-n">${esc(n)}</span>` : ''}</label>`;
      }).join('') : '<div class="muted mono" style="padding:12px 14px;font-size:12px">None in this tenant</div>';
      return `<details class="pick-group" ${i === 0 ? 'open' : ''}><summary><i class="fa-solid ${icon}" style="color:var(--magenta)"></i> ${i === 0 ? label : 'Also move: ' + label.toLowerCase()} <span class="n" data-count="${key}">${rows.length} here</span></summary><div class="pick-list">${list}</div></details>`;
    }).join('');
    g('mv-picks').querySelectorAll('input[type=checkbox]').forEach(c => { c.onchange = () => { invalidate(); updateCounts(); }; });
    if (!g('mv-options-list').dataset.built) {
      g('mv-options-list').dataset.built = '1';
      const res = { drop_cross_group_members: 'Drop group memberships that would end up split between the two tenants', clear_user_groups: 'Clear a client\'s group when the user and the group end up in different tenants', unlink_vps: 'Clear the Virtualizor link on IPs whose server stays behind' };
      g('mv-options-list').innerHTML = Object.entries(res).map(([k, v]) => `<label class="check-opt" style="margin:6px 0"><input type="checkbox" data-option="${k}"> ${esc(v)}</label>`).join('');
      g('mv-options-list').querySelectorAll('input').forEach(c => { c.onchange = invalidate; });
    }
  }

  function updateCounts() {
    KINDS.forEach(([key]) => {
      const n = g('mv-picks').querySelectorAll(`input[data-kind="${key}"]:checked`).length;
      const total = (movable[key] || []).length;
      const el = g('mv-picks').querySelector(`[data-count="${key}"]`);
      if (el) el.textContent = n ? `${n} of ${total} picked` : `${total} here`;
    });
  }

  function invalidate() {
    generation++;
    lastPreview = null;
    g('mv-result').innerHTML = '';
  }

  function request(dryRun) {
    const body = { from: +g('mv-from').value, to: +g('mv-to').value, dry_run: dryRun, options: {} };
    KINDS.forEach(([key]) => { body[key] = [...g('mv-picks').querySelectorAll(`input[data-kind="${key}"]:checked`)].map(c => +c.value); });
    g('mv-options-list').querySelectorAll('input[data-option]:checked').forEach(c => { body.options[c.dataset.option] = true; });
    return body;
  }

  function confirmPhrase(body) {
    const names = body.subnets.map(id => (movable.subnets.find(s => +s.id === id) || {}).name);
    return names.length === 1 && names[0] ? names[0] : byId(body.to).slug;
  }

  function manifest(r, state) {
    const kinds = Object.entries(r.counts || {});
    const moved = Object.values((r.counts || {}).moved || {}).reduce((a, b) => a + b, 0);
    const label = { moved: 'Moved to the destination', updated: 'Updated', deleted: 'Cleared (would point back at the source)', created: 'Created in the destination' };
    const rows = kinds.map(([kind, tables]) => {
      const list = Object.entries(tables).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]);
      if (!list.length) return '';
      return `<div class="manifest-kind">${esc(label[kind] || kind)}</div>` + list.map(([t, n]) => `<div class="manifest-row"><span class="t">${esc(t)}</span><span class="v">${n.toLocaleString()}</span></div>`).join('');
    }).join('');
    const badge = state === 'preview' ? '<span class="badge badge-amber">dry run · nothing changed</span>' : '<span class="badge badge-green">done</span>';
    return `<div class="manifest">
      <div class="manifest-head"><span class="from">${esc(r.from.name)}</span><i class="fa-solid fa-arrow-right" style="color:var(--magenta)"></i><span class="to">${esc(r.to.name)}</span><span class="state">${badge}</span></div>
      <div class="manifest-total"><span class="big">${moved.toLocaleString()}</span><span class="lbl">${state === 'preview' ? 'rows would move' : 'rows moved'}; ids and contents stay the same</span></div>
      ${r.changed ? `<div class="manifest-rows">${rows}</div>` : '<div class="manifest-notes"><div class="note-line">Nothing to move: everything picked is already in the destination.</div></div>'}
      ${(r.notes || []).length ? `<div class="manifest-notes">${r.notes.map(n => `<div class="note-line">${esc(n)}</div>`).join('')}</div>` : ''}
    </div>`;
  }

  g('mv-preview').onclick = async () => {
    const body = request(true);
    if (body.from === body.to) { toast('Pick two different tenants', 'warn'); return; }
    if (!KINDS.some(([k]) => body[k].length)) { toast('Pick at least one subnet or item', 'warn'); return; }
    const btn = g('mv-preview');
    btn.disabled = true;
    const gen = ++generation;
    lastPreview = null;
    g('mv-result').innerHTML = '<div class="loading"><span class="spinner"></span> Running the move and rolling it back</div>';
    try {
      const r = await fetch('/api/tenants/move', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, body: JSON.stringify(body) });
      const d = await r.json().catch(() => ({ error: 'Preview failed' }));
      if (gen !== generation) return;
      if (r.status === 409 || !r.ok) {
        g('mv-result').innerHTML = `<div class="manifest"><div class="manifest-head"><span class="from">${esc(byId(body.from).name)}</span><i class="fa-solid fa-arrow-right" style="color:var(--magenta)"></i><span class="to">${esc(byId(body.to).name)}</span><span class="state"><span class="badge badge-red">refused</span></span></div>
          <div class="manifest-notes"><div class="muted" style="font-size:13px">${esc(d.reason || d.error || 'Refused')}</div>${(d.conflicts || []).slice(0, 8).map(c => `<div class="note-line conflict">${esc(c)}</div>`).join('')}${(d.conflicts || []).length > 8 ? `<div class="note-line conflict">and ${d.conflicts.length - 8} more like these</div>` : ''}
          ${(d.conflicts || []).length ? '<div class="muted" style="font-size:13px">Pick the related items too, or tick a rule under Conflict handling, then preview again.</div>' : ''}</div></div>`;
        if ((d.conflicts || []).length) g('mv-options').open = true;
        return;
      }
      const phrase = confirmPhrase(body);
      lastPreview = { body, result: d, phrase, gen };
      g('mv-result').innerHTML = manifest(d, 'preview') + (d.changed ? `<div class="manifest" style="border-top:0"><div class="confirm-type">
          <div class="field"><label>Type <span class="mono" style="color:var(--paper);text-transform:none">${esc(phrase)}</span> to move</label><input class="input mono" id="mv-confirm" autocomplete="off" spellcheck="false"></div>
          <button class="btn btn-danger" id="mv-go" disabled><i class="fa-solid fa-right-left"></i> Move to ${esc(d.to.name)}</button></div></div>` : '');
      if (d.changed) {
        g('mv-confirm').oninput = () => { g('mv-go').disabled = !lastPreview || g('mv-confirm').value.trim() !== lastPreview.phrase; };
        g('mv-go').onclick = commit;
      }
      g('mv-result').scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (e) { if (gen === generation) { g('mv-result').innerHTML = ''; toast(e.message, 'err'); } } finally { btn.disabled = false; }
  };

  async function commit() {
    if (!lastPreview || lastPreview.gen !== generation || g('mv-confirm').value.trim() !== lastPreview.phrase) return;
    const btn = g('mv-go');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Moving';
    try {
      const d = await API.post('/api/tenants/move', Object.assign({}, lastPreview.body, { dry_run: false }));
      lastPreview = null;
      toast(`Moved to ${d.to.name}`, 'ok');
      await load();
      await onRouteChange();
      g('mv-result').innerHTML = manifest(d, 'done');
    } catch (e) { toast(e.message, 'err'); btn.disabled = false; btn.textContent = 'Move'; }
  }

  // ---- platform audit --------------------------------------------------------------------
  async function loadAudit() {
    try {
      const d = await API.get('/api/platform/audit?limit=100');
      const box = g('tn-audit');
      if (!d.logs.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-shield-halved"></i>No platform events yet</div>'; return; }
      box.innerHTML = '<div class="table-wrap"><table class="grid stack"><thead><tr><th>Time</th><th>By</th><th>Action</th><th>Target</th><th>Details</th></tr></thead><tbody>' + d.logs.map(l => `<tr>
          <td class="muted mono nowrap" style="font-size:12px">${fmtDate(l.created_at)}</td>
          <td data-label="By"><span class="badge badge-gray">${esc(l.username || 'system')}</span></td>
          <td data-label="Action" class="mono" style="color:var(--brand-accent)">${esc(l.action)}</td>
          <td data-label="Target" class="mono">${esc(l.target || '-')}</td>
          <td data-label="Details" class="muted mono" style="font-size:11px;max-width:360px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(l.details || '')}</td></tr>`).join('') + '</tbody></table></div>';
    } catch (e) { toast(e.message, 'err'); }
  }

  const fromHash = () => { const h = location.hash.slice(1); showTab(h === 'move' || h === 'audit' ? h : 'list'); };
  window.addEventListener('hashchange', fromHash);
  load().then(() => { if (location.hash) fromHash(); });
})();
