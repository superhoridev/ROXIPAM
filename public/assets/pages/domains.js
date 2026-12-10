'use strict';
(function () {
  const g = (id) => document.getElementById(id);
  let tenants = [];
  let d = null;

  const tenantOpts = (sel) => tenants.map(t => `<option value="${t.id}" ${t.id === sel ? 'selected' : ''}>${esc(t.name)}</option>`).join('');

  async function load() {
    try {
      const [td, dd] = await Promise.all([API.get('/api/tenants'), API.get('/api/platform/domains')]);
      tenants = td.tenants;
      d = dd;
    } catch (e) { toast(e.message, 'err'); return; }
    const keep = +g('dm-tenant').value || d.default_tenant_id;
    g('dm-tenant').innerHTML = tenantOpts(keep);
    const def = tenants.find(t => t.id === d.default_tenant_id);
    g('dm-default').textContent = def ? def.name : '-';
    g('dm-provision-row').style.display = d.provision_enabled ? '' : 'none';
    const box = g('dm-table');
    if (!d.domains.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-globe"></i>No domains mapped. Every host lands in the default tenant.</div>'; return; }
    box.innerHTML = '<div class="table-wrap"><table class="grid stack"><thead><tr><th>Domain</th><th>Tenant</th><th>Primary</th><th>Mapped</th><th></th></tr></thead><tbody>' + d.domains.map(x => `<tr>
        <td><span class="mono" style="font-size:14px;color:var(--paper)">${esc(x.domain)}</span></td>
        <td data-label="Tenant"><select class="select" data-remap="${x.id}" style="min-width:150px;padding:6px 30px 6px 10px;font-size:13px">${tenantOpts(+x.tenant_id)}</select></td>
        <td data-label="Primary">${+x.is_primary ? '<span class="badge badge-magenta">primary</span>' : `<button class="btn btn-sm btn-ghost" data-primary="${x.id}">Make primary</button>`}</td>
        <td data-label="Mapped" class="muted mono nowrap" style="font-size:12px">${fmtDate(x.created_at)}</td>
        <td style="text-align:right"><div class="cell-actions">
          ${d.provision_enabled ? `<button class="btn btn-sm btn-ghost" data-provision="${x.id}" title="Write the nginx config, get a certificate, reload nginx"><i class="fa-solid fa-wand-magic-sparkles"></i> Provision</button>
          <button class="btn btn-sm btn-ghost" data-renew="${x.id}" title="Force-regenerate the certificate"><i class="fa-solid fa-certificate"></i> Cert</button>` : ''}
          <button class="btn btn-sm btn-danger" data-unmap="${x.id}"><i class="fa-solid fa-link-slash"></i> Unmap</button>
        </div></td></tr>`).join('') + '</tbody></table></div>';
  }

  const byId = (id) => d.domains.find(x => +x.id === +id);
  const tenantName = (id) => (tenants.find(t => t.id === +id) || {}).name || '?';

  g('dm-table').addEventListener('change', async (e) => {
    const sel = e.target.closest('[data-remap]');
    if (!sel) return;
    const x = byId(sel.dataset.remap);
    const to = +sel.value;
    const ok = await confirmAction('Move domain', `Point ${x.domain} at ${tenantName(to)} instead of ${x.tenant_name}? Its users log in there from now on, and sessions of ${x.tenant_name}'s users on this domain end. Branding set only for this domain stays behind with ${x.tenant_name}.`, 'Move domain', false);
    if (!ok) { sel.value = x.tenant_id; return; }
    try { await API.put('/api/domains/' + x.id, { tenant_id: to }); toast(`${x.domain} now lands in ${tenantName(to)}`, 'ok'); } catch (err) { toast(err.message, 'err'); }
    load();
  });

  g('dm-table').addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.primary) {
      try { await API.post(`/api/domains/${b.dataset.primary}/primary`, {}); toast('Primary domain updated', 'ok'); load(); } catch (err) { toast(err.message, 'err'); }
    } else if (b.dataset.unmap) {
      const x = byId(b.dataset.unmap);
      const def = tenantName(d.default_tenant_id);
      const extra = d.provision_enabled ? ' Its nginx config and certificate are removed too.' : '';
      if (!await confirmAction('Unmap domain', `Unmap ${x.domain} from ${x.tenant_name}? Requests to it then land in the default tenant, ${def}, and its per-domain branding is deleted.${extra} No IPs or other data change.`, 'Unmap')) return;
      try { await API.del('/api/domains/' + x.id); toast(`${x.domain} unmapped`, 'ok'); load(); } catch (err) { toast(err.message, 'err'); }
    } else if (b.dataset.provision || b.dataset.renew) {
      const id = b.dataset.provision || b.dataset.renew;
      const x = byId(id);
      const renew = !!b.dataset.renew;
      if (!await confirmAction(renew ? 'Regenerate certificate' : 'Provision domain', renew
        ? `Force-regenerate the Let's Encrypt certificate for ${x.domain}? This counts against Let's Encrypt rate limits.`
        : `Write the nginx config for ${x.domain}, obtain a certificate and reload nginx? DNS must point at this server and port 80 must be reachable.`, renew ? 'Regenerate' : 'Provision', false)) return;
      b.disabled = true; b.innerHTML = '<span class="spinner"></span>';
      try {
        const r = await API.post(`/api/domains/${id}/${renew ? 'renew-cert' : 'provision'}`, {});
        toast(r.ok ? (r.message || 'Done') : (r.error || 'Failed'), r.ok ? 'ok' : 'warn');
      } catch (err) { toast(err.message, 'err'); }
      load();
    }
  });

  g('dm-add').onclick = async () => {
    const domain = g('dm-name').value.trim();
    if (!domain) { toast('Enter a domain', 'warn'); return; }
    const body = { domain, tenant_id: +g('dm-tenant').value, is_primary: g('dm-primary').checked, provision: d && d.provision_enabled && g('dm-provision').checked };
    try {
      const r = await API.post('/api/domains', body);
      g('dm-name').value = ''; g('dm-primary').checked = false; g('dm-provision').checked = false;
      toast(`${r.domain} now lands in ${tenantName(r.tenant_id)}` + (r.provision && !r.provision.ok ? ` (provisioning: ${r.provision.error || 'failed'})` : ''), r.provision && !r.provision.ok ? 'warn' : 'ok');
      load();
    } catch (e) { toast(e.message, 'err'); }
  };
  g('dm-name').onkeydown = (e) => { if (e.key === 'Enter') g('dm-add').click(); };

  g('ng-download').onclick = () => {
    const q = new URLSearchParams({ root: g('ng-root').value.trim() || '/var/www/ipam/public', fpm: g('ng-fpm').value.trim() || 'unix:/run/php/php8.3-fpm.sock', email: g('ng-email').value.trim() || 'admin@example.com' });
    window.location = '/api/nginx-config?' + q.toString();
  };

  load();
})();
