'use strict';
(function () {
  const g = (id) => document.getElementById(id);
  let currentDomain = '';

  const PALETTE = [
    { key: 'color_magenta', label: 'Magenta', def: '#ff2bd6' },
    { key: 'color_cyan', label: 'Cyan', def: '#4de1ff' },
    { key: 'color_amber', label: 'Amber', def: '#ff8a55' },
    { key: 'color_pink', label: 'Pink', def: '#ff8df2' },
    { key: 'color_green', label: 'Green', def: '#45f5b0' },
    { key: 'color_red', label: 'Red', def: '#ff4d6d' },
    { key: 'color_yellow', label: 'Yellow', def: '#ffcf5c' },
  ];
  const SURFACE = [
    { key: 'color_bg', label: 'Background', def: '#0c0511' },
    { key: 'color_bg2', label: 'Background 2', def: '#100714' },
    { key: 'color_surface', label: 'Surface', def: '#170c1f' },
    { key: 'color_surface2', label: 'Surface 2', def: '#1e1024' },
    { key: 'color_text', label: 'Text', def: '#fbf1f8' },
    { key: 'color_text_dim', label: 'Text Dim', def: '#b79dbb' },
  ];
  const ALLCOLORS = PALETTE.concat(SURFACE);
  const DEF = { primary_color: '#ff2bd6', accent_color: '#ff8a55' };
  ALLCOLORS.forEach(p => { DEF[p.key] = p.def; });

  function paletteCell(p) {
    return `
      <div class="field" style="flex:1 1 150px;min-width:150px">
        <label>${p.label}</label>
        <div style="display:flex;gap:6px">
          <input type="color" id="b-${p.key}_pick" style="width:40px;height:38px;padding:3px;background:var(--void-2);border:1px solid var(--line)">
          <input class="input mono" id="b-${p.key}" placeholder="${p.def}" style="min-width:0">
          <button class="btn btn-ghost btn-icon" title="Reset ${p.label}" ${act('resetColor', p.key)} style="flex:0 0 auto"><i class="fa-solid fa-rotate-left"></i></button>
        </div>
      </div>`;
  }
  function wireCell(p) {
    g('b-' + p.key + '_pick').addEventListener('input', () => { g('b-' + p.key).value = g('b-' + p.key + '_pick').value; updatePreview(); });
    g('b-' + p.key).addEventListener('input', () => { g('b-' + p.key + '_pick').value = normHex(g('b-' + p.key).value, p.def); updatePreview(); });
  }
  function buildPalette() {
    const grid = g('palette-grid');
    if (!grid || grid.dataset.built) return;
    grid.innerHTML = PALETTE.map(paletteCell).join('');
    grid.dataset.built = '1';
    PALETTE.forEach(wireCell);
    const sgrid = g('surface-grid');
    if (sgrid && !sgrid.dataset.built) {
      sgrid.innerHTML = SURFACE.map(paletteCell).join('');
      sgrid.dataset.built = '1';
      SURFACE.forEach(wireCell);
    }
  }

  async function load() {
    try {
      buildPalette();
      const url = currentDomain ? '/api/branding/admin?domain=' + encodeURIComponent(currentDomain) : '/api/branding/admin';
      const d = await API.get(url);
      const b = d.branding;
      g('b-site_name').value = b.site_name || '';
      g('b-tagline').value = b.tagline || '';
      g('b-login_subtitle').value = b.login_subtitle || '';
      g('b-footer_text').value = b.footer_text || '';
      g('b-primary_color').value = b.primary_color || DEF.primary_color;
      g('b-accent_color').value = b.accent_color || DEF.accent_color;
      g('b-primary_pick').value = normHex(b.primary_color, DEF.primary_color);
      g('b-accent_pick').value = normHex(b.accent_color, DEF.accent_color);
      ALLCOLORS.forEach(p => {
        g('b-' + p.key).value = b[p.key] || p.def;
        g('b-' + p.key + '_pick').value = normHex(b[p.key], p.def);
      });
      populateDomainSelect(d.domains || []);
      renderDomainList(d.domains || []);
      updatePreview();
      updateHint();
    } catch (e) { toast(e.message, 'err'); }
  }

  window.resetColor = async function (key) {
    try {
      const body = { key };
      if (currentDomain) body.domain = currentDomain;
      const r = await API.post('/api/branding/reset-color', body);
      const val = (r.value || DEF[key] || '').trim();
      if (g('b-' + key)) g('b-' + key).value = val;
      if (g('b-' + key + '_pick')) g('b-' + key + '_pick').value = normHex(val, DEF[key] || '#ffffff');
      updatePreview();
      toast('Colour reset', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  function populateDomainSelect(domains) {
    const sel = g('brand-domain');
    if (!sel) return;
    const val = currentDomain;
    sel.innerHTML = '<option value="">Default (all domains)</option>' +
      domains.map(d => `<option value="${esc(d.domain)}" ${val === d.domain ? 'selected' : ''}>${esc(d.domain)}${d.is_primary ? ' (primary)' : ''}</option>`).join('');
    sel.value = val;
  }

  function updateHint() {
    const hint = g('brand-domain-hint');
    const text = g('brand-domain-hint-text');
    if (currentDomain) {
      text.textContent = `Editing branding for ${currentDomain}. Fields left blank fall back to the Default profile. Visitors on this domain see this branding.`;
      hint.style.display = '';
    } else {
      text.textContent = '';
      hint.style.display = 'none';
    }
  }

  if (g('brand-domain')) g('brand-domain').addEventListener('change', () => { currentDomain = g('brand-domain').value; load(); });

  function normHex(v, fallback) { return /^#[0-9a-fA-F]{6}$/.test(v || '') ? v : fallback; }

  function updatePreview() {
    const name = g('b-site_name').value || 'ROXIPAM';
    const tag = g('b-tagline').value || '';
    const primary = normHex(g('b-primary_color').value, '#ff2bd6');
    const accent = normHex(g('b-accent_color').value, '#ff8a55');
    g('pv-name').textContent = name;
    g('pv-title').textContent = tag ? `${name} - ${tag}` : name;
    g('pv-btn').style.background = `linear-gradient(135deg, ${primary}, ${accent})`;
    g('pv-link').style.color = accent;
    g('pv-dot').style.background = primary;
    g('pv-dot').style.boxShadow = `0 0 8px ${primary}`;
  }

  ['b-site_name', 'b-tagline', 'b-primary_color', 'b-accent_color'].forEach(id => g(id).addEventListener('input', updatePreview));
  g('b-primary_pick').addEventListener('input', () => { g('b-primary_color').value = g('b-primary_pick').value; updatePreview(); });
  g('b-accent_pick').addEventListener('input', () => { g('b-accent_color').value = g('b-accent_pick').value; updatePreview(); });
  g('b-primary_color').addEventListener('input', () => { g('b-primary_pick').value = normHex(g('b-primary_color').value, '#ff2bd6'); });
  g('b-accent_color').addEventListener('input', () => { g('b-accent_pick').value = normHex(g('b-accent_color').value, '#ff8a55'); });

  g('b-logo').addEventListener('change', () => previewFile('b-logo', 'logo-preview', 'pv-logo'));
  g('b-favicon').addEventListener('change', () => previewFile('b-favicon', 'favicon-preview', null));
  function previewFile(inputId, imgId, imgId2) {
    const f = g(inputId).files[0];
    if (!f) return;
    const url = URL.createObjectURL(f);
    g(imgId).src = url;
    if (imgId2) g(imgId2).src = url;
  }

  g('brand-save').onclick = async () => {
    const btn = g('brand-save');
    if (!g('b-site_name').value.trim()) { toast('Site name is required', 'warn'); return; }
    btn.disabled = true;
    try {
      const fd = new FormData();
      if (currentDomain) fd.append('domain', currentDomain);
      const keys = ['site_name', 'tagline', 'login_subtitle', 'footer_text', 'primary_color', 'accent_color'].concat(ALLCOLORS.map(p => p.key));
      keys.forEach(k => fd.append(k, g('b-' + k).value.trim()));
      if (g('b-logo').files[0]) fd.append('logo', g('b-logo').files[0]);
      if (g('b-favicon').files[0]) fd.append('favicon', g('b-favicon').files[0]);
      const res = await fetch('/api/branding/save', { method: 'POST', headers: { 'X-Requested-With': 'XMLHttpRequest' }, credentials: 'same-origin', body: fd });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || 'Save failed');
      toast(currentDomain ? `Branding saved for ${currentDomain}` : 'Default branding saved', 'ok');
      if (!currentDomain) setTimeout(() => window.location.reload(), 900);
      else btn.disabled = false;
    } catch (e) { toast(e.message, 'err'); btn.disabled = false; }
  };

  g('brand-reset').onclick = async () => {
    const scope = currentDomain ? `branding for ${currentDomain}` : 'the default ROXIPAM identity';
    if (!await confirmAction('Reset Branding', `Restore ${scope} and remove uploaded logo/favicon?`, 'Reset')) return;
    try {
      await API.post('/api/branding/reset', currentDomain ? { domain: currentDomain } : {});
      toast('Reset done', 'ok');
      if (!currentDomain) setTimeout(() => window.location.reload(), 900);
      else load();
    } catch (e) { toast(e.message, 'err'); }
  };

  function renderDomainList(domains) {
    const box = g('dom-list');
    if (!domains.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-globe"></i>No domain points at this organisation. It is reached on the server\'s own address.</div>'; return; }
    box.innerHTML = '<div class="table-wrap"><table class="grid"><thead><tr><th>Domain</th><th>Primary</th></tr></thead><tbody>' +
      domains.map(d => `<tr><td class="mono">${esc(d.domain)}</td><td>${d.is_primary == 1 ? '<span class="badge badge-magenta">primary</span>' : ''}</td></tr>`).join('') +
      '</tbody></table></div>';
  }

  load();
  onAction('resetColor', (...a) => window.resetColor(...a));
})();
