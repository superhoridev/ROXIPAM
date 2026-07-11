'use strict';
(function () {
  const g = (id) => document.getElementById(id);

  async function load() {
    try {
      const d = await API.get('/api/branding/admin');
      const b = d.branding;
      g('b-site_name').value = b.site_name || '';
      g('b-tagline').value = b.tagline || '';
      g('b-login_subtitle').value = b.login_subtitle || '';
      g('b-footer_text').value = b.footer_text || '';
      g('b-primary_color').value = b.primary_color || '#ff2bd6';
      g('b-accent_color').value = b.accent_color || '#ff8a55';
      g('b-primary_pick').value = normHex(b.primary_color, '#ff2bd6');
      g('b-accent_pick').value = normHex(b.accent_color, '#ff8a55');
      updatePreview();
    } catch (e) { toast(e.message, 'err'); }
  }

  function normHex(v, fallback) { return /^#[0-9a-fA-F]{6}$/.test(v || '') ? v : fallback; }

  function updatePreview() {
    const name = g('b-site_name').value || 'Roxy IPAM';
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
      ['site_name', 'tagline', 'login_subtitle', 'footer_text', 'primary_color', 'accent_color'].forEach(k => fd.append(k, g('b-' + k).value.trim()));
      if (g('b-logo').files[0]) fd.append('logo', g('b-logo').files[0]);
      if (g('b-favicon').files[0]) fd.append('favicon', g('b-favicon').files[0]);
      const res = await fetch('/api/branding/save', { method: 'POST', headers: { 'X-Requested-With': 'XMLHttpRequest' }, credentials: 'same-origin', body: fd });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || 'Save failed');
      toast('Branding saved. Reloading...', 'ok');
      setTimeout(() => window.location.reload(), 900);
    } catch (e) { toast(e.message, 'err'); btn.disabled = false; }
  };

  g('brand-reset').onclick = async () => {
    if (!await confirmAction('Reset Branding', 'Restore default Roxy IPAM identity and remove uploaded logo/favicon?', 'Reset')) return;
    try {
      await API.post('/api/branding/reset', {});
      toast('Reset to defaults. Reloading...', 'ok');
      setTimeout(() => window.location.reload(), 900);
    } catch (e) { toast(e.message, 'err'); }
  };

  load();
})();
