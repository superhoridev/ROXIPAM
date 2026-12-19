<?php $brandAssets = \App\Support\Branding::publicPayload(); ?>
<div class="page-head">
    <div><h1 class="page-title">Branding</h1><div class="page-sub">White-label Identity</div></div>
    <div class="page-head-actions" style="display:flex;gap:10px;align-items:center">
        <?php if (\App\Support\Auth::isSuperAdmin()): ?>
        <label class="mono" style="font-size:12px;color:var(--paper-dim)">Editing:</label>
        <select class="select" id="brand-domain" style="min-width:200px"><option value="">Default (all domains)</option></select>
        <?php endif; ?>
        <a class="btn btn-ghost" href="/mail/preview"><i class="fa-solid fa-envelope-open-text"></i> Email preview</a>
        <button class="btn btn-primary" id="brand-save"><i class="fa-solid fa-floppy-disk"></i> Save Branding</button>
    </div>
</div>
<div id="brand-domain-hint" class="panel" style="margin-bottom:16px;display:none"><div class="panel-body" style="padding:12px 16px"><small class="muted"><i class="fa-solid fa-circle-info" style="margin-right:6px"></i><span id="brand-domain-hint-text"></span></small></div></div>
<div class="grid-3">
    <div>
        <div class="panel">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-signature"></i> Identity</div></div>
            <div class="panel-body">
                <div class="field"><label>Site Name <span class="req">*</span></label><input class="input" id="b-site_name" maxlength="100"><small>Shown in the browser tab, login, and sidebar.</small></div>
                <div class="field"><label>Tagline</label><input class="input" id="b-tagline" maxlength="150"><small>Appears under the name in the sidebar.</small></div>
                <div class="field"><label>Login Subtitle</label><input class="input" id="b-login_subtitle" maxlength="200"></div>
                <div class="field"><label>Footer Text</label><input class="input" id="b-footer_text" maxlength="500" placeholder="(c) Your Company"></div>
            </div>
        </div>
        <div class="panel">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-palette"></i> Brand Colours</div></div>
            <div class="panel-body">
                <div class="form-row">
                    <div class="field"><label>Primary</label><div style="display:flex;gap:8px"><input type="color" id="b-primary_pick" style="width:46px;height:42px;padding:3px;background:var(--void-2);border:1px solid var(--line)"><input class="input mono" id="b-primary_color" placeholder="#ff2bd6"><button class="btn btn-ghost btn-icon" title="Reset this colour" data-action="resetColor" data-args="[&quot;primary_color&quot;]" style="flex:0 0 auto"><i class="fa-solid fa-rotate-left"></i></button></div></div>
                    <div class="field"><label>Accent</label><div style="display:flex;gap:8px"><input type="color" id="b-accent_pick" style="width:46px;height:42px;padding:3px;background:var(--void-2);border:1px solid var(--line)"><input class="input mono" id="b-accent_color" placeholder="#ff8a55"><button class="btn btn-ghost btn-icon" title="Reset this colour" data-action="resetColor" data-args="[&quot;accent_color&quot;]" style="flex:0 0 auto"><i class="fa-solid fa-rotate-left"></i></button></div></div>
                </div>
            </div>
        </div>
        <div class="panel">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-swatchbook"></i> Theme Palette</div></div>
            <div class="panel-body">
                <p class="muted" style="margin-top:0;font-size:13px">These map to the accent colours used across the interface (status badges, links, charts). Reset any one without touching the rest.</p>
                <div id="palette-grid" class="form-row" style="flex-wrap:wrap;gap:14px"></div>
            </div>
        </div>
        <div class="panel">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-fill-drip"></i> Background &amp; Text</div></div>
            <div class="panel-body">
                <p class="muted" style="margin-top:0;font-size:13px">The page and panel background shades and the text colours. Changing these alters the whole interface theme, so pick readable combinations. Reset any one individually.</p>
                <div id="surface-grid" class="form-row" style="flex-wrap:wrap;gap:14px"></div>
            </div>
        </div>
        <div class="panel">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-image"></i> Logo & Favicon</div></div>
            <div class="panel-body">
                <div class="form-row">
                    <div class="field">
                        <label>Logo <span class="muted">(/logo.png)</span></label>
                        <div style="display:flex;align-items:center;gap:14px;margin-bottom:8px"><img id="logo-preview" src="<?= e($brandAssets['logo_url']) ?>" style="width:52px;height:52px;object-fit:contain;background:var(--void-2);border:1px solid var(--line);padding:4px"><input type="file" id="b-logo" accept="image/*" class="input" style="padding:7px"></div>
                        <small>PNG, JPG, SVG, WEBP. Max 3 MB.</small>
                    </div>
                    <div class="field">
                        <label>Favicon <span class="muted">(/favicon.ico)</span></label>
                        <div style="display:flex;align-items:center;gap:14px;margin-bottom:8px"><img id="favicon-preview" src="<?= e($brandAssets['favicon_url']) ?>" style="width:52px;height:52px;object-fit:contain;background:var(--void-2);border:1px solid var(--line);padding:4px"><input type="file" id="b-favicon" accept="image/*,.ico" class="input" style="padding:7px"></div>
                        <small>ICO or PNG. Max 3 MB.</small>
                    </div>
                </div>
            </div>
        </div>
    </div>
    <div>
        <div class="panel glow">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-eye"></i> Live Preview</div></div>
            <div class="panel-body">
                <div style="border:1px solid var(--line);padding:12px;background:var(--void-2);margin-bottom:14px">
                    <div style="display:flex;align-items:center;gap:8px;font-family:var(--font-mono);font-size:11px;color:var(--paper-dim)"><span class="dot-status up" id="pv-dot"></span><span id="pv-title">ROXIPAM - Network Manager</span></div>
                </div>
                <div style="display:flex;align-items:center;gap:12px;margin-bottom:16px">
                    <img id="pv-logo" src="<?= e($brandAssets['logo_url']) ?>" style="width:40px;height:40px;object-fit:contain">
                    <span class="page-title" id="pv-name" style="font-size:20px">ROXIPAM</span>
                </div>
                <div style="display:flex;gap:10px;align-items:center">
                    <button class="btn btn-primary" id="pv-btn" style="pointer-events:none">Primary button</button>
                    <a id="pv-link" style="font-weight:600">Accent link</a>
                </div>
            </div>
        </div>
        <div class="panel">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-arrow-rotate-left"></i> Reset</div></div>
            <div class="panel-body">
                <p class="muted" style="font-size:14px;line-height:1.6;margin-bottom:16px">Restore the default ROXIPAM identity and remove uploaded images.</p>
                <button class="btn btn-danger" id="brand-reset"><i class="fa-solid fa-trash-can-arrow-up"></i> Reset to Defaults</button>
            </div>
        </div>
    </div>
</div>

<div class="panel" style="margin-top:18px"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-globe"></i> Domains</div>
    <?php if (\App\Support\Auth::isSuperAdmin()): ?><a class="btn btn-sm btn-ghost" href="/domains"><i class="fa-solid fa-arrow-up-right-from-square"></i> Manage domains</a><?php endif; ?>
</div><div class="panel-body">
    <p class="muted" style="margin-top:0">Visitors on these domains land in this organisation and see its branding. Domains are managed by a super-admin.</p>
    <div id="dom-list"><div class="loading"><span class="spinner"></span> Loading domains</div></div>
</div></div>