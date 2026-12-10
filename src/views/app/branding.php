<?php $brandAssets = \App\Support\Branding::publicPayload(); ?>
<div class="page-head">
    <div><h1 class="page-title">Branding</h1><div class="page-sub">White-label Identity</div></div>
    <div class="page-head-actions" style="display:flex;gap:10px;align-items:center">
        <label class="mono" style="font-size:12px;color:var(--paper-dim)">Editing:</label>
        <select class="select" id="brand-domain" style="min-width:200px"><option value="">Default (all domains)</option></select>
        <button class="btn btn-primary" id="brand-save"><i class="fa-solid fa-floppy-disk"></i> Save Branding</button>
    </div>
</div>
<div id="brand-domain-hint" class="panel" style="margin-bottom:16px;display:none"><div class="panel-body" style="padding:12px 16px"><small class="muted"><i class="fa-solid fa-circle-info" style="margin-right:6px"></i><span id="brand-domain-hint-text"></span></small></div></div>
<div class="grid-3">
    <div>
        <div class="panel">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-signature"></i> Identity</div></div>
            <div class="panel-body">
                <div class="field"><label>Site Name <span class="req">*</span></label><input class="input" id="b-site_name"><small>Shown in the browser tab, login, and sidebar.</small></div>
                <div class="field"><label>Tagline</label><input class="input" id="b-tagline"><small>Appears under the name in the sidebar.</small></div>
                <div class="field"><label>Login Subtitle</label><input class="input" id="b-login_subtitle"></div>
                <div class="field"><label>Footer Text</label><input class="input" id="b-footer_text" placeholder="(c) Your Company"></div>
            </div>
        </div>
        <div class="panel">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-palette"></i> Brand Colours</div></div>
            <div class="panel-body">
                <div class="form-row">
                    <div class="field"><label>Primary</label><div style="display:flex;gap:8px"><input type="color" id="b-primary_pick" style="width:46px;height:42px;padding:3px;background:var(--void-2);border:1px solid var(--line)"><input class="input mono" id="b-primary_color" placeholder="#ff2bd6"><button class="btn btn-ghost btn-icon" title="Reset this colour" onclick="resetColor('primary_color')" style="flex:0 0 auto"><i class="fa-solid fa-rotate-left"></i></button></div></div>
                    <div class="field"><label>Accent</label><div style="display:flex;gap:8px"><input type="color" id="b-accent_pick" style="width:46px;height:42px;padding:3px;background:var(--void-2);border:1px solid var(--line)"><input class="input mono" id="b-accent_color" placeholder="#ff8a55"><button class="btn btn-ghost btn-icon" title="Reset this colour" onclick="resetColor('accent_color')" style="flex:0 0 auto"><i class="fa-solid fa-rotate-left"></i></button></div></div>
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

<div class="panel" style="margin-top:18px"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-globe"></i> Domains</div></div><div class="panel-body">
    <div id="dom-not-ready" class="panel" style="display:none;margin-bottom:14px;border-color:var(--amber)"><div class="panel-body" style="padding:12px 16px"><small style="color:var(--amber)"><i class="fa-solid fa-triangle-exclamation" style="margin-right:6px"></i>The domains table does not exist yet. Run <span class="mono">php database/migrate.php</span> on the server, then reload this page.</small></div></div>
    <p class="muted" style="margin-top:0">Add every domain this install answers on. Each domain can have its own branding (select it above). One database, one set of IPs, different white-labeling per domain.</p>
    <div class="form-row" style="align-items:flex-end">
        <div class="field"><label>Domain</label><input class="input mono" id="dom-name" placeholder="ipam.example.com"></div>
        <div class="field" style="flex:0 0 auto"><label class="check-opt"><input type="checkbox" id="dom-primary"> Primary</label></div>
        <div class="field" id="dom-provision-row" style="flex:0 0 auto;display:none"><label class="check-opt"><input type="checkbox" id="dom-provision"> Provision now (nginx + SSL)</label></div>
        <div class="field" style="flex:0 0 auto"><button class="btn btn-primary" id="dom-add"><i class="fa-solid fa-plus"></i> Add Domain</button></div>
    </div>
    <p class="muted" id="dom-provision-note" style="display:none;font-size:13px"><i class="fa-solid fa-circle-info" style="margin-right:6px"></i>Auto-provisioning is off. Set <span class="mono">PROVISION_ENABLED=true</span> and install the sudoers rule (see README) to enable one-click nginx + SSL setup. Until then, use the config generator below.</p>
    <div id="dom-list"><div class="loading"><span class="spinner"></span> Loading domains</div></div>
</div></div>

<div class="panel" style="margin-top:18px"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-server"></i> Nginx Config Generator</div></div><div class="panel-body">
    <p class="muted" style="margin-top:0">Generates an nginx config (PHP-FPM) with an HTTP to HTTPS redirect and TLS block per domain, plus the certbot commands to issue Let's Encrypt certificates.</p>
    <div class="form-row">
        <div class="field"><label>Web Root</label><input class="input mono" id="ng-root" value="/var/www/ipam/public"></div>
        <div class="field"><label>PHP-FPM Socket/Port</label><input class="input mono" id="ng-fpm" value="unix:/run/php/php8.3-fpm.sock"><small>e.g. unix:/run/php/php8.3-fpm.sock or 127.0.0.1:9000</small></div>
        <div class="field"><label>Let's Encrypt Email</label><input class="input mono" id="ng-email" placeholder="admin@example.com"></div>
    </div>
    <button class="btn btn-primary" id="ng-download"><i class="fa-solid fa-download"></i> Download nginx config</button>
</div></div>