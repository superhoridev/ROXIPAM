<div class="page-head">
    <div><h1 class="page-title">Branding</h1><div class="page-sub">White-label Identity</div></div>
    <div class="page-head-actions"><button class="btn btn-primary" id="brand-save"><i class="fa-solid fa-floppy-disk"></i> Save Branding</button></div>
</div>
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
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-palette"></i> Colours</div></div>
            <div class="panel-body">
                <div class="form-row">
                    <div class="field"><label>Primary</label><div style="display:flex;gap:8px"><input type="color" id="b-primary_pick" style="width:46px;height:42px;padding:3px;background:var(--void-2);border:1px solid var(--line)"><input class="input mono" id="b-primary_color" placeholder="#ff2bd6"></div></div>
                    <div class="field"><label>Accent</label><div style="display:flex;gap:8px"><input type="color" id="b-accent_pick" style="width:46px;height:42px;padding:3px;background:var(--void-2);border:1px solid var(--line)"><input class="input mono" id="b-accent_color" placeholder="#ff8a55"></div></div>
                </div>
            </div>
        </div>
        <div class="panel">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-image"></i> Logo & Favicon</div></div>
            <div class="panel-body">
                <div class="form-row">
                    <div class="field">
                        <label>Logo <span class="muted">(/logo.png)</span></label>
                        <div style="display:flex;align-items:center;gap:14px;margin-bottom:8px"><img id="logo-preview" src="/logo.png" style="width:52px;height:52px;object-fit:contain;background:var(--void-2);border:1px solid var(--line);padding:4px"><input type="file" id="b-logo" accept="image/*" class="input" style="padding:7px"></div>
                        <small>PNG, JPG, SVG, WEBP. Max 3 MB.</small>
                    </div>
                    <div class="field">
                        <label>Favicon <span class="muted">(/favicon.ico)</span></label>
                        <div style="display:flex;align-items:center;gap:14px;margin-bottom:8px"><img id="favicon-preview" src="/favicon.ico" style="width:52px;height:52px;object-fit:contain;background:var(--void-2);border:1px solid var(--line);padding:4px"><input type="file" id="b-favicon" accept="image/*,.ico" class="input" style="padding:7px"></div>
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
                    <div style="display:flex;align-items:center;gap:8px;font-family:var(--font-mono);font-size:11px;color:var(--paper-dim)"><span class="dot-status up" id="pv-dot"></span><span id="pv-title">Roxy IPAM - Network Manager</span></div>
                </div>
                <div style="display:flex;align-items:center;gap:12px;margin-bottom:16px">
                    <img id="pv-logo" src="/logo.png" style="width:40px;height:40px;object-fit:contain">
                    <span class="page-title" id="pv-name" style="font-size:20px">Roxy IPAM</span>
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
                <p class="muted" style="font-size:14px;line-height:1.6;margin-bottom:16px">Restore the default Roxy IPAM identity and remove uploaded images.</p>
                <button class="btn btn-danger" id="brand-reset"><i class="fa-solid fa-trash-can-arrow-up"></i> Reset to Defaults</button>
            </div>
        </div>
    </div>
</div>
