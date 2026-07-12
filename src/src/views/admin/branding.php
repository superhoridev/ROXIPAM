<?php

$pageTitle = 'Branding';
$logoUrl = $payload['logo_url'];
$faviconUrl = $payload['favicon_url'];
$hasLogo = \App\Support\Branding::logoPath() !== null;
$hasFavicon = \App\Support\Branding::faviconPath() !== null;

ob_start(); ?>
<header class="topbar">
    <div class="topbar-brand">
        <?php if ($hasLogo): ?><img src="<?= e($logoUrl) ?>" alt="logo" class="topbar-logo"><?php endif; ?>
        <div>
            <div class="topbar-title"><?= e($branding['site_name']) ?></div>
            <div class="topbar-sub muted">Branding &amp; white-label</div>
        </div>
    </div>
    <div class="topbar-actions">
        <a href="/" class="btn btn-ghost">← Back to app</a>
        <span class="user-chip"><?= e($user['username'] ?? '') ?></span>
        <form method="post" action="/admin/logout" class="inline"><button class="btn btn-ghost">Log out</button></form>
    </div>
</header>

<main class="panel">
    <?php if ($saved): ?><div class="alert alert-success">Branding saved. Changes are live immediately.</div><?php endif; ?>
    <?php if ($error): ?><div class="alert alert-danger"><?= e($error) ?></div><?php endif; ?>

    <div class="grid">

        <form method="post" action="/admin/branding" enctype="multipart/form-data" class="card form" id="brandingForm">
            <h2 class="card-title">Identity</h2>

            <label class="field">
                <span>Site name <em>*</em></span>
                <input type="text" name="site_name" id="f_site_name" value="<?= e($branding['site_name']) ?>" maxlength="120" required>
                <small class="muted">Shown in the browser tab, login and top bar.</small>
            </label>

            <label class="field">
                <span>Tagline</span>
                <input type="text" name="tagline" id="f_tagline" value="<?= e($branding['tagline']) ?>" maxlength="120">
                <small class="muted">Appears after the name, e.g. "<?= e($branding['site_name']) ?> - <?= e($branding['tagline'] ?: 'Network Manager') ?>".</small>
            </label>

            <label class="field">
                <span>Login subtitle</span>
                <input type="text" name="login_subtitle" value="<?= e($branding['login_subtitle']) ?>" maxlength="160">
            </label>

            <label class="field">
                <span>Footer text</span>
                <input type="text" name="footer_text" value="<?= e($branding['footer_text']) ?>" maxlength="200" placeholder="© Your Company">
            </label>

            <h2 class="card-title">Colours</h2>
            <div class="row">
                <label class="field">
                    <span>Primary</span>
                    <span class="color-input">
                        <input type="color" name="primary_color" id="f_primary" value="<?= e($branding['primary_color']) ?>">
                        <input type="text" value="<?= e($branding['primary_color']) ?>" id="f_primary_hex" class="hex" maxlength="7">
                    </span>
                </label>
                <label class="field">
                    <span>Accent</span>
                    <span class="color-input">
                        <input type="color" name="accent_color" id="f_accent" value="<?= e($branding['accent_color']) ?>">
                        <input type="text" value="<?= e($branding['accent_color']) ?>" id="f_accent_hex" class="hex" maxlength="7">
                    </span>
                </label>
            </div>

            <h2 class="card-title">Logo &amp; favicon</h2>
            <div class="row">
                <div class="field">
                    <span>Logo <small class="muted">(served at /logo.png)</small></span>
                    <div class="upload-box">
                        <div class="upload-preview">
                            <?php if ($hasLogo): ?><img src="<?= e($logoUrl) ?>" alt="current logo"><?php else: ?><span class="muted">Default</span><?php endif; ?>
                        </div>
                        <input type="file" name="logo" accept="image/png,image/jpeg,image/svg+xml,image/webp">
                    </div>
                    <small class="muted">PNG, JPG, SVG or WEBP. Max 3&nbsp;MB.</small>
                </div>
                <div class="field">
                    <span>Favicon <small class="muted">(served at /favicon.ico)</small></span>
                    <div class="upload-box">
                        <div class="upload-preview small">
                            <?php if ($hasFavicon): ?><img src="<?= e($faviconUrl) ?>" alt="current favicon"><?php else: ?><span class="muted">Default</span><?php endif; ?>
                        </div>
                        <input type="file" name="favicon" accept="image/x-icon,image/png,image/vnd.microsoft.icon">
                    </div>
                    <small class="muted">ICO or PNG. Max 3&nbsp;MB.</small>
                </div>
            </div>

            <div class="form-actions">
                <button type="submit" class="btn btn-primary">Save branding</button>
            </div>
        </form>

        <aside class="side">
            <div class="card">
                <h2 class="card-title">Live preview</h2>
                <div class="preview" id="preview">
                    <div class="preview-tab">
                        <span class="dot"></span><span id="p_title"><?= e($payload['title']) ?></span>
                    </div>
                    <div class="preview-app">
                        <div class="preview-header" id="p_header">
                            <?php if ($hasLogo): ?><img src="<?= e($logoUrl) ?>" alt="logo"><?php endif; ?>
                            <strong id="p_name"><?= e($branding['site_name']) ?></strong>
                        </div>
                        <button class="preview-btn" id="p_btn">Primary button</button>
                        <a class="preview-link" id="p_link" href="#">Accent link</a>
                    </div>
                </div>
            </div>

            <div class="card">
                <h2 class="card-title">Reset</h2>
                <p class="muted">Restore the default Roxy IPAM identity and remove uploaded images.</p>
                <form method="post" action="/admin/branding/reset" onsubmit="return confirm('Reset branding to defaults? Uploaded logos will be deleted.');">
                    <button type="submit" class="btn btn-danger">Reset to defaults</button>
                </form>
            </div>
        </aside>
    </div>
</main>

<script>
(function () {
    const $ = (id) => document.getElementById(id);
    function bindColor(picker, hex, apply) {
        const sync = (val) => { if (/^#[0-9a-fA-F]{6}$/.test(val)) { picker.value = val; hex.value = val; apply(val); } };
        picker.addEventListener('input', () => sync(picker.value));
        hex.addEventListener('input', () => sync(hex.value));
    }
    bindColor($('f_primary'), $('f_primary_hex'), (v) => {
        document.documentElement.style.setProperty('--brand-primary', v);
        $('p_btn').style.background = v; $('p_header').style.borderColor = v;
    });
    bindColor($('f_accent'), $('f_accent_hex'), (v) => {
        document.documentElement.style.setProperty('--brand-accent', v);
        $('p_link').style.color = v;
    });
    function updateText() {
        const name = $('f_site_name').value || 'Site';
        const tag = $('f_tagline').value;
        $('p_name').textContent = name;
        $('p_title').textContent = tag ? (name + ' - ' + tag) : name;
    }
    $('f_site_name').addEventListener('input', updateText);
    $('f_tagline').addEventListener('input', updateText);
})();
</script>
<?php
$content = ob_get_clean();
require __DIR__ . '/../layout.php';
