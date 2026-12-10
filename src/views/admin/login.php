<?php

$pageTitle = 'Admin Login';
$logo = \App\Support\Branding::logoPath() ? \App\Support\Branding::publicPayload()['logo_url'] : null;

ob_start(); ?>
<div class="auth-wrap">
    <div class="auth-card">
        <?php if ($logo): ?>
            <img class="auth-logo" src="<?= e($logo) ?>" alt="<?= e($branding['site_name']) ?>">
        <?php endif; ?>
        <h1 class="auth-title"><?= e($branding['site_name']) ?> <span class="muted">Admin</span></h1>
        <p class="auth-sub">Branding &amp; white-label settings</p>

        <?php if ($error): ?>
            <div class="alert alert-danger"><?= e($error) ?></div>
        <?php endif; ?>

        <form method="post" action="/admin/login" class="form">
            <div class="field">
                <label for="admin-username">Username</label>
                <input type="text" id="admin-username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
            </div>
            <div class="field">
                <label for="admin-password">Password</label>
                <input type="password" id="admin-password" name="password" autocomplete="current-password" required>
            </div>
            <button type="submit" class="btn btn-primary btn-block">Sign in</button>
        </form>

        <p class="auth-foot muted">Requires an <strong>admin</strong> account.</p>
    </div>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/../layout.php';
