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
            <label class="field">
                <span>Username</span>
                <input type="text" name="username" autocomplete="username" required autofocus>
            </label>
            <label class="field">
                <span>Password</span>
                <input type="password" name="password" autocomplete="current-password" required>
            </label>
            <button type="submit" class="btn btn-primary btn-block">Sign in</button>
        </form>

        <p class="auth-foot muted">Requires an <strong>admin</strong> account.</p>
    </div>
</div>
<?php
$content = ob_get_clean();
require __DIR__ . '/../layout.php';
