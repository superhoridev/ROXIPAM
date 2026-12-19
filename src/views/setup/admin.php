<?php
$primary = $branding['primary_color'] ?: '#ff2bd6';
$accent = $branding['accent_color'] ?: '#ff8a55';
$logoUrl = $payload['logo_url'];
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e($payload['title']) ?></title>
    <meta name="robots" content="noindex">
    <link rel="icon" href="<?= e($payload['favicon_url']) ?>">
    <meta name="theme-color" content="<?= e($primary) ?>">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Michroma&family=Rajdhani:wght@500;600;700&family=Share+Tech+Mono&family=Titillium+Web:wght@300;400;600&display=swap" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css" rel="stylesheet" integrity="sha512-Evv84Mr4kqVGRNSgIGL/F/aIDqQb7xQ2vcrdIwxfjThSH8CSR7PBEakCr51Ck+w+/U6swU2Im1vVX0SVk9ABhg==" crossorigin="anonymous" referrerpolicy="no-referrer">
    <link rel="stylesheet" href="/assets/app.css?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/app.css') ?>">
    <style>
        :root { <?= \App\Support\Branding::cssVars() ?> }
        .login-page { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; position: relative; z-index: 1; }
        .login-frame {
            position: relative; width: 100%; max-width: 400px; padding: 40px 34px 30px;
            background: linear-gradient(180deg, rgba(30,16,36,0.75), rgba(12,7,18,0.7)); border: 1px solid rgba(255,43,214,0.3);
            backdrop-filter: blur(8px); box-shadow: 0 30px 80px rgba(0,0,0,.6), 0 0 50px rgba(255,43,214,0.08);
            animation: boot-in .6s cubic-bezier(.2,.7,.2,1) both;
            -webkit-clip-path: polygon(0 0, calc(100% - 18px) 0, 100% 18px, 100% 100%, 18px 100%, 0 calc(100% - 18px));
            clip-path: polygon(0 0, calc(100% - 18px) 0, 100% 18px, 100% 100%, 18px 100%, 0 calc(100% - 18px));
        }
        @keyframes boot-in { from { transform: translateY(14px); opacity: 0 } to { transform: translateY(0); opacity: 1 } }
        .login-corner { position: absolute; width: 16px; height: 16px; border-style: solid; }
        .lc-tl { top: -1px; left: -1px; border-width: 2px 0 0 2px; border-color: var(--brand-primary); }
        .lc-br { bottom: -1px; right: -1px; border-width: 0 2px 2px 0; border-color: var(--brand-accent); }
        .login-logo { width: 76px; height: 76px; margin: 0 auto 18px; display: block; object-fit: contain; filter: drop-shadow(0 0 14px rgba(255,43,214,0.5)); }
        .login-status { display: flex; align-items: center; gap: 8px; justify-content: center; font-family: var(--font-mono); font-size: 11px; letter-spacing: .14em; text-transform: uppercase; color: var(--paper-dim); margin-bottom: 20px; }
        .login-status .dot-status { width: 7px; height: 7px; border-radius: 50%; background: var(--brand-primary); box-shadow: 0 0 8px var(--brand-primary); animation: blk 1.6s steps(1) infinite; }
        @keyframes blk { 50% { opacity: .2 } }
        .login-title { font-family: var(--font-hero); font-size: 22px; text-transform: uppercase; text-align: center; letter-spacing: .02em; margin-bottom: 6px; }
        .login-sub { text-align: center; font-size: 13px; color: var(--paper-dim); margin-bottom: 26px; }
        .login-err { display: none; padding: 10px 14px; margin-bottom: 16px; font-size: 12px; font-family: var(--font-mono); background: rgba(255,77,109,0.1); border: 1px solid rgba(255,77,109,0.4); color: #ff9db0; }
        .login-err.show { display: block; }
        .login-frame { max-width: 440px; }
        .setup-note { font-size: 12px; color: var(--paper-dim); margin: 6px 0 22px; text-align: center; }
        .field .opt { color: var(--paper-dimmer); text-transform: none; letter-spacing: 0; }
    </style>
</head>
<body>
<div class="bg"><div class="bg-grid"></div></div>
<div class="login-page">
    <div class="login-frame">
        <span class="login-corner lc-tl"></span><span class="login-corner lc-br"></span>
        <img src="<?= e($logoUrl) ?>" alt="logo" class="login-logo">
        <div class="login-status"><span class="dot-status"></span> First run</div>
        <div class="login-title">Create the admin</div>
        <div class="setup-note">The database is ready. This account manages <?= e($branding['site_name']) ?>; this page locks once it exists.</div>
        <div class="login-err<?= $error !== '' ? ' show' : '' ?>"><?= e($error) ?></div>
        <form method="post" action="/setup">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <?php if ($needsToken): ?>
            <div class="field">
                <label for="setup_token">Setup token <span class="opt">(SETUP_TOKEN in .env)</span></label>
                <input class="input" type="password" id="setup_token" name="setup_token" autocomplete="off" required>
            </div>
            <?php endif; ?>
            <div class="field">
                <label for="org_name">Organisation name</label>
                <input class="input" type="text" id="org_name" name="org_name" value="<?= e($orgName) ?>" autocomplete="organization" maxlength="191" required>
            </div>
            <div class="field">
                <label for="username">Username</label>
                <input class="input" type="text" id="username" name="username" value="<?= e($username) ?>" autocomplete="username"
                       pattern="[A-Za-z0-9_.@\-]{1,64}" maxlength="64" autofocus required>
            </div>
            <div class="field">
                <label for="email">Email <span class="opt">(optional)</span></label>
                <input class="input" type="email" id="email" name="email" value="<?= e($email) ?>" autocomplete="email" maxlength="191">
            </div>
            <div class="field">
                <label for="password">Password <span class="opt">(8+ characters)</span></label>
                <input class="input" type="password" id="password" name="password" autocomplete="new-password" minlength="8" required>
            </div>
            <div class="field">
                <label for="password_confirm">Confirm password</label>
                <input class="input" type="password" id="password_confirm" name="password_confirm" autocomplete="new-password" minlength="8" required>
            </div>
            <button class="btn btn-primary" type="submit" style="width:100%;margin-top:6px">
                <i class="fa-solid fa-user-shield"></i> Create admin and sign in
            </button>
        </form>
    </div>
</div>
</body>
</html>
