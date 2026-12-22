<?php
$primary = $branding['primary_color'] ?: '#ff2bd6';
$accent = $branding['accent_color'] ?: '#ff8a55';
$logoUrl = $payload['logo_url'];
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title><?= e($payload['title']) ?></title>
    <link rel="icon" href="<?= e($payload['favicon_url']) ?>">
    <meta name="theme-color" content="<?= e($primary) ?>">
<?php require __DIR__ . '/pwa-head.php'; ?>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Michroma&family=Rajdhani:wght@500;600;700&family=Share+Tech+Mono&family=Titillium+Web:wght@300;400;600&display=swap" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css" rel="stylesheet" integrity="sha512-Evv84Mr4kqVGRNSgIGL/F/aIDqQb7xQ2vcrdIwxfjThSH8CSR7PBEakCr51Ck+w+/U6swU2Im1vVX0SVk9ABhg==" crossorigin="anonymous" referrerpolicy="no-referrer">
    <link rel="stylesheet" href="/assets/app.css?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/app.css') ?>">
    <style>
        :root { <?= \App\Support\Branding::cssVars() ?> }
        .login-page { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; position: relative; z-index: 1;
            padding: max(24px, env(safe-area-inset-top)) max(24px, env(safe-area-inset-right)) max(24px, env(safe-area-inset-bottom)) max(24px, env(safe-area-inset-left)); }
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
        .login-note { padding: 10px 14px; margin-bottom: 16px; font-size: 12px; font-family: var(--font-mono); background: rgba(77,225,255,0.08); border: 1px solid rgba(77,225,255,0.35); color: #aeefff; }
        .login-or { display: flex; align-items: center; gap: 10px; margin: 18px 0 14px; font-family: var(--font-mono); font-size: 11px; letter-spacing: .14em; text-transform: uppercase; color: var(--paper-dim); }
        .login-or::before, .login-or::after { content: ''; flex: 1; height: 1px; background: rgba(255,255,255,0.12); }
        .login-alt { width: 100%; justify-content: center; }
        .login-sso { display: grid; gap: 10px; }
        .login-sso .btn span { min-width: 0; overflow-wrap: anywhere; white-space: normal; }
        .login-hint { margin: 14px 0 0; font-size: 12.5px; line-height: 1.6; color: var(--paper-dim); text-align: center; }
        .login-links { margin-top: 16px; text-align: center; font-size: 12px; color: var(--paper-dim); }
        .login-links a, .login-links button.linkish { color: var(--brand-accent); text-decoration: none; background: none; border: 0; padding: 0; font: inherit; cursor: pointer; }
        .otp-input { font-family: var(--font-mono); font-size: 26px; letter-spacing: .5em; text-align: center; padding-left: .5em; }
        .login-note.warn { border-color: rgba(255,138,85,0.5); color: #ffc2a6; }
        .resend { margin: 12px 0 0; }
        .login-who { text-align: center; font-family: var(--font-mono); font-size: 12px; color: var(--paper-dim); margin: -14px 0 20px; }
        .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; border: 0; }
        details.recovery summary { cursor: pointer; color: var(--brand-accent); font-size: 12px; text-align: center; list-style: none; margin-top: 16px; }
        details.recovery summary::-webkit-details-marker { display: none; }
        details.recovery[open] summary { margin-bottom: 12px; }
        @media (max-width: 420px) { .login-frame { padding: 32px 22px 24px; } .otp-input { font-size: 22px; letter-spacing: .35em; } }
    </style>
</head>
