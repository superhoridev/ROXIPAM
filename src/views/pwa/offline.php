<?php
/** @var array $b the host's branding. Precached by the service worker and shown when a page cannot load; self-contained, no network needed. */
$name = $b['site_name'] !== '' ? $b['site_name'] : 'ROXIPAM';
$bg = \App\Support\Pwa::color($b, 'color_bg');
$surface = \App\Support\Pwa::color($b, 'color_surface');
$text = \App\Support\Pwa::color($b, 'color_text');
$dim = \App\Support\Pwa::color($b, 'color_text_dim');
$primary = \App\Support\Pwa::color($b, 'primary_color');
$accent = \App\Support\Pwa::color($b, 'accent_color');
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <meta name="robots" content="noindex">
    <meta name="theme-color" content="<?= e($primary) ?>">
    <title>Offline - <?= e($name) ?></title>
    <style>
        :root { color-scheme: dark; }
        * { box-sizing: border-box; }
        html, body { margin: 0; min-height: 100%; background: <?= e($bg) ?>; color: <?= e($text) ?>; }
        body { min-height: 100vh; min-height: 100dvh; display: flex; align-items: center; justify-content: center;
            padding: max(24px, env(safe-area-inset-top)) max(24px, env(safe-area-inset-right)) max(24px, env(safe-area-inset-bottom)) max(24px, env(safe-area-inset-left));
            font: 15px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
        main { width: 100%; max-width: 420px; padding: 28px 26px; background: <?= e($surface) ?>; border: 1px solid <?= e($primary) ?>55; border-top: 2px solid <?= e($primary) ?>; }
        .site { font-size: 12px; letter-spacing: .14em; text-transform: uppercase; color: <?= e($dim) ?>; margin: 0 0 14px; }
        .state { display: flex; align-items: center; gap: 10px; margin: 0 0 10px; font-size: 22px; font-weight: 600; }
        .dot { width: 10px; height: 10px; border-radius: 50%; background: <?= e($accent) ?>; flex: none; }
        p { margin: 0 0 12px; color: <?= e($dim) ?>; }
        button { margin-top: 8px; font: inherit; font-weight: 600; color: <?= e($bg) ?>; background: <?= e($primary) ?>; border: 0; padding: 10px 18px; cursor: pointer; }
        button:focus-visible { outline: 2px solid <?= e($accent) ?>; outline-offset: 2px; }
    </style>
</head>
<body>
<main role="alert">
    <p class="site"><?= e($name) ?></p>
    <h1 class="state"><span class="dot" aria-hidden="true"></span>You are offline</h1>
    <p>This page needs a connection to <?= e($name) ?>. Nothing here is stored on this device, so there is no saved copy to show.</p>
    <p>It loads again by itself once the server can be reached.</p>
    <button type="button" id="retry">Try again</button>
</main>
<script>
(function () {
    var again = function () { location.pathname === '/offline' ? location.assign('/') : location.reload(); };
    document.getElementById('retry').addEventListener('click', again);
    var timer = null;
    var probe = function () {
        clearTimeout(timer);
        fetch('/offline', { cache: 'no-store', credentials: 'omit' })
            .then(function (r) { if (!r.ok) throw new Error(String(r.status)); again(); })
            .catch(function () { timer = setTimeout(probe, 5000); });
    };
    window.addEventListener('online', probe);
    timer = setTimeout(probe, 5000);
})();
</script>
</body>
</html>
