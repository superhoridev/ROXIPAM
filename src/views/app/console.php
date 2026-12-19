<?php
/** @var array $c guest console page: title, guest, vmid, server, ws, fallback, error; provider (default Proxmox) and unit (default VM) */
$provider = (string) ($c['provider'] ?? 'Proxmox');
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <meta name="referrer" content="no-referrer">
<?php require __DIR__ . '/pwa-head.php'; ?>
    <title><?= e($c['title']) ?></title>
    <link rel="stylesheet" href="/assets/app.css?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/app.css') ?>">
    <link rel="stylesheet" href="/assets/console.css?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/console.css') ?>">
    <style>:root { <?= \App\Support\Branding::cssVars() ?> }</style>
</head>
<body class="con-body">
<main class="con" id="con"
      data-ws="<?= e($c['ws'] ?? '') ?>"
      data-provider="<?= e($provider) ?>"
      data-fallback="<?= e($c['fallback'] ?? '') ?>"
      data-error="<?= e($c['error'] ?? '') ?>">
    <header class="con-bar">
        <div class="con-id">
            <span class="con-dot" id="con-dot" aria-hidden="true"></span>
            <div>
                <div class="con-name"><?= e($c['guest']) ?></div>
                <div class="con-meta"><?= e($c['unit'] ?? 'VM') ?> <?= e($c['vmid']) ?> on <?= e($c['server']) ?> · <span id="con-state" role="status" aria-live="polite">Connecting</span></div>
            </div>
        </div>
        <button type="button" class="con-btn con-menu" id="con-menu" aria-controls="con-keys" aria-expanded="false" aria-label="Console controls">Controls</button>
        <nav class="con-keys" id="con-keys" aria-label="Console keys">
            <button type="button" class="con-btn" data-key="kbd" title="Show the on-screen keyboard" aria-label="Keyboard">Keyboard</button>
            <button type="button" class="con-btn" data-key="esc" title="Send Escape">Esc</button>
            <button type="button" class="con-btn" data-key="tab" title="Send Tab">Tab</button>
            <button type="button" class="con-btn" data-key="cad" title="Send Ctrl+Alt+Del">Ctrl+Alt+Del</button>
            <button type="button" class="con-btn" data-key="full" title="Full screen">Full screen</button>
            <button type="button" class="con-btn con-btn-end" data-key="end" title="Close the console">Disconnect</button>
        </nav>
    </header>
    <div class="con-scrim" id="con-scrim" hidden></div>
    <section class="con-screen" id="con-screen" aria-label="Guest screen"></section>
    <textarea class="con-kbd" id="con-kbd" autocapitalize="off" autocomplete="off" autocorrect="off" spellcheck="false" aria-label="Type into the console"></textarea>
    <div class="con-note" id="con-note" hidden>
        <p id="con-note-text"></p>
        <p class="con-note-actions">
            <button type="button" class="con-btn" id="con-retry">Connect again</button>
            <?php if (!empty($c['fallback'])): ?>
            <a class="con-btn" href="<?= e($c['fallback']) ?>" target="_blank" rel="noopener noreferrer">Open in <?= e($provider) ?></a>
            <?php endif; ?>
        </p>
    </div>
</main>
<script type="module" src="/assets/console.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/console.js') ?>"></script>
</body>
</html>
