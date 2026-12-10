<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex">
    <?php if (!empty($refresh)): ?><meta http-equiv="refresh" content="<?= (int) $refresh ?>"><?php endif; ?>
    <title><?= e($title) ?> - ROXIPAM setup</title>
    <style>
        body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; box-sizing: border-box;
               background: #0c0511; color: #fbf1f8; font: 15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }
        main { width: 100%; max-width: 680px; padding: 32px; border: 1px solid rgba(255,43,214,.35); background: rgba(30,16,36,.75);
               box-shadow: 0 30px 80px rgba(0,0,0,.6); }
        .tag { font: 11px/1 "Share Tech Mono", ui-monospace, monospace; letter-spacing: .16em; text-transform: uppercase; color: #ff8a55; }
        h1 { margin: 10px 0 12px; font-size: 22px; color: #ff2bd6; }
        p { margin: 0 0 14px; color: #e4d3df; }
        pre { margin: 0; padding: 14px 16px; overflow-x: auto; background: #07030a; border: 1px solid rgba(77,225,255,.35); color: #4de1ff;
              font: 13px/1.5 "Share Tech Mono", ui-monospace, monospace; white-space: pre-wrap; overflow-wrap: anywhere; user-select: all; }
        .hint { margin-top: 14px; font-size: 13px; color: #b9a3b3; }
    </style>
</head>
<body>
<main>
    <div class="tag">ROXIPAM setup</div>
    <h1><?= e($title) ?></h1>
    <p><?= e($detail) ?></p>
    <?php if (!empty($sql)): ?>
    <pre><?= e($sql) ?></pre>
    <p class="hint">For example: <code>sudo mysql</code>, paste the statements, then reload this page.</p>
    <?php endif; ?>
</main>
</body>
</html>
