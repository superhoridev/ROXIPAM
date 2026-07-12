<?php

$primary = $branding['primary_color'] ?? '#6c63ff';
$accent  = $branding['accent_color'] ?? '#8b5cf6';
$siteName = $branding['site_name'] ?? 'Roxy IPAM';
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e($pageTitle) ?> · <?= e($siteName) ?></title>
    <link rel="icon" href="/favicon.ico">
    <link rel="stylesheet" href="/assets/admin.css">
    <style>
        :root {
            --brand-primary: <?= e($primary) ?>;
            --brand-accent: <?= e($accent) ?>;
        }
    </style>
</head>
<body>
    <div class="admin-shell">
        <?= $content ?>
    </div>
</body>
</html>
