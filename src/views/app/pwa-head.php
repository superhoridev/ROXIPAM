<?php $pwa = \App\Support\Pwa::headTags(); ?>
    <link rel="manifest" href="/manifest.webmanifest">
    <link rel="apple-touch-icon" href="<?= e($pwa['apple_icon']) ?>">
    <meta name="mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-title" content="<?= e($pwa['title']) ?>">
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
    <script src="<?= e($pwa['script']) ?>" defer></script>
