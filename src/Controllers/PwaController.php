<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Support\Pwa;

/** The installable app's public files: manifest, icons, service worker and offline page. None needs a session. */
final class PwaController
{
    public function manifest(): void
    {
        self::send('application/manifest+json; charset=utf-8', 'no-cache', (string) json_encode(Pwa::manifest(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT));
    }

    public function icon(string $name): void
    {
        if (!isset(Pwa::ICONS[$name]) || $name === 'apple-touch-180') {
            http_response_code(404);
            exit;
        }
        self::send('image/png', 'public, max-age=86400', Pwa::icon($name));
    }

    public function appleTouchIcon(): void
    {
        self::send('image/png', 'public, max-age=86400', Pwa::icon('apple-touch-180'));
    }

    public function serviceWorker(): void
    {
        header('Service-Worker-Allowed: /');
        self::send('application/javascript; charset=utf-8', 'no-cache', Pwa::serviceWorker());
    }

    public function offline(): void
    {
        header('X-Robots-Tag: noindex');
        $html = render('pwa/offline', ['b' => Pwa::branding()]);
        header('Content-Security-Policy: ' . Pwa::offlinePolicy($html));
        self::send('text/html; charset=utf-8', 'no-cache', $html);
    }

    private static function send(string $type, string $cache, string $body): void
    {
        header_remove('Pragma');
        header_remove('Expires');
        header('Content-Type: ' . $type);
        header('Cache-Control: ' . $cache);
        header('Content-Length: ' . strlen($body));
        echo $body;
        exit;
    }
}
