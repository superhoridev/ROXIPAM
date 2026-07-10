<?php

namespace App\Support;

final class Spa
{
    private const MIME = [
        'html' => 'text/html; charset=utf-8', 'js' => 'application/javascript',
        'mjs' => 'application/javascript', 'css' => 'text/css', 'json' => 'application/json',
        'txt' => 'text/plain; charset=utf-8', 'svg' => 'image/svg+xml', 'png' => 'image/png',
        'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'gif' => 'image/gif', 'webp' => 'image/webp',
        'ico' => 'image/x-icon', 'woff' => 'font/woff', 'woff2' => 'font/woff2', 'ttf' => 'font/ttf',
        'map' => 'application/json',
    ];

    public static function handle(): void
    {
        $root = base_path('frontend/out');
        $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
        $path = urldecode($path);

        if (str_starts_with($path, '/api/')) {
            Http::error('Not found', 404);
        }

        $rel = ltrim($path, '/');
        if (str_contains($rel, '..')) {
            Http::error('Bad request', 400);
        }

        if ($path === '/logo.png') {
            $logo = Branding::logoPath();
            if ($logo !== null) {
                self::sendFile($logo);
            }
        }
        if ($path === '/favicon.ico') {
            $favicon = Branding::faviconPath();
            if ($favicon !== null) {
                self::sendFile($favicon);
            }
        }

        if (!is_dir($root)) {
            http_response_code(503);
            header('Content-Type: text/plain; charset=utf-8');
            echo "Frontend build not found.\n";
            exit;
        }

        $reqPath = $path === '/' ? '/index.html' : $path;
        $filePath = $root . $reqPath;

        if (is_file($filePath)) {
            self::sendFile($filePath);
        }

        if (str_ends_with($reqPath, '.txt')) {
            $candidates = [
                substr($filePath, 0, -4) . '/index.txt',
                dirname($filePath) . '/index.txt',
            ];
            foreach ($candidates as $c) {
                if (is_file($c)) {
                    self::sendFile($c);
                }
            }
            Http::error('Not found', 404);
        }

        if (pathinfo($reqPath, PATHINFO_EXTENSION) === '') {
            if (is_file($filePath . '.html')) {
                self::sendFile($filePath . '.html');
            }
            if (is_file($filePath . '/index.html')) {
                self::sendFile($filePath . '/index.html');
            }
        }

        $notFound = $root . '/404.html';
        http_response_code(404);
        self::sendFile(is_file($notFound) ? $notFound : $root . '/index.html');
    }

    private static function injectHead(string $html): string
    {
        $b = Branding::publicPayload();
        $appUrl = rtrim((string) env('APP_URL', ''), '/');
        $img = $appUrl !== '' ? $appUrl . $b['logo_url'] : $b['logo_url'];
        $desc = $b['login_subtitle'] !== '' ? $b['login_subtitle'] : $b['tagline'];
        $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
        $url = $appUrl !== '' ? $appUrl . $path : $path;
        $e = fn ($s) => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');

        $tags = "\n"
            . '<meta property="og:site_name" content="' . $e($b['site_name']) . '">' . "\n"
            . '<meta property="og:title" content="' . $e($b['title']) . '">' . "\n"
            . '<meta property="og:description" content="' . $e($desc) . '">' . "\n"
            . '<meta property="og:image" content="' . $e($img) . '">' . "\n"
            . '<meta property="og:type" content="website">' . "\n"
            . '<meta property="og:url" content="' . $e($url) . '">' . "\n"
            . '<meta name="twitter:card" content="summary">' . "\n"
            . '<meta name="twitter:title" content="' . $e($b['title']) . '">' . "\n"
            . '<meta name="twitter:description" content="' . $e($desc) . '">' . "\n"
            . '<meta name="twitter:image" content="' . $e($img) . '">' . "\n"
            . '<meta name="theme-color" content="' . $e($b['primary_color']) . '">' . "\n";

        $html = preg_replace('/(<head[^>]*>)/i', '$1' . $tags, $html, 1);
        $html = preg_replace('/<title>.*?<\/title>/is', '<title>' . $e($b['title']) . '</title>', $html, 1);
        return $html;
    }

    private static function sendFile(string $file): never
    {
        $ext = strtolower(pathinfo($file, PATHINFO_EXTENSION));

        if ($ext === 'html') {
            $html = self::injectHead((string) file_get_contents($file));
            if (!headers_sent()) {
                header('Content-Type: text/html; charset=utf-8');
                header('Content-Length: ' . strlen($html));
            }
            echo $html;
            exit;
        }

        if (!headers_sent()) {
            header('Content-Type: ' . (self::MIME[$ext] ?? 'application/octet-stream'));
            header('Content-Length: ' . filesize($file));

            if (str_contains($file, '/_next/')) {
                header('Cache-Control: public, max-age=31536000, immutable');
            }
        }
        readfile($file);
        exit;
    }
}
