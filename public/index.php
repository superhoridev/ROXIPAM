<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use App\Support\Auth;
use App\Support\Csrf;
use App\Support\Setup;
use Bramus\Router\Router;

if (!str_starts_with((string) parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH), '/api/agent/')) {
    Auth::boot();
}

if (!headers_sent()) {
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('X-XSS-Protection: 0');
    if (str_starts_with((string) env('APP_URL', ''), 'https://')) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
}

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$allowed = array_filter(array_map('trim', explode(',', (string) env('CORS_ORIGINS', ''))));
if ($origin && in_array($origin, $allowed, true)) {
    header('Access-Control-Allow-Origin: ' . $origin);
    header('Access-Control-Allow-Credentials: true');
    header('Vary: Origin');
    header('Access-Control-Allow-Headers: Content-Type, X-Requested-With, X-Api-Key, X-Tenant');
    header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
}
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

$requestPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$requestPath = '/' . ltrim(rawurldecode($requestPath), '/');
if ($requestPath !== '/' && !str_contains($requestPath, '..') && !str_starts_with($requestPath, '/api/')) {
    $candidate = __DIR__ . $requestPath;
    $realBase = realpath(__DIR__);
    $realFile = realpath($candidate);
    if ($realFile !== false && is_file($realFile) && str_starts_with($realFile, $realBase . DIRECTORY_SEPARATOR)) {
        if (PHP_SAPI === 'cli-server') {
            return false;
        }
        $ext = strtolower(pathinfo($realFile, PATHINFO_EXTENSION));
        $types = [
            'css' => 'text/css', 'js' => 'application/javascript', 'json' => 'application/json',
            'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'gif' => 'image/gif',
            'svg' => 'image/svg+xml', 'ico' => 'image/x-icon', 'webp' => 'image/webp',
            'woff' => 'font/woff', 'woff2' => 'font/woff2', 'ttf' => 'font/ttf', 'map' => 'application/json',
            'txt' => 'text/plain; charset=utf-8', 'html' => 'text/html; charset=utf-8',
        ];
        header('Content-Type: ' . ($types[$ext] ?? 'application/octet-stream'));
        header('Content-Length: ' . filesize($realFile));
        if (str_starts_with($requestPath, '/assets/')) {
            header('Cache-Control: public, max-age=86400');
        }
        readfile($realFile);
        exit;
    }
}

Csrf::guard((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'), $requestPath);

Setup::web($requestPath);

if (!str_starts_with($requestPath, '/api/agent/')) {
    Auth::enterRequestTenant($requestPath);
}

$router = new Router();
$router->setNamespace('App\\Controllers');
if (PHP_SAPI === 'cli-server') {
    // php -S sets SCRIPT_NAME to the request path when it contains a dot (/.well-known/...),
    // which would make the router strip it as a base path. The dev server always serves /.
    $router->setBasePath('/');
}

require base_path('src/routes.php');

$router->run();
