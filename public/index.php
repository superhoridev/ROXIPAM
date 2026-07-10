<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use App\Support\Auth;
use App\Support\Branding;
use Bramus\Router\Router;

Auth::boot();

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$allowed = array_filter(array_map('trim', explode(',', (string) env('CORS_ORIGINS', ''))));
if ($origin && in_array($origin, $allowed, true)) {
    header('Access-Control-Allow-Origin: ' . $origin);
    header('Access-Control-Allow-Credentials: true');
    header('Vary: Origin');
    header('Access-Control-Allow-Headers: Content-Type, X-Requested-With, X-Api-Key');
    header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
}
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('Referrer-Policy: strict-origin-when-cross-origin');

$frontendOut = base_path('frontend/out');
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

$serveFile = static function (string $file): never {
    $ext = strtolower(pathinfo($file, PATHINFO_EXTENSION));
    $types = [
        'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg',
        'svg' => 'image/svg+xml', 'ico' => 'image/x-icon', 'gif' => 'image/gif',
        'webp' => 'image/webp', 'html' => 'text/html; charset=utf-8',
        'css' => 'text/css', 'js' => 'application/javascript', 'json' => 'application/json',
        'txt' => 'text/plain; charset=utf-8', 'woff2' => 'font/woff2', 'woff' => 'font/woff',
        'map' => 'application/json',
    ];
    header('Content-Type: ' . ($types[$ext] ?? 'application/octet-stream'));
    header('Content-Length: ' . filesize($file));
    readfile($file);
    exit;
};

if ($path === '/logo.png') {
    $serveFile(Branding::logoPath() ?? $frontendOut . '/logo.png');
}
if ($path === '/favicon.ico') {
    $serveFile(Branding::faviconPath() ?? $frontendOut . '/favicon.ico');
}

$router = new Router();
$router->setNamespace('App\\Controllers');

require base_path('src/routes.php');

$router->run();
