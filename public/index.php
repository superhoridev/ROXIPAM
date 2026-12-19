<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use App\Support\Auth;
use App\Support\Csrf;
use App\Support\Http;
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
    header_remove('X-Powered-By');
    // Defence in depth; escaping is the XSS defence. Scripts may be inline because the pages still
    // use inline event handlers (docs/developers/security.md); everything else is this origin only,
    // apart from the two stylesheet and font hosts. Pages with stricter needs send their own.
    header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; font-src 'self' data: https://fonts.gstatic.com https://cdnjs.cloudflare.com; img-src 'self' data: blob:; connect-src 'self'; frame-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'");
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=()');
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
// Nothing under /uploads/ is ever served as a file: branding images live outside the web root
// and go out through /logo.png and /favicon.ico with a sandbox CSP.
if ($requestPath !== '/' && !str_contains($requestPath, '..') && !str_contains($requestPath, "\0") && !str_starts_with($requestPath, '/api/') && !str_starts_with(strtolower($requestPath), '/uploads/')) {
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

try {
    $router->run();
} catch (PDOException $e) {
    // MariaDB refused a bound value as data: SQLSTATE class 22 (not a number, too long, bad date or
    // encoding) or a strict-mode truncation. The value was a parameter, so this is bad input.
    $state = (string) ($e->errorInfo[0] ?? $e->getCode());
    $code = (int) ($e->errorInfo[1] ?? 0);
    if ($code === 1062) {
        error_log('Rejected input: ' . $e->getMessage());
        Http::error('An entry with that value already exists', 409);
    }
    if (!str_starts_with($state, '22') && !in_array($code, [1265, 1292, 1366, 1406], true)) {
        throw $e;
    }
    error_log('Rejected input: ' . $e->getMessage());
    Http::error('A value in the request is not valid for its field (wrong type, too long or malformed)', 400);
} catch (ValueError $e) {
    // password_hash() refuses a NUL byte.
    if (!str_contains($e->getMessage(), 'null character') && !str_contains($e->getMessage(), 'null byte')) {
        throw $e;
    }
    error_log('Rejected input: ' . $e->getMessage());
    Http::error('A value in the request contains a NUL byte', 400);
} catch (TypeError $e) {
    // A list or object sent where the code expects text or a number.
    if (!str_contains($e->getMessage(), ', array given')) {
        throw $e;
    }
    error_log('Rejected input: ' . $e->getMessage());
    Http::error('A value in the request has the wrong type (a list or object where text or a number is expected)', 400);
}
