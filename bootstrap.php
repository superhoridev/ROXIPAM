<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Dotenv\Dotenv;

if (is_file(__DIR__ . '/.env')) {
    Dotenv::createImmutable(__DIR__)->safeLoad();
}

$debug = filter_var($_ENV['APP_DEBUG'] ?? false, FILTER_VALIDATE_BOOL);
error_reporting(E_ALL);
ini_set('display_errors', $debug ? '1' : '0');
ini_set('log_errors', '1');

date_default_timezone_set('UTC');

foreach (['storage/cache', 'storage/logs', 'storage/branding'] as $dir) {
    $full = __DIR__ . '/' . $dir;
    if (!is_dir($full)) {
        @mkdir($full, 0770, true);
    }
}
\App\Support\Branding::moveLegacyUploads();
