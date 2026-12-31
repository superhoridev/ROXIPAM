<?php

declare(strict_types=1);

/*
 * The installable app (App\Support\Pwa, App\Support\Png, App\Controllers\PwaController), against
 * the real app on `php -S` and a fresh database with two tenants on three hosts:
 *
 *   alpha.localhost  -> tenant A, its own colours, no logo (icons from the default mark)
 *   alpha2.localhost -> tenant A, a per-domain name override and (with GD) a JPEG logo
 *   beta.localhost   -> tenant B, other colours and an uploaded PNG logo
 *
 *   the PNG decoder against fixtures of every colour type and bit depth (tests/fixtures/png, RGBA
 *   checksums from Pillow); the manifest per host (MIME type, name, short name, colours, display,
 *   start URL, scope, icons with sizes and purposes, nothing off-origin); every icon a valid PNG
 *   (chunk CRCs, IHDR size as declared, decodable by GD too) made from that host's logo on its
 *   background, the maskable one inside the safe circle, the apple-touch icon 180 px; the icon
 *   version and the worker's cache name change when the branding does; a super-admin acting in
 *   tenant B on A's host still gets A's manifest and worker; the worker script's MIME type and
 *   headers, valid JavaScript, its precache list (public files only); the offline page (the host's
 *   name, self-contained); unknown icon names 404; the pages' head tags; and, when GD is loaded, a
 *   second app server without GD (production has none) still makes PNG-logo icons and falls back
 *   to the default mark for a JPEG logo.
 *
 *   scripts/check-pwa.sh      (throwaway MariaDB in Docker, MARIADB_IMAGE; then the Chromium check)
 *   php tests/pwa.php         (DB_* must point at a missing or empty database)
 *
 * --render-state=<file> hands the running app to tests/pwa-render-check.mjs and waits for it.
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32))];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Support\Database;
use App\Support\Png;
use App\Support\Pwa;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Support\Uuid;

const PASSWORD = 'pwa-check-pass-1';
const HOSTS = ['alpha' => 'alpha.localhost', 'alpha2' => 'alpha2.localhost', 'beta' => 'beta.localhost'];
const COLORS = [
    'alpha' => ['primary_color' => '#22aaff', 'accent_color' => '#ffaa22', 'color_bg' => '#101820'],
    'beta'  => ['primary_color' => '#ff5533', 'accent_color' => '#33ff55', 'color_bg' => '#201008'],
];
const BETA_LOGO_RGB = [0x22, 0xcc, 0x66];
const ALPHA2_LOGO_RGB = [0x33, 0x55, 0xee];

$failures = [];
$checks = 0;
$ok = static function (bool $cond, string $msg) use (&$failures, &$checks): bool {
    $checks++;
    if (!$cond) {
        $failures[] = $msg;
        fwrite(STDOUT, "  FAIL {$msg}\n");
    }
    return $cond;
};
$step = static fn (string $s) => fwrite(STDOUT, "== {$s}\n");

$dbName = (string) env('DB_DATABASE', 'roxy_ipam');
$pdo = new PDO(
    sprintf('mysql:host=%s;port=%s;charset=utf8mb4', (string) env('DB_HOST', '127.0.0.1'), (string) env('DB_PORT', '3306')),
    (string) env('DB_USERNAME', 'root'),
    (string) env('DB_PASSWORD', ''),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
);
$existing = (int) $pdo->query('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ' . $pdo->quote($dbName))->fetchColumn();
if ($existing > 0) {
    fwrite(STDERR, "Refusing to run: database `{$dbName}` already has {$existing} tables. Point DB_DATABASE at a missing or empty database.\n");
    exit(1);
}
$q = static function (string $sql, array $params = []) use ($pdo, $dbName): PDOStatement {
    $pdo->exec('USE `' . $dbName . '`');
    $st = $pdo->prepare($sql);
    $st->execute($params);
    return $st;
};
$sh = static function (string $command, ?string $stdin = null) use ($root, $appEnv): array {
    $prefix = '';
    foreach ($appEnv as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open('env ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$tmp = sys_get_temp_dir() . '/roxipam-pwa-' . getmypid();
@mkdir($tmp);
$uploads = [];
$iconCache = $root . '/storage/cache/pwa';
$cacheBefore = glob($iconCache . '/*.png') ?: [];
$procs = [];
register_shutdown_function(static function () use (&$procs, &$uploads, $tmp, $iconCache, $cacheBefore): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    foreach ($uploads as $f) {
        @unlink($f);
    }
    foreach (array_diff(glob($iconCache . '/*.png') ?: [], $cacheBefore) as $f) {
        @unlink($f);
    }
    exec('rm -rf ' . escapeshellarg($tmp));
});

/** An RGBA PNG of $w x $h: a solid $rgb rectangle with a transparent border of $pad px. */
$fixturePng = static function (int $w, int $h, int $pad, array $rgb): string {
    $raw = '';
    for ($y = 0; $y < $h; $y++) {
        $raw .= "\0";
        for ($x = 0; $x < $w; $x++) {
            $in = $x >= $pad && $x < $w - $pad && $y >= $pad && $y < $h - $pad;
            $raw .= $in ? pack('C4', $rgb[0], $rgb[1], $rgb[2], 255) : "\0\0\0\0";
        }
    }
    $chunk = static fn (string $t, string $d) => pack('N', strlen($d)) . $t . $d . pack('N', crc32($t . $d));
    return "\x89PNG\r\n\x1a\n" . $chunk('IHDR', pack('NNCCCCC', $w, $h, 8, 6, 0, 0, 0)) . $chunk('IDAT', (string) gzcompress($raw)) . $chunk('IEND', '');
};

/** Every chunk's CRC, IHDR first and IEND last; returns [width, height] or a reason string. */
$validPng = static function (string $data): array|string {
    if (!str_starts_with($data, "\x89PNG\r\n\x1a\n")) {
        return 'no PNG signature';
    }
    $pos = 8;
    $types = [];
    $size = null;
    while ($pos + 12 <= strlen($data)) {
        $len = unpack('N', substr($data, $pos, 4))[1];
        $type = substr($data, $pos + 4, 4);
        $body = substr($data, $pos + 8, $len);
        if (strlen($body) !== $len) {
            return "truncated {$type}";
        }
        if (unpack('N', substr($data, $pos + 8 + $len, 4))[1] !== crc32($type . $body)) {
            return "bad CRC in {$type}";
        }
        if ($type === 'IHDR') {
            $size = array_values(unpack('N2', $body));
        }
        $types[] = $type;
        $pos += 12 + $len;
    }
    if (($types[0] ?? '') !== 'IHDR' || end($types) !== 'IEND' || !in_array('IDAT', $types, true) || $pos !== strlen($data)) {
        return 'chunks out of order: ' . implode(',', $types);
    }
    return $size;
};
$pixel = static function (array $img, int $x, int $y): array {
    $o = 4 * ($y * $img[0] + $x);
    return array_values(unpack('C4', substr($img[2], $o, 4)));
};
$near = static fn (array $a, array $b, int $tol = 3): bool => abs($a[0] - $b[0]) <= $tol && abs($a[1] - $b[1]) <= $tol && abs($a[2] - $b[2]) <= $tol;
$hex = static fn (string $h): array => array_map('hexdec', str_split(ltrim($h, '#'), 2));

// ---------------------------------------------------------------------------------------------
$step('PNG decoder: every colour type and bit depth against Pillow');
$expected = json_decode((string) file_get_contents($root . '/tests/fixtures/png/expected.json'), true);
foreach ($expected as $file => $sha) {
    $img = Png::decode((string) file_get_contents($root . '/tests/fixtures/png/' . $file));
    $ok($img !== null && $img[0] === 37 && $img[1] === 29 && sha1($img[2]) === $sha, "{$file} decodes to Pillow's RGBA");
}
$mark = Png::decode((string) file_get_contents($root . '/' . Pwa::MARK));
$ok($mark !== null && $mark[0] === 512 && $mark[1] === 512, 'the default mark is a 512 px PNG the decoder reads');
$ok(Png::decode('GIF89a') === null && Png::decode("\x89PNG\r\n\x1a\n" . str_repeat("\0", 40)) === null, 'not-a-PNG and a broken PNG decode to null');
$huge = "\x89PNG\r\n\x1a\n" . pack('N', 13) . 'IHDR' . pack('NNCCCCC', 5000, 5000, 8, 6, 0, 0, 0) . pack('N', 0);
$ok(Png::decode($huge) === null, 'a source over ' . Png::MAX_PIXELS . ' pixels is refused before inflating');
$icon = Png::icon($mark[0], $mark[1], $mark[2], 192, 154, '#102030');
$v = $validPng($icon);
$ok($v === [192, 192], 'Png::icon writes a valid 192 px PNG: ' . json_encode($v));
$back = Png::decode($icon);
$ok($back !== null && $pixel($back, 0, 0) === [0x10, 0x20, 0x30, 255] && $pixel($back, 191, 191) === [0x10, 0x20, 0x30, 255], 'its corners are the background colour, opaque');

// ---------------------------------------------------------------------------------------------
$step('Install: two tenants, three hosts, branding and logos');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php pwa-root', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Beta Org', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
$q('INSERT INTO domains (tenant_id, domain, is_primary) VALUES (?, ?, 1), (?, ?, 0), (?, ?, 1)', [$tA, HOSTS['alpha'], $tA, HOSTS['alpha2'], $tB, HOSTS['beta']]);
Tenant::run($tB, static fn () => Database::run("INSERT INTO users (uuid, tenant_id, username, password_hash, role) VALUES (?, @tenant, 'beta-admin', ?, 'admin')", [Uuid::v4(), password_hash(PASSWORD, PASSWORD_DEFAULT)]));

$brand = static function (int $t, array $values): void {
    Tenant::run($t, static function () use ($values): void {
        foreach ($values as $k => $v) {
            Settings::set('branding_' . $k, $v);
        }
    });
};
$brand($tA, ['site_name' => 'Alpha Net', 'tagline' => 'Ops', 'login_subtitle' => 'Alpha network manager'] + COLORS['alpha']);
$betaLogo = "t{$tB}_pwa-check-logo.png";
$uploads[] = $root . '/' . \App\Support\Branding::UPLOAD_DIR . '/' . $betaLogo;
file_put_contents(end($uploads), $fixturePng(64, 48, 8, BETA_LOGO_RGB));
$brand($tB, ['site_name' => 'Beta Grid Operations Centre', 'tagline' => 'NOC', 'logo_file' => $betaLogo] + COLORS['beta']);
Tenant::run($tA, static fn () => Settings::set('branding_d_' . HOSTS['alpha2'] . '_site_name', 'Alpha Two'));
$gd = extension_loaded('gd');
if ($gd) {
    $im = imagecreatetruecolor(40, 40);
    imagefill($im, 0, 0, imagecolorallocate($im, ...ALPHA2_LOGO_RGB));
    $alpha2Logo = "t{$tA}_" . HOSTS['alpha2'] . '-pwa-check-logo.jpg';
    $uploads[] = $root . '/' . \App\Support\Branding::UPLOAD_DIR . '/' . $alpha2Logo;
    imagejpeg($im, end($uploads), 95);
    Tenant::run($tA, static fn () => Settings::set('branding_d_' . HOSTS['alpha2'] . '_logo_file', $alpha2Logo));
}

// ---------------------------------------------------------------------------------------------
$step('The app on php -S');
$freePort = static function (): int {
    $s = stream_socket_server('tcp://127.0.0.1:0');
    $p = (int) substr((string) strrchr((string) stream_socket_get_name($s, false), ':'), 1);
    fclose($s);
    return $p;
};
$serve = static function (int $port, array $extraEnv = []) use ($appEnv, $root, $tmp, &$procs): bool {
    $envPrefix = '';
    foreach ($appEnv + $extraEnv + ['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => 'http://' . HOSTS['alpha'] . ':' . $port] as $k => $v) {
        $envPrefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $procs[] = proc_open('exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app-{$port}.log", 'a'], 2 => ['file', "{$tmp}/app-{$port}.log", 'a']], $pipes, $root);
    for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) {
        usleep(100_000);
    }
    return (bool) @fsockopen('127.0.0.1', $port);
};
$port = $freePort();
$ok($serve($port), "the app listens on 127.0.0.1:{$port}") || exit(1);

$request = static function (string $host, string $path, ?string $cookie = null, int $p = 0, string $method = 'GET', ?string $body = null, array $headers = []) use (&$port): array {
    $p = $p ?: $port;
    $h = array_merge(["Host: {$host}:{$p}"], $headers);
    if ($cookie !== null) {
        $h[] = 'Cookie: ' . $cookie;
    }
    $resp = @file_get_contents("http://127.0.0.1:{$p}{$path}", false, stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $h), 'content' => $body, 'ignore_errors' => true, 'timeout' => 60, 'follow_location' => 0,
    ]]));
    $status = 0;
    $hdr = [];
    $cookieOut = null;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        } elseif (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            $cookieOut = $m[1];
        } elseif (str_contains($line, ':')) {
            [$k, $v] = explode(':', $line, 2);
            $hdr[strtolower(trim($k))][] = trim($v);
        }
    }
    return ['status' => $status, 'headers' => $hdr, 'body' => (string) $resp, 'cookie' => $cookieOut, 'type' => $hdr['content-type'][0] ?? ''];
};

// ---------------------------------------------------------------------------------------------
$step('Manifest per host');
$expect = [
    'alpha'  => ['name' => 'Alpha Net', 'short' => 'Alpha Net', 'colors' => COLORS['alpha'], 'logo' => null],
    'alpha2' => ['name' => 'Alpha Two', 'short' => 'Alpha Two', 'colors' => COLORS['alpha'], 'logo' => $gd ? ALPHA2_LOGO_RGB : null],
    'beta'   => ['name' => 'Beta Grid Operations Centre', 'short' => 'Beta', 'colors' => COLORS['beta'], 'logo' => BETA_LOGO_RGB],
];
$markCentre = $pixel($mark, 256, 256);
$manifests = [];
foreach ($expect as $key => $want) {
    $host = HOSTS[$key];
    $r = $request($host, '/manifest.webmanifest');
    $m = json_decode($r['body'], true);
    $manifests[$key] = $m;
    $ok($r['status'] === 200 && str_starts_with($r['type'], 'application/manifest+json'), "{$host}: 200 application/manifest+json ({$r['status']} {$r['type']})");
    $ok(($r['headers']['cache-control'][0] ?? '') === 'no-cache', "{$host}: the manifest is revalidated (Cache-Control: no-cache)");
    $ok(is_array($m) && $m['name'] === $want['name'] && $m['short_name'] === $want['short'], "{$host}: name and short name are the host's: " . json_encode([$m['name'] ?? null, $m['short_name'] ?? null]));
    $ok(($m['theme_color'] ?? '') === $want['colors']['primary_color'] && ($m['background_color'] ?? '') === $want['colors']['color_bg'], "{$host}: theme and background colours from its palette");
    $ok(($m['display'] ?? '') === 'standalone' && ($m['start_url'] ?? '') === '/' && ($m['scope'] ?? '') === '/' && ($m['id'] ?? '') === '/', "{$host}: standalone, start_url and scope /");
    $purposes = array_map(static fn ($i) => $i['sizes'] . ' ' . $i['purpose'] . ' ' . $i['type'], $m['icons'] ?? []);
    $ok($purposes === ['192x192 any image/png', '512x512 any image/png', '512x512 maskable image/png'], "{$host}: icons 192 and 512 plus a maskable 512: " . json_encode($purposes));
    $ok(!str_contains($r['body'], '://'), "{$host}: nothing in the manifest points off the origin");

    foreach ($m['icons'] ?? [] as $i) {
        $ir = $request($host, $i['src']);
        $size = (int) explode('x', $i['sizes'])[0];
        $v = $validPng($ir['body']);
        $ok($ir['status'] === 200 && $ir['type'] === 'image/png' && $v === [$size, $size], "{$host}{$i['src']}: 200 image/png, a valid {$size} px PNG: " . json_encode([$ir['status'], $ir['type'], $v]));
        if ($gd) {
            $g = @imagecreatefromstring($ir['body']);
            $ok($g !== false && imagesx($g) === $size, "{$host}{$i['src']}: GD reads it too");
        }
        $img = Png::decode($ir['body']);
        if (!$ok($img !== null, "{$host}{$i['src']}: decodes")) {
            continue;
        }
        $bg = $hex($want['colors']['color_bg']);
        $ok($near($pixel($img, 0, 0), $bg, 0) && $near($pixel($img, $size - 1, $size - 1), $bg, 0), "{$host}{$i['src']}: the corners are its background colour");
        $centre = $pixel($img, intdiv($size, 2), intdiv($size, 2));
        $ok($want['logo'] !== null ? $near($centre, $want['logo'], 6) : $near($centre, array_slice($markCentre, 0, 3), 8), "{$host}{$i['src']}: made from " . ($want['logo'] !== null ? 'its own logo' : 'the default mark') . ': centre ' . json_encode($centre));
        if ($i['purpose'] === 'maskable') {
            $outside = 0;
            for ($y = 0; $y < $size; $y += 4) {
                for ($x = 0; $x < $size; $x += 4) {
                    if (hypot($x - $size / 2, $y - $size / 2) > 0.4 * $size && !$near($pixel($img, $x, $y), $bg, 2)) {
                        $outside++;
                    }
                }
            }
            $ok($outside === 0, "{$host}: the maskable icon keeps the logo inside the 80% safe circle ({$outside} pixels outside)");
        }
        $ok(str_contains($ir['headers']['cache-control'][0] ?? '', 'max-age='), "{$host}{$i['src']}: cacheable by the browser");
    }
    $apple = $request($host, '/apple-touch-icon.png');
    $ok($apple['status'] === 200 && $apple['type'] === 'image/png' && $validPng($apple['body']) === [180, 180], "{$host}/apple-touch-icon.png: a valid 180 px PNG");
    $pre = $request($host, '/apple-touch-icon-precomposed.png');
    $ok($pre['body'] === $apple['body'], "{$host}/apple-touch-icon-precomposed.png: the same icon");
}
$ok($manifests['alpha']['icons'][0]['src'] !== $manifests['beta']['icons'][0]['src'], 'the two tenants\' icon URLs differ (their versions differ)');
$ok(count(glob($iconCache . '/*.png') ?: []) > count($cacheBefore), 'generated icons are cached under storage/cache/pwa');
$r = $request('unmapped.localhost', '/manifest.webmanifest');
$ok((json_decode($r['body'], true)['name'] ?? '') === 'Alpha Net', 'an unmapped host gets the default tenant\'s manifest');
foreach (['/pwa/nope-1.png', '/pwa/apple-touch-180.png', '/pwa/icon-64.png'] as $path) {
    $ok($request(HOSTS['alpha'], $path)['status'] === 404, "{$path} is 404");
}

// ---------------------------------------------------------------------------------------------
$step('Service worker and offline page');
$sw = [];
foreach (HOSTS as $key => $host) {
    $r = $request($host, '/sw.js');
    $sw[$key] = $r['body'];
    $ok($r['status'] === 200 && $r['type'] === 'application/javascript; charset=utf-8', "{$host}/sw.js: 200 application/javascript ({$r['type']})");
    $ok(($r['headers']['cache-control'][0] ?? '') === 'no-cache' && ($r['headers']['service-worker-allowed'][0] ?? '') === '/', "{$host}/sw.js: Cache-Control no-cache, Service-Worker-Allowed /");
    $ok(!isset($r['headers']['pragma']) && !isset($r['headers']['expires']), "{$host}/sw.js: no session Pragma/Expires headers");
    $ok(!str_contains($r['body'], '__CACHE__') && !str_contains($r['body'], '__SHELL__'), "{$host}/sw.js: placeholders filled in");
    preg_match('/const SHELL = (\[.*?\]);/', $r['body'], $m);
    $shell = json_decode($m[1] ?? 'null', true);
    $ok(is_array($shell) && $shell[0] === '/offline' && count($shell) === 1 + count(Pwa::SHELL_ASSETS), "{$host}/sw.js: precaches the offline page and the shell files: " . json_encode($shell));
    foreach ((array) $shell as $u) {
        $ok($u === '/offline' || (bool) preg_match('#^/assets/(?:vendor/[a-z]+/(?:css/)?)?[a-z.]+\.(css|js)\?v=\d+$#', $u), "{$host}/sw.js: precache entry {$u} is public and versioned");
        $ok($request($host, $u)['status'] === 200, "{$host}: precache entry {$u} answers 200");
    }
}
preg_match_all("/const CACHE = \"([^\"]+)\"/", implode("\n", $sw), $names);
$ok(count($names[1]) === 3 && count(array_unique($names[1])) === 3, 'each host\'s worker has its own cache name: ' . implode(', ', $names[1]));
$ok($request(HOSTS['alpha'], '/sw.js')['body'] === $sw['alpha'], 'the worker is byte-identical across requests (no spurious updates)');
if (trim((string) shell_exec('command -v node')) !== '') {
    file_put_contents("{$tmp}/sw.js", $sw['beta']);
    exec('node --check ' . escapeshellarg("{$tmp}/sw.js") . ' 2>&1', $o, $rc);
    $ok($rc === 0, 'the served worker is valid JavaScript: ' . implode(' ', $o));
}
foreach (['alpha' => 'Alpha Net', 'beta' => 'Beta Grid Operations Centre'] as $key => $name) {
    $r = $request(HOSTS[$key], '/offline');
    $ok($r['status'] === 200 && str_starts_with($r['type'], 'text/html') && str_contains($r['body'], 'You are offline') && str_contains($r['body'], e($name)), HOSTS[$key] . '/offline: names the host\'s site and says it is offline');
    $ok(!preg_match('#(src|href)=["\']?(https?:)?//#', $r['body']) && !str_contains($r['body'], '<link') && !preg_match('#<script[^>]+src#', $r['body']), HOSTS[$key] . '/offline: self-contained (no external or linked files)');
    $ok(str_contains($r['body'], COLORS[$key]['color_bg']), HOSTS[$key] . '/offline: in its palette');
}

// ---------------------------------------------------------------------------------------------
$step('Pages: head tags');
$login = $request(HOSTS['beta'], '/login');
$ok($login['status'] === 200, 'beta login page 200');
$ok(str_contains($login['body'], '<link rel="manifest" href="/manifest.webmanifest">'), 'login page links the manifest');
$ok(str_contains($login['body'], 'viewport-fit=cover'), 'login page viewport covers the safe areas');
$ok((bool) preg_match('#<link rel="apple-touch-icon" href="/apple-touch-icon\.png\?v=[0-9a-f]{12}">#', $login['body']), 'login page names the apple-touch icon');
$ok(str_contains($login['body'], '<meta name="apple-mobile-web-app-capable" content="yes">') && str_contains($login['body'], '<meta name="apple-mobile-web-app-title" content="Beta">')
    && str_contains($login['body'], 'apple-mobile-web-app-status-bar-style" content="black-translucent"'), 'login page has the Apple standalone tags with the host\'s short name');
$ok(str_contains($login['body'], '<meta name="theme-color" content="' . COLORS['beta']['primary_color'] . '">'), 'theme-color is the tenant\'s primary colour');
$ok((bool) preg_match('#<script src="/assets/pwa\.js\?v=\d+" defer></script>#', $login['body']), 'login page loads pwa.js');

// ---------------------------------------------------------------------------------------------
$step('A super-admin acting in tenant B on A\'s host still gets A\'s install files');
$csrf = static function (string $html): string {
    preg_match('/name="csrf" value="([^"]+)"/', $html, $m);
    return $m[1] ?? '';
};
$page = $request(HOSTS['alpha'], '/login');
$sess = $page['cookie'];
$r = $request(HOSTS['alpha'], '/login', $sess, 0, 'POST', http_build_query(['csrf' => $csrf($page['body']), 'username' => 'pwa-root', 'password' => PASSWORD]),
    ['Content-Type: application/x-www-form-urlencoded', 'Origin: http://' . HOSTS['alpha'] . ':' . $port]);
$sess = $r['cookie'] ?? $sess;
$ok(in_array($r['status'], [302, 303], true), "super-admin signs in on alpha ({$r['status']})");
$r = $request(HOSTS['alpha'], '/api/tenants/switch', $sess, 0, 'POST', json_encode(['tenant_id' => $tB]),
    ['Content-Type: application/json', 'X-Requested-With: XMLHttpRequest', 'Origin: http://' . HOSTS['alpha'] . ':' . $port]);
$ok($r['status'] === 200, "switches to tenant B ({$r['status']}): " . substr($r['body'], 0, 200));
$r = $request(HOSTS['alpha'], '/manifest.webmanifest', $sess);
$ok((json_decode($r['body'], true)['name'] ?? '') === 'Alpha Net', 'the manifest with the acting session is still Alpha\'s');
$ok($request(HOSTS['alpha'], '/sw.js', $sess)['body'] === $sw['alpha'], 'so is the worker');
$dash = $request(HOSTS['alpha'], '/', $sess);
$ok($dash['status'] === 200 && str_contains($dash['body'], '<meta name="apple-mobile-web-app-title" content="Alpha Net">') && str_contains($dash['body'], 'viewport-fit=cover'), 'the dashboard head names the host\'s app (Alpha Net), not the acting tenant');

// ---------------------------------------------------------------------------------------------
$step('A branding change reaches the icons and the worker');
$brand($tB, ['color_bg' => '#000044']);
$r = $request(HOSTS['beta'], '/manifest.webmanifest');
$m = json_decode($r['body'], true);
$ok($m['background_color'] === '#000044' && $m['icons'][0]['src'] !== $manifests['beta']['icons'][0]['src'], 'a new background colour gives new icon URLs');
$img = Png::decode($request(HOSTS['beta'], $m['icons'][1]['src'])['body']);
$ok($img !== null && $pixel($img, 0, 0) === [0, 0, 0x44, 255], 'and icons on the new colour');
$ok($request(HOSTS['beta'], '/sw.js')['body'] !== $sw['beta'], 'and a new worker (its offline page changes)');
$ok($request(HOSTS['alpha'], '/sw.js')['body'] === $sw['alpha'], 'alpha\'s worker is untouched');
$brand($tB, ['color_bg' => COLORS['beta']['color_bg']]);

// ---------------------------------------------------------------------------------------------
if ($gd) {
    $step('Without GD (as on production): a second app server');
    $scan = "{$tmp}/conf.d";
    @mkdir($scan);
    $withoutGd = 0;
    foreach (array_filter(array_map('trim', explode(',', (string) php_ini_scanned_files()))) as $ini) {
        if (!preg_match('/(^|[-_\/])gd\.ini$/', $ini)) {
            copy($ini, $scan . '/' . basename($ini));
            $withoutGd++;
        }
    }
    $p2 = $freePort();
    $ok($serve($p2, ['PHP_INI_SCAN_DIR' => $scan]), "a GD-less app listens on {$p2}");
    exec('env PHP_INI_SCAN_DIR=' . escapeshellarg($scan) . ' ' . escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('echo extension_loaded("gd") ? "gd" : "nogd";'), $o2);
    $ok(($o2[0] ?? '') === 'nogd', 'that PHP has no GD');
    array_map('unlink', array_diff(glob($iconCache . '/*.png') ?: [], $cacheBefore));
    foreach (['beta' => BETA_LOGO_RGB, 'alpha2' => null] as $key => $rgb) {
        $m = json_decode($request(HOSTS[$key], '/manifest.webmanifest', null, $p2)['body'], true);
        $ir = $request(HOSTS[$key], $m['icons'][1]['src'], null, $p2);
        $img = Png::decode($ir['body']);
        $centre = $img ? $pixel($img, 256, 256) : null;
        $ok($img !== null && ($rgb !== null ? $near($centre, $rgb, 6) : $near($centre, array_slice($markCentre, 0, 3), 8)),
            HOSTS[$key] . ' without GD: ' . ($rgb !== null ? 'the PNG logo still makes the icon' : 'a JPEG logo falls back to the default mark') . ': ' . json_encode($centre));
    }
}

// ---------------------------------------------------------------------------------------------
$renderState = null;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--render-state=')) {
        $renderState = substr($arg, 15);
    }
}
if ($renderState !== null) {
    $step('Render check: waiting for Chromium (tests/pwa-render-check.mjs)');
    $q('DELETE FROM auth_throttle');
    file_put_contents($renderState, json_encode([
        'port' => $port, 'hosts' => HOSTS, 'password' => PASSWORD,
        'users' => ['alpha' => 'pwa-root', 'beta' => 'beta-admin'],
        'names' => ['alpha' => 'Alpha Net', 'beta' => 'Beta Grid Operations Centre'],
        'shell' => Pwa::SHELL_ASSETS,
    ]));
    for ($i = 0; $i < 600 && is_file($renderState) && filesize($renderState) > 0; $i++) {
        usleep(500_000);
        clearstatcache();
    }
    clearstatcache();
    $ok(!is_file($renderState) || filesize($renderState) === 0, 'the render check finished within 5 minutes');
}

$log = '';
foreach (glob("{$tmp}/app-*.log") ?: [] as $f) {
    $log .= (string) file_get_contents($f);
}
$errors = array_values(array_unique(array_filter(explode("\n", $log), static fn ($l) => preg_match('/PHP (Fatal|Warning|Notice|Deprecated)|TenantScopeError|Uncaught/', $l))));
$ok($errors === [], 'no PHP errors, warnings or tenant-guard errors in the app log' . ($errors ? ":\n    " . implode("\n    ", array_slice($errors, 0, 10)) : ''));

echo $failures === [] ? "OK: {$checks} checks\n" : 'FAILED: ' . count($failures) . " of {$checks} checks\n";
exit($failures === [] ? 0 : 1);
