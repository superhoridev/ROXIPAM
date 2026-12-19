<?php

declare(strict_types=1);

/*
 * The server-side findings of the ROX-103 audit, attacked the way the audit proved them, on a fresh
 * database and the real app (php -S, TENANT_GUARD enforcing):
 *
 *   3. branding uploads: an SVG with script, event handlers, foreign HTML, outside links, CSS
 *      imports, entities or processing instructions is refused; a plain SVG and a PNG are stored
 *      outside the web root and served only by /logo.png and /favicon.ico with a sandbox CSP;
 *      nothing under /uploads/ is served; files an older version left in public/uploads/branding
 *      move out of the web root on the next request (an SVG with script goes to quarantine);
 *   4. a hostile panel hands the real scanner agent (bin/agent.php) assignments whose IPs, scan type
 *      and custom profile carry nmap options (--script, -iL, -oN): no option reaches nmap, the
 *      unknown scan type is refused, and with real nmap the NSE script never runs;
 *   5. nmap writes its output into a new 0700 directory with an unguessable name, removed after the
 *      parse; symlinks planted at the old predictable /tmp names are never followed; NMAP_SUDO is
 *      ignored (sudo is never run);
 *   6. a node's Server URL with shell characters is refused, and a hostile APP_URL in the generated
 *      install command stays one quoted argument when the command is run;
 *   8. an over-long subnet name is a 400 with no SQL text; no controller passes an exception
 *      message to a 5xx answer;
 *   9. branding text fields are bounded, an over-long audit target is clamped (the row is kept),
 *      and a failing audit insert raises a danger notification for the tenant's admins;
 *   the agent bundle is built in a private directory and leaves nothing in /tmp.
 *
 *   scripts/check-server-security.sh       (throwaway MariaDB in Docker, MARIADB_IMAGE; also the
 *                                           provisioning helper in a container)
 *   php tests/server-security.php          (DB_* must point at a missing or empty database)
 *
 * --render-state=<file> writes what tests/server-security-render-check.mjs needs (Chromium).
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appKey = base64_encode(random_bytes(32));
$appEnv = ['TENANT_GUARD' => 'enforce', 'APP_KEY' => $appKey, 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32))];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Scanner\NodeInfo;
use App\Scanner\Scanner;
use App\Support\Audit;
use App\Support\Branding;
use App\Support\Database;
use App\Support\Migrator;
use App\Support\Tenant;

const PASSWORD = 'server-security-pass-1';

$renderState = null;
foreach ($argv as $a) {
    if (str_starts_with($a, '--render-state=')) {
        $renderState = substr($a, strlen('--render-state='));
    }
}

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
$sh = static function (string $command, ?string $stdin = null, array $extraEnv = []) use ($root, $appEnv): array {
    $prefix = '';
    foreach ($appEnv + $extraEnv as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open('env ' . $prefix . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$tmp = sys_get_temp_dir() . '/roxipam-server-security-' . getmypid();
@mkdir($tmp, 0700);
$planted = [];
$procs = [];
$uploadDir = $root . '/' . Branding::UPLOAD_DIR;
// Read through constant() so the same file also runs (and fails finding by finding) on a tree
// from before the fix.
$legacyDir = $root . '/' . (defined(Branding::class . '::LEGACY_UPLOAD_DIR') ? constant(Branding::class . '::LEGACY_UPLOAD_DIR') : 'public/uploads/branding');
$quarantineDir = $root . '/' . (defined(Branding::class . '::QUARANTINE_DIR') ? constant(Branding::class . '::QUARANTINE_DIR') : 'storage/branding-quarantine');
$before = static fn (string $d): array => is_dir($d) ? array_values(array_diff(scandir($d) ?: [], ['.', '..'])) : [];
$keep = ['upload' => $before($uploadDir), 'legacy' => $before($legacyDir), 'quarantine' => $before($quarantineDir)];
register_shutdown_function(static function () use (&$procs, &$planted, $tmp, $uploadDir, $legacyDir, $quarantineDir, $keep, $before): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    foreach ($planted as $f) {
        @unlink($f);
    }
    foreach (['upload' => $uploadDir, 'legacy' => $legacyDir, 'quarantine' => $quarantineDir] as $k => $d) {
        foreach (array_diff($before($d), $keep[$k]) as $f) {
            @unlink($d . '/' . $f);
        }
    }
    if ($keep['quarantine'] === [] && is_dir($quarantineDir)) {
        @rmdir($quarantineDir);
    }
    exec('rm -rf ' . escapeshellarg($tmp));
});

$startServer = static function (int $port, array $env, string $log, string $router = 'public/index.php', string $docroot = 'public') use ($root, $appEnv, &$procs): void {
    $prefix = '';
    foreach ($appEnv + ['PHP_CLI_SERVER_WORKERS' => '2'] + $env as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $procs[] = proc_open('exec env ' . $prefix . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t ' . escapeshellarg($docroot) . ' ' . escapeshellarg($router),
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']], $pipes, $root);
    for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) {
        usleep(100_000);
    }
};
$freePort = static function (): int {
    $s = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr((string) strrchr((string) stream_socket_get_name($s, false), ':'), 1);
    fclose($s);
    return $port;
};

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, first admin, the app on php -S');
[$code, $out] = $sh(escapeshellarg(PHP_BINARY) . ' database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
$ok(Tenant::system(Migrator::storedVersion(...)) === Migrator::VERSION, 'fresh install is schema version ' . Migrator::VERSION);
[$code, $out] = $sh(escapeshellarg(PHP_BINARY) . ' bin/create-admin.php ss-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();

$port = $freePort();
$base = "http://127.0.0.1:{$port}";
$appLog = "{$tmp}/app.log";
$startServer($port, ['APP_URL' => $base], $appLog);

$cookie = null;
$http = static function (string $method, string $path, mixed $body = null, array $opts = []) use (&$cookie): array {
    $ch = curl_init(($opts['base'] ?? $GLOBALS['base']) . $path);
    $headers = ['Accept: application/json', 'X-Requested-With: XMLHttpRequest'];
    if ($cookie !== null && empty($opts['anon'])) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    foreach ($opts['headers'] ?? [] as $h) {
        $headers[] = $h;
    }
    if (isset($opts['multipart'])) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $opts['multipart']);
    } elseif ($body !== null) {
        $headers[] = 'Content-Type: application/json';
        curl_setopt($ch, CURLOPT_POSTFIELDS, is_string($body) ? $body : json_encode($body));
    }
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HEADER => true, CURLOPT_TIMEOUT => 60,
    ]);
    $raw = (string) curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $hsize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    curl_close($ch);
    $head = substr($raw, 0, $hsize);
    $bodyText = substr($raw, $hsize);
    $hdrs = [];
    foreach (preg_split('/\r?\n/', $head) as $line) {
        if (preg_match('/^([A-Za-z0-9-]+):\s*(.*)$/', $line, $m)) {
            $hdrs[strtolower($m[1])] = trim($m[2]);
            if (strtolower($m[1]) === 'set-cookie' && preg_match('/^([^=;]+=[^;]+)/', $m[2], $c) && empty($opts['anon'])) {
                $cookie = $c[1];
            }
        }
    }
    return ['status' => $status, 'json' => json_decode($bodyText, true), 'body' => $bodyText, 'headers' => $hdrs];
};
$r = $http('POST', '/api/auth/login', ['username' => 'ss-admin', 'password' => PASSWORD]);
$ok($r['status'] === 200, "admin logs in ({$r['status']})") || exit(1);
$sqlLeak = static fn (string $s): bool => (bool) preg_match('/SQLSTATE|Data too long|for column|PDO|MariaDB|mysql|Stack trace|\.php:\d+/i', $s);

// ---------------------------------------------------------------------------------------------
$step('Finding 3: SVG uploads with active content are refused');
$upload = static function (string $field, string $content, string $type, string $name, array $fields = []) use ($http, $tmp): array {
    $file = "{$tmp}/" . bin2hex(random_bytes(4)) . '-' . $name;
    file_put_contents($file, $content);
    return $http('POST', '/api/branding/save', null, ['multipart' => ['site_name' => 'Server Security'] + $fields + [$field => new CURLFile($file, $type, $name)]]);
};
$svgHead = '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
$hostile = [
    'the audit payload (onload)' => '<svg xmlns="http://www.w3.org/2000/svg" onload="document.title=\'SVG-XSS-EXECUTED\';window.__xss=1"><rect width="10" height="10"/></svg>',
    'a <script> element' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><script>window.__xss=1</script><rect width="10" height="10"/></svg>',
    'an event handler on a child' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10" onmouseover="window.__xss=1"/></svg>',
    'a javascript: link' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="javascript:window.__xss=1"><rect width="10" height="10"/></a></svg>',
    'a javascript: href with spaces' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><a href=" java&#x09;script:window.__xss=1"><rect width="10" height="10"/></a></svg>',
    'foreignObject with HTML' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject width="10" height="10"><body xmlns="http://www.w3.org/1999/xhtml"><img src="x" onerror="window.__xss=1"/></body></foreignObject></svg>',
    'an XHTML script element' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><h:script xmlns:h="http://www.w3.org/1999/xhtml">window.__xss=1</h:script></svg>',
    'an <iframe>' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><iframe src="https://example.com/"/></svg>',
    '<use> of an outside document' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><use href="https://example.com/x.svg#a"/></svg>',
    '<image> of an outside URL' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><image href="https://example.com/track.png" width="1" height="1"/></svg>',
    '<animate> rewriting a link' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><a href="#x"><animate attributeName="href" values="javascript:window.__xss=1"/><rect width="10" height="10"/></a></svg>',
    '<set> element' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><set attributeName="onload" to="window.__xss=1"/></svg>',
    'a <style> @import' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><style>@import url(https://example.com/x.css);</style></svg>',
    'a style attribute loading a URL' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10" style="fill:url(https://example.com/t.svg#p)"/></svg>',
    'a DOCTYPE with an entity' => $svgHead . '<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg"><text>&x;</text></svg>',
    'an xml-stylesheet processing instruction' => $svgHead . '<?xml-stylesheet href="https://example.com/x.xsl" type="text/xsl"?><svg xmlns="http://www.w3.org/2000/svg"/>',
    'a data:text/html link' => $svgHead . '<svg xmlns="http://www.w3.org/2000/svg"><a href="data:text/html,&lt;script&gt;alert(1)&lt;/script&gt;"><rect width="10" height="10"/></a></svg>',
];
foreach ($hostile as $what => $svg) {
    foreach (['logo', 'favicon'] as $field) {
        $r = $upload($field, $svg, 'image/svg+xml', 'x.svg');
        $ok($r['status'] === 400, "{$field}: {$what} is refused ({$r['status']}: " . substr((string) ($r['json']['error'] ?? $r['body']), 0, 120) . ')');
    }
}
$svgFiles = static fn (string $d): array => array_values(array_filter($before($d), static fn ($f) => str_ends_with($f, '.svg')));
$ok(array_diff($svgFiles($uploadDir), $keep['upload']) === [] && array_diff($svgFiles($legacyDir), $keep['legacy']) === [], 'no refused SVG was written anywhere');
foreach (["t{$tA}_logo.svg", "t{$tA}_favicon.svg"] as $name) {
    $r = $http('GET', '/uploads/branding/' . $name, null, ['anon' => true]);
    $ok($r['status'] === 404, "GET /uploads/branding/{$name} is 404 ({$r['status']})");
}

$step('Finding 3: plain images are stored outside the web root and served only with a sandbox CSP');
$benign = $svgHead . '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd" width="64" height="64" viewBox="0 0 64 64">'
    . '<sodipodi:namedview inkscape:zoom="1"/><title>Logo</title><defs><linearGradient id="g"><stop offset="0" stop-color="#ff2bd6"/><stop offset="1" stop-color="#4de1ff"/></linearGradient>'
    . '<style>.t{font:bold 20px sans-serif;fill:url(#g)}</style></defs><rect width="64" height="64" rx="8" fill="url(#g)"/><use xlink:href="#c"/><circle id="c" cx="32" cy="32" r="10" style="fill:#fff"/>'
    . '<text class="t" x="8" y="40">RX</text><image width="1" height="1" href="data:image/png;base64,iVBORw0KGgo="/></svg>';
$r = $upload('logo', $benign, 'image/svg+xml', 'logo.svg');
$ok($r['status'] === 200, "a plain SVG logo (gradients, CSS, <use>, inline PNG, Inkscape metadata) is accepted ({$r['status']}: " . substr($r['body'], 0, 160) . ')');
$logoName = "t{$tA}_logo.svg";
$ok(is_file("{$uploadDir}/{$logoName}"), 'it is stored in ' . Branding::UPLOAD_DIR);
$ok(!is_file("{$legacyDir}/{$logoName}"), 'nothing was written under public/');
$ok(!str_starts_with(realpath("{$uploadDir}/{$logoName}") ?: '', realpath($root . '/public') . '/'), 'the stored file is outside the web root');
$r = $http('GET', '/uploads/branding/' . $logoName, null, ['anon' => true]);
$ok($r['status'] === 404, "the old direct URL /uploads/branding/{$logoName} is 404 ({$r['status']})");
$r = $http('GET', '/logo.png', null, ['anon' => true]);
$ok($r['status'] === 200 && $r['body'] === $benign, "/logo.png serves the SVG ({$r['status']})");
$ok(($r['headers']['content-type'] ?? '') === 'image/svg+xml', '... as image/svg+xml');
$ok(str_contains($r['headers']['content-security-policy'] ?? '', 'sandbox') && str_contains($r['headers']['content-security-policy'] ?? '', "default-src 'none'"), "... with the sandbox CSP ({$r['headers']['content-security-policy']})");
$ok(($r['headers']['x-content-type-options'] ?? '') === 'nosniff', '... and nosniff');
$png = (string) file_get_contents($root . '/public/assets/brand/favicon.ico');
$pngFile = glob($root . '/tests/fixtures/png/*.png')[0] ?? null;
if ($pngFile !== null) {
    $r = $upload('favicon', (string) file_get_contents($pngFile), 'image/png', 'f.png');
    $ok($r['status'] === 200 && is_file("{$uploadDir}/t{$tA}_favicon.png"), "a PNG favicon is accepted and stored outside the web root ({$r['status']})");
    $r = $http('GET', '/favicon.ico', null, ['anon' => true]);
    $ok($r['status'] === 200 && $r['body'] === file_get_contents($pngFile) && str_contains($r['headers']['content-security-policy'] ?? '', 'sandbox'), "/favicon.ico serves it with the sandbox CSP ({$r['status']})");
}
$r = $http('GET', '/api/branding', null, ['anon' => true]);
$ok(!str_contains($r['body'], '/uploads/'), 'the public branding payload never points at /uploads/');

$step('Finding 3: files an older version left in public/uploads/branding leave the web root on the next request');
$legacyBad = "t{$tA}_legacy-check-" . getmypid() . '.svg';
$legacyOk = "t{$tA}_legacy-ok-" . getmypid() . '.svg';
$legacyHtml = 'legacy-check-' . getmypid() . '.html';
@mkdir($legacyDir, 0775, true);
file_put_contents("{$legacyDir}/{$legacyBad}", $hostile['the audit payload (onload)']);
file_put_contents("{$legacyDir}/{$legacyOk}", $benign);
file_put_contents("{$legacyDir}/{$legacyHtml}", '<script>window.__xss=1</script>');
$r = $http('GET', "/uploads/branding/{$legacyBad}", null, ['anon' => true]);
$ok($r['status'] === 404 && !str_contains($r['body'], 'onload'), "a legacy SVG with script is not served from /uploads/ ({$r['status']})");
$ok(!is_file("{$legacyDir}/{$legacyBad}") && !is_file("{$legacyDir}/{$legacyOk}") && !is_file("{$legacyDir}/{$legacyHtml}"), 'public/uploads/branding is emptied');
$ok(is_file("{$quarantineDir}/{$legacyBad}") && !is_file("{$uploadDir}/{$legacyBad}"), 'the SVG with script went to quarantine, not to the served directory');
$ok(is_file("{$quarantineDir}/{$legacyHtml}"), 'a non-image file went to quarantine');
$ok(is_file("{$uploadDir}/{$legacyOk}") && file_get_contents("{$uploadDir}/{$legacyOk}") === $benign, 'a plain legacy SVG moved to ' . Branding::UPLOAD_DIR);
$ok(str_contains((string) @file_get_contents($appLog), "quarantined public/uploads/branding/{$legacyBad}"), 'the move is logged');
$planted[] = "{$quarantineDir}/{$legacyBad}";
$planted[] = "{$quarantineDir}/{$legacyHtml}";
$planted[] = "{$uploadDir}/{$legacyOk}";
$render = ['base' => $base, 'logo' => '/logo.png', 'legacy' => "/uploads/branding/{$legacyBad}"];

// ---------------------------------------------------------------------------------------------
$step('Finding 9: branding text is bounded; audit targets are clamped; a lost audit row is reported');
$siteBefore = $q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'branding_site_name'", [$tA])->fetchColumn();
$audits = static fn () => (int) $q("SELECT COUNT(*) FROM audit_log WHERE action = 'branding.update'")->fetchColumn();
$a0 = $audits();
foreach (['site_name' => 101, 'tagline' => 151, 'login_subtitle' => 201, 'footer_text' => 501, 'site_name ' => 300] as $field => $len) {
    $field = trim($field);
    $r = $http('POST', '/api/branding/save', null, ['multipart' => ['site_name' => 'Server Security', $field => str_repeat('S', $len)]]);
    $ok($r['status'] === 400 && !$sqlLeak($r['body']), "{$field} of {$len} characters is refused with 400 ({$r['status']}: " . substr($r['body'], 0, 100) . ')');
}
$ok($q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'branding_site_name'", [$tA])->fetchColumn() === $siteBefore && $audits() === $a0, 'nothing was saved or audited for them');
$r = $http('POST', '/api/branding/save', null, ['multipart' => ['site_name' => str_repeat('S', 100), 'tagline' => str_repeat('t', 150), 'login_subtitle' => str_repeat('l', 200), 'footer_text' => str_repeat('f', 500)]]);
$ok($r['status'] === 200, "every field at its limit is saved ({$r['status']})");
$ok($audits() === $a0 + 1, 'and audited (the branding.update row exists)');
$long = str_repeat('T', 300) . 'é';
Tenant::run($tA, static fn () => Audit::log(null, str_repeat('u', 400), 'security.check.long', $long, ['x' => str_repeat('d', 70000)]));
$row = $q("SELECT username, target, details FROM audit_log WHERE action = 'security.check.long'")->fetch();
$ok(is_array($row), 'an audit row with a 301-character target and 400-character user name is kept');
$ok(is_array($row) && mb_strlen($row['target']) === 255 && str_starts_with($row['target'], 'TTTT') && mb_strlen($row['username']) === 191 && strlen($row['details']) <= 65535, 'clamped to its columns (target 255, user 191, details 64 KB)');
$notes = static fn () => (int) $q("SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND type = 'audit' AND severity = 'danger' AND title = 'Audit record not saved'", [$tA])->fetchColumn();
$n0 = $notes();
$q('RENAME TABLE audit_log TO audit_log_away');
try {
    Tenant::run($tA, static fn () => Audit::log(null, 'ss-admin', 'security.check.lost', 'lost row'));
} finally {
    $q('RENAME TABLE audit_log_away TO audit_log');
}
$ok($notes() === $n0 + 1, 'a failing audit insert raises a danger notification in the tenant');
$msg = (string) $q("SELECT message FROM notifications WHERE tenant_id = ? AND type = 'audit' ORDER BY id DESC LIMIT 1", [$tA])->fetchColumn();
$ok(str_contains($msg, 'security.check.lost') && !$sqlLeak($msg), 'it names the action and carries no SQL text');

// ---------------------------------------------------------------------------------------------
$step('Finding 8: subnet names are validated; no SQL text in any answer');
$r = $http('POST', '/api/subnets', ['name' => str_repeat('N', 192), 'cidr' => '203.0.113.0/30']);
$ok($r['status'] === 400 && !$sqlLeak($r['body']), "POST /api/subnets with a 192-character name is a 400 without SQL ({$r['status']}: {$r['body']})");
$ok((int) $q("SELECT COUNT(*) FROM subnets WHERE cidr = '203.0.113.0/30'")->fetchColumn() === 0, 'and creates nothing');
$r = $http('POST', '/api/subnets', ['name' => ['x'], 'cidr' => '203.0.113.0/30']);
$ok($r['status'] === 400 && !$sqlLeak($r['body']), "a list as the name is a 400 ({$r['status']})");
$r = $http('POST', '/api/subnets', ['name' => str_repeat('N', 191), 'cidr' => '203.0.113.0/30']);
$ok($r['status'] === 201, "a 191-character name is accepted ({$r['status']})");
$sid = (int) ($r['json']['id'] ?? 0);
$r = $http('PUT', "/api/subnets/{$sid}", ['name' => str_repeat('M', 192)]);
$ok($r['status'] === 400 && !$sqlLeak($r['body']), "PUT with a 192-character name is a 400 without SQL ({$r['status']})");
$r = $http('POST', '/api/subnets', ['name' => 'x', 'cidr' => '203.0.113.0/30']);
$ok($r['status'] === 409 && !$sqlLeak($r['body']), "a duplicate CIDR is a 409 without SQL ({$r['status']})");
$offenders = [];
foreach (glob($root . '/src/Controllers/*.php') as $file) {
    foreach (file($file) as $i => $line) {
        if (preg_match('/Http::error\([^;]*getMessage\(\)[^;]*,\s*5\d\d\s*\)/', $line)) {
            $offenders[] = basename($file) . ':' . ($i + 1);
        }
    }
}
$ok($offenders === [], 'no controller sends an exception message with a 5xx status' . ($offenders ? ': ' . implode(', ', $offenders) : ''));

// ---------------------------------------------------------------------------------------------
$step('Finding 6: the scanner install command');
$marker = "{$tmp}/install-rce";
foreach ([
    'http://example.com/$(touch${IFS}' . $marker . ')',
    'http://example.com/`touch${IFS}' . $marker . '`',
    "http://example.com/x';touch\${IFS}{$marker};'",
    'http://example.com/a|id',
    'http://example.com/a&id',
    "http://example.com/a\nb",
    'http://example.com/{a,b}',
] as $i => $url) {
    $r = $http('POST', '/api/scanners', ['name' => "evil{$i}", 'transport' => 'custom', 'server_url' => $url]);
    $ok($r['status'] === 400, 'Server URL ' . json_encode($url) . " is refused ({$r['status']})");
}
$r = $http('POST', '/api/scanners', ['name' => 'okurl', 'transport' => 'custom', 'server_url' => 'https://ipam.example.com:8443/sub_path/x-y']);
$ok($r['status'] === 201, "a plain URL with a port and path is accepted ({$r['status']})");
$token = (string) ($r['json']['token'] ?? '');
// The URL can also come from APP_URL (transport public), which no validator sees: a second app with
// a hostile APP_URL generates the command, and running it must pass the URL as one argument.
$port2 = $freePort();
$hostileAppUrl = "http://127.0.0.1:{$port2}/x'\$(touch\${IFS}{$marker})'`touch\${IFS}{$marker}`;touch\${IFS}{$marker}";
$startServer($port2, ['APP_URL' => $hostileAppUrl], "{$tmp}/app2.log");
$r = $http('POST', '/api/scanners', ['name' => 'publicnode', 'transport' => 'public'], ['base' => "http://127.0.0.1:{$port2}"]);
$ok($r['status'] === 201, "a node on the public transport is created on the app with the hostile APP_URL ({$r['status']}: " . substr($r['body'], 0, 120) . ')');
$commands = (string) ($r['json']['install']['commands'] ?? '');
$curlLine = '';
foreach (explode("\n", $commands) as $line) {
    if (str_starts_with($line, 'curl ')) {
        $curlLine = $line;
    }
}
$ok($curlLine !== '', 'the install commands have a curl line');
@mkdir("{$tmp}/fakebin");
file_put_contents("{$tmp}/fakebin/curl", "#!/bin/sh\nfor a in \"\$@\"; do printf '%s\\n' \"\$a\"; done > {$tmp}/curl-args\n");
file_put_contents("{$tmp}/fakebin/sudo", "#!/bin/sh\ncat >/dev/null\nexit 0\n");
chmod("{$tmp}/fakebin/curl", 0755);
chmod("{$tmp}/fakebin/sudo", 0755);
exec('PATH=' . escapeshellarg("{$tmp}/fakebin") . ':/usr/bin:/bin bash -c ' . escapeshellarg($curlLine) . ' 2>&1', $o, $rc);
clearstatcache();
$ok(!file_exists($marker), 'running the generated curl line executes nothing from the URL');
$args = file_exists("{$tmp}/curl-args") ? explode("\n", rtrim((string) file_get_contents("{$tmp}/curl-args"), "\n")) : [];
$ok(in_array($hostileAppUrl . '/api/agent/bundle', $args, true), 'curl receives the whole URL as one argument');
$ok(in_array('Authorization: Bearer ' . ($r['json']['token'] ?? ''), $args, true), 'and the token header as one argument');
exec('bash -n -c ' . escapeshellarg($commands) . ' 2>&1', $o2, $rc2);
$ok($rc2 === 0, 'the whole command block is valid shell');

$step('The agent bundle is built in a private directory and leaves nothing behind');
$tmpBefore = glob(sys_get_temp_dir() . '/{agent*,roxipam-bundle-*}', GLOB_BRACE) ?: [];
$r = $http('GET', '/api/agent/bundle', null, ['anon' => true, 'headers' => ['Authorization: Bearer ' . $token]]);
$ok($r['status'] === 200 && str_starts_with($r['body'], "\x1f\x8b"), "GET /api/agent/bundle answers a gzip archive ({$r['status']})");
file_put_contents("{$tmp}/bundle.tar.gz", $r['body']);
exec('tar -tzf ' . escapeshellarg("{$tmp}/bundle.tar.gz") . ' 2>&1', $list, $rc);
$ok($rc === 0 && in_array('bin/agent.php', $list, true) && in_array('src/Scanner/ScanProfile.php', $list, true), 'it holds the agent and the scanner classes');
$ok((glob(sys_get_temp_dir() . '/{agent*,roxipam-bundle-*}', GLOB_BRACE) ?: []) === $tmpBefore, 'no temporary file or directory is left in ' . sys_get_temp_dir());

// ---------------------------------------------------------------------------------------------
$step('Finding 5: nmap output goes to a private directory; old predictable names are never followed');
$stub = $root . '/tests/stubs/nmap';
$wrap = "{$tmp}/nmap-wrap";
file_put_contents($wrap, '#!/usr/bin/env php' . "\n" . '<?php' . "\n"
    . '$a = array_slice($argv, 1); $i = array_search("-oX", $a, true); $x = $i === false ? "" : $a[$i + 1]; $d = dirname($x);' . "\n"
    . 'clearstatcache(); $st = @stat($d);' . "\n"
    . 'if (getenv("WRAP_NO_RAW") === "1" && in_array("--privileged", $a, true)) { file_put_contents(' . var_export("{$tmp}/nmap-wrap.log", true) . ', json_encode(["args" => $a, "xml" => $x, "dir" => $d, "mode" => $st ? sprintf("%o", $st["mode"] & 0777) : null, "uid" => $st["uid"] ?? null, "entries" => [], "noraw" => true]) . "\n", FILE_APPEND); fwrite(STDERR, "Couldn\x27t open a raw socket. Error: Operation not permitted (1)\n"); exit(1); }' . "\n"
    . 'file_put_contents(' . var_export("{$tmp}/nmap-wrap.log", true) . ', json_encode(["args" => $a, "xml" => $x, "dir" => $d, "mode" => $st ? sprintf("%o", $st["mode"] & 0777) : null, "uid" => $st["uid"] ?? null, "entries" => is_dir($d) ? array_values(array_diff(scandir($d), [".", ".."])) : null]) . "\n", FILE_APPEND);' . "\n"
    . 'passthru(escapeshellarg(PHP_BINARY) . " " . escapeshellarg(' . var_export($stub, true) . ') . " " . implode(" ", array_map("escapeshellarg", $a)), $rc); exit($rc);' . "\n");
chmod($wrap, 0755);
file_put_contents("{$tmp}/fake-sudo", "#!/bin/sh\necho \"\$@\" >> {$tmp}/sudo-called\nexec \"\$@\"\n");
chmod("{$tmp}/fake-sudo", 0755);
foreach (['NMAP_PATH' => $wrap, 'PING_PATH' => $root . '/tests/stubs/ping', 'NMAP_SUDO' => 'true', 'SUDO_PATH' => "{$tmp}/fake-sudo"] as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
$jobId = 424243;
$victim = "{$tmp}/race-victim.txt";
file_put_contents($victim, "ORIGINAL\n");
$now = (int) (microtime(true) * 1000);
$links = [];
for ($ms = $now; $ms < $now + 4000; $ms++) {
    foreach (['.xml', '.xml.txt'] as $suffix) {
        $l = sys_get_temp_dir() . "/nmap-{$jobId}-{$ms}{$suffix}";
        if (@symlink($victim, $l)) {
            $links[] = $l;
        }
    }
}
$planted = array_merge($planted, $links);
$seen = [];
ob_start();
try {
    Scanner::observeTargets($jobId, ['127.0.0.1'], 'quick', null, ['customPorts' => []], 16, static function (array $chunk, array $obs) use (&$seen): bool {
        $seen = $obs;
        return true;
    });
    Scanner::observeTargets($jobId, ['127.0.0.1'], 'custom', ['technique' => '--script=/tmp/x.nse', 'timing' => '4 --script=x', 'custom_ports' => '22,-iL /etc/shadow'], ['customPorts' => []], 16, static fn () => true);
} finally {
    ob_end_clean();
}
foreach ($links as $l) {
    @unlink($l);
}
$calls = array_map(static fn ($l) => json_decode($l, true), file("{$tmp}/nmap-wrap.log", FILE_IGNORE_NEW_LINES) ?: []);
$ok(count($calls) === 2, 'nmap ran twice (' . count($calls) . ')');
$ok(trim((string) file_get_contents($victim)) === 'ORIGINAL', 'the symlinks planted at the old predictable names were not followed (victim unchanged)');
foreach ($calls as $i => $c) {
    $ok(str_starts_with((string) $c['dir'], sys_get_temp_dir() . '/roxipam-nmap-') && strlen(basename((string) $c['dir'])) >= strlen('roxipam-nmap-') + 24, "run {$i}: output in a fresh randomly named directory ({$c['dir']})");
    $ok($c['mode'] === '700' && $c['uid'] === getmyuid(), "run {$i}: the directory is 0700 and ours (mode {$c['mode']})");
    $ok($c['entries'] === [], "run {$i}: it was empty when nmap started");
    $ok(!is_dir((string) $c['dir']), "run {$i}: it is removed after the parse");
    $ok(!in_array('--script=/tmp/x.nse', $c['args'], true) && !preg_grep('/--script|-iL|shadow/', $c['args']), "run {$i}: no injected option reached nmap");
}
$ok(isset($calls[1]) && in_array('-sT', $calls[1]['args'], true) && in_array('-T4', $calls[1]['args'], true), 'the hostile custom profile was normalised to -sT -T4');
$ok(!file_exists("{$tmp}/sudo-called"), 'NMAP_SUDO=true no longer runs nmap through sudo');
$ok(count($seen) === 1 && ($seen[0]['ip'] ?? '') === '127.0.0.1', 'the scan still parsed its result');
foreach ([['127.0.0.1', '--script=/tmp/x.nse'], ['-iL', '/etc/shadow'], ['127.0.0.1/24'], [['127.0.0.1']]] as $targets) {
    $threw = false;
    try {
        Scanner::observeTargets($jobId, $targets, 'quick', null, ['customPorts' => []], 16, static fn () => true);
    } catch (InvalidArgumentException) {
        $threw = true;
    }
    $ok($threw, 'Scanner refuses targets ' . json_encode($targets) . ' before running nmap');
}
$threw = false;
try {
    Scanner::observeTargets($jobId, ['127.0.0.1'], '--script=/tmp/x.nse', null, ['customPorts' => []], 16, static fn () => true);
} catch (InvalidArgumentException) {
    $threw = true;
}
$ok($threw && count(file("{$tmp}/nmap-wrap.log")) === 2, 'Scanner refuses an unknown scan type before running nmap');

$step('Agent change: a raw-socket profile falls back to a connect scan when nmap has no raw sockets');
putenv('WRAP_NO_RAW=1');
$before = count(file("{$tmp}/nmap-wrap.log"));
$seen = [];
ob_start();
try {
    Scanner::observeTargets($jobId, ['127.0.0.1'], 'custom', ['technique' => '-sS', 'os_detection' => true, 'ping' => 'icmp', 'timing' => '4', 'port_preset' => 'common'], ['customPorts' => []], 16, static function (array $chunk, array $obs) use (&$seen): bool {
        $seen = $obs;
        return true;
    });
} catch (Throwable $e) {
    $ok(false, 'the unprivileged fallback threw: ' . $e->getMessage());
} finally {
    ob_end_clean();
    putenv('WRAP_NO_RAW');
}
$calls = array_slice(array_map(static fn ($l) => json_decode($l, true), file("{$tmp}/nmap-wrap.log", FILE_IGNORE_NEW_LINES) ?: []), $before);
$ok(count($calls) === 2 && !empty($calls[0]['noraw']) && in_array('-sS', $calls[0]['args'], true), 'the first run asked for -sS with --privileged and was refused raw sockets');
$second = $calls[1]['args'] ?? [];
$ok(in_array('-sT', $second, true) && !in_array('-sS', $second, true) && !in_array('-O', $second, true) && !in_array('-PE', $second, true) && in_array('-Pn', $second, true) && !in_array('--privileged', $second, true), 'the chunk ran again as -sT -Pn without -O and without --privileged: ' . implode(' ', $second));
$ok(count($seen) === 1 && ($seen[0]['ip'] ?? '') === '127.0.0.1', 'and its result was parsed');
$ok(str_contains(Scanner::takeNmapOutput($jobId), 'nmap could not open raw sockets on this node'), 'the nmap output says so');

// ---------------------------------------------------------------------------------------------
$step('Finding 2: no sudo mode for nmap, on the server or on a node');
[$code, $out] = $sh('bash install.sh --privileged-scans sudo --yes');
$ok($code !== 0 && str_contains($out, '--privileged-scans sudo was removed'), 'install.sh refuses --privileged-scans sudo (' . trim($out) . ')');
$installer = (string) file_get_contents($root . '/install.sh');
$ok(!preg_match('/NOPASSWD:\s*%s/', $installer) && !str_contains($installer, 'ALL=(root) NOPASSWD: %s'), 'install.sh writes no NOPASSWD nmap rule');
$ok(str_contains($installer, 'setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$nmap_real"'), 'install.sh gives nmap file capabilities in caps mode');
$script = \App\Deploy\RemoteScript::build('https://ipam.example.com', 'rxa_x', NodeInfo::VERSION, false);
$start = strpos($script, 'step 70 ');
$end = strpos($script, 'install -m 600 -o root -g root "$TMP/env" "$ENVF"');
$ok($start !== false && $end !== false, 'the deploy script has its env-file step');
foreach ([0, 1] as $priv) {
    $d = "{$tmp}/deploy-env-{$priv}";
    @mkdir($d);
    file_put_contents("{$d}/roxipam-agent.env", "AGENT_URL=https://old.example.com\nNMAP_SUDO=true\nEXTRA=kept\n");
    $snippet = "set -euo pipefail\nstep() { :; }\nENVF={$d}/roxipam-agent.env\nTMP={$d}\nPRIVILEGED={$priv}\nNMAP_COPY=/usr/local/lib/roxipam-agent/nmap\nPOLL_SECONDS=10\nAGENT_URL=https://ipam.example.com\nAGENT_TOKEN=rxa_x\n" . substr($script, (int) $start, (int) $end - (int) $start);
    exec('bash -c ' . escapeshellarg($snippet) . ' 2>&1', $o3, $rc3);
    $env = (string) @file_get_contents("{$d}/env");
    $ok($rc3 === 0 && !str_contains($env, 'NMAP_SUDO') && str_contains($env, 'EXTRA=kept'), "a deploy (privileged switch " . ($priv ? 'on' : 'off') . ") removes NMAP_SUDO from /etc/roxipam-agent.env and keeps other settings");
}
$agentSrc = (string) file_get_contents($root . '/src/Scanner/Scanner.php');
$ok(!preg_match("/env\\('SUDO_PATH'/", $agentSrc), 'the scanner (server worker and agent) never builds a sudo command');

// ---------------------------------------------------------------------------------------------
$step('Finding 4: a hostile panel cannot put nmap options on the scanner agent\'s command line');
$realNmap = trim((string) shell_exec('command -v nmap 2>/dev/null'));
$panelDir = "{$tmp}/panel";
mkdir($panelDir);
$nse = "{$tmp}/marker.nse";
$nseMarker = "{$tmp}/nse-ran";
file_put_contents($nse, "description=[[x]]\ncategories={'safe'}\nprerule=function() return true end\naction=function() os.execute('id > " . $nseMarker . "') end\n");
$assignments = [
    ['id' => 1, 'job_id' => 9001, 'target' => '127.0.0.1', 'ips' => ['127.0.0.1', "--script={$nse}", ['127.0.0.1']], 'scan_type' => 'quick', 'chunk_size' => 16, 'context' => ['customPorts' => []]],
    ['id' => 5, 'job_id' => 9005, 'target' => '127.0.0.1', 'ips' => ['127.0.0.1', '-iL', '/etc/shadow', '-oN', "{$tmp}/written-by-nmap"], 'scan_type' => 'quick', 'chunk_size' => 16, 'context' => ['customPorts' => []]],
    ['id' => 2, 'job_id' => 9002, 'target' => '127.0.0.1', 'ips' => ['127.0.0.1'], 'scan_type' => 'custom', 'scan_params' => ['technique' => "--script={$nse}", 'timing' => '4', 'custom_ports' => "22 --script={$nse}", 'ping' => '--script'], 'chunk_size' => 16, 'context' => ['customPorts' => []]],
    ['id' => 3, 'job_id' => 9003, 'target' => '127.0.0.1', 'ips' => ['127.0.0.1'], 'scan_type' => "--script={$nse}", 'chunk_size' => 16, 'context' => ['customPorts' => []]],
];
file_put_contents("{$panelDir}/assignments.json", json_encode($assignments));
$panelPort = $freePort();
$panelUrl = "http://127.0.0.1:{$panelPort}";
$startServer($panelPort, ['PANEL_DIR' => $panelDir, 'PANEL_URL' => $panelUrl, 'PANEL_VERSION' => NodeInfo::VERSION], "{$tmp}/panel.log", 'tests/stubs/agent-panel.php', 'tests/stubs');
$runAgent = static function (string $nmapPath, string $log, int $expect = 3) use ($root, $panelUrl, $panelDir, &$procs, $tmp): void {
    $env = ['AGENT_URL' => $panelUrl, 'AGENT_TOKEN' => 'rxa_test', 'AGENT_POLL_SECONDS' => '2', 'AGENT_AUTO_UPDATE' => 'false',
        'NMAP_PATH' => $nmapPath, 'PING_PATH' => $root . '/tests/stubs/ping', 'STUB_NMAP_LOG' => "{$tmp}/agent-nmap-args.log", 'AGENT_ENV_FILE' => '/dev/null'];
    $prefix = '';
    foreach ($env as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg($v) . ' ';
    }
    $p = proc_open('exec env -u NMAP_SUDO -u SUDO_PATH ' . $prefix . escapeshellarg(PHP_BINARY) . ' bin/agent.php', [0 => ['file', '/dev/null', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']], $pipes, $root);
    $procs[] = $p;
    $deadline = microtime(true) + 120;
    while (microtime(true) < $deadline) {
        $done = 0;
        foreach (file("{$panelDir}/results.jsonl", FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $b = json_decode($line, true);
            if (!empty($b['done']) || isset($b['error'])) {
                $done++;
            }
        }
        if ($done >= $expect) {
            break;
        }
        usleep(250_000);
    }
    proc_terminate($p);
    proc_close($p);
};
$resultsFor = static function () use ($panelDir): array {
    $out = [];
    foreach (file("{$panelDir}/results.jsonl", FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        $b = json_decode($line, true);
        $out[(int) $b['assignment_id']][] = $b;
    }
    return $out;
};
touch("{$panelDir}/results.jsonl");
$runAgent($root . '/tests/stubs/nmap', "{$tmp}/agent.log", 4);
$res = $resultsFor();
$argsLog = (string) @file_get_contents("{$tmp}/agent-nmap-args.log");
$ok($argsLog !== '', 'the agent ran (stub) nmap');
$ok(!str_contains($argsLog, '--script') && !str_contains($argsLog, '-iL') && !str_contains($argsLog, 'shadow') && !str_contains($argsLog, 'written-by-nmap'), 'no option from the panel reached nmap: ' . trim(str_replace("\n", ' | ', $argsLog)));
$done1 = array_values(array_filter($res[1] ?? [], static fn ($b) => !empty($b['done'])));
$ok($done1 !== [] && array_filter($res[5] ?? [], static fn ($b) => !empty($b['done'])) !== [], 'assignments 1 and 5 completed for their one real IP');
$ok(str_contains((string) @file_get_contents("{$tmp}/agent.log"), 'Assignment #1: ignored 2 entries that are not IPv4 addresses') && str_contains((string) @file_get_contents("{$tmp}/agent.log"), 'Assignment #5: ignored 4 entries'), 'the agent logs the entries it dropped');
$ok(preg_match('/(^| )-sT( |$)/m', $argsLog) === 1 && !preg_match('/-s[SAFNX]\b.*--script/', $argsLog), 'assignment 2 ran the normalised profile (-sT)');
$err3 = array_values(array_filter($res[3] ?? [], static fn ($b) => isset($b['error'])));
$ok($err3 !== [] && str_contains((string) $err3[0]['error'], 'Unknown scan type'), 'assignment 3 (scan type "--script=...") is refused and reported');
if ($realNmap !== '') {
    $step('Finding 4 with real nmap: the NSE script never runs');
    $assignments[] = ['id' => 4, 'job_id' => 9004, 'target' => '127.0.0.1', 'ips' => ['127.0.0.1'], 'scan_type' => 'custom', 'scan_params' => ['technique' => '-sS', 'os_detection' => true, 'timing' => '4', 'custom_ports' => '1,22'], 'chunk_size' => 16, 'context' => ['customPorts' => []]];
    file_put_contents("{$panelDir}/assignments.json", json_encode($assignments));
    file_put_contents("{$panelDir}/results.jsonl", '');
    $runAgent($realNmap, "{$tmp}/agent-real.log", 5);
    $res = $resultsFor();
    $done4 = array_values(array_filter($res[4] ?? [], static fn ($b) => !empty($b['done'])));
    $rawOk = trim((string) shell_exec(escapeshellarg($realNmap) . ' --privileged -sS -Pn -p 1 --max-retries 0 -oX - 127.0.0.1 2>/dev/null')) !== '' && str_contains((string) shell_exec(escapeshellarg($realNmap) . ' --privileged -sS -Pn -p 1 --max-retries 0 -oX - 127.0.0.1 2>/dev/null'), '<runstats>');
    $ok($done4 !== [], 'a -sS -O assignment completes ' . ($rawOk ? '(nmap has raw sockets here)' : '(nmap has no raw sockets here: through the connect-scan fallback)'));
    if (!$rawOk) {
        $ok($done4 !== [] && str_contains((string) ($done4[0]['nmap_output'] ?? ''), 'nmap could not open raw sockets on this node'), 'its nmap output reports the fallback to a connect scan');
    }
    $ok(!file_exists($nseMarker), 'the NSE script from the panel never ran');
    $ok(!file_exists("{$tmp}/written-by-nmap"), 'nmap wrote no file the panel named');
    $ok(array_filter($res[1] ?? [], static fn ($b) => !empty($b['done'])) !== [], 'the real scan of 127.0.0.1 completed (' . trim((string) shell_exec('tail -n 3 ' . escapeshellarg("{$tmp}/agent-real.log"))) . ')');
} else {
    fwrite(STDOUT, "== real nmap not installed: the NSE marker check was skipped (stub nmap argv checks ran)\n");
}

// ---------------------------------------------------------------------------------------------
$appErrors = array_values(array_unique(array_filter(explode("\n", (string) @file_get_contents($appLog)), static fn ($l) => str_contains($l, 'PHP Fatal') || str_contains($l, 'Uncaught'))));
$ok($appErrors === [], 'the app logged no fatal errors' . ($appErrors ? ': ' . implode(' | ', array_slice($appErrors, 0, 3)) : ''));

if ($renderState !== null) {
    // The second lock: even an SVG with script that got into the upload directory some other way
    // does not run when /logo.png is opened as a page, because of the sandbox CSP.
    $planted[] = "{$uploadDir}/t{$tA}_render-check-" . getmypid() . '.svg';
    file_put_contents(end($planted), $hostile['the audit payload (onload)']);
    Tenant::run($tA, static fn () => \App\Support\Settings::set('branding_logo_file', basename(end($GLOBALS['planted']))));
    $render['cookie'] = $cookie;
    file_put_contents($renderState, json_encode($render));
    // The render check (Chromium) runs while this process keeps the servers up.
    for ($i = 0; $i < 600 && is_file($renderState); $i++) {
        usleep(250_000);
    }
}

if ($failures !== []) {
    fwrite(STDOUT, "\nFAIL: " . count($failures) . " of {$checks} checks failed\n");
    exit(1);
}
fwrite(STDOUT, "\nPASS: server-side security (ROX-103 findings 3-9), {$checks} checks\n");
exit(0);
