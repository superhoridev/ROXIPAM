<?php

declare(strict_types=1);

/*
 * The browser-facing surface under attack: CSRF, sessions, delegated privileges, API keys,
 * redirects, security headers and stored-markup payloads, against the real app on `php -S`
 * (TENANT_GUARD enforcing) and the documentation demo data (scripts/docs/seed-demo.php):
 *
 *   headers: every page and API answer carries the CSP, frame, sniffing, referrer and permissions
 *   headers, never X-Powered-By, and signed-in answers are no-store;
 *   CSRF: every state-changing route in src/routes.php, with a signed-in admin's cookie, is refused
 *   from another origin, from Origin: null, from a cross-site or same-site Sec-Fetch-Site and (API)
 *   without X-Requested-With; the database is byte-for-byte unchanged afterwards; the server-rendered
 *   forms refuse a missing or wrong token;
 *   sessions: cookie flags, strict session ids (a planted id is never used), a new id at sign-in and
 *   at a password change, logout ends the session on the server, a password change (own, admin
 *   reset, user edit) ends every other session of that user, the server-side lifetime, sessions from
 *   before these checks keep working, a role change applies at the next request;
 *   privileges: a non-admin role granted Users write cannot make or touch an admin or change its own
 *   role; viewer and client sessions change nothing they may not; API keys stop at revocation, follow
 *   their user's role and die with the user;
 *   redirects: hostile next= values never leave the site;
 *   rate limit: the sign-in lock;
 *   email: hostile branding, user names and addresses cannot add headers or recipients to a
 *   message, and its HTML goes to the render check;
 *   then every free-text column is filled with markup and script payloads for
 *   tests/browser-security-render-check.mjs (Chromium).
 *
 *   scripts/check-browser-security.sh     (throwaway MariaDB in Docker, MARIADB_IMAGE; also the render check)
 *   php tests/browser-security.php [--render-state=<file>]   (DB_DATABASE must contain "demo" and be missing or empty)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)), 'MAIL_TIMEOUT' => '4', 'SESSION_LIFETIME' => '3600'];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Mail\MailBrand;
use App\Mail\Mailer;
use App\Mail\SmtpConfig;
use App\Mail\Templates;
use App\Support\Database;
use App\Support\Tenant;

const PASSWORD = 'demo-password';

$opts = getopt('', ['render-state::']);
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
$t0 = microtime(true);
$step = static fn (string $s) => fwrite(STDOUT, sprintf("== %s (%.0f s)\n", $s, microtime(true) - $t0));

$dbName = (string) env('DB_DATABASE', '');
if (!str_contains($dbName, 'demo')) {
    fwrite(STDERR, "Refusing to run: DB_DATABASE must contain \"demo\" (the demo seeder drops and recreates it).\n");
    exit(1);
}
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
/** A checksum of every table, to prove that refused requests changed nothing. */
$fingerprint = static function () use ($q): array {
    $out = [];
    foreach ($q('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN) as $t) {
        $out[$t] = (string) $q('CHECKSUM TABLE `' . $t . '`')->fetch()['Checksum'];
    }
    return $out;
};
$diff = static function (array $a, array $b, array $ignore = []): array {
    $changed = [];
    foreach ($a as $t => $sum) {
        if (!in_array($t, $ignore, true) && ($b[$t] ?? null) !== $sum) {
            $changed[] = $t;
        }
    }
    return $changed;
};
$tmp = sys_get_temp_dir() . '/roxipam-browser-security-' . getmypid();
@mkdir($tmp);
@mkdir("{$tmp}/sessions");
@mkdir("{$tmp}/evil");
$procs = [];
register_shutdown_function(static function () use (&$procs, $tmp): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    exec('rm -rf ' . escapeshellarg($tmp));
});
$freePort = static function (): int {
    $s = stream_socket_server('tcp://127.0.0.1:0');
    $p = (int) substr((string) strrchr((string) stream_socket_get_name($s, false), ':'), 1);
    fclose($s);
    return $p;
};
$envPrefix = static function (array $vars): string {
    $prefix = '';
    foreach ($vars as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    return $prefix;
};

// ---------------------------------------------------------------------------------------------
$step('The demo install (scripts/docs/seed-demo.php)');
exec('cd ' . escapeshellarg($root) . ' && env ' . $envPrefix($appEnv) . escapeshellarg(PHP_BINARY) . ' scripts/docs/seed-demo.php 2>&1', $seedOut, $seedCode);
$ok($seedCode === 0, 'seed-demo.php exited ' . $seedCode . ': ' . implode("\n", array_slice($seedOut, -5))) || exit(1);
$uid = static fn (string $name) => (int) $q('SELECT id FROM users WHERE username = ?', [$name])->fetchColumn();
$admin = $uid('demo-admin');
$alice = $uid('ops-alice');
$viewer = $uid('noc-viewer');
$clientUser = $uid('client-initech');
$tenantA = (int) $q('SELECT tenant_id FROM users WHERE id = ?', [$admin])->fetchColumn();
$ok($admin > 0 && $alice > 0 && $viewer > 0 && $clientUser > 0, 'the demo users exist') || exit(1);

// ---------------------------------------------------------------------------------------------
$step('The app on php -S, sessions in a directory this check can read');
$port = $freePort();
$base = "http://127.0.0.1:{$port}";
$procs[] = proc_open('exec env ' . $envPrefix($appEnv + ['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => $base]) . escapeshellarg(PHP_BINARY)
    . ' -d session.save_path=' . escapeshellarg("{$tmp}/sessions") . ' -d expose_php=On -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']], $pa, $root);
$evilPort = $freePort();
$procs[] = proc_open('exec ' . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $evilPort . ' -t ' . escapeshellarg("{$tmp}/evil"),
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'a'], 2 => ['file', '/dev/null', 'a']], $pe, $root);
for ($i = 0; $i < 100 && !(@fsockopen('127.0.0.1', $port) && @fsockopen('127.0.0.1', $evilPort)); $i++) {
    usleep(100_000);
}

/** One browser: its own cookie jar. */
$client = static function () use ($base): object {
    return new class ($base) {
        public ?string $cookie = null;
        public function __construct(private string $base)
        {
        }
        /** @param array<string, string> $headers */
        public function req(string $method, string $path, mixed $body = null, bool $json = true, array $headers = []): array
        {
            $h = [];
            if ($json) {
                $h['X-Requested-With'] = 'XMLHttpRequest';
            }
            if ($method !== 'GET' && !isset($headers['Origin'])) {
                $h['Origin'] = $this->base;
            }
            if ($this->cookie !== null) {
                $h['Cookie'] = $this->cookie;
            }
            $h = array_filter($headers + $h, static fn ($v) => $v !== null);
            $content = null;
            if ($body !== null) {
                $h['Content-Type'] ??= $json ? 'application/json' : 'application/x-www-form-urlencoded';
                $content = is_string($body) ? $body : ($json ? json_encode($body) : http_build_query($body));
            }
            $lines = [];
            foreach ($h as $k => $v) {
                $lines[] = "{$k}: {$v}";
            }
            $resp = @file_get_contents($this->base . $path, false, stream_context_create(['http' => [
                'method' => $method, 'header' => implode("\r\n", $lines), 'content' => $content, 'ignore_errors' => true, 'timeout' => 60, 'follow_location' => 0,
            ]]));
            $status = 0;
            $hdrs = [];
            $cookies = [];
            foreach ($http_response_header ?? [] as $line) {
                if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
                    $status = (int) $m[1];
                } elseif (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $k = strtolower(trim($k));
                    $hdrs[$k] = isset($hdrs[$k]) ? $hdrs[$k] . "\n" . trim($v) : trim($v);
                    if ($k === 'set-cookie') {
                        $cookies[] = trim($v);
                        if (preg_match('/^([^=;]+=[^;]+)/', trim($v), $m)) {
                            $this->cookie = str_ends_with($m[1], '=deleted') ? null : $m[1];
                        }
                    }
                }
            }
            return ['status' => $status, 'json' => json_decode((string) $resp, true), 'body' => (string) $resp, 'headers' => $hdrs, 'cookies' => $cookies, 'location' => $hdrs['location'] ?? null];
        }
        public function sid(): ?string
        {
            return $this->cookie !== null ? substr($this->cookie, strpos($this->cookie, '=') + 1) : null;
        }
        public function csrf(string $path = '/login'): string
        {
            $r = $this->req('GET', $path, null, false);
            return preg_match('/name="csrf" value="([^"]+)"/', $r['body'], $m) ? html_entity_decode($m[1]) : '';
        }
        public function login(string $user, string $password = PASSWORD, string $next = '/'): array
        {
            $csrf = $this->csrf('/login');
            return $this->req('POST', '/login', ['csrf' => $csrf, 'username' => $user, 'password' => $password, 'next' => $next], false);
        }
        public function me(): int
        {
            return $this->req('GET', '/api/auth/me')['status'];
        }
    };
};
$signedIn = static function (string $user, string $password = PASSWORD) use ($client, $ok): object {
    $c = $client();
    $r = $c->login($user, $password);
    $ok($r['status'] === 303 && $c->me() === 200, "{$user} signs in (status {$r['status']})");
    return $c;
};
$sessionFile = static fn (?string $sid) => "{$tmp}/sessions/sess_" . $sid;
$clearThrottle = static fn () => $q('DELETE FROM auth_throttle');

$adminC = $signedIn('demo-admin');

// ---------------------------------------------------------------------------------------------
$step('Security headers on pages, API answers, errors and the PWA files');
$need = [
    'content-security-policy' => static fn (string $v) => str_contains($v, "default-src 'self'") && str_contains($v, "object-src 'none'")
        && str_contains($v, "frame-ancestors 'self'") && str_contains($v, "base-uri 'self'") && str_contains($v, "form-action 'self'")
        && !str_contains($v, 'unsafe-eval') && !preg_match('/script-src[^;]*(\*|https?:|data:|\'unsafe-inline\')/', $v),
    'x-frame-options' => static fn (string $v) => $v === 'SAMEORIGIN',
    'x-content-type-options' => static fn (string $v) => $v === 'nosniff',
    'referrer-policy' => static fn (string $v) => in_array($v, ['strict-origin-when-cross-origin', 'same-origin', 'no-referrer'], true),
    'permissions-policy' => static fn (string $v) => str_contains($v, 'camera=()') && str_contains($v, 'microphone=()') && str_contains($v, 'geolocation=()'),
];
$anon = $client();
foreach ([
    [$anon, '/login', false], [$adminC, '/', true], [$adminC, '/users', true], [$adminC, '/security', true], [$adminC, '/api/auth/me', true],
    [$adminC, '/api/subnets', true], [$adminC, '/api/nope', true], [$adminC, '/nope', true], [$anon, '/api/subnets', false],
    [$anon, '/offline', false], [$anon, '/sw.js', false], [$anon, '/manifest.webmanifest', false], [$anon, '/verify-email?token=x', false],
] as [$c, $path, $private]) {
    $r = $c->req('GET', $path);
    foreach ($need as $h => $test) {
        $ok(isset($r['headers'][$h]) && $test($r['headers'][$h]), "{$path}: {$h} is " . ($r['headers'][$h] ?? 'missing'));
    }
    $ok(!isset($r['headers']['x-powered-by']), "{$path}: no X-Powered-By (" . ($r['headers']['x-powered-by'] ?? '') . ')');
    if ($private) {
        $ok(str_contains($r['headers']['cache-control'] ?? '', 'no-store'), "{$path} (signed in): Cache-Control no-store, got " . ($r['headers']['cache-control'] ?? 'none'));
    }
    $ok(!preg_match('#(/workspace|/var/www|Stack trace|\.php on line|PDOException)#i', $r['body']), "{$path}: no file paths or stack traces in the answer");
}
$r = $anon->req('GET', '/login');
$ok(str_contains($r['headers']['cache-control'] ?? '', 'no-store'), '/login: no-store');

// ---------------------------------------------------------------------------------------------
$step('CSRF: every state-changing route refuses a forged request carrying a signed-in admin\'s cookie');
preg_match_all("/\\\$router->(post|put|delete|all)\\('([^']+)'/", (string) file_get_contents("{$root}/src/routes.php"), $m, PREG_SET_ORDER);
$routes = [];
foreach ($m as [, $verb, $pattern]) {
    $path = strtr($pattern, ['(\d+)' => '1', '([a-z0-9_]+)' => 'x', '(/.*)?' => '/x', '([a-z0-9-]+)' => 'x', '\.' => '.']);
    foreach ($verb === 'all' ? ['POST', 'PUT', 'DELETE'] : [strtoupper($verb)] as $method) {
        $routes[] = [$method, $path];
    }
}
$ok(count($routes) > 120, count($routes) . ' state-changing routes found in src/routes.php');
$before = $fingerprint();
$forgeries = [
    'Origin of another site' => ['Origin' => 'https://evil.example'],
    'Origin of another port on this host' => ['Origin' => "http://127.0.0.1:{$evilPort}"],
    'Origin: null (sandboxed frame, data: URL)' => ['Origin' => 'null'],
    'a look-alike Origin' => ['Origin' => $base . '.evil.example'],
    'no Origin, Sec-Fetch-Site: cross-site' => ['Origin' => null, 'Sec-Fetch-Site' => 'cross-site'],
    'no Origin, Sec-Fetch-Site: same-site (a sibling subdomain)' => ['Origin' => null, 'Sec-Fetch-Site' => 'same-site'],
];
$sent = 0;
foreach ($routes as [$method, $path]) {
    foreach ($forgeries as $label => $headers) {
        foreach ([true, false] as $json) {
            $r = $adminC->req($method, $path, $json ? ['name' => 'csrf-probe', 'role' => 'admin'] : ['name' => 'csrf-probe', 'csrf' => 'x'], $json, $headers);
            $sent++;
            $ok($r['status'] === 403 && str_contains($r['body'], 'Cross-site request refused'), "{$method} {$path} with {$label}" . ($json ? ' (JSON + XHR header)' : ' (form post)') . ": {$r['status']} " . substr($r['body'], 0, 80));
        }
    }
    if (str_starts_with($path, '/api/')) {
        foreach (['application/json', 'text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x'] as $type) {
            $r = $adminC->req($method, $path, '{"name":"csrf-probe"}', false, ['Content-Type' => $type]);
            $sent++;
            $ok($r['status'] === 403 && str_contains($r['body'], 'Direct API access is not allowed'), "{$method} {$path} same-origin without X-Requested-With ({$type}): {$r['status']} " . substr($r['body'], 0, 80));
        }
    }
}
$changed = $diff($before, $fingerprint());
$ok($changed === [], "{$sent} forged requests changed nothing in the database (changed: " . implode(', ', $changed) . ')');
$ok($adminC->me() === 200, 'and the admin is still signed in (no forged logout)');

$step('CSRF: the server-rendered forms need their token');
$c = $client();
$c->csrf('/login');
foreach (['missing' => null, 'wrong' => str_repeat('a', 64), 'empty' => ''] as $label => $token) {
    $form = ['username' => 'demo-admin', 'password' => PASSWORD] + ($token !== null ? ['csrf' => $token] : []);
    $r = $c->req('POST', '/login', $form, false);
    $ok($r['status'] === 400 && $c->me() === 401, "/login with a {$label} token: refused ({$r['status']}), not signed in");
}
$other = $client();
$foreign = $other->csrf('/login');
$r = $c->req('POST', '/login', ['username' => 'demo-admin', 'password' => PASSWORD, 'csrf' => $foreign], false);
$ok($r['status'] === 400 && $c->me() === 401, "/login with another session's token: refused ({$r['status']})");
$verifier = $signedIn('noc-viewer');
$r = $verifier->req('POST', '/verify-email', ['token' => 'x', 'csrf' => 'wrong'], false);
$ok($r['status'] === 400, "/verify-email with a wrong token: refused ({$r['status']})");
$r = $c->req('POST', '/setup', ['csrf' => 'x', 'username' => 'eve', 'password' => 'eve-password-1'], false);
$ok($r['status'] >= 300 && (int) $q("SELECT COUNT(*) FROM users WHERE username = 'eve'")->fetchColumn() === 0, "/setup after installation creates nobody ({$r['status']})");

// ---------------------------------------------------------------------------------------------
$step('Session cookie flags');
$c = $client();
$r = $c->login('demo-admin');
$set = implode("\n", $r['cookies']);
$ok(str_contains($set, 'roxy_ipam_sid=') && stripos($set, 'HttpOnly') !== false && stripos($set, 'SameSite=Lax') !== false && stripos($set, 'path=/') !== false,
    "the sign-in sets HttpOnly, SameSite=Lax, Path=/: {$set}");
$ok(stripos($set, 'secure') === false, 'no Secure flag on plain http (APP_URL http://)');
exec('cd ' . escapeshellarg($root) . ' && APP_URL=https://ipam.example.com ' . escapeshellarg(PHP_BINARY)
    . ' -r ' . escapeshellarg('require "bootstrap.php"; App\Support\Auth::boot(); $p = session_get_cookie_params(); echo json_encode([$p["secure"], $p["httponly"], $p["samesite"], ini_get("session.use_strict_mode")]);') . ' 2>&1', $o);
$ok(trim(implode('', $o)) === '[true,true,"Lax","1"]', 'with APP_URL https:// the cookie is Secure, HttpOnly, Lax and ids are strict: ' . implode('', $o));

$step('Sessions: planted ids, fixation, rotation');
$planted = 'attackerchosen' . bin2hex(random_bytes(6));
$c = $client();
$c->cookie = 'roxy_ipam_sid=' . $planted;
$r = $c->req('GET', '/login', null, false);
$ok(!is_file($sessionFile($planted)) && $c->sid() !== $planted, 'a planted session id is never used: the server mints its own (strict mode)');
$c = $client();
$c->csrf('/login');
$pre = $c->sid();
$c->login('demo-admin');
$ok($pre !== null && $c->sid() !== $pre && $c->me() === 200, 'signing in gives the session a new id');
$stale = $client();
$stale->cookie = 'roxy_ipam_sid=' . $pre;
$ok($stale->me() === 401, 'the id from before sign-in is not signed in');

$step('Sessions: logout ends the session on the server');
$c = $signedIn('noc-viewer');
$copy = $client();
$copy->cookie = $c->cookie;
$r = $c->req('POST', '/api/auth/logout', []);
$ok($r['status'] === 200 && $copy->me() === 401, "a copied cookie is signed out after logout ({$copy->me()})");

$step('Sessions: a password change ends the user\'s other sessions');
$a1 = $signedIn('ops-alice');
$a2 = $signedIn('ops-alice');
$oldId = $a1->sid();
$r = $a1->req('PUT', '/api/auth/password', ['currentPassword' => PASSWORD, 'newPassword' => 'alice-new-pass-1']);
$ok($r['status'] === 200, "alice changes her password ({$r['status']})");
$ok($a1->me() === 200 && $a1->sid() !== $oldId, 'her own session carries on under a new id');
$ok($a2->me() === 401, 'her other session (a stolen cookie, say) is signed out');
$old = $client();
$old->cookie = 'roxy_ipam_sid=' . $oldId;
$ok($old->me() === 401, 'and so is the id her session had before the change');
$a3 = $signedIn('ops-alice', 'alice-new-pass-1');
$r = $adminC->req('PUT', '/api/auth/reset-password/' . $alice, ['newPassword' => PASSWORD]);
$ok($r['status'] === 200 && $a3->me() === 401, "an admin's password reset signs alice out everywhere ({$r['status']}, {$a3->me()})");
$a4 = $signedIn('ops-alice');
$r = $adminC->req('PUT', '/api/users/' . $alice, ['password' => PASSWORD]);
$ok($r['status'] === 200 && $a4->me() === 401, "setting her password on Users signs her out too ({$r['status']}, {$a4->me()})");
$self = $signedIn('demo-admin');
$r = $self->req('PUT', '/api/users/' . $admin, ['password' => PASSWORD]);
$ok($r['status'] === 200 && $self->me() === 200, 'an admin who sets their own password on Users stays signed in');
$r = $adminC->req('GET', '/api/auth/me');
$ok($r['status'] === 401, 'while their other session ends');
$adminC = $signedIn('demo-admin');

$step('Sessions: server-side lifetime, and sessions from before this change');
$c = $signedIn('noc-viewer');
$file = $sessionFile($c->sid());
$data = (string) file_get_contents($file);
$ok(preg_match('/auth_at\|i:(\d+);/', $data) === 1 && str_contains($data, 'auth_fp|s:64:'), 'the session records its sign-in time and credential fingerprint');
$ok(!str_contains($data, (string) $q('SELECT password_hash FROM users WHERE id = ?', [$viewer])->fetchColumn()), 'but not the password hash itself');
file_put_contents($file, (string) preg_replace('/auth_at\|i:\d+;/', 'auth_at|i:' . (time() - 3601) . ';', $data));
$ok($c->me() === 401, 'a session older than SESSION_LIFETIME (3600 s here) is signed out, whatever its cookie says');
$c = $signedIn('noc-viewer');
$file = $sessionFile($c->sid());
file_put_contents($file, (string) preg_replace(['/auth_at\|i:\d+;/', '/auth_fp\|s:64:"[0-9a-f]{64}";/'], '', (string) file_get_contents($file)));
$ok($c->me() === 200, 'a session signed in before this change keeps working');
$ok(str_contains((string) file_get_contents($file), 'auth_at|i:'), 'and starts its lifetime now');

$step('Sessions: role changes apply at the next request');
$c = $signedIn('ops-alice');
$ok($c->req('POST', '/api/tags', ['name' => 'role-probe'])['status'] === 201, 'an operator may add a tag');
$adminC->req('PUT', '/api/users/' . $alice, ['role' => 'viewer']);
$ok($c->req('POST', '/api/tags', ['name' => 'role-probe-2'])['status'] === 403, 'demoted to viewer, the same session no longer may');
$adminC->req('PUT', '/api/users/' . $alice, ['role' => 'operator']);

// ---------------------------------------------------------------------------------------------
$step('Privileges: Users write granted to a non-admin role is not a way to become admin');
$r = $adminC->req('POST', '/api/users', ['username' => 'plain-admin', 'password' => PASSWORD, 'role' => 'admin']);
$plainAdmin = (int) ($r['json']['id'] ?? 0);
$ok($r['status'] === 201, "an admin adds another admin ({$r['status']})");
$matrix = $adminC->req('GET', '/api/acl')['json']['matrix']['operator'] ?? [];
$matrix['users'] = ['read' => true, 'write' => true, 'execute' => false];
$r = $adminC->req('POST', '/api/acl/save', ['role' => 'operator', 'permissions' => $matrix]);
$ok($r['status'] === 200, "the admin grants operators Users write ({$r['status']})");
$op = $signedIn('ops-alice');
$attempts = [
    'make herself admin' => ['PUT', '/api/users/' . $alice, ['role' => 'admin']],
    'make herself a viewer (her own role)' => ['PUT', '/api/users/' . $alice, ['role' => 'viewer']],
    'add a new admin' => ['POST', '/api/users', ['username' => 'eve-admin', 'password' => PASSWORD, 'role' => 'admin']],
    'make a viewer admin' => ['PUT', '/api/users/' . $viewer, ['role' => 'admin']],
    "set an admin's password" => ['PUT', '/api/users/' . $plainAdmin, ['password' => 'taken-over-1']],
    "change an admin's email" => ['PUT', '/api/users/' . $plainAdmin, ['email' => 'eve@example.net']],
    "demote an admin" => ['PUT', '/api/users/' . $plainAdmin, ['role' => 'viewer']],
    'delete an admin' => ['DELETE', '/api/users/' . $plainAdmin, null],
    "reset an admin's password (admin route)" => ['PUT', '/api/auth/reset-password/' . $plainAdmin, ['newPassword' => 'taken-over-1']],
    "reset an admin's 2FA (admin route)" => ['POST', '/api/users/' . $plainAdmin . '/reset-2fa', []],
    'grant herself more (Permissions)' => ['POST', '/api/acl/save', ['role' => 'operator', 'permissions' => ['settings' => ['read' => true, 'write' => true]]]],
];
$before = $fingerprint();
foreach ($attempts as $label => [$method, $path, $body]) {
    $r = $op->req($method, $path, $body);
    $ok($r['status'] === 403, "operator with Users write cannot {$label}: {$r['status']} " . substr($r['body'], 0, 90));
}
$changed = $diff($before, $fingerprint(), ['audit_log']);
$ok($changed === [], 'and nothing changed (changed: ' . implode(', ', $changed) . ')');
$r = $op->req('PUT', '/api/users/' . $viewer, ['role' => 'client']);
$ok($r['status'] === 200, "she can still manage a non-admin account ({$r['status']})");
$op->req('PUT', '/api/users/' . $viewer, ['role' => 'viewer']);
$r = $adminC->req('PUT', '/api/users/' . $alice, ['role' => 'admin']);
$ok($r['status'] === 200, "an admin still can promote her ({$r['status']})");
$adminC->req('PUT', '/api/users/' . $alice, ['role' => 'operator']);
$matrix['users'] = ['read' => false, 'write' => false, 'execute' => false];
$adminC->req('POST', '/api/acl/save', ['role' => 'operator', 'permissions' => $matrix]);

$step('Privileges: viewer and client sessions change nothing they may not');
$selfService = '#^/api/(auth/|notifications/)#';
foreach (['noc-viewer' => $viewer, 'client-initech' => $clientUser] as $name => $id) {
    $c = $signedIn($name);
    $before = $fingerprint();
    $othersSql = 'SELECT MD5(GROUP_CONCAT(CONCAT_WS(0x1f, id, tenant_id, username, password_hash, role, group_id, is_super_admin, email, email_verified_at, email_2fa) ORDER BY id)) FROM users WHERE id <> ?';
    $others = $q($othersSql, [$id])->fetchColumn();
    $allowed = [];
    foreach ($routes as [$method, $path]) {
        if (!str_starts_with($path, '/api/') || str_starts_with($path, '/api/agent/') || $path === '/api/auth/logout') {
            continue;
        }
        $r = $c->req($method, $path, ['name' => 'probe', 'username' => 'probe', 'password' => 'probe-pass-1', 'cidr' => '198.51.100.0/24', 'ip' => '198.51.100.7', 'role' => 'admin', 'tenant_id' => 2]);
        if ($r['status'] >= 200 && $r['status'] < 300 && !preg_match($selfService, $path)) {
            $allowed[] = "{$method} {$path} ({$r['status']})";
        }
    }
    $ok($allowed === [], "{$name}: no route outside their own account and notifications accepts a change: " . implode(', ', $allowed));
    $changed = $diff($before, $fingerprint(), ['audit_log', 'auth_throttle', 'notifications', 'notification_groups', 'user_totp', 'users', 'email_verifications', 'user_sessions']);
    $ok($changed === [], "{$name}: no shared table changed (changed: " . implode(', ', $changed) . ')');
    $ok($q($othersSql, [$id])->fetchColumn() === $others, "{$name}: no other account changed");
    $ok((int) $q('SELECT COUNT(*) FROM users WHERE role = ? AND id = ?', [$name === 'noc-viewer' ? 'viewer' : 'client', $id])->fetchColumn() === 1, "{$name}: still has their own role");
}

$step('API keys: revocation, role changes and deleted users');
$r = $adminC->req('POST', '/api/users', ['username' => 'key-user', 'password' => PASSWORD, 'role' => 'admin']);
$keyUser = (int) ($r['json']['id'] ?? 0);
$ku = $signedIn('key-user');
$r = $ku->req('POST', '/api/apikeys', ['name' => 'probe key', 'password' => PASSWORD]);
$key = (string) ($r['json']['key'] ?? '');
$keyId = (int) ($r['json']['id'] ?? 0);
$k = $client();
$withKey = static function (string $m, string $p, mixed $b = null) use ($k, &$key): array {
    return $k->req($m, $p, $b, true, ['X-Api-Key' => $key, 'X-Requested-With' => null]);
};
$ok($withKey('GET', '/api/users')['status'] === 200, 'the key works as its admin');
$ok((int) $q('SELECT COUNT(*) FROM api_keys WHERE id = ? AND key_hash = ?', [$keyId, hash('sha256', $key)])->fetchColumn() === 1 && (int) $q('SELECT COUNT(*) FROM api_keys WHERE key_hash = ?', [$key])->fetchColumn() === 0, 'only its SHA-256 is stored');
$adminC->req('PUT', '/api/users/' . $keyUser, ['role' => 'viewer']);
$ok($withKey('GET', '/api/users')['status'] === 403, 'demoting its user demotes the key at once');
$adminC->req('PUT', '/api/users/' . $keyUser, ['role' => 'admin']);
$ok($withKey('POST', '/api/tags', ['name' => 'via-key'])['status'] === 201, 'a key needs no CSRF header: it is not ambient');
$ok($withKey('POST', '/api/tags', ['name' => 'via-key-2'], )['status'] === 201 && $k->req('POST', '/api/tags', ['name' => 'via-key-3'], true, ['X-Api-Key' => $key, 'Origin' => 'https://evil.example'])['status'] === 403, 'but a browser request from another origin is still refused');
$ok($ku->req('DELETE', '/api/apikeys/' . $keyId)['status'] === 200 && $withKey('GET', '/api/subnets')['status'] === 401, 'a revoked key is refused at once');
$r = $ku->req('POST', '/api/apikeys', ['name' => 'second key', 'password' => PASSWORD]);
$key = (string) ($r['json']['key'] ?? '');
$ok($withKey('GET', '/api/subnets')['status'] === 200, 'a second key works');
$ok($adminC->req('DELETE', '/api/users/' . $keyUser)['status'] === 200 && $withKey('GET', '/api/subnets')['status'] === 401, "deleting its user kills it");

// ---------------------------------------------------------------------------------------------
$step('Redirects: next= never leaves the site');
$clearThrottle();
$hostile = ['//evil.example', '/\\evil.example', '\\\\evil.example', 'https://evil.example', 'http:evil.example', 'javascript:alert(1)', "/\t/evil.example", "/%09/evil.example", '/%2F%2Fevil.example', "/\r\nSet-Cookie: x=1", ' //evil.example', '//evil.example/%2e%2e', 'data:text/html,x'];
foreach ($hostile as $next) {
    $c = $client();
    $page = $c->req('GET', '/login?next=' . rawurlencode($next), null, false);
    preg_match('/name="next" value="([^"]*)"/', $page['body'], $nm);
    $field = html_entity_decode($nm[1] ?? '/');
    $r = $c->login('noc-viewer', PASSWORD, $next);
    $loc = (string) $r['location'];
    $safe = static fn (string $u) => preg_match('#^/(?![/\\\\])#', $u) === 1 && !preg_match('/[\x00-\x20]/', $u) && parse_url('http://h' . $u, PHP_URL_HOST) === 'h';
    $ok($safe($field), 'GET /login?next=' . json_encode($next) . ' keeps a same-site next: ' . json_encode($field));
    $ok($r['status'] === 303 && $safe($loc), 'signing in with next=' . json_encode($next) . ' lands on this site: ' . json_encode($loc));
}
$r = $client()->req('GET', '/verify-email?token=' . rawurlencode('x&next=//evil.example'), null, false);
$ok($r['status'] === 302 && str_starts_with((string) $r['location'], '/login?next=%2Fverify-email'), 'a hostile verification token stays inside next=: ' . $r['location']);
$r = $adminC->req('GET', '/help/..%2F..%2Fevil.md', null, false);
$ok(!preg_match('#^(https?:)?//#', (string) ($r['location'] ?? '')), 'the help redirect stays on the site: ' . ($r['location'] ?? 'none'));

$step('Rate limit: the sign-in lock');
$clearThrottle();
$c = $client();
$codes = [];
for ($i = 0; $i < 6; $i++) {
    $codes[] = $c->login('noc-viewer', 'wrong-password-' . $i)['status'];
}
$ok(array_slice($codes, 0, 5) === [401, 401, 401, 401, 401] && $codes[5] === 429, 'five wrong passwords lock the sixth try: ' . implode(',', $codes));
$ok($c->login('noc-viewer')['status'] === 429, 'even with the right password');
$clearThrottle();

// ---------------------------------------------------------------------------------------------
$step('Email: hostile branding, user names and addresses add no header or recipient');
$sinkPort = $freePort();
$sink = "{$tmp}/sink";
$procs[] = proc_open([PHP_BINARY, 'tests/stubs/smtp-sink.php', "--listen=127.0.0.1:{$sinkPort}", "--dir={$sink}", '--mode=plain'],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/sink.out", 'a'], 2 => ['file', "{$tmp}/sink.out", 'a']], $ps, $root);
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $sinkPort); $i++) {
    usleep(100_000);
}
SmtpConfig::save(['host' => '127.0.0.1', 'port' => $sinkPort, 'encryption' => 'none', 'verify_tls' => false, 'username' => '', 'password' => '', 'from_address' => 'ipam@example.com', 'from_name' => 'ROXIPAM']);
$evilName = "Acme\r\nBcc: leak@example.net\r\nX-Injected: yes <img src=x onerror=_x('mail')> \"'><svg onload=_x('mail')>";
Tenant::run($tenantA, static function () use ($evilName): void {
    foreach (['branding_site_name' => $evilName, 'branding_tagline' => "<script>_x('mail')</script>", 'branding_login_subtitle' => '"><img src=x onerror=_x(\'mail\')>'] as $key => $value) {
        Database::run('INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (@tenant, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)', [$key, $value]);
    }
});
$mailHtml = [];
foreach (array_keys(Templates::ALL) as $i => $name) {
    $class = Templates::ALL[$name];
    $data = $class::sample();
    array_walk_recursive($data, static function (&$v, $k): void {
        if (is_string($v) && $k !== 'code') {
            $v .= "\r\nBcc: leak@example.net <img src=x onerror=_x('mail')>\"'><a href=\"javascript:_x('mail')\">x</a>";
        }
    });
    if (isset($data['url'])) {
        try {
            Mailer::sendTemplate($name, 'victim@example.com', MailBrand::forTenant($tenantA), ['url' => "javascript:_x('mail')//https://ipam.example.com/"] + $data, $tenantA);
            $ok(false, "{$name}: a javascript: link was sent");
        } catch (InvalidArgumentException) {
            $ok(true, '');
        }
        $data['url'] = 'https://ipam.example.com/verify-email?token=x"><img src=x onerror=_x(\'mail\')>';
    }
    try {
        Mailer::sendTemplate($name, 'victim@example.com', MailBrand::forTenant($tenantA), $data, $tenantA);
        $sentOk = true;
    } catch (Throwable $e) {
        $sentOk = false;
        $ok(false, "{$name}: sending failed: " . $e->getMessage());
    }
    if (!$sentOk) {
        continue;
    }
    $n = count(glob("{$sink}/msg-*.eml") ?: []);
    $raw = str_replace("\r\n", "\n", (string) file_get_contents("{$sink}/msg-{$n}.eml"));
    $meta = json_decode((string) file_get_contents("{$sink}/msg-{$n}.json"), true);
    [$head] = explode("\n\n", $raw, 2);
    $ok(($meta['rcpt'] ?? []) === ['victim@example.com'], "{$name}: one recipient only: " . json_encode($meta['rcpt'] ?? null));
    $ok(!preg_match('/^(bcc|x-injected):/im', $head), "{$name}: no injected header in\n{$head}");
    if (preg_match('/boundary="?([^";\n]+)"?/i', $raw, $bm)) {
        foreach (explode('--' . $bm[1], $raw) as $part) {
            [$ph, $pb] = array_pad(explode("\n\n", ltrim($part, "\n"), 2), 2, '');
            if (stripos($ph, 'text/html') !== false) {
                $html = stripos($ph, 'quoted-printable') !== false ? quoted_printable_decode($pb) : (stripos($ph, 'base64') !== false ? (string) base64_decode($pb) : $pb);
                $mailHtml[$name] = "{$tmp}/evil/mail-{$name}.html";
                file_put_contents($mailHtml[$name], $html);
                $ok(!str_contains($html, 'href="javascript:'), "{$name}: no javascript: link in the HTML");
            }
        }
    }
    $ok(isset($mailHtml[$name]), "{$name}: has an HTML part for the render check");
}

// ---------------------------------------------------------------------------------------------
$step('Hostile values in every free-text column, for the render check');
$adminC = $signedIn('demo-admin');
$r = $adminC->req('POST', '/api/users', ['username' => "eve');_x('username')//", 'password' => PASSWORD, 'role' => 'viewer']);
$ok($r['status'] === 201, "a user name with a script payload can be created ({$r['status']}): its rendering is what is tested");
$skipCol = '/(^|_)(ip|cidr|hash|token_hash|pending_token_hash|salt|binding|secret_enc|credentials|deploy_credentials|key|role|resource|action|password_hash|vpsid|vmid|mac|ipv4|ipv6|ip_override|last_ip|credential_id|user_handle|public_key|aaguid|rp_id|bucket|code_hash|token_name|subject_min|subject_max|group_key|domain|slug)$/';
$skipTable = ['schema_meta', 'auth_throttle', 'role_permissions', 'email_login_codes', 'user_recovery_codes', 'user_totp', 'settings', 'ping_history'];
$cols = $q("SELECT TABLE_NAME t, COLUMN_NAME c, CHARACTER_MAXIMUM_LENGTH len FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND DATA_TYPE IN ('varchar','text','mediumtext','longtext','tinytext') ORDER BY TABLE_NAME, ORDINAL_POSITION")->fetchAll();
$map = [];
$marked = 0;
foreach ($cols as $col) {
    [$t, $c, $len] = [$col['t'], $col['c'], (int) $col['len']];
    if (in_array($t, $skipTable, true) || preg_match($skipCol, $c) || ($t === 'users' && $c === 'username')) {
        continue;
    }
    $id = count($map) + 1;
    $map[$id] = "{$t}.{$c}";
    $payloads = ["'-_x({$id})-'\"><img src=x onerror=_x({$id})>&quot;-_x({$id})-&quot;", "\"'><img src=x onerror=_x({$id})>", "');_x({$id})//", "<b x={$id}>"];
    $p = null;
    foreach ($payloads as $candidate) {
        if ($len === 0 || strlen($candidate) < $len) {
            $p = $candidate;
            break;
        }
    }
    if ($p === null) {
        continue;
    }
    $where = $t === 'tenant_settings' && $c === 'value' ? "`key` LIKE 'branding\\_%' AND `key` NOT LIKE '%logo%' AND `key` NOT LIKE '%favicon%'" : '1';
    $pk = array_column($q("SHOW KEYS FROM `{$t}` WHERE Key_name = 'PRIMARY'")->fetchAll(), 'Column_name');
    if ($pk === []) {
        continue;
    }
    $pkSql = implode(', ', array_map(static fn ($x) => "`{$x}`", $pk));
    foreach ($q("SELECT {$pkSql}, `{$c}` AS v FROM `{$t}` WHERE {$where} AND `{$c}` IS NOT NULL")->fetchAll() as $row) {
        $v = (string) $row['v'];
        $json = json_decode($v, true);
        if (is_array($json)) {
            array_walk_recursive($json, static function (&$leaf) use ($p): void {
                if (is_string($leaf)) {
                    $leaf .= $p;
                }
            });
            $nv = json_encode($json, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } else {
            $nv = mb_strcut($v, 0, $len > 0 ? max(0, $len - strlen($p) - 1) : strlen($v)) . $p;
        }
        if ($len > 0 && strlen($nv) >= $len) {
            continue;
        }
        try {
            $q("UPDATE `{$t}` SET `{$c}` = ? WHERE " . implode(' AND ', array_map(static fn ($x) => "`{$x}` = ?", $pk)), array_merge([$nv], array_map(static fn ($x) => $row[$x], $pk)));
            $marked++;
        } catch (PDOException $e) {
            if ((int) ($e->errorInfo[1] ?? 0) !== 1062) {
                throw $e;
            }
        }
    }
}
$ok(count($map) > 120 && $marked > 1000, count($map) . " columns, {$marked} values carry a payload");

$ids = static fn (string $sql) => $q($sql)->fetchAll(PDO::FETCH_COLUMN);
$pages = ['/', '/subnets', '/scan', '/exposure', '/exposure?tab=policy', '/exposure?tab=coverage', '/inventory', '/inventory?tab=software', '/certificates', '/groups', '/history', '/alerts', '/settings', '/health', '/users', '/permissions',
    '/tags', '/audit', '/virtualizor', '/proxmox', '/branding', '/mail/preview', '/scanners', '/tenants', '/domains', '/super-admins', '/system', '/security', '/help', '/offline'];
foreach ($ids('SELECT id FROM subnets ORDER BY id') as $id) {
    $pages[] = "/subnets/detail?id={$id}";
}
foreach ($ids('SELECT id FROM scan_jobs ORDER BY id DESC LIMIT 4') as $id) {
    $pages[] = "/scan?id={$id}";
}
foreach ($ids('SELECT id FROM exposure_findings ORDER BY id LIMIT 4') as $id) {
    $pages[] = "/exposure?finding={$id}";
}
foreach ($ids('SELECT id FROM ip_groups ORDER BY id') as $id) {
    $pages[] = "/groups/detail?id={$id}";
}
foreach ($ids('SELECT id FROM ip_addresses WHERE hostname IS NOT NULL ORDER BY id LIMIT 4') as $id) {
    $pages[] = "/ip/detail?id={$id}";
}
$reflected = '"\'><img src=x onerror=_x(\'reflected\')>';
foreach (['/login?next=', '/login?expired=1&next=/', '/verify-email?token=', '/help/', '/alerts?group=', '/scan?id=1&tab=', '/exposure?tab=', '/exposure?subnet=', '/exposure?finding=', '/proxmox?filter=', '/virtualizor?filter=', '/tenants?from=', '/subnets/detail?id=', '/ip/detail?id=', '/groups/detail?id=', '/nope/'] as $prefix) {
    $pages[] = $prefix . rawurlencode($reflected);
}

$ok(!preg_match('/PHP (Fatal|Warning|Notice)|Uncaught/', (string) @file_get_contents("{$tmp}/app.log")), 'the app logged no PHP errors so far');
if (isset($opts['render-state'])) {
    $state = [
        'base' => $base, 'evil' => "http://127.0.0.1:{$evilPort}", 'evilCrossSite' => "http://localhost:{$evilPort}", 'evilDir' => "{$tmp}/evil",
        'cookie' => $adminC->cookie, 'map' => $map, 'pages' => $pages, 'tenants' => array_map('intval', $ids('SELECT id FROM tenants ORDER BY id')),
        'mail' => $mailHtml, 'password' => PASSWORD, 'user' => 'demo-admin',
    ];
    file_put_contents($opts['render-state'] . '.tmp', json_encode($state, JSON_UNESCAPED_SLASHES));
    rename($opts['render-state'] . '.tmp', $opts['render-state']);
    fwrite(STDOUT, "Render state written; the app stays up for the render check.\n");
    for ($i = 0; $i < 1800 && is_file($opts['render-state']); $i++) {
        usleep(500_000);
        clearstatcache();
    }
    $ok(!preg_match('/PHP (Fatal|Warning|Notice)|Uncaught/', (string) @file_get_contents("{$tmp}/app.log")), 'the app logged no PHP errors during the render check');
}

if ($failures !== []) {
    fwrite(STDOUT, "\nFAIL: " . count($failures) . " of {$checks} checks failed\n");
    $log = (string) @file_get_contents("{$tmp}/app.log");
    if (preg_match_all('/PHP (Fatal|Warning|Notice|Deprecated).*$/m', $log, $errs)) {
        fwrite(STDOUT, implode("\n", array_unique($errs[0])) . "\n");
    }
    exit(1);
}
fwrite(STDOUT, "\nOK: {$checks} checks\n");
exit(0);
