<?php

declare(strict_types=1);

/*
 * Mail: the install-wide SMTP relay, the mailer and the branded templates, against
 * tests/stubs/smtp-sink.php (a fake SMTP server that stores what it receives and can be told to
 * misbehave), the real app on `php -S` (TENANT_GUARD enforcing) and a fresh database:
 *
 *   scrubbing removes a username and password in clear, base64 (AUTH LOGIN) and the AUTH PLAIN blob;
 *   every template is one 600 px table with inline styles, no script, form, <style>, <link>, remote
 *   CSS, @import or tracking, a plain-text part, the tenant's escaped name, its colours only when
 *   they are plain #rrggbb, and its logo as an absolute URL on the tenant's own host; a per-domain
 *   branding override applies; the settings API is super-admin only (401 signed out, 403 for a
 *   tenant admin and a viewer, 403 without the XHR header or from another origin); every invalid
 *   value is a 400 that saves nothing; the password is sealed (v1:, under DEPLOY_SECRET_KEY, bound to
 *   the host) and never in an answer, the audit log or the app log; changing the host or username
 *   needs it again; a re-run of migrate.php keeps the keys install-wide; Test sends exactly one
 *   message over STARTTLS and over implicit TLS with AUTH; an untrusted certificate is refused while
 *   verification is on; a refused sign-in that echoes the credentials, a refused sender, recipient
 *   or message, a refused connection, a server that never greets and one that drips a byte a second
 *   each give a readable 502 with its category inside MAIL_TIMEOUT and never a 500; the sixth test in
 *   15 minutes is a 429 and sends nothing; the preview needs Branding access, stays on the tenant's
 *   own domains and is served under a CSP that runs nothing.
 *
 *   scripts/check-mail.sh      (throwaway MariaDB in Docker, MARIADB_IMAGE; also the Chromium render check)
 *   php tests/mail.php         (DB_* must point at a missing or empty database)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)), 'MAIL_TIMEOUT' => '4'];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Mail\MailBrand;
use App\Mail\Scrub;
use App\Mail\Templates;
use App\Support\Database;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Tenants;

const PASSWORD = 'mail-check-pass-1';
const RELAY_USER = 'relay-user@example.com';
const RELAY_PASS = 'Rel@y-Pa55-kq7Zx2';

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
$sh = static function (string $command, ?string $stdin = null, array $env = []) use ($root, $appEnv): array {
    $prefix = '';
    foreach ($env + $appEnv as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open('env ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$tmp = sys_get_temp_dir() . '/roxipam-mail-' . getmypid();
@mkdir($tmp);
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

// ---------------------------------------------------------------------------------------------
$step('Scrubbing (no database)');
$u = 'relay-user@example.com';
$p = 'Rel@y-Pa55-kq7Zx2';
$said = "535 5.7.8 bad credentials for {$u} using {$p} " . base64_encode($u) . ' ' . base64_encode($p) . ' ' . base64_encode("\0{$u}\0{$p}") . ' ' . rawurlencode($p) . ' ' . strtoupper($u) . "\r\nnext line";
$clean = Scrub::text($said, [$u, $p]);
foreach ([$u, $p, base64_encode($u), base64_encode($p), base64_encode("\0{$u}\0{$p}"), rtrim(base64_encode($p), '='), rawurlencode($p)] as $needle) {
    $ok(stripos($clean, $needle) === false, 'Scrub removes ' . $needle . ': ' . $clean);
}
$ok(!str_contains($clean, "\n") && str_contains($clean, '535 5.7.8 bad credentials'), 'Scrub keeps the server\'s words on one line: ' . $clean);
$ok(strlen(Scrub::text(str_repeat('x', 5000), [$u, $p])) <= 300, 'Scrub cuts a long reply to 300 bytes');
$ok(Scrub::text("ok \xff\xfe bytes", [$u, $p]) !== '' && mb_check_encoding(Scrub::text("ok \xff\xfe bytes", [$u, $p]), 'UTF-8'), 'Scrub output is valid UTF-8');

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, first admin (super-admin, tenant A), tenant B, users, domains, branding');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php mail-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
$hash = password_hash(PASSWORD, PASSWORD_BCRYPT);
$addUser = static fn (int $t, string $name, string $role) => (int) Tenant::run($t, static fn () => Database::run(
    'INSERT INTO users (tenant_id, username, password_hash, role) VALUES (@tenant, ?, ?, ?)', [$name, $hash, $role]
)->lastInsertRowid);
$addUser($tA, 'mail-viewer', 'viewer');
$addUser($tA, 'mail-tadmin', 'admin');
$addUser($tB, 'mail-badmin', 'admin');
Tenant::system(static function () use ($tA, $tB): void {
    Database::run('INSERT INTO domains (tenant_id, domain, is_primary) VALUES (?, ?, 1), (?, ?, 0), (?, ?, 1)', [$tA, 'ipam.example.com', $tA, 'net.example.com', $tB, 'b.example.net']);
});
$hostile = 'Alpha <img src=x onerror=alert(1)> "Net"';
Tenant::run($tA, static function () use ($hostile): void {
    Settings::set('branding_site_name', $hostile);
    Settings::set('branding_color_magenta', '#00ff88');
    Settings::set('branding_color_bg', 'red;background:url(https://tracker.example/x.gif)');
    Settings::set('branding_d_net.example.com_site_name', 'Net Override');
});

// ---------------------------------------------------------------------------------------------
$step('Templates: structure, branding, no remote CSS, scripts or tracking');
$brand = Tenant::run($tA, static fn () => MailBrand::forTenant($tA, 'ipam.example.com'));
$ok($brand->baseUrl === 'https://ipam.example.com' && $brand->logoUrl() === 'https://ipam.example.com/logo.png', 'outside a request the tenant domain is the host, https: ' . $brand->logoUrl());
$ok($brand->color('color_bg') === '#0c0511', 'a colour that is not #rrggbb falls back to the panel default');
$ok($brand->color('color_magenta') === '#00ff88', 'a valid tenant colour is used');
$setHost = static function (?string $host): void {
    if ($host === null) {
        unset($_SERVER['HTTP_HOST']);
    } else {
        $_SERVER['HTTP_HOST'] = $host;
    }
    (new ReflectionProperty(\App\Support\Branding::class, 'currentDomain'))->setValue(null, null);
};
$setHost('ipam.example.com');
$own = MailBrand::forTenant($tA);
$switched = MailBrand::forTenant($tB);
$setHost('192.0.2.10');
$hostId = new ReflectionProperty(Tenant::class, 'hostId');
$hostId->setValue(null, $tA);
$unmappedOwn = MailBrand::forTenant($tA);
$unmappedSwitched = MailBrand::forTenant($tB);
$_ENV['APP_URL'] = 'https://192.0.2.10:8443';
$appOwn = MailBrand::forTenant($tA);
$appSwitched = MailBrand::forTenant($tB);
$_ENV['APP_URL'] = 'https://ipam.example.com';
$_SERVER['HTTPS'] = 'on';
$setHost('ipam.example.com:8443');
$hostId->setValue(null, $tA);
$mappedApp = MailBrand::forTenant($tA);
unset($_SERVER['HTTPS']);
$_ENV['APP_URL'] = 'https://ipam.example.com:8443';
$setHost('evil.example');
$mappedAppForeign = MailBrand::forTenant($tA);
$setHost(null);
$mappedAppCli = MailBrand::forTenant($tA);
unset($_ENV['APP_URL']);
$hostId->setValue(null, null);
$setHost(null);
$ok($unmappedOwn->domain === 'ipam.example.com' && $unmappedSwitched->domain === 'b.example.net', "from an unmapped host that is not APP_URL's, mail never links to that host: the tenant's own primary domain instead: {$unmappedOwn->domain} / {$unmappedSwitched->domain}");
$ok($mappedApp->baseUrl === 'https://ipam.example.com:8443', "a mapped domain that is also APP_URL's host keeps the request's scheme and port: {$mappedApp->baseUrl}");
$ok($mappedAppForeign->baseUrl === 'https://ipam.example.com:8443' && $mappedAppCli->baseUrl === 'https://ipam.example.com:8443', "a mapped APP_URL host reached as a fallback (foreign Host, or no request) keeps APP_URL's port: {$mappedAppForeign->baseUrl} / {$mappedAppCli->baseUrl}");
$ok($appOwn->domain === '192.0.2.10' && $appOwn->baseUrl === 'https://192.0.2.10:8443' && $appSwitched->domain === 'b.example.net', "from APP_URL's own host, the default tenant mails APP_URL (scheme and port included) and a switched tenant its own: {$appOwn->baseUrl} / {$appSwitched->domain}");
$ok($own->domain === 'ipam.example.com' && $switched->domain === 'b.example.net' && str_starts_with($switched->logoUrl(), 'https://b.example.net/'), "a super-admin switched to another tenant mails that tenant's host, not the one they came in on: {$switched->logoUrl()}");
$override = Tenant::run($tA, static fn () => MailBrand::forTenant($tA, 'net.example.com'));
$ok($override->siteName() === 'Net Override' && $override->baseUrl === 'https://net.example.com', 'the per-domain branding override applies to its domain');
foreach (Templates::ALL as $name => $class) {
    $msg = Templates::render($name, $brand, $class::sample(), 'rcpt@example.com');
    $h = $msg->html;
    $ok(str_contains($h, 'width="600"') && str_contains($h, 'max-width:600px'), "{$name}: a 600 px table, fluid below");
    foreach (['<script', '<form', '<style', '<link', '@import', 'url(', 'javascript:', '<iframe', 'tracker.example'] as $bad) {
        $ok(stripos($h, $bad) === false, "{$name}: no {$bad}");
    }
    $ok(!str_contains($h, '<img src=x') && str_contains($h, 'Alpha &lt;img src=x onerror=alert(1)&gt; &quot;Net&quot;'), "{$name}: the hostile site name is escaped");
    preg_match_all('/\b(?:src|href)="([^"]+)"/', $h, $links);
    $foreign = array_filter($links[1], static fn ($l) => !str_starts_with($l, 'https://ipam.example.com/') && $l !== 'https://ipam.example.com' && !str_starts_with($l, 'https://ipam.example.com/verify-email'));
    $ok($foreign === [] || ($name === 'verify-email' && $foreign === array_filter($foreign, static fn ($l) => str_starts_with($l, 'https://ipam.example.com/'))), "{$name}: every link and image is on the tenant's host: " . implode(' ', $foreign));
    preg_match_all('/<img [^>]*>/', $h, $imgs);
    $ok(count($imgs[0]) === 1 && str_contains($imgs[0][0], 'src="https://ipam.example.com/logo.png"') && str_contains($imgs[0][0], 'alt="Alpha'), "{$name}: one image, the tenant logo, with the site name as alt text");
    $ok(str_contains($h, '#00ff88') && str_contains($h, 'bgcolor="#0c0511"') && str_contains($h, 'Michroma') && str_contains($h, 'Share Tech Mono') && str_contains($h, 'Rajdhani'), "{$name}: tenant colours, the panel's ground and fonts with fallbacks");
    $ok(trim($msg->text) !== '' && !str_contains($msg->text, '<') || str_contains($msg->text, $hostile), "{$name}: a plain-text part");
    $ok(preg_match_all('/<td[^>]*>/', (string) preg_replace('/<!--.*?-->/s', '', $h), $tds) > 0 && count(array_filter($tds[0], static fn ($td) => !str_contains($td, 'bgcolor="'))) === 0, "{$name}: every cell carries a bgcolor attribute, so text never lands on a client's white");
}
$code = Templates::render('two-factor-code', $brand, ['code' => '012345', 'username' => 'u', 'minutes' => 10, 'ip' => '192.0.2.1', 'at' => 'now'], 'x@example.com');
$ok(str_contains($code->subject, '012345') && str_contains($code->text, '012345') && str_contains($code->html, '012345'), 'the code is in the subject, the text and the HTML');

// ---------------------------------------------------------------------------------------------
$step('Certificates and four SMTP sinks (STARTTLS, implicit TLS, untrusted STARTTLS, plain)');
$ssl = static function (string $args) use ($tmp): void {
    exec('cd ' . escapeshellarg($tmp) . ' && openssl ' . $args . ' 2>/dev/null');
};
$ssl('req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=ROXIPAM mail check CA"');
$ssl('req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=localhost"');
file_put_contents("{$tmp}/ext.cnf", "subjectAltName=DNS:localhost,IP:127.0.0.1\n");
$ssl('x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile ext.cnf');
$ssl('req -x509 -newkey rsa:2048 -nodes -keyout self.key -out self.pem -days 2 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"');
$ok(is_file("{$tmp}/srv.pem") && is_file("{$tmp}/self.pem"), 'test certificates created') || exit(1);
$sinks = [];
foreach (['starttls' => ['starttls', 'srv'], 'tls' => ['tls', 'srv'], 'untrusted' => ['starttls', 'self'], 'plain' => ['plain', 'srv']] as $label => [$mode, $cert]) {
    $port = $freePort();
    $dir = "{$tmp}/sink-{$label}";
    $procs[] = proc_open([PHP_BINARY, 'tests/stubs/smtp-sink.php', "--listen=127.0.0.1:{$port}", "--dir={$dir}", "--mode={$mode}", "--cert={$tmp}/{$cert}.pem", "--key={$tmp}/{$cert}.key",
        '--user=' . ($label === 'plain' ? '' : RELAY_USER), '--pass=' . ($label === 'plain' ? '' : RELAY_PASS)],
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/sink.out", 'a'], 2 => ['file', "{$tmp}/sink.out", 'a']], $pp, $root);
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
        usleep(100_000);
    }
    $sinks[$label] = ['port' => $port, 'dir' => $dir];
}
$ok(count(array_filter($sinks, static fn ($s) => (bool) @fsockopen('127.0.0.1', $s['port']))) === 4, 'four sinks listen') || exit(1);
$behave = static fn (string $label, string $b) => file_put_contents($sinks[$label]['dir'] . '/behaviour', $b);
$stored = static fn (string $label) => count(glob($sinks[$label]['dir'] . '/msg-*.eml') ?: []);
$lastMsg = static function (string $label) use ($sinks): array {
    $n = count(glob($sinks[$label]['dir'] . '/msg-*.eml') ?: []);
    return [(string) @file_get_contents($sinks[$label]['dir'] . "/msg-{$n}.eml"), json_decode((string) @file_get_contents($sinks[$label]['dir'] . "/msg-{$n}.json"), true) ?: []];
};

// ---------------------------------------------------------------------------------------------
$step('The app on php -S (trusting the test CA), sessions');
$port = $freePort();
$base = "http://127.0.0.1:{$port}";
$envPrefix = '';
foreach ($appEnv + ['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => $base] as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
}
$procs[] = proc_open('exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -d openssl.cafile=' . escapeshellarg("{$tmp}/ca.pem") . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']], $pa, $root);
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100_000);
}
$http = static function (string $method, string $path, ?array $body = null, ?string $cookie = null, array $extra = [], bool $xhr = true) use ($base): array {
    $headers = $extra;
    if ($xhr) {
        $headers[] = 'X-Requested-With: XMLHttpRequest';
    }
    if ($cookie !== null) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    $started = microtime(true);
    $resp = @file_get_contents($base . $path, false, stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body === null ? null : json_encode($body), 'ignore_errors' => true, 'timeout' => 60, 'follow_location' => 0,
    ]]));
    $status = 0;
    $hdrs = [];
    $set = null;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        } elseif (str_contains($line, ':')) {
            [$k, $v] = explode(':', $line, 2);
            $hdrs[strtolower(trim($k))] = trim($v);
            if (strtolower(trim($k)) === 'set-cookie' && preg_match('/^([^=;]+=[^;]+)/', trim($v), $m)) {
                $set = $m[1];
            }
        }
    }
    return ['status' => $status, 'json' => json_decode((string) $resp, true), 'body' => (string) $resp, 'headers' => $hdrs, 'cookie' => $set, 'secs' => microtime(true) - $started];
};
$login = static function (string $user, array $extra = []) use ($http, $ok): string {
    $r = $http('POST', '/api/auth/login', ['username' => $user, 'password' => PASSWORD], null, $extra);
    $ok($r['status'] === 200 && $r['cookie'] !== null, "{$user} signs in ({$r['status']})") || exit(1);
    return (string) $r['cookie'];
};
$super = $login('mail-admin');
$tadmin = $login('mail-tadmin');
$viewer = $login('mail-viewer');
$badmin = $login('mail-badmin', ['Host: b.example.net']);

// ---------------------------------------------------------------------------------------------
$step('Who may read and change the relay');
$r = $http('GET', '/api/system/mail');
$ok($r['status'] === 401, "signed out: 401 ({$r['status']})");
foreach (['tenant admin' => [$tadmin, []], 'viewer' => [$viewer, []], "tenant B's admin" => [$badmin, ['Host: b.example.net']]] as $who => [$c, $x]) {
    foreach ([['GET', '/api/system/mail', null], ['PUT', '/api/system/mail', ['host' => 'evil.example.com', 'from_address' => 'x@example.com']], ['POST', '/api/system/mail/test', ['to' => 'x@example.com']]] as [$m, $path, $b]) {
        $r = $http($m, $path, $b, $c, $x);
        $ok($r['status'] === 403, "{$who}: {$m} {$path} is 403 ({$r['status']})");
    }
}
$r = $http('GET', '/api/system/mail', null, $super, [], false);
$ok($r['status'] === 403, 'without X-Requested-With: 403');
$r = $http('PUT', '/api/system/mail', ['host' => 'evil.example.com', 'from_address' => 'x@example.com'], $super, ['Origin: https://evil.example.org']);
$ok($r['status'] === 403, "from another origin: 403 ({$r['status']})");
$ok((int) $q("SELECT COUNT(*) FROM settings WHERE `key` LIKE 'smtp\\_%'")->fetchColumn() === 0, 'nothing was stored by the refused requests');
$r = $http('GET', '/api/system/mail', null, $super);
$ok($r['status'] === 200 && $r['json']['configured'] === false && !array_key_exists('password', $r['json']) && $r['json']['has_password'] === false, 'super-admin reads the empty relay: ' . $r['body']);

// ---------------------------------------------------------------------------------------------
$step('Validation: each bad value is a 400 and saves nothing');
$good = ['host' => 'localhost', 'port' => $sinks['starttls']['port'], 'encryption' => 'starttls', 'verify_tls' => true, 'username' => RELAY_USER, 'password' => RELAY_PASS, 'from_address' => 'ipam@example.com', 'from_name' => 'ROXIPAM Mail'];
$bad = [
    'scheme in host' => ['host' => 'smtp://localhost'],
    'port in host' => ['host' => 'localhost:25'],
    'list of hosts' => ['host' => 'a.example.com;b.example.com'],
    'space in host' => ['host' => 'smtp example.com'],
    'port 0' => ['port' => 0],
    'port 70000' => ['port' => 70000],
    'port text' => ['port' => '25; DROP TABLE settings'],
    'unknown encryption' => ['encryption' => 'ssl3'],
    'verify not a bool' => ['verify_tls' => 'sometimes'],
    'bad from address' => ['from_address' => 'not-an-address'],
    'no from address' => ['from_address' => ''],
    'header injection in from name' => ['from_name' => "ROXIPAM\r\nBcc: victim@example.com"],
    'header injection in username' => ['username' => "u\r\nRCPT TO:<x@example.com>"],
    'line break in password' => ['password' => "pw\r\nQUIT"],
    'long from name' => ['from_name' => str_repeat('n', 101)],
    'credentials with no encryption' => ['encryption' => 'none'],
    'a username with no encryption' => ['encryption' => 'none', 'password' => '', 'clear_password' => true],
    'password without username' => ['username' => ''],
    'object as host' => ['host' => ['x' => 1]],
];
foreach ($bad as $label => $change) {
    $r = $http('PUT', '/api/system/mail', array_merge($good, $change), $super);
    $ok($r['status'] === 400 && is_string($r['json']['error'] ?? null) && $r['json']['error'] !== '', "{$label}: 400 with a reason ({$r['status']}: " . ($r['json']['error'] ?? $r['body']) . ')');
}
$ok((int) $q("SELECT COUNT(*) FROM settings WHERE `key` LIKE 'smtp\\_%'")->fetchColumn() === 0, 'none of them stored anything');

// ---------------------------------------------------------------------------------------------
$step('Save: the password is sealed and never comes back');
$r = $http('PUT', '/api/system/mail', $good, $super);
$ok($r['status'] === 200 && $r['json']['configured'] === true && $r['json']['has_password'] === true && $r['json']['host'] === 'localhost', 'saved: ' . $r['body']);
$ok(!str_contains($r['body'], RELAY_PASS) && !array_key_exists('password', $r['json']), 'the answer has no password');
$sealed = (string) $q("SELECT value FROM settings WHERE `key` = 'smtp_password'")->fetchColumn();
$ok(str_starts_with($sealed, 'v1:') && !str_contains($sealed, RELAY_PASS) && !str_contains($sealed, base64_encode(RELAY_PASS)), 'stored sealed (v1:), not in clear or base64');
$ok((int) $q("SELECT COUNT(*) FROM tenant_settings WHERE `key` LIKE 'smtp\\_%'")->fetchColumn() === 0, 'install-wide: no tenant holds an smtp_ key');
$audit = (string) $q("SELECT details FROM audit_log WHERE action = 'system_mail.update' ORDER BY id DESC LIMIT 1")->fetchColumn();
$ok(str_contains($audit, '"password":"(changed)"') && !str_contains($audit, RELAY_PASS), 'audited as (changed): ' . $audit);
$r = $http('GET', '/api/system/mail', null, $super);
$ok(!str_contains($r['body'], RELAY_PASS) && $r['json']['has_password'] === true && $r['json']['password_problem'] === null, 'GET shows only has_password');
$r = $http('PUT', '/api/system/mail', ['from_name' => 'ROXIPAM Alerts'], $super);
$ok($r['status'] === 200 && (string) $q("SELECT value FROM settings WHERE `key` = 'smtp_password'")->fetchColumn() === $sealed, 'a save without a password keeps the sealed one');
$r = $http('PUT', '/api/system/mail', ['host' => '127.0.0.1'], $super);
$ok($r['status'] === 400 && str_contains($r['json']['error'], 'password again'), 'changing the host without the password: 400 asking for it (' . $r['body'] . ')');
$r = $http('PUT', '/api/system/mail', ['username' => 'other@example.com'], $super);
$ok($r['status'] === 400 && str_contains($r['json']['error'], 'password again'), 'changing the username without the password: 400');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && (int) $q("SELECT COUNT(*) FROM tenant_settings WHERE `key` LIKE 'smtp\\_%'")->fetchColumn() === 0 && (int) $q("SELECT COUNT(*) FROM settings WHERE `key` LIKE 'smtp\\_%'")->fetchColumn() === 8, 'a re-run of migrate.php leaves the eight smtp_ keys install-wide');
[$code, $out] = $sh('-r ' . escapeshellarg('require "bootstrap.php"; try { App\Mail\SmtpConfig::save(["password" => "x-y-z-123"]); echo "saved"; } catch (InvalidArgumentException $e) { echo $e->getMessage(); }'), null, ['DEPLOY_SECRET_KEY' => '']);
$ok(str_contains($out, 'cannot be stored') && str_contains($out, 'DEPLOY_SECRET_KEY'), 'without DEPLOY_SECRET_KEY a password is refused with the reason: ' . trim($out));

// ---------------------------------------------------------------------------------------------
$step('Test: one message over STARTTLS with sign-in');
$resetLimit = static fn () => $q("DELETE FROM auth_throttle WHERE kind = 'mail-test-user'");
$before = $stored('starttls');
$r = $http('POST', '/api/system/mail/test', ['to' => 'rcpt@example.com'], $super);
$ok($r['status'] === 200 && $r['json']['ok'] === true, 'Test sends: ' . $r['body']);
[$eml, $meta] = $lastMsg('starttls');
$ok($stored('starttls') === $before + 1, 'exactly one message reached the sink');
$ok(($meta['tls'] ?? false) === true && ($meta['auth'] ?? '') === RELAY_USER && ($meta['rcpt'] ?? []) === ['rcpt@example.com'] && ($meta['from'] ?? '') === 'ipam@example.com', 'over TLS, signed in, to the address given, from the from address: ' . json_encode($meta));
$ok(str_contains($eml, 'From: ROXIPAM Alerts <ipam@example.com>') && str_contains($eml, 'multipart/alternative') && str_contains($eml, 'text/plain; charset=utf-8') && str_contains($eml, 'text/html; charset=utf-8'), 'From name, multipart/alternative with text and HTML');
$ok(!preg_match('/^X-Mailer:/mi', $eml) && preg_match('/^Message-ID: <[^@]+@example\.com>/mi', $eml) === 1, 'no X-Mailer, and a Message-ID on the sender\'s domain (no internal host name)');
$audit = $q("SELECT tenant_id, details FROM audit_log WHERE action = 'system_mail.test' ORDER BY id DESC LIMIT 1")->fetch();
$ok($audit['tenant_id'] === null && str_contains((string) $audit['details'], '"result":"sent"') && str_contains((string) $audit['details'], 'rcpt@example.com'), 'audited install-wide as sent: ' . $audit['details']);

// ---------------------------------------------------------------------------------------------
$step('Test: implicit TLS; an untrusted certificate; the failure paths');
$save = static function (array $change) use ($http, $super, $good, $ok): array {
    $r = $http('PUT', '/api/system/mail', array_merge($good, $change), $super);
    $ok($r['status'] === 200, 'saved ' . json_encode(array_diff_key($change, ['password' => 1])) . ': ' . $r['body']);
    return $r;
};
$test = static function (string $to = 'rcpt@example.com') use ($http, $super, $resetLimit): array {
    $resetLimit();
    return $http('POST', '/api/system/mail/test', ['to' => $to], $super);
};
$save(['host' => '127.0.0.1', 'port' => $sinks['tls']['port'], 'encryption' => 'tls']);
$before = $stored('tls');
$r = $test();
[, $meta] = $lastMsg('tls');
$ok($r['status'] === 200 && $stored('tls') === $before + 1 && ($meta['tls'] ?? false) === true && ($meta['auth'] ?? '') === RELAY_USER, 'implicit TLS (port 465 style) sends, signed in: ' . $r['body']);

$save(['host' => 'localhost', 'port' => $sinks['untrusted']['port'], 'encryption' => 'starttls', 'verify_tls' => true]);
$before = $stored('untrusted');
$r = $test();
$ok($r['status'] === 502 && ($r['json']['category'] ?? '') === 'tls' && str_contains($r['json']['error'], 'certificate'), 'a certificate from an unknown CA is refused while verification is on: ' . $r['body']);
$ok($stored('untrusted') === $before, 'and nothing was sent to it');
$save(['host' => 'localhost', 'port' => $sinks['untrusted']['port'], 'verify_tls' => false]);
$r = $test();
$ok($r['status'] === 200 && $stored('untrusted') === $before + 1, 'with verification off the self-signed relay works: ' . $r['body']);

$save(['host' => 'localhost', 'port' => $sinks['starttls']['port'], 'verify_tls' => true]);
$cases = [
    'auth-echo' => ['auth', '535'],
    'reject-from' => ['sender', '550'],
    'reject-rcpt' => ['recipient', '550'],
    'reject-data' => ['data', '554'],
    'no-starttls' => ['tls', 'STARTTLS'],
    'close' => ['connect', ''],
    'hang' => ['timeout', '4 seconds'],
    'drip' => ['timeout', '4 seconds'],
    'tls-stall' => ['timeout', '4 seconds'],
];
foreach ($cases as $b => [$cat, $needle]) {
    $behave('starttls', $b);
    $before = $stored('starttls');
    $r = $test();
    $ok($r['status'] === 502 && ($r['json']['category'] ?? '') === $cat && ($needle === '' || str_contains((string) $r['json']['error'], $needle)), "{$b}: 502 {$cat}: " . $r['body']);
    $ok($r['secs'] < 4 + 3, sprintf('%s: answered in %.1f s (MAIL_TIMEOUT 4)', $b, $r['secs']));
    $ok($stored('starttls') === $before, "{$b}: nothing stored");
}
$behave('starttls', 'ok');
$closed = $freePort();
$save(['port' => $closed]);
$r = $test();
$ok($r['status'] === 502 && ($r['json']['category'] ?? '') === 'connect' && str_contains($r['json']['error'], (string) $closed), 'a refused connection: 502 connect, naming host and port: ' . $r['body']);
$r = $http('PUT', '/api/system/mail', ['host' => 'nonexistent.invalid', 'password' => RELAY_PASS], $super);
$r = $test();
$ok($r['status'] === 502 && ($r['json']['category'] ?? '') === 'connect', 'an unresolvable host: 502 connect: ' . $r['body']);
$save([]);

$secretForms = [RELAY_PASS, base64_encode(RELAY_PASS), rtrim(base64_encode(RELAY_PASS), '='), base64_encode("\0" . RELAY_USER . "\0" . RELAY_PASS), base64_encode(RELAY_USER), RELAY_USER];
$auditAll = implode("\n", $q("SELECT details FROM audit_log WHERE action = 'system_mail.test'")->fetchAll(PDO::FETCH_COLUMN));
$appLog = (string) @file_get_contents("{$tmp}/app.log");
foreach ($secretForms as $s) {
    $ok(!str_contains($auditAll, $s), 'no test result in the audit log holds ' . substr($s, 0, 6) . '…');
    $ok(!str_contains($appLog, $s), 'the app log never holds ' . substr($s, 0, 6) . '…');
}
$ok(str_contains($auditAll, '"category":"auth"') && str_contains($auditAll, '[redacted]'), 'the refused sign-in is audited, scrubbed');

// ---------------------------------------------------------------------------------------------
$step('Plain relay without sign-in; the stored password not opening; not configured');
$r = $http('PUT', '/api/system/mail', ['host' => 'localhost', 'port' => $sinks['plain']['port'], 'encryption' => 'none', 'username' => '', 'clear_password' => true, 'from_address' => 'ipam@example.com'], $super);
$ok($r['status'] === 200 && $r['json']['has_password'] === false, 'an unauthenticated relay on port 25 style: password removed: ' . $r['body']);
$before = $stored('plain');
$r = $test();
[, $meta] = $lastMsg('plain');
$ok($r['status'] === 200 && $stored('plain') === $before + 1 && ($meta['auth'] ?? 'x') === '' && ($meta['tls'] ?? true) === false, 'sends without TLS or sign-in: ' . $r['body']);
$save([]);
$q("UPDATE settings SET value = '127.0.0.1' WHERE `key` = 'smtp_host'");
$r = $http('GET', '/api/system/mail', null, $super);
$ok(is_string($r['json']['password_problem'] ?? null), 'a sealed password moved to another host does not open, and the page says so');
$r = $test();
$ok($r['status'] === 409 && ($r['json']['category'] ?? '') === 'config', 'Test then says to enter it again: ' . $r['body']);
$q("UPDATE settings SET value = '' WHERE `key` = 'smtp_host'");
$r = $test();
$ok($r['status'] === 409 && ($r['json']['category'] ?? '') === 'not_configured', 'no host: 409 not_configured: ' . $r['body']);
$save([]);

// ---------------------------------------------------------------------------------------------
$step('Test rate limit and input');
$resetLimit();
$before = $stored('starttls');
$codes = [];
for ($i = 0; $i < 6; $i++) {
    $codes[] = $http('POST', '/api/system/mail/test', ['to' => 'rcpt@example.com'], $super)['status'];
}
$ok($codes === [200, 200, 200, 200, 200, 429] && $stored('starttls') === $before + 5, 'five tests in 15 minutes, the sixth is 429 and sends nothing: ' . implode(',', $codes));
$resetLimit();
foreach (['', 'not-an-address', "a@example.com\r\nBcc: b@example.com", str_repeat('a', 190) . '@example.com'] as $to) {
    $r = $http('POST', '/api/system/mail/test', ['to' => $to], $super);
    $ok($r['status'] === 400, 'test to ' . json_encode(substr($to, 0, 30)) . ' is 400');
}

// ---------------------------------------------------------------------------------------------
$step('Preview');
$r = $http('GET', '/mail/preview/two-factor-code', null, null, [], false);
$ok($r['status'] === 302 && ($r['headers']['location'] ?? '') === '/login', 'signed out: to /login');
$r = $http('GET', '/mail/preview/two-factor-code', null, $viewer, [], false);
$ok($r['status'] === 403, "a viewer (no Branding access): 403 ({$r['status']})");
$r = $http('GET', '/mail/preview', null, $viewer, [], false);
$ok($r['status'] === 302, 'the preview page sends a viewer home');
foreach (array_keys(Templates::ALL) as $name) {
    $r = $http('GET', "/mail/preview/{$name}", null, $tadmin, [], false);
    $csp = $r['headers']['content-security-policy'] ?? '';
    $ok($r['status'] === 200 && str_starts_with($r['headers']['content-type'] ?? '', 'text/html') && str_contains($csp, "default-src 'none'") && str_contains($csp, 'sandbox') && !str_contains($csp, 'allow-scripts'), "{$name}: the tenant admin sees it under a CSP that runs nothing");
    $ok(str_contains($r['body'], 'Alpha &lt;img') && str_contains($r['body'], $base . '/logo.png'), "{$name}: with the tenant's name and the logo on this host");
    $t = $http('GET', "/mail/preview/{$name}?format=text", null, $tadmin, [], false);
    $ok($t['status'] === 200 && str_starts_with($t['headers']['content-type'] ?? '', 'text/plain') && !str_contains($t['body'], '<td'), "{$name}: the plain-text part");
}
$r = $http('GET', '/mail/preview/two-factor-code?domain=net.example.com', null, $tadmin, [], false);
$ok($r['status'] === 200 && str_contains($r['body'], 'Net Override') && str_contains($r['body'], 'http://net.example.com/logo.png'), "?domain= one of the tenant's domains shows its override");
$r = $http('GET', '/mail/preview/two-factor-code?domain=b.example.net', null, $tadmin, [], false);
$ok($r['status'] === 404 && !str_contains($r['body'], 'Tenant B'), "another tenant's domain: 404");
$r = $http('GET', '/mail/preview/no-such-template', null, $tadmin, [], false);
$ok($r['status'] === 404, 'an unknown template: 404');
$r = $http('GET', '/mail/preview', null, $tadmin, [], false);
$ok($r['status'] === 200 && substr_count($r['body'], 'class="mail-frame"') === count(Templates::ALL), 'the preview page lists every template');
$r = $http('GET', '/mail/preview/two-factor-code', null, $badmin, ['Host: b.example.net'], false);
$ok($r['status'] === 200 && !str_contains($r['body'], 'Alpha') && str_contains($r['body'], 'http://b.example.net'), "tenant B's admin previews B's branding on B's host");

// ---------------------------------------------------------------------------------------------
$renderState = null;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--render-state=')) {
        $renderState = substr($arg, 15);
    }
}
if ($renderState !== null) {
    $step('Render check: waiting for Chromium (tests/mail-render-check.mjs)');
    Tenant::run($tA, static fn () => Settings::set('branding_site_name', 'Northwind Networks'));
    Tenant::run($tA, static fn () => Settings::delete('branding_color_magenta'));
    $resetLimit();
    $behave('starttls', 'auth-echo');
    file_put_contents($renderState, json_encode(['base' => $base, 'cookie' => $super, 'templates' => array_keys(Templates::ALL), 'secrets' => [RELAY_PASS, base64_encode(RELAY_PASS)]]));
    for ($i = 0; $i < 360 && is_file($renderState) && filesize($renderState) > 0; $i++) {
        usleep(500_000);
        clearstatcache();
    }
    clearstatcache();
    $ok(!is_file($renderState) || filesize($renderState) === 0, 'the render check finished within 3 minutes');
    $behave('starttls', 'ok');
}

$errors = array_filter(file("{$tmp}/app.log") ?: [], static fn ($l) => preg_match('/PHP (Fatal|Warning|Notice|Deprecated)|TenantScopeError|\[500\]/', $l));
$ok($errors === [], 'no PHP error, 500 or tenant guard error in the app log: ' . implode(' | ', array_slice($errors, 0, 3)));

fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
