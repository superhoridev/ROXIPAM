<?php

declare(strict_types=1);

/*
 * Notification delivery by email and webhook, against a fresh database, the real app on `php -S`
 * (TENANT_GUARD enforcing), tests/stubs/webhook-sink.php and tests/stubs/smtp-sink.php:
 *
 *   webhook targets: hostile URLs and every loopback, private, metadata or disguised address refused,
 *   names checked after resolving; signature, formats and escaping; settings: who may read and write,
 *   validation that saves nothing, the URL and secret sealed to the tenant and never in an answer, the
 *   log, the audit log or the app log; capture: any type flows through, toggles, severities, repeats
 *   and flapping never leave twice; mail: a burst is one mail per recipient, verified addresses only,
 *   hourly cap, digest time across zones and daylight saving, quiet hours, escaping, retries; webhook:
 *   retries with backoff, Retry-After, order, final failures, batches; Send test and its limit;
 *   tenants apart; scan notifications; the worker itself; the discord_webhook migration both ways.
 *
 *   scripts/check-notification-delivery.sh   (throwaway MariaDB in Docker, MARIADB_IMAGE; then Chromium)
 *   php tests/notification-delivery.php      (DB_* must point at a missing or empty database)
 */

$root = dirname(__DIR__);
$appEnv = [
    'TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)), 'MAIL_TIMEOUT' => '4',
    'TENANT_SMTP_ALLOWED_NETWORKS' => '127.0.0.0/8', 'TENANT_SMTP_ALLOWED_PORTS' => '*', 'APP_URL' => 'https://ipam.example.com',
];
$sinkEnv = ['NOTIFY_WEBHOOK_ALLOWED_NETWORKS' => '127.0.0.0/8', 'NOTIFY_WEBHOOK_ALLOWED_PORTS' => '*'];
$setEnv = static function (array $env): void {
    foreach ($env as $k => $v) {
        putenv($v === null ? $k : "{$k}={$v}");
        if ($v === null) {
            unset($_ENV[$k]);
        } else {
            $_ENV[$k] = $v;
        }
    }
};
$setEnv($appEnv);
require $root . '/bootstrap.php';

use App\Mail\MailBrand;
use App\Mail\MailError;
use App\Mail\Mailer;
use App\Mail\Message;
use App\Mail\SmtpConfig;
use App\Mail\Transport;
use App\Notify\DeliveryConfig;
use App\Notify\Dispatcher;
use App\Notify\Webhook;
use App\Notify\WebhookTarget;
use App\Scanner\ScanAlerts;
use App\Support\Audit;
use App\Support\Database;
use App\Support\Notifications;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Support\Uuid;

const PASSWORD = 'notify-check-pass-1';
const HOOK_TOKEN = 'T0kenInThePath-9f3kQz';
const SECRET = 'signing-secret-Zx81-kkQ';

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
$refused = static function (callable $fn): ?string {
    try {
        $fn();
        return null;
    } catch (\InvalidArgumentException $e) {
        return $e->getMessage();
    }
};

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
$tmp = sys_get_temp_dir() . '/roxipam-notify-' . getmypid();
@mkdir("{$tmp}/hooks", 0700, true);
ini_set('error_log', "{$tmp}/check.log");
set_exception_handler(static function (Throwable $e): void {
    fwrite(STDERR, $e . "\n");
    exit(1);
});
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
$listen = static function (array $cmd, int $port, array $env = []) use (&$procs, $tmp, $root): void {
    $procs[] = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']], $pp, $root, $env + getenv());
    for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) {
        usleep(100_000);
    }
};

// ---------------------------------------------------------------------------------------------
$step('Webhook targets: hostile URLs and addresses');
foreach ([
    'not a URL' => 'hello', 'no scheme' => '//hooks.example.com/x', 'file' => 'file:///etc/passwd', 'gopher' => 'gopher://hooks.example.com/_x', 'javascript' => 'javascript:alert(1)',
    'plain http' => 'http://hooks.example.com/x', 'credentials' => 'https://user:pass@hooks.example.com/x', 'credentials trick' => 'https://hooks.example.com@127.0.0.1/x',
    'header injection' => "https://hooks.example.com/x\r\nX-Evil: 1", 'space' => 'https://hooks.example.com/a b', 'backslash' => 'https://hooks.example.com\\@127.0.0.1/', 'non-ASCII' => 'https://hööks.example.com/x',
    'too long' => 'https://hooks.example.com/' . str_repeat('a', 2100), 'port 22' => 'https://hooks.example.com:22/x', 'port 0' => 'https://hooks.example.com:0/x',
    'loopback' => 'https://127.0.0.1/x', 'loopback v6' => 'https://[::1]/x', 'mapped loopback' => 'https://[::ffff:127.0.0.1]/x', 'NAT64 metadata' => 'https://[64:ff9b::a9fe:a9fe]/x', 'localhost' => 'https://localhost/x', 'sub.localhost' => 'https://a.localhost/x',
    'decimal loopback' => 'https://2130706433/x', 'hex loopback' => 'https://0x7f000001/x', 'short loopback' => 'https://127.1/x', 'octal loopback' => 'https://0177.0.0.1/x', 'trailing dot' => 'https://localhost./x',
    'RFC 1918' => 'https://10.0.0.5/x', '172.16' => 'https://172.16.3.4/x', '192.168' => 'https://192.168.1.1/x', 'CGNAT' => 'https://100.64.0.9/x', 'ULA' => 'https://[fd12::1]/x', 'link-local v6' => 'https://[fe80::1]/x',
    'metadata' => 'https://169.254.169.254/latest/meta-data', 'metadata name' => 'https://metadata.google.internal/x', 'unspecified' => 'https://0.0.0.0/x', 'multicast' => 'https://224.0.0.1/x', 'broadcast' => 'https://255.255.255.255/x',
] as $what => $url) {
    $why = $refused(static fn () => WebhookTarget::parse($url));
    $ok($why !== null && !str_contains($why, 'meta-data'), "{$what} is refused: " . var_export($why, true));
}
$t = WebhookTarget::parse('https://Hooks.Example.com:8443/services/' . HOOK_TOKEN . '?x=1#frag');
$ok($t->url() === 'https://hooks.example.com:8443/services/' . HOOK_TOKEN . '?x=1' && $t->origin() === 'https://hooks.example.com:8443', 'a good URL is rebuilt from its checked parts, without the fragment: ' . $t->url());
$ok(WebhookTarget::parse('https://203.0.113.9')->url() === 'https://203.0.113.9/', 'a public address literal is accepted');
$pinned = new ReflectionMethod(WebhookTarget::class, 'check');
$local = (new ReflectionClass(WebhookTarget::class))->newInstanceWithoutConstructor();
(new ReflectionMethod(WebhookTarget::class, '__construct'))->invoke($local, 'https', (string) gethostname(), 443, '/');
$r = $pinned->invoke($local);
$ok($r['ok'] === false && $r['retry'] === false && str_contains($r['error'], 'resolves to'), 'a name that resolves to a private or loopback address is refused at send time: ' . json_encode($r));
$r = WebhookTarget::parse('https://no-such-host.invalid/x')->check();
$ok($r['ok'] === false && $r['retry'] === true, 'a name that does not resolve may be tried again');
$setEnv($sinkEnv);
$ok($refused(static fn () => WebhookTarget::parse('http://127.0.0.1:9999/x')) === null, 'NOTIFY_WEBHOOK_ALLOWED_NETWORKS lets an internal receiver in, over http too');
$ok($refused(static fn () => WebhookTarget::parse('http://203.0.113.9/x')) !== null, 'http to a public address stays refused');
$ok($refused(static fn () => WebhookTarget::parse('http://10.0.0.5/x')) !== null, 'a private address outside the list stays refused');
$setEnv(['NOTIFY_WEBHOOK_ALLOWED_NETWORKS' => '0.0.0.0/0,::/0']);
$ok($refused(static fn () => WebhookTarget::parse('https://169.254.169.254/x')) !== null && $refused(static fn () => WebhookTarget::parse('https://[fe80::1]/x')) !== null, 'metadata and link-local stay refused whatever the list says');
$setEnv($sinkEnv);

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, two tenants, users');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php nd-super', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
$hash = password_hash(PASSWORD, PASSWORD_BCRYPT);
$addUser = static fn (int $t, string $name, string $role, ?string $email, bool $verified) => (int) Tenant::run($t, static fn () => Database::run(
    'INSERT INTO users (uuid, tenant_id, username, password_hash, role, email, email_verified_at) VALUES (?, @tenant, ?, ?, ?, ?, ?)', [Uuid::v4(), $name, $hash, $role, $email, $verified ? '2026-01-01 00:00:00' : null]
)->lastInsertRowid);
$addUser($tA, 'nd-admin', 'admin', 'admin@a.example.com', true);
$addUser($tA, 'nd-admin2', 'admin', 'unverified@a.example.com', false);
$viewerId = $addUser($tA, 'nd-viewer', 'viewer', 'viewer@a.example.com', true);
$operatorId = $addUser($tA, 'nd-operator', 'operator', null, false);
$clientId = $addUser($tA, 'nd-client', 'client', 'client@a.example.com', true);
$bAdminId = $addUser($tB, 'nd-badmin', 'admin', 'admin@b.example.net', true);
Tenant::run($tA, static fn () => Database::run("INSERT INTO role_permissions (tenant_id, role, resource, action, allowed) VALUES (@tenant, 'operator', 'settings', 'read', 1)"));
Tenant::system(static fn () => Database::run('INSERT INTO domains (tenant_id, domain, is_primary) VALUES (?, ?, 1), (?, ?, 1)', [$tA, 'ipam.example.com', $tB, 'b.example.net']));

$hookPort = $freePort();
$hooks = "{$tmp}/hooks";
$listen([PHP_BINARY, '-S', "127.0.0.1:{$hookPort}", 'tests/stubs/webhook-sink.php'], $hookPort, ['SINK_DIR' => $hooks]);
$hookUrl = "http://127.0.0.1:{$hookPort}/services/" . HOOK_TOKEN;
$answer = static fn (string $b) => file_put_contents("{$hooks}/behaviour", $b);
$posts = static fn (): array => array_map(static fn (string $f): array => json_decode((string) file_get_contents($f), true), glob("{$hooks}/req-*.json") ?: []);
$forget = static function () use ($hooks): void {
    array_map('unlink', glob("{$hooks}/req-*.json") ?: []);
};

$appPort = $freePort();
$base = "http://127.0.0.1:{$appPort}";
$listen([PHP_BINARY, '-S', "127.0.0.1:{$appPort}", '-t', 'public', 'public/index.php'], $appPort, $sinkEnv + ['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => $base] + $appEnv);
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
    $resp = @file_get_contents($base . $path, false, stream_context_create(['http' => ['method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body === null ? null : json_encode($body), 'ignore_errors' => true, 'timeout' => 60, 'follow_location' => 0]]));
    $status = 0;
    $set = null;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        } elseif (preg_match('/^set-cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            $set = $m[1];
        }
    }
    return ['status' => $status, 'json' => json_decode((string) $resp, true), 'body' => (string) $resp, 'cookie' => $set];
};
$login = static function (string $user, array $extra = []) use ($http, $ok): string {
    $r = $http('POST', '/api/auth/login', ['username' => $user, 'password' => PASSWORD], null, $extra);
    $ok($r['status'] === 200 && $r['cookie'] !== null, "{$user} signs in ({$r['status']})") || exit(1);
    return (string) $r['cookie'];
};
$admin = $login('nd-admin');
$viewer = $login('nd-viewer');
$operator = $login('nd-operator');
$badmin = $login('nd-badmin', ['Host: b.example.net']);
$api = '/api/settings/notification-delivery';
$setting = static fn (int $t, string $k) => $q('SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = ?', [$t, $k])->fetchColumn();

// ---------------------------------------------------------------------------------------------
$step('Settings: who may, validation, sealing');
foreach ([['GET', $api, null], ['PUT', $api, ['log_days' => 5]], ['POST', "{$api}/test", ['channel' => 'webhook']], ['GET', "{$api}/log", null]] as [$m, $path, $b]) {
    $ok($http($m, $path, $b)['status'] === 401, "signed out: {$m} {$path} is 401");
    $ok($http($m, $path, $b, $viewer)['status'] === 403, "viewer without Settings: {$m} {$path} is 403");
    if ($m !== 'GET') {
        $ok($http($m, $path, $b, $operator)['status'] === 403, "Settings read only: {$m} {$path} is 403");
        $ok($http($m, $path, $b, $admin, ['Origin: https://evil.example.org'])['status'] === 403 && $http($m, $path, $b, $admin, [], false)['status'] === 403, "cross-site or without the XHR header: {$m} {$path} is 403");
    }
}
$r = $http('GET', $api, null, $admin);
$ok($r['status'] === 200 && $r['json']['email']['enabled'] === false && $r['json']['webhook']['enabled'] === false && $r['json']['webhook']['has_url'] === false && $r['json']['scan_alerts'] === 'off', 'everything is off by default: ' . $r['body']);
$typesOf = static fn (array $json): array => array_column($json['types'], null, 'type');
$ok(($typesOf($r['json'])['exposure']['email'] ?? null) === true && ($typesOf($r['json'])['scan_completed']['webhook'] ?? null) === false, 'known types default to on, completed scans to off');
foreach ([
    ['email' => 'x'], ['email' => ['enabled' => 'yes']], ['email' => ['mode' => 'weekly']], ['email' => ['mode' => ['immediate']]], ['email' => ['digest_time' => '25:00']], ['email' => ['digest_time' => "08:00\n"]],
    ['email' => ['max_per_hour' => 0]], ['email' => ['max_per_hour' => 61]], ['email' => ['max_per_hour' => '1e9']], ['email' => ['max_per_hour' => []]], ['email' => ['min_severity' => 'info']],
    ['email' => ['users' => [$bAdminId]]], ['email' => ['users' => [$clientId]]], ['email' => ['users' => ['1 OR 1=1']]], ['email' => ['users' => 'all']], ['email' => ['addresses' => "ok@example.com\nnope"]], ['email' => ['addresses' => ["a@example.com\r\nBcc: x@example.com"]]],
    ['email' => ['addresses' => array_map(static fn (int $i): string => "u{$i}@example.com", range(1, 21))]], ['email' => ['enabled' => true, 'admins' => false]],
    ['webhook' => ['enabled' => true]], ['webhook' => ['format' => 'xml']], ['webhook' => ['timeout' => 31]], ['webhook' => ['retries' => 9]], ['webhook' => ['url' => 'http://169.254.169.254/']], ['webhook' => ['url' => ['a']]], ['webhook' => ['secret' => 'short']],
    ['quiet' => ['enabled' => true, 'start' => '08:00', 'end' => '08:00']], ['types' => ['BAD TYPE' => ['email' => true]]], ['types' => ['ok' => ['email' => 1]]], ['types' => ['ok' => true]], ['scan_alerts' => 'maybe'], ['log_days' => 0], ['timezone' => 'Mars/Phobos'], ['timezone' => []],
] as $bad) {
    $r = $http('PUT', $api, $bad, $admin);
    $ok($r['status'] === 400 && ($r['json']['error'] ?? '') !== '', json_encode($bad) . " is a 400 ({$r['status']} {$r['body']})");
}
$ok($setting($tA, 'notify_delivery') === false && $setting($tA, 'notify_delivery_url') === false, 'nothing was stored by the refused saves');
$r = $http('PUT', $api, ['webhook' => ['enabled' => true, 'url' => $hookUrl, 'secret' => SECRET, 'timeout' => 2], 'email' => ['enabled' => true, 'addresses' => "noc@example.com\nNOC@example.com, viewer@a.example.com", 'users' => [$viewerId, $operatorId]], 'timezone' => 'Europe/Bucharest'], $admin);
$ok($r['status'] === 200 && $r['json']['webhook']['has_url'] === true && $r['json']['webhook']['has_secret'] === true && $r['json']['webhook']['url_hint'] === "http://127.0.0.1:{$hookPort}/…", 'a good save: ' . $r['body']);
$ok($r['json']['email']['addresses'] === ['noc@example.com', 'viewer@a.example.com'] && $r['json']['email']['recipient_count'] === 3 && $r['json']['timezone'] === 'Europe/Bucharest', 'addresses are listed once; the verified admin, viewer and the custom address get mail');
$noSecret = static fn (string $s): bool => !str_contains($s, HOOK_TOKEN) && !str_contains($s, SECRET) && !str_contains($s, base64_encode(SECRET));
$ok($noSecret($r['body']) && $noSecret($http('GET', $api, null, $admin)['body']) && $noSecret($http('GET', '/api/settings', null, $admin)['body']), 'no answer carries the URL path or the secret');
$ok(!str_contains($http('GET', '/api/settings', null, $admin)['body'], 'notify_delivery') && !str_contains($http('GET', '/api/settings', null, $admin)['body'], 'discord_webhook'), 'the general settings API does not list them');
$ok(str_starts_with((string) $setting($tA, 'notify_delivery_url'), 'v1:') && str_starts_with((string) $setting($tA, 'notify_delivery_secret'), 'v1:') && $noSecret(json_encode($q('SELECT * FROM tenant_settings')->fetchAll())), 'both are sealed in the database');
$audit = $q("SELECT * FROM audit_log WHERE action = 'notification_delivery.update'")->fetchAll();
$ok(count($audit) === 1 && (int) $audit[0]['tenant_id'] === $tA && $audit[0]['username'] === 'nd-admin' && str_contains($audit[0]['details'], '"secret":"(changed)"') && $noSecret($audit[0]['details']), 'audited once, without them: ' . json_encode($audit));
$r = $http('GET', $api, null, $operator);
$ok($r['status'] === 200 && $r['json']['email']['addresses'][0] === 'n***@example.com' && !str_contains($r['body'], 'noc@'), 'someone who may only read sees masked addresses');
$r = $http('PUT', $api, ['webhook' => ['url' => '', 'secret' => '']], $admin);
$ok($r['json']['webhook']['has_url'] === true && $r['json']['webhook']['has_secret'] === true, 'blank fields keep what is stored');
$r = $http('GET', $api, null, $badmin, ['Host: b.example.net']);
$ok($r['json']['email']['enabled'] === false && $r['json']['webhook']['has_url'] === false && !str_contains($r['body'], 'nd-admin'), "tenant B sees its own empty settings: {$r['body']}");
$q('INSERT INTO tenant_settings (tenant_id, `key`, value) SELECT ?, `key`, value FROM tenant_settings WHERE tenant_id = ? AND `key` = ?', [$tB, $tA, 'notify_delivery_url']);
$ok(Tenant::run($tB, DeliveryConfig::url(...)) === null && Tenant::run($tA, DeliveryConfig::url(...)) === $hookUrl, "a sealed URL copied into another tenant does not open there");
$q("DELETE FROM tenant_settings WHERE tenant_id = ? AND `key` = 'notify_delivery_url'", [$tB]);
[$code, $out] = $sh('bin/tenant.php copy-settings --from=' . escapeshellarg((string) Tenant::find($tA)['slug']) . ' --to=' . escapeshellarg((string) Tenant::find($tB)['slug']) . ' --keys=notify_delivery_url');
$ok($code !== 0 && $setting($tB, 'notify_delivery_url') === false, 'bin/tenant.php copy-settings refuses these keys: ' . trim($out));

// ---------------------------------------------------------------------------------------------
$step('Capture: any type, toggles, severity, repeats and flapping');
$mails = new class implements Transport {
    /** @var list<Message> */
    public array $sent = [];
    public ?MailError $fail = null;

    public function send(Message $message): void
    {
        if ($this->fail !== null) {
            throw $this->fail;
        }
        $this->sent[] = $message;
    }
};
Mailer::useTransport($mails);
$cfg = static function (array $change, ?int $t = null) use ($tA): array {
    return Tenant::run($t ?? $tA, static fn (): array => DeliveryConfig::save($change));
};
$notify = static fn (string $type, string $title, string $message = 'm', string $sev = 'warning', string $url = '/alerts', ?string $key = null, ?string $subject = null, ?string $state = null, ?int $t = null) => Tenant::run($t ?? $tA, static fn () => Audit::notify($type, $title, $message, $sev, $url, $key, $subject, $state));
$waiting = static fn (string $ch, ?int $t = null): array => $q('SELECT title FROM notification_outbox WHERE tenant_id = ? AND channel = ? ORDER BY id', [$t ?? $tA, $ch])->fetchAll(PDO::FETCH_COLUMN);
$reset = static function () use ($q, $mails, $forget, $answer): void {
    $q('DELETE FROM notification_outbox');
    $q('DELETE FROM notification_deliveries');
    $q('DELETE FROM notifications');
    $q('DELETE FROM notification_groups');
    $mails->sent = [];
    $mails->fail = null;
    $forget();
    $answer('204');
};
$run = static fn (int $now, ?int $t = null): int => Tenant::run($t ?? $tA, static fn (): int => Dispatcher::run($now));
$log = static fn (?string $ch = null): array => $q('SELECT * FROM notification_deliveries WHERE (? IS NULL OR channel = ?) ORDER BY id', [$ch, $ch])->fetchAll();

$notify('reservation_expiry', 'Reservation of 198.51.100.7 expires in 7 days');
$ok($waiting('email') === ['Reservation of 198.51.100.7 expires in 7 days'] && $waiting('webhook') === $waiting('email'), 'a type this layer has never heard of goes out by both channels');
$r = $http('GET', $api, null, $admin);
$ok(($typesOf($r['json'])['reservation_expiry'] ?? null) === ['type' => 'reservation_expiry', 'label' => 'Reservation expiry', 'email' => true, 'webhook' => true], 'and appears in the settings with a readable name');
$ok(($typesOf($r['json'])['cert_expiry'] ?? null) === ['type' => 'cert_expiry', 'label' => 'Certificate expiring or expired', 'email' => true, 'webhook' => true], 'certificate alerts are listed before the first one is raised');
$cfg(['types' => ['reservation_expiry' => ['email' => false]]]);
$notify('reservation_expiry', 'second');
$ok(count($waiting('email')) === 1 && count($waiting('webhook')) === 2, 'turned off for email only');
$cfg(['email' => ['new_types' => false]]);
$notify('brand_new', 'third');
$notify('exposure', 'fourth');
$ok(count($waiting('email')) === 2 && count($waiting('webhook')) === 4, '"any other event" off for email: unknown types stay in, known ones go');
$cfg(['email' => ['new_types' => true, 'min_severity' => 'danger'], 'webhook' => ['min_severity' => 'warning']]);
$reset();
$notify('exposure', 'info', sev: 'info');
$notify('exposure', 'warn', sev: 'warning');
$notify('exposure', 'crit', sev: 'danger');
$ok($waiting('email') === ['crit'] && $waiting('webhook') === ['warn', 'crit'], 'the severity floor per channel');
$cfg(['email' => ['min_severity' => 'any'], 'webhook' => ['min_severity' => 'any']]);
$notify(DeliveryConfig::FAILED_TYPE, 'loop');
$ok(!in_array('loop', $waiting('webhook'), true), 'the delivery failure notice itself never goes out');
$reset();
for ($i = 0; $i < 6; $i++) {
    $notify('ping_failed', '203.0.113.7 unreachable', 'x', 'danger', '/x', 'ping:203.0.113.7', '203.0.113.7', 'down');
    $notify('ping_recovered', '203.0.113.7 back online', 'x', 'success', '/x', 'ping:203.0.113.7', '203.0.113.7', 'up');
}
$ok($waiting('email') === ['203.0.113.7 unreachable', '203.0.113.7 back online', '203.0.113.7 is flapping'], 'twelve state changes of one host are three events: ' . json_encode($waiting('email')));
$cfg(['email' => ['enabled' => false]]);
$ok($waiting('email') === [] && $waiting('webhook') !== [], 'turning a channel off forgets what waited for it');
$reset();
$notify('exposure', 'only webhook');
$ok($waiting('email') === [] && count($waiting('webhook')) === 1 && (int) $q('SELECT COUNT(*) FROM notifications')->fetchColumn() === 1, 'an off channel captures nothing; the app still shows it');
$notify('exposure', 'B', t: $tB);
$ok((int) $q('SELECT COUNT(*) FROM notification_outbox WHERE tenant_id = ?', [$tB])->fetchColumn() === 0, "tenant B's notifications follow tenant B's settings");
$q("UPDATE tenant_settings SET value = '{\"email\":7,\"webhook\":{\"enabled\":\"x\"},\"types\":[1]' WHERE `key` = 'notify_delivery' AND tenant_id = ?", [$tB]);
$ok(Tenant::run($tB, DeliveryConfig::load(...)) === DeliveryConfig::defaults(), 'a damaged stored value reads as the defaults');

// ---------------------------------------------------------------------------------------------
$step('Mail: bursts, recipients, cap, escaping, retries');
$cfg(['email' => ['enabled' => true, 'max_per_hour' => 2], 'webhook' => ['enabled' => false]]);
$reset();
$now = time();
$evil = '<script>alert(1)</script> "x" www.evil.example';
$notify('exposure', "Open: {$evil}", "Banner {$evil}", 'danger', '/exposure?finding=1');
$notify('ip_offline', "198.51.100.4 went offline\r\nBcc: victim@example.com", 'gone', 'warning', 'https://evil.example/phish');
$now = time();
$ok($run($now) === 0 && $mails->sent === [], 'nothing goes out before the burst window ends');
$ok($run($now + 61) === 3 && count($mails->sent) === 3, 'then one mail per recipient: ' . count($mails->sent));
$to = array_map(static fn (Message $m): string => $m->to, $mails->sent);
sort($to);
$ok($to === ['admin@a.example.com', 'noc@example.com', 'viewer@a.example.com'], 'to the verified admin, the chosen verified user and the custom address only: ' . json_encode($to));
$m = $mails->sent[0];
$ok(str_contains($m->subject, '2 notifications, 1 critical') && !str_contains($m->html, '<script') && str_contains($m->html, '&lt;script&gt;'), "a burst is one mail, its text escaped: {$m->subject}");
$ok(!str_contains($m->html, 'https://evil.example') && !str_contains($m->text, 'https://evil.example') && str_contains($m->html, 'https://ipam.example.com/exposure?finding=1'), 'links only point into the panel');
$ok(str_contains($m->html, 'https://ipam.example.com/settings#notification-delivery') && str_contains($m->text, 'turn off'), 'the mail says where to turn it off');
$ok(str_contains($m->text, (new DateTimeImmutable('@' . $now))->setTimezone(new DateTimeZone('Europe/Bucharest'))->format('Y-m-d H:')), 'times are in the tenant time zone');
$notify('ip_offline', "one\r\nBcc: victim@example.com");
$run($now + 200);
$ok(!preg_match('/[\r\n]/', end($mails->sent)->subject), 'a title with line breaks stays one subject line: ' . json_encode(end($mails->sent)->subject));
$n = count($mails->sent);
for ($i = 0; $i < 70; $i++) {
    $notify('exposure', "burst {$i}", 'm', $i === 3 ? 'danger' : 'info');
}
$ok($run($now + 400) === 0 && count($mails->sent) === $n && count($waiting('email')) === 70, 'past the hourly cap they wait');
$run($now + 3900);
$m = end($mails->sent);
$ok(count($mails->sent) === $n + 3 && $waiting('email') === [] && str_contains($m->subject, '70 notifications') && str_contains($m->text, 'And 20 more') && str_contains($m->text, 'burst 3'), "and go out together later, the critical one listed: {$m->subject}");
$reset();
$notify('exposure', 'retry me');
$now = time();
$mails->fail = new MailError('connect', 'Could not connect to smtp.example.com:587');
$run($now + 61);
$rows = $log('email');
$ok(count($rows) === 3 && $rows[0]['status'] === 'pending' && (int) $rows[0]['attempts'] === 1 && $rows[0]['next_attempt_at'] === gmdate('Y-m-d H:i:s', $now + 61 + 120), 'a relay that does not answer is retried after 2 minutes: ' . json_encode($rows[0]));
$ok($run($now + 100) === 0, 'not earlier');
$mails->fail = null;
$run($now + 200);
$rows = $log('email');
$ok(array_unique(array_column($rows, 'status')) === ['sent'] && $rows[0]['payload'] === null && count($mails->sent) === 3, 'and then succeeds, the stored content cleared');
$reset();
$notify('exposure', 'refused');
$now = time();
$mails->fail = new MailError('auth', 'The server refused the username or password (535)');
$run($now + 61);
$rows = $log('email');
$ok(array_unique(array_column($rows, 'status')) === ['failed'] && str_contains($rows[0]['error'], '535'), 'a refused sign-in is final');
$ok((int) $q('SELECT COUNT(*) FROM notifications WHERE type = ?', [DeliveryConfig::FAILED_TYPE])->fetchColumn() === 1, 'one notice in the app, not one per recipient');
$notify('exposure', 'refused again');
$run($now + 200);
$ok((int) $q('SELECT COUNT(*) FROM notifications WHERE type = ?', [DeliveryConfig::FAILED_TYPE])->fetchColumn() === 1, 'and none again while it keeps failing');
$cfg(['email' => ['admins' => false, 'users' => [$operatorId], 'addresses' => []]]);
$reset();
$notify('exposure', 'nobody');
$run(time() + 61);
$rows = $log('email');
$ok(count($rows) === 1 && $rows[0]['status'] === 'failed' && str_contains($rows[0]['error'], 'No recipient'), 'no verified recipient: said in the log');
$ok((int) $q('SELECT COUNT(*) FROM notifications WHERE type = ?', [DeliveryConfig::FAILED_TYPE])->fetchColumn() === 1, 'and once in the app');
$notify('exposure', 'nobody again');
$run(time() + 61);
$ok(count($log('email')) === 2 && (int) $q('SELECT COUNT(*) FROM notifications WHERE type = ?', [DeliveryConfig::FAILED_TYPE])->fetchColumn() === 1, 'not again while nobody can be reached');
$cfg(['email' => ['users' => [$viewerId], 'max_per_hour' => 60]]);
$q("INSERT INTO role_permissions (tenant_id, role, resource, action, allowed) VALUES (?, 'viewer', 'alerts', 'read', 0)", [$tA]);
foreach ([0, 1] as $allowed) {
    $q("UPDATE role_permissions SET allowed = ? WHERE tenant_id = ? AND role = 'viewer' AND resource = 'alerts' AND action = 'read'", [$allowed, $tA]);
    $reset();
    $notify('exposure', 'for the viewer');
    $run(time() + 61);
    $listed = in_array($viewerId, array_column($http('GET', $api, null, $admin)['json']['users'], 'id'), true);
    $r = $http('PUT', $api, ['email' => ['users' => [$viewerId]]], $admin);
    $ok(count($mails->sent) === $allowed && $listed === (bool) $allowed && $r['status'] === ($allowed ? 200 : 400), 'a chosen user whose role ' . ($allowed ? 'may read alerts gets them' : 'may not read alerts gets none and cannot be chosen') . ": {$r['status']}");
}
$q("DELETE FROM role_permissions WHERE tenant_id = ? AND role = 'viewer' AND resource = 'alerts'", [$tA]);
$cfg(['email' => ['addresses' => ['noc@example.com'], 'users' => [], 'max_per_hour' => 60]]);

// ---------------------------------------------------------------------------------------------
$step('Digest time and quiet hours');
$utc = static fn (string $s, string $z = 'UTC'): int => (new DateTimeImmutable($s, new DateTimeZone($z)))->getTimestamp();
$zone = new DateTimeZone('Europe/Bucharest');
foreach ([['2026-12-22 07:59', '2026-12-21 08:00'], ['2026-12-22 08:00', '2026-12-22 08:00'], ['2026-12-22 23:00', '2026-12-22 08:00'], ['2026-03-29 12:00', '2026-03-29 08:00'], ['2026-10-25 07:00', '2026-10-24 08:00']] as [$at, $due]) {
    $got = Dispatcher::lastDigest('08:00', $zone, $utc($at, 'Europe/Bucharest'));
    $ok($got === $utc($due, 'Europe/Bucharest'), "at {$at} in Bucharest the last digest was due {$due}: " . gmdate('c', $got));
}
$qh = ['enabled' => true, 'start' => '22:00', 'end' => '07:00', 'email' => true, 'webhook' => false, 'danger_bypass' => true];
foreach ([['21:59', false], ['22:00', true], ['23:59', true], ['00:00', true], ['06:59', true], ['07:00', false], ['12:00', false]] as [$at, $in]) {
    $ok(Dispatcher::quiet($qh, 'email', $zone, $utc("2026-12-22 {$at}", 'Europe/Bucharest')) === $in, "quiet hours over midnight at {$at}: " . var_export($in, true));
}
$ok(!Dispatcher::quiet($qh, 'webhook', $zone, $utc('2026-12-22 23:00', 'Europe/Bucharest')) && Dispatcher::quiet(['start' => '09:00', 'end' => '17:00'] + $qh, 'email', $zone, $utc('2026-12-22 16:59', 'Europe/Bucharest')), 'per channel, and within a day');
$cfg(['email' => ['mode' => 'digest', 'digest_time' => '08:00']]);
$reset();
$stamp = static fn (string $title, string $local) => $q('UPDATE notification_outbox SET created_at = ? WHERE title = ?', [gmdate('Y-m-d H:i:s', $utc($local, 'Europe/Bucharest')), $title]);
foreach (['before' => '2026-12-21 15:00', 'night' => '2026-12-22 03:00', 'after' => '2026-12-22 08:00:01'] as $title => $local) {
    $notify('exposure', $title);
    $stamp($title, $local);
}
$ok($run($utc('2026-12-22 07:59', 'Europe/Bucharest')) === 0 || $mails->sent === [], 'no digest before its time');
$run($utc('2026-12-22 08:00:30', 'Europe/Bucharest'));
$ok(count($mails->sent) === 1 && str_contains($mails->sent[0]->subject, 'Daily digest: 2 notifications') && $waiting('email') === ['after'], 'at 08:00 one digest with what came before; the rest waits for tomorrow: ' . ($mails->sent[0]->subject ?? 'nothing'));
$ok($run($utc('2026-12-22 18:00', 'Europe/Bucharest')) === 0, 'no second digest that day');
$run($utc('2026-12-24 02:00', 'Europe/Bucharest'));
$ok(count($mails->sent) === 2 && $log('email')[1]['kind'] === 'digest', 'a digest missed while the worker was down goes out when it is back');
$ok($run($utc('2026-12-25 09:00', 'Europe/Bucharest')) === 0, 'a day without notifications sends nothing');
$cfg(['email' => ['mode' => 'immediate'], 'quiet' => ['enabled' => true, 'start' => '22:00', 'end' => '07:00', 'danger_bypass' => true]]);
$reset();
foreach (['quiet warning' => 'warning', 'quiet critical' => 'danger'] as $title => $sev) {
    $notify('exposure', $title, sev: $sev);
    $stamp($title, '2026-12-22 23:00');
}
$run($utc('2026-12-22 23:30', 'Europe/Bucharest'));
$ok(count($mails->sent) === 1 && str_contains($mails->sent[0]->subject, 'quiet critical') && $waiting('email') === ['quiet warning'], 'in quiet hours only the critical one goes');
$cfg(['quiet' => ['danger_bypass' => false]]);
$notify('exposure', 'held critical', sev: 'danger');
$stamp('held critical', '2026-12-22 23:40');
$ok($run($utc('2026-12-23 06:59', 'Europe/Bucharest')) === 0, 'or none at all');
$run($utc('2026-12-23 07:00', 'Europe/Bucharest'));
$ok(count($mails->sent) === 2 && str_contains($mails->sent[1]->subject, '2 notifications'), 'and the rest together when they end');
foreach (['info', 'danger'] as $sev) {
    foreach ([false, true] as $bypass) {
        $cfg(['quiet' => ['danger_bypass' => $bypass]]);
        $reset();
        $mails->fail = new MailError('connect', 'Could not connect to smtp.example.com:587');
        $notify('exposure', 'retried', sev: $sev);
        $stamp('retried', '2026-12-22 21:57');
        $run($utc('2026-12-22 21:59', 'Europe/Bucharest'));
        $mails->fail = null;
        $goes = $sev === 'danger' && $bypass;
        $ok($run($utc('2026-12-22 22:05', 'Europe/Bucharest')) === (int) $goes && count($mails->sent) === (int) $goes, "a {$sev} retry due in quiet hours " . ($goes ? 'goes' : 'waits') . ', critical ones ' . ($bypass ? 'let through' : 'held'));
        $run($utc('2026-12-23 07:00', 'Europe/Bucharest'));
        $ok(count($mails->sent) === 1, 'and is sent once by their end');
    }
}
$cfg(['quiet' => ['enabled' => false], 'email' => ['enabled' => false]]);

// ---------------------------------------------------------------------------------------------
$step('Webhook: signature, formats, retries, order');
$cfg(['webhook' => ['enabled' => true, 'retries' => 2, 'max_per_hour' => 600]]);
$reset();
$notify('ping_failed', '198.51.100.9 unreachable', 'web-01 failed ping', 'danger', '/ip/detail?id=9', 'ping:198.51.100.9', '198.51.100.9', 'down');
// Outbox rows carry the database's wall clock, so keep the simulated clock well ahead of it while
// this section runs: a one-second margin let slow runs queue rows after $now and $run($now) saw nothing.
$now = time() + 60;
$ok($run($now) === 1, 'one request');
[$p] = $posts();
$body = json_decode($p['body'], true);
$ok($p['method'] === 'POST' && $p['path'] === '/services/' . HOOK_TOKEN && str_starts_with($p['headers']['content-type'], 'application/json'), 'a JSON POST to the stored URL');
$ok(hash_equals('sha256=' . hash_hmac('sha256', $p['headers']['x-roxipam-timestamp'] . '.' . $p['body'], SECRET), $p['headers']['x-roxipam-signature']) && abs(time() - (int) $p['headers']['x-roxipam-timestamp']) < 10, 'the HMAC-SHA256 signature verifies over "<timestamp>.<body>"');
$ok($body['version'] === 1 && $body['event'] === 'notifications' && $body['count'] === 1 && $body['delivery_id'] === $p['headers']['x-roxipam-delivery'] && $body['notifications'][0]['type'] === 'ping_failed' && $body['notifications'][0]['severity'] === 'danger'
    && $body['notifications'][0]['subject'] === '198.51.100.9' && $body['notifications'][0]['url'] === 'https://ipam.example.com/ip/detail?id=9' && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $body['notifications'][0]['occurred_at']) === 1, 'the documented body: ' . $p['body']);
$rows = $log('webhook');
$ok($rows[0]['status'] === 'sent' && (int) $rows[0]['http_status'] === 204 && $rows[0]['target'] === "http://127.0.0.1:{$hookPort}" && $noSecret(json_encode($rows)), 'logged with its status, the target without its path');
$forget();
$answer('503');
$notify('exposure', 'first');
$run($now);
$notify('exposure', 'later');
$rows = $log('webhook');
$ok(end($rows)['status'] === 'pending' && (int) end($rows)['http_status'] === 503 && end($rows)['next_attempt_at'] === gmdate('Y-m-d H:i:s', $now + 30), 'a 503 is tried again after 30 s: ' . json_encode(end($rows)));
$ok($run($now + 10) === 0 && $waiting('webhook') === ['later'], 'the next one waits behind it');
$answer('429 Retry-After: 900');
$run($now + 31);
$rows = $log('webhook');
$ok(end($rows)['next_attempt_at'] === gmdate('Y-m-d H:i:s', $now + 31 + 900), 'Retry-After is honoured');
$answer('204');
$run($now + 1000);
$bodies = array_map(static fn (array $p): array => json_decode($p['body'], true), $posts());
$ok(array_map(static fn (array $b): string => $b['notifications'][0]['title'], $bodies) === ['first', 'first', 'first', 'later'] && count(array_unique(array_column(array_slice($bodies, 0, 3), 'delivery_id'))) === 1, 'in order, every retry with the same delivery id');
$reset();
$answer('500');
$notify('exposure', 'doomed');
$run($now);
$run($now + 3600);
$run($now + 7200);
$rows = $log('webhook');
$ok(count($rows) === 1 && $rows[0]['status'] === 'failed' && (int) $rows[0]['attempts'] === 3 && $rows[0]['payload'] === null && $run($now + 90000) === 0, 'given up after the chosen 2 retries');
$notice = $q('SELECT * FROM notifications WHERE type = ?', [DeliveryConfig::FAILED_TYPE])->fetch();
$ok($notice !== false && $notice['target_url'] === '/settings#notification-delivery' && $noSecret(json_encode($notice)), 'and said once in the app, without the URL');
foreach (['404' => 'HTTP 404', '302 Location: http://169.254.169.254/' => 'redirect'] as $b => $want) {
    $reset();
    $answer((string) $b);
    $notify('exposure', "final {$b}");
    $run($now);
    $rows = $log('webhook');
    $ok($rows[0]['status'] === 'failed' && (int) $rows[0]['attempts'] === 1 && str_contains($rows[0]['error'], $want) && count($posts()) === 1, "{$b}: final, not followed: {$rows[0]['error']}");
}
$reset();
$answer('hang');
$notify('exposure', 'slow');
$t0 = microtime(true);
$run($now);
$rows = $log('webhook');
$ok(microtime(true) - $t0 < 4 && count($rows) === 1 && $rows[0]['status'] === 'pending' && $noSecret($rows[0]['error']), 'a receiver that never answers costs the timeout only: ' . json_encode($rows));
sleep(4);
$reset();
$answer('flood');
$notify('exposure', 'flood');
$now = time() + 60;
$run($now);
$rows = $log('webhook');
$ok(count($rows) === 1 && $rows[0]['status'] === 'sent', 'a huge answer is cut off and only its status counts: ' . json_encode($rows));
$reset();
for ($i = 0; $i < 30; $i++) {
    $notify('exposure', "b{$i}");
}
$run($now);
$ok(array_map(static fn (array $p): int => json_decode($p['body'], true)['count'], $posts()) === [25, 5], '30 notifications are two JSON requests');
$cfg(['webhook' => ['max_per_hour' => 2]]);
$reset();
$answer('503');
$notify('exposure', 'capped');
$run($now);
$run($now + 31);
$ok(count($posts()) === 2 && $run($now + 1000) === 0 && $run($now + 3599) === 0 && count($posts()) === 2, 'retries count towards the hourly cap');
$answer('204');
$ok($run($now + 3601) === 1 && $log('webhook')[0]['status'] === 'sent', 'and go on when there is room again');
$cfg(['webhook' => ['max_per_hour' => 600], 'quiet' => ['enabled' => true, 'start' => '22:00', 'end' => '07:00', 'webhook' => true, 'danger_bypass' => true]]);
$reset();
$answer('503');
$notify('exposure', 'held retry');
$stamp('held retry', '2026-12-22 21:58');
$run($utc('2026-12-22 21:59:50', 'Europe/Bucharest'));
$answer('204');
$notify('exposure', 'critical', sev: 'danger');
$stamp('critical', '2026-12-22 22:10');
$run($utc('2026-12-22 22:11', 'Europe/Bucharest'));
$titles = static fn (): array => array_map(static fn (array $p): string => json_decode($p['body'], true)['notifications'][0]['title'], $posts());
$ok($titles() === ['held retry', 'critical'], 'a retry held by quiet hours does not hold back a critical one: ' . json_encode($titles()));
$run($utc('2026-12-23 07:00', 'Europe/Bucharest'));
$ok($titles() === ['held retry', 'critical', 'held retry'], 'and goes when they end');
$cfg(['webhook' => ['max_per_hour' => 1], 'quiet' => ['enabled' => false]]);
$reset();
for ($i = 0; $i < 30; $i++) {
    $notify('exposure', "c{$i}");
}
$run($now);
$ok(count($posts()) === 1 && count($waiting('webhook')) === 5, 'the hourly cap holds the rest');
$cfg(['webhook' => ['max_per_hour' => 2]]);
$q('UPDATE notification_deliveries SET status = ?, next_attempt_at = ?, payload = ?', ['sending', gmdate('Y-m-d H:i:s', $now + 600), json_encode(['events' => [['id' => 1, 'type' => 'x', 'severity' => 'info', 'title' => 'crashed', 'message' => '', 'target_url' => '', 'subject' => null, 'guest' => null, 'at' => '2026-01-01 00:00:00']]])]);
$ok($run($now + 599) === 0 && $run($now + 601) === 1, 'a delivery cut off by a crash is taken up again when its lease ends');

$hostile = [['id' => 1, 'type' => 'exposure', 'severity' => 'danger', 'title' => '@everyone **bold** [click](https://evil.example)', 'message' => "`x` <@123> <!channel> & <https://evil.example|here>\nline " . str_repeat('*', 2000), 'target_url' => 'https://evil.example/', 'subject' => null, 'guest' => null, 'at' => '2026-12-22 10:00:00']];
$brand = Tenant::run($tA, static fn () => MailBrand::forTenant($tA));
$d = json_decode(Tenant::run($tA, static fn () => Webhook::body('discord', $hostile, 'id', '2026-12-22 10:00:00', $brand)), true);
$e = $d['embeds'][0];
$ok($d['allowed_mentions'] === ['parse' => []] && !str_contains($e['title'], '@everyone') && str_contains($e['title'], '\\*\\*bold\\*\\*') && !preg_match('/(?<!\\\\)[\[*`<]/', $e['title'] . $e['description']) && !isset($e['url']), 'Discord: mentions off, markdown escaped, no foreign link: ' . $e['title']);
$ok(mb_strlen($e['description']) <= 301 && !str_ends_with($e['description'], '\\…') && $e['color'] === 0xE5484D, 'Discord: cut to size without a dangling escape');
$s = json_decode(Tenant::run($tA, static fn () => Webhook::body('slack', $hostile, 'id', '2026-12-22 10:00:00', $brand)), true);
$ok(!preg_match('/[<>]/', json_encode($s, JSON_UNESCAPED_SLASHES)) && str_contains($s['attachments'][0]['text'], '&lt;!channel&gt;') && !isset($s['attachments'][0]['title_link']), 'Slack: control sequences escaped: ' . $s['attachments'][0]['title']);
$big = array_fill(0, 10, ['title' => str_repeat('*_', 200), 'message' => str_repeat('é`', 500)] + $hostile[0]);
$d = json_decode(Tenant::run($tA, static fn () => Webhook::body('discord', $big, 'id', '2026-12-22 10:00:00', $brand)), true);
$ok(array_sum(array_map(static fn (array $e): int => mb_strlen($e['title']) + mb_strlen($e['description']), $d['embeds'])) <= 6000, "ten long notifications stay inside Discord's 6000 characters");
$ok(json_decode(Tenant::run($tA, static fn () => Webhook::body('json', [['title' => "bad \xff byte"] + $hostile[0]], 'id', '2026-12-22 10:00:00', $brand)), true) !== null, 'invalid UTF-8 still makes a valid body');

// ---------------------------------------------------------------------------------------------
$step('Send test, log, purge');
$reset();
$cfg(['webhook' => ['enabled' => false, 'format' => 'discord']]);
$r = $http('POST', "{$api}/test", ['channel' => 'webhook'], $admin);
$p = $posts()[0] ?? null;
$ok($r['status'] === 200 && $r['json']['http_status'] === 204 && isset(json_decode($p['body'], true)['embeds'][0]) && $p['headers']['x-roxipam-event'] === 'test' && $noSecret($r['body']), 'the webhook test posts in the chosen format, with the channel still off: ' . $r['body']);
$answer('403');
$r = $http('POST', "{$api}/test", ['channel' => 'webhook'], $admin);
$ok($r['status'] === 502 && str_contains($r['json']['error'], 'HTTP 403') && $noSecret($r['body']), 'a refused test is a 502 with the reason: ' . $r['body']);
$r = $http('POST', "{$api}/test", ['channel' => 'email', 'to' => 'me@example.com'], $admin);
$ok($r['status'] === 502 && str_contains($r['json']['error'], 'Mail is not set up'), 'an email test without a mail server says so');
foreach ([['channel' => 'sms'], ['channel' => ['webhook']], ['channel' => 'email', 'to' => 'nope'], ['channel' => 'email', 'to' => ['a@example.com']]] as $bad) {
    $ok($http('POST', "{$api}/test", $bad, $admin)['status'] === 400, json_encode($bad) . ' is a 400');
}
$ok($http('POST', "{$api}/test", ['channel' => 'webhook'], $badmin, ['Host: b.example.net'])['status'] === 409, 'a tenant without a webhook: 409');
$r = $http('GET', "{$api}/log?limit=2", null, $admin);
$ok($r['json']['pagination']['total'] === 3 && count($r['json']['deliveries']) === 2 && $r['json']['deliveries'][0]['target'] === 'me@example.com' && !array_key_exists('payload', $r['json']['deliveries'][0]) && $noSecret($r['body']), 'the log is paginated, newest first: ' . $r['body']);
$ok($http('GET', "{$api}/log?channel=webhook&status=failed", null, $admin)['json']['pagination']['total'] === 1 && $http('GET', "{$api}/log?channel[]=x&status=%27", null, $admin)['status'] === 200, 'and filtered');
$ok(str_contains($http('GET', "{$api}/log", null, $operator)['body'], 'm***@example.com') && !str_contains($http('GET', "{$api}/log", null, $operator)['body'], 'me@'), 'addresses are masked for a reader');
$ok($http('GET', "{$api}/log", null, $badmin, ['Host: b.example.net'])['json']['pagination']['total'] === 0, "tenant B's log is its own");
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE action = 'notification_delivery.test'")->fetchColumn() === 3 && $noSecret(json_encode($q('SELECT * FROM audit_log')->fetchAll())), 'every test is audited, no secret in the audit log');
$codes = [];
for ($i = 0; $i < 9; $i++) {
    $codes[] = $http('POST', "{$api}/test", ['channel' => 'webhook'], $admin)['status'];
}
$ok(end($codes) === 429 && array_count_values($codes)[429] === 2, 'the eleventh test in 15 minutes is a 429: ' . json_encode($codes));
$ok((int) $q('SELECT COUNT(*) FROM notifications WHERE type = ?', [DeliveryConfig::FAILED_TYPE])->fetchColumn() === 0, 'a failed test raises no notification');
$q('UPDATE notification_deliveries SET created_at = UTC_TIMESTAMP() - INTERVAL 31 DAY LIMIT 2');
$total = count($log());
$cfg(['webhook' => ['enabled' => true, 'max_per_hour' => 600]]);
$q("INSERT INTO notification_outbox (tenant_id, channel, type, severity, title, created_at) SELECT ?, 'webhook', 'exposure', 'info', CONCAT('w', seq), UTC_TIMESTAMP() FROM seq_1_to_2010", [$tA]);
Tenant::run($tA, Dispatcher::purge(...));
$dropped = $q("SELECT * FROM notification_deliveries WHERE status = 'dropped'")->fetchAll();
$ok(count($log()) === $total - 2 + 1 && count($waiting('webhook')) === 2000 && (int) ($dropped[0]['events'] ?? 0) === 10, 'old log rows go after log_days; beyond 2000 waiting the oldest are dropped, and logged');

// ---------------------------------------------------------------------------------------------
$step('Scans, and the worker end to end');
$reset();
$cfg(['webhook' => ['format' => 'json', 'max_per_hour' => 600]]);
$job = static fn (string $status) => (int) Tenant::run($tA, static fn () => Database::run("INSERT INTO scan_jobs (tenant_id, target, scan_type, status, error_message, progress_text) VALUES (@tenant, '198.51.100.0/24', 'quick', ?, 'boom', 'done')", [$status])->lastInsertRowid);
foreach (['off' => [], 'failed' => ['Scan of 198.51.100.0/24 failed'], 'all' => ['Scan of 198.51.100.0/24 failed', 'Scan of 198.51.100.0/24 completed']] as $mode => $want) {
    $reset();
    $cfg(['scan_alerts' => $mode]);
    foreach (['failed', 'completed'] as $s) {
        $id = $job($s);
        Tenant::run($tA, static fn () => ScanAlerts::finished($id));
    }
    $ok($q('SELECT title FROM notifications ORDER BY id')->fetchAll(PDO::FETCH_COLUMN) === $want, "scan_alerts {$mode}: " . json_encode($want));
}
$reset();
$cfg(['scan_alerts' => 'failed', 'webhook' => ['format' => 'json'], 'email' => ['enabled' => true, 'admins' => true]]);
$smtpPort = $freePort();
$listen([PHP_BINARY, 'tests/stubs/smtp-sink.php', "--listen=127.0.0.1:{$smtpPort}", "--dir={$tmp}/smtp", '--mode=plain'], $smtpPort);
Tenant::run($tA, static fn () => SmtpConfig::save(['host' => '127.0.0.1', 'port' => $smtpPort, 'encryption' => 'none', 'from_address' => 'ipam@example.com'], $tA));
$q("UPDATE scan_jobs SET status = 'completed'");
$job('running');
$notify('ping_failed', 'via the worker', 'x', 'danger');
$q('UPDATE notification_outbox SET created_at = created_at - INTERVAL 2 MINUTE');
[$code, $out] = $sh('bin/worker.php --once', null, $sinkEnv);
for ($i = 0; $i < 100 && (int) $q("SELECT COUNT(*) FROM notification_deliveries WHERE status = 'sent'")->fetchColumn() < 3; $i++) {
    usleep(100_000);
}
$titles = array_merge(...array_map(static fn (array $p): array => array_column(json_decode($p['body'], true)['notifications'], 'title'), $posts()));
$eml = implode("\n", array_map('file_get_contents', glob("{$tmp}/smtp/msg-*.eml") ?: []));
$ok($code === 0 && in_array('via the worker', $titles, true) && in_array('Scan of 198.51.100.0/24 failed', $titles, true), "bin/worker.php sends the webhook, the interrupted scan included: {$out} " . json_encode($titles));
$ok(count(glob("{$tmp}/smtp/msg-*.eml") ?: []) === 2 && str_contains($eml, 'via the worker') && str_contains($eml, 'multipart/alternative'), "and the mail through the tenant's own SMTP, one per recipient");

// ---------------------------------------------------------------------------------------------
$step('Schema version 15: the old discord_webhook setting');
$discord = 'https://discord.example.com/api/webhooks/1/' . HOOK_TOKEN;
foreach (['notify_delivery', 'notify_delivery_url', 'notify_delivery_secret'] as $k) {
    $q('DELETE FROM tenant_settings WHERE `key` = ?', [$k]);
}
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'discord_webhook', ?), (?, 'discord_webhook', 'http://10.0.0.1/x')", [$tA, $discord, $tB]);
[$code, $out] = $sh('database/migrate.php');
$c = Tenant::run($tA, DeliveryConfig::load(...));
$ok($code === 0 && Tenant::run($tA, DeliveryConfig::url(...)) === $discord && $c['webhook']['format'] === 'discord' && $c['webhook']['enabled'] === false && $setting($tA, 'discord_webhook') === false && $noSecret($out), 'becomes the sealed webhook URL, turned off, and is not printed');
$ok($setting($tB, 'discord_webhook') === 'http://10.0.0.1/x', 'a value that is not allowed is left alone');
[$code, $out] = $sh('database/migrate.php --down 14');
$ok($code === 0 && $setting($tA, 'discord_webhook') === $discord && $setting($tA, 'notify_delivery_url') === false && $q("SHOW TABLES LIKE 'notification_deliveries'")->fetch() === false && $noSecret($out), '--down 11 puts it back and drops the tables: ' . trim($out));
[$code] = $sh('database/migrate.php');
$ok($code === 0 && Tenant::run($tA, DeliveryConfig::url(...)) === $discord, 'and up again moves it again');

$renderState = null;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--render-state=')) {
        $renderState = substr($arg, 15);
    }
}
if ($renderState !== null) {
    $step('Render check: waiting for Chromium (tests/notification-delivery-render-check.mjs)');
    $q('DELETE FROM auth_throttle');
    $reset();
    $cfg(['email' => ['enabled' => true, 'addresses' => ['noc@example.com'], 'users' => [$viewerId]], 'webhook' => ['enabled' => true, 'url' => $hookUrl, 'format' => 'json']]);
    $notify('exposure', 'New exposure: 198.51.100.40 port 3306 <img src=x onerror=alert(1)>', 'x', 'danger');
    $answer('404');
    $run(time() + 90);
    $answer('204');
    file_put_contents($renderState, json_encode(['base' => $base, 'admin' => $admin, 'operator' => $operator, 'secrets' => [HOOK_TOKEN]]));
    for ($i = 0; $i < 360 && is_file($renderState) && filesize($renderState) > 0; $i++) {
        usleep(500_000);
        clearstatcache();
    }
    $ok(!is_file($renderState) || filesize($renderState) === 0, 'the render check finished within 3 minutes');
}

$appLog = (string) @file_get_contents("{$tmp}/app.log") . (string) @file_get_contents("{$tmp}/check.log");
$errors = array_filter(explode("\n", $appLog), static fn ($l) => preg_match('/PHP (Fatal|Warning|Notice|Deprecated)|TenantScopeError|\[500\]|Could not queue|Failed to (create|log)/', $l));
$ok($errors === [], 'no PHP error, 500 or tenant guard error in the logs: ' . implode(' | ', array_slice($errors, 0, 3)));
$ok($noSecret((string) preg_replace('#/services/\S+#', '', $appLog)), 'no secret in the app log');

fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
