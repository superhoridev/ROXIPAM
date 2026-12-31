<?php

declare(strict_types=1);

/*
 * Hypervisor integrations, adversarially: the real app (php -S, tenant guard enforcing) against
 * tests/fake-proxmox.php and tests/stubs/virtualizor-api.php made to behave like hostile or
 * compromised hypervisors, on a fresh database. Each block maps to a mitigation in
 * docs/developers/hypervisor-security.md:
 *
 *   egress policy (metadata, link-local, loopback, embedded IPv4, allowlists, ports, DNS pinning,
 *   sync budget) -> SSRF through the API (forms, a re-pointed stored row, redirects) -> credentials
 *   echoed back on 401/403 never reach a response, the database, a notification or a log ->
 *   roles, CSRF and tenants on every hypervisor route -> hostile strings stored raw (the browser
 *   check renders them) -> power actions: failure leaves state alone, audited, rate limited ->
 *   hostile vmids and node names never reach an API path -> input validation -> giant, deep,
 *   slow and header-flood answers -> address floods -> scheduled-sync backoff -> guest features
 *   (schema v7): power and console switches off on new servers, the detail panel against wrong
 *   types, echoed credentials, 401/403/500, timeouts, redirects and giant answers, the stats
 *   cache, lock and rate limit, console targets through the egress policy, note and tag writes
 *   (validation, audit, failure leaves state), Virtualizor power/console/notes/tags, and the
 *   request allowlists that keep every destructive call out of both clients.
 *
 *   scripts/check-hypervisor-security.sh     (throwaway MariaDB in Docker; also the repo secret scan
 *                                             and the browser render check)
 *   php tests/hypervisor-security.php        (DB_* must point at a missing or empty database;
 *                                             needs free 127.0.0.1:4085 for the Virtualizor stub)
 *
 * With --render-state=<file> it leaves the app running after the checks, writes {base, cookie,
 * ip_id} to that file and waits until the file is deleted, for tests/hypervisor-render-check.mjs.
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
require $root . '/bootstrap.php';

use App\Hypervisor\Sealer;
use App\Support\TenantGuard;
use App\Support\Uuid;

const PASSWORD = 'hv-security-pass-1';
const SECRET = '11111111-2222-4333-8444-555555555555';
const NARROW_SECRET = '33333333-4444-4555-8666-777777777777';
const VKEY = 'vkeyHostileTest01';
const VPASS = 'vpassHostileTest02';
const XSS = '<img src=x onerror="window.__xss=(window.__xss||0)+1">';

$renderState = null;
foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--render-state=')) {
        $renderState = substr($arg, 15);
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
$secretKey = base64_encode(random_bytes(32));
$_ENV['DEPLOY_SECRET_KEY'] = $secretKey;
$appEnv = [
    'TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => $secretKey, 'APP_KEY' => base64_encode(random_bytes(32)),
    'PROXMOX_TIMEOUT' => '2', 'HYPERVISOR_ALLOW_LOOPBACK' => 'true', 'VIRTUALIZOR_VERIFY_TLS' => 'false',
];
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
/** Runs PHP code in a fresh process with only $env set (besides PATH/DB), returning its decoded JSON output. */
$unit = static function (string $code, array $env = []) use ($root): mixed {
    $file = tempnam(sys_get_temp_dir(), 'hv-unit') . '.php';
    file_put_contents($file, "<?php\nrequire " . var_export($root . '/bootstrap.php', true) . ";\n" . $code);
    $prefix = '';
    foreach ($env as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $out = (string) shell_exec('env -u HYPERVISOR_ALLOW_LOOPBACK -u HYPERVISOR_ALLOWED_NETWORKS -u HYPERVISOR_ALLOWED_PORTS ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($file) . ' 2>&1');
    @unlink($file);
    $json = json_decode($out, true);
    if ($json === null) {
        fwrite(STDOUT, "  unit output: {$out}\n");
    }
    return $json;
};
$guardLog = $root . '/' . TenantGuard::LOG_FILE;
$guardLogStart = is_file($guardLog) ? filesize($guardLog) : 0;
$tmp = sys_get_temp_dir() . '/roxipam-hvsec-' . getmypid();
@mkdir($tmp);

// ---------------------------------------------------------------------------------------------
$step('Egress policy: what the panel may connect to (no DNS needed)');
$probs = $unit(<<<'PHP'
use App\Hypervisor\Egress;
$out = [];
foreach (['169.254.169.254', '169.254.170.2', '100.100.100.200', '168.63.129.16', '192.0.0.192', '0.0.0.0', '0.1.2.3', '224.0.0.1', '239.255.255.250',
          '255.255.255.255', '240.0.0.1', '::', 'fe80::1', 'ff02::1', 'fd00:ec2::254', 'fd20:ce::254', '::ffff:169.254.169.254', '::169.254.169.254',
          '64:ff9b::a9fe:a9fe', '2002:a9fe:a9fe::1', '127.0.0.1', '127.1.2.3', '::1', '::ffff:127.0.0.1',
          '10.0.0.5', '172.16.0.1', '192.168.1.1', '100.64.0.1', 'fd12:3456::1', '192.0.2.10', '2001:db8::1', '198.51.100.7'] as $ip) {
    $out[$ip] = Egress::addressProblem($ip);
}
$out['host:metadata.google.internal'] = Egress::hostProblem('metadata.google.internal', 443);
$out['host:METADATA'] = Egress::hostProblem('METADATA', 443);
$out['host:localhost'] = Egress::hostProblem('localhost', 8006);
$out['host:api.localhost.'] = Egress::hostProblem('api.localhost.', 8006);
$out['host:[::1]'] = Egress::hostProblem('[::1]', 8006);
$out['check:nx'] = Egress::check('nx-' . bin2hex(random_bytes(6)) . '.invalid', 8006);
$name = gethostname();
$out['own-hostname'] = [$name, @gethostbynamel($name) ?: [], Egress::check($name, 8006)];
echo json_encode($out);
PHP);
$blockedAlways = ['169.254.169.254', '169.254.170.2', '100.100.100.200', '168.63.129.16', '192.0.0.192', '0.0.0.0', '0.1.2.3', '224.0.0.1', '239.255.255.250', '255.255.255.255',
    '240.0.0.1', '::', 'fe80::1', 'ff02::1', 'fd00:ec2::254', 'fd20:ce::254', '::ffff:169.254.169.254', '::169.254.169.254', '64:ff9b::a9fe:a9fe', '2002:a9fe:a9fe::1'];
foreach ($blockedAlways as $ip) {
    $ok(is_string($probs[$ip] ?? null), "{$ip} is refused: " . json_encode($probs[$ip] ?? null));
}
foreach (['127.0.0.1', '127.1.2.3', '::1', '::ffff:127.0.0.1'] as $ip) {
    $ok(str_contains((string) ($probs[$ip] ?? ''), 'loopback'), "{$ip} is refused as loopback by default: " . json_encode($probs[$ip] ?? null));
}
foreach (['10.0.0.5', '172.16.0.1', '192.168.1.1', '100.64.0.1', 'fd12:3456::1', '192.0.2.10', '2001:db8::1', '198.51.100.7'] as $ip) {
    $ok(array_key_exists($ip, $probs) && $probs[$ip] === null, "{$ip} (private or public) is allowed by default: " . json_encode($probs[$ip] ?? 'missing'));
}
foreach (['host:metadata.google.internal', 'host:METADATA', 'host:localhost', 'host:api.localhost.', 'host:[::1]'] as $k) {
    $ok(is_string($probs[$k] ?? null), "{$k} is refused before any DNS lookup: " . json_encode($probs[$k] ?? null));
}
$ok(($probs['check:nx']['ok'] ?? true) === false && str_contains((string) ($probs['check:nx']['error'] ?? ''), 'Cannot resolve'), 'a name that does not resolve is refused: ' . json_encode($probs['check:nx'] ?? null));
[$hn, $hnIps, $hnCheck] = $probs['own-hostname'] ?? [null, [], null];
if (array_filter($hnIps, static fn ($ip) => str_starts_with($ip, '127.'))) {
    $ok(($hnCheck['ok'] ?? true) === false && str_contains((string) ($hnCheck['error'] ?? ''), 'resolves to'), "this machine's name ({$hn}) resolves to loopback and is refused after resolution: " . json_encode($hnCheck));
} else {
    fwrite(STDOUT, "  (this machine's name does not resolve to loopback here; the resolve-then-refuse path is covered by the allowlist checks below)\n");
}

$probs = $unit(<<<'PHP'
use App\Hypervisor\Egress;
echo json_encode([
    'lo' => Egress::addressProblem('127.0.0.1'), 'lo6' => Egress::addressProblem('::1'), 'meta' => Egress::addressProblem('169.254.169.254'),
    'pin' => Egress::check('localhost', 8006),
]);
PHP, ['HYPERVISOR_ALLOW_LOOPBACK' => 'true']);
$ok($probs['lo'] === null && $probs['lo6'] === null && is_string($probs['meta']), 'HYPERVISOR_ALLOW_LOOPBACK=true allows loopback, never metadata: ' . json_encode($probs));
$pin = $probs['pin']['resolve'][0] ?? '';
$ok(($probs['pin']['ok'] ?? false) && str_starts_with($pin, 'localhost:8006:') && str_contains($pin, '127.0.0.1'),
    'a host name is pinned to the addresses it was checked with (CURLOPT_RESOLVE): ' . json_encode($probs['pin']));

$probs = $unit(<<<'PHP'
use App\Hypervisor\Egress;
echo json_encode([
    'in' => Egress::addressProblem('192.0.2.10'), 'in6' => Egress::addressProblem('2001:db8::1'), 'mapped' => Egress::addressProblem('::ffff:192.0.2.10'),
    'out' => Egress::addressProblem('198.51.100.1'), 'private' => Egress::addressProblem('10.0.0.5'), 'meta' => Egress::addressProblem('169.254.169.254'),
    'port_ok' => Egress::hostProblem('192.0.2.10', 8006), 'port_bad' => Egress::hostProblem('192.0.2.10', 22),
    'name_out' => Egress::check('localhost', 8006),
]);
PHP, ['HYPERVISOR_ALLOWED_NETWORKS' => '192.0.2.0/24, 2001:db8::/32', 'HYPERVISOR_ALLOWED_PORTS' => '8006,4085,443', 'HYPERVISOR_ALLOW_LOOPBACK' => 'true']);
$ok($probs['in'] === null && $probs['in6'] === null && $probs['mapped'] === null, 'HYPERVISOR_ALLOWED_NETWORKS lets its ranges through: ' . json_encode($probs));
$ok(str_contains((string) $probs['out'], 'HYPERVISOR_ALLOWED_NETWORKS') && str_contains((string) $probs['private'], 'HYPERVISOR_ALLOWED_NETWORKS'), 'and refuses everything else, private ranges included');
$ok(is_string($probs['meta']) && !str_contains($probs['meta'], 'ALLOWED'), 'metadata stays refused for its own reason');
$ok($probs['port_ok'] === null && str_contains((string) $probs['port_bad'], 'HYPERVISOR_ALLOWED_PORTS'), 'HYPERVISOR_ALLOWED_PORTS: 8006 allowed, 22 refused');
$ok(($probs['name_out']['ok'] ?? true) === false && str_contains((string) ($probs['name_out']['error'] ?? ''), 'resolves to'),
    'a name is checked by what it resolves to (localhost -> 127.0.0.1, outside the allowlist): ' . json_encode($probs['name_out']));

$probs = $unit(<<<'PHP'
use App\Hypervisor\Transport;
$r = Transport::withBudget(1, static function () {
    sleep(2);
    return Transport::send(['host' => '192.0.2.1', 'port' => 8006, 'url' => 'https://192.0.2.1:8006/', 'timeout' => 10, 'verify' => false]);
});
$depth = Transport::json(str_repeat('[', 200) . str_repeat(']', 200));
$attr = [];
foreach ([['App\Proxmox\Client', 'request', 'server'], ['App\Virtualizor\Client', 'fetchAll', 'server'], ['App\Hypervisor\Transport', 'send', 'req'], ['App\Proxmox\Client', 'test', 'server'], ['App\Virtualizor\Client', 'sso', 'server']] as [$c, $m, $p]) {
    foreach ((new ReflectionMethod($c, $m))->getParameters() as $param) {
        if ($param->getName() === $p) {
            $attr["{$c}::{$m}"] = count($param->getAttributes('SensitiveParameter')) === 1;
        }
    }
}
$sso = [
    'same' => App\Virtualizor\Client::onServer('https://panel.example.com:4085/sess123/index.php?as=1', 'panel.example.com'),
    'other' => App\Virtualizor\Client::onServer('https://evil.example.net/login', 'panel.example.com'),
    'http' => App\Virtualizor\Client::onServer('http://panel.example.com:4085/x', 'panel.example.com'),
    'js' => App\Virtualizor\Client::onServer('javascript:alert(1)//panel.example.com', 'panel.example.com'),
    'userinfo' => App\Virtualizor\Client::onServer('https://panel.example.com@evil.example.net/', 'panel.example.com'),
    'v6' => App\Virtualizor\Client::onServer('https://[2001:db8::5]:4085/x', '2001:db8::5'),
];
echo json_encode(['sso' => $sso, 'budget' => $r, 'depth' => $depth, 'attr' => $attr, 'backoff' => [
    'new' => App\Hypervisor\Backoff::due(['failing_since' => null, 'last_sync_at' => '2026-01-01 00:00:00']),
    'first' => App\Hypervisor\Backoff::due(['failing_since' => '2026-01-01 00:00:00', 'last_sync_at' => '2026-01-01 00:00:00'], strtotime('2026-01-01 00:00:01 UTC')),
    'wait' => App\Hypervisor\Backoff::due(['failing_since' => '2026-01-01 00:00:00', 'last_sync_at' => '2026-01-01 01:00:00'], strtotime('2026-01-01 01:30:00 UTC')),
    'again' => App\Hypervisor\Backoff::due(['failing_since' => '2026-01-01 00:00:00', 'last_sync_at' => '2026-01-01 01:00:00'], strtotime('2026-01-01 02:00:00 UTC')),
    'cap' => App\Hypervisor\Backoff::due(['failing_since' => '2025-01-01 00:00:00', 'last_sync_at' => '2026-01-01 00:00:00'], strtotime('2026-01-01 06:00:01 UTC')),
]]);
PHP);
$ok(($probs['budget']['kind'] ?? '') === 'budget', 'a request after the sync budget ran out is not sent: ' . json_encode($probs['budget'] ?? null));
$ok(array_key_exists('depth', $probs) && $probs['depth'] === null, 'JSON nested deeper than 64 levels is refused, not parsed');
$ok(count(array_filter($probs['attr'] ?? [])) === 5, 'credential-carrying parameters are #[SensitiveParameter], kept out of stack traces: ' . json_encode($probs['attr'] ?? null));
$sso = $probs['sso'] ?? [];
$ok(($sso['same'] ?? false) && ($sso['v6'] ?? false) && !($sso['other'] ?? true) && !($sso['http'] ?? true) && !($sso['js'] ?? true) && !($sso['userinfo'] ?? true),
    'a Virtualizor SSO link is followed only over https to the panel itself: ' . json_encode($sso));
$b = $probs['backoff'] ?? [];
$ok(($b['new'] ?? false) && ($b['first'] ?? false) && !($b['wait'] ?? true) && ($b['again'] ?? false) && ($b['cap'] ?? false),
    'scheduled-sync backoff: due when healthy and on the first failure, waits as long as it has been failing, capped at 6 h: ' . json_encode($b));

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, admin, viewer/operator/client, a second admin; tenant B with its own Proxmox server');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php hv-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tid = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$hash = password_hash(PASSWORD, PASSWORD_DEFAULT);
foreach (['hv-viewer' => 'viewer', 'hv-operator' => 'operator', 'hv-client' => 'client', 'hv-admin2' => 'admin', 'hv-admin3' => 'admin', 'hv-admin4' => 'admin', 'hv-admin5' => 'admin'] as $u => $role) {
    $q('INSERT INTO users (uuid, tenant_id, username, password_hash, role) VALUES (?, ?, ?, ?, ?)', [Uuid::v4(), $tid, $u, $hash, $role]);
}
$q("INSERT INTO subnets (tenant_id, cidr, name) VALUES (?, '192.0.2.0/24', 'TEST-NET-1')", [$tid]);
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'virtualizor_sync_interval', '0') ON DUPLICATE KEY UPDATE value = '0'", [$tid]);
$q("INSERT INTO settings (`key`, value) VALUES ('virtualizor_verify_tls', 'false') ON DUPLICATE KEY UPDATE value = VALUES(value)");
$q("INSERT INTO tenants (uuid, slug, name, status) VALUES (?, 'tenant-b', 'Tenant B', 'active')", [Uuid::v4()]);
$tidB = (int) $pdo->lastInsertId();
$q("INSERT INTO virtualizor_servers (tenant_id, source, provider, name, host, token_name, verify_tls) VALUES (?, 'ui', 'proxmox', 'pve-b', 'pve-shared.example.com', 'b@pve!sync', 0)", [$tidB]);
$sidB = (int) $pdo->lastInsertId();
$q("INSERT INTO virtualizor_vps (tenant_id, server_id, vpsid, vps_name, node, virt, state, first_seen_at, last_synced_at) VALUES (?, ?, '100', 'b-guest', 'pve1', 'qemu', 'running', UTC_TIMESTAMP(), UTC_TIMESTAMP())", [$tidB, $sidB]);
$guestB = (int) $pdo->lastInsertId();
$q("INSERT INTO virtualizor_servers (tenant_id, source, provider, name, host, last_sync_status, last_sync_error) VALUES (?, 'ui', 'virtualizor', 'virt-b', 'virt-b.example.com', 'failed', 'B-ONLY-ERROR-MARKER')", [$tidB]);

// ---------------------------------------------------------------------------------------------
$step('Start the hostile fake Proxmox, the Virtualizor stub and the app');
$probe = stream_socket_server('tcp://127.0.0.1:0');
$fakePort = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
fclose($probe);
$state = "{$tmp}/state.json";
$reqLog = "{$tmp}/requests.log";
$fake = proc_open(
    'exec env GIANT_MB=64 ' . escapeshellarg(PHP_BINARY) . " tests/fake-proxmox.php --listen=127.0.0.1:{$fakePort} --state=" . escapeshellarg($state) . ' --log=' . escapeshellarg($reqLog) . ' --init',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/fake.out", 'a'], 2 => ['file', "{$tmp}/fake.out", 'a']],
    $fakePipes,
    $root
);
$vpsFile = "{$tmp}/vps.json";
$setVps = static fn (array $cfg) => file_put_contents($vpsFile, json_encode($cfg, JSON_UNESCAPED_SLASHES));
$setVps([VKEY => [['vpsid' => 301, 'hostname' => 'vps301.example.com', 'ips' => ['192.0.2.60']]]]);
$stubLog = "{$tmp}/stub-requests.log";
$stub = proc_open(
    'exec env STUB_VPS_FILE=' . escapeshellarg($vpsFile) . ' STUB_LOG=' . escapeshellarg($stubLog) . ' ' . escapeshellarg(PHP_BINARY) . ' tests/stubs/virtualizor-api.php --tls',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/stub.out", 'a'], 2 => ['file', "{$tmp}/stub.out", 'a']],
    $stubPipes,
    $root
);
$port = random_int(20000, 40000);
$base = "http://127.0.0.1:{$port}";
$appLog = "{$tmp}/app.log";
$envPrefix = '';
foreach ($appEnv + ['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => $base] as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg($v) . ' ';
}
$server = proc_open(
    'exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -d log_errors=1 -d error_log=' . escapeshellarg($appLog) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', $appLog, 'a'], 2 => ['file', $appLog, 'a']],
    $serverPipes,
    $root
);
register_shutdown_function(static function () use ($server, $fake, $stub, $tmp): void {
    foreach ([$server, $fake, $stub] as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    array_map('unlink', glob("{$tmp}/*") ?: []);
    @rmdir($tmp);
});
for ($i = 0; $i < 200 && (!@fsockopen('127.0.0.1', $port) || !@fsockopen('127.0.0.1', $fakePort) || !@fsockopen('127.0.0.1', 4085)); $i++) {
    usleep(100_000);
}

/** @return array{status: int, body: string, json: mixed, secs: float} */
$http = static function (string $method, string $path, ?array $body = null, ?string $cookie = null, array $extra = ['X-Requested-With: XMLHttpRequest'], int $timeout = 120) use ($base): array {
    $headers = array_merge(['Accept: application/json'], $extra);
    if ($cookie !== null) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    $ctx = stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body === null ? null : json_encode($body),
        'ignore_errors' => true, 'timeout' => $timeout, 'follow_location' => 0,
    ]]);
    $started = microtime(true);
    $resp = @file_get_contents($base . $path, false, $ctx);
    $status = 0;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        }
    }
    return ['status' => $status, 'body' => (string) $resp, 'json' => json_decode((string) $resp, true), 'secs' => microtime(true) - $started, 'headers' => $http_response_header ?? []];
};
$login = static function (string $user) use ($http): ?string {
    $r = $http('POST', '/api/auth/login', ['username' => $user, 'password' => PASSWORD]);
    foreach ($r['headers'] as $line) {
        if (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            return $m[1];
        }
    }
    return null;
};
$admin = $login('hv-admin');
$ok($admin !== null, 'admin logs in') || exit(1);
$as = static fn (string $method, string $path, ?array $body = null, array $extra = ['X-Requested-With: XMLHttpRequest']) => $http($method, $path, $body, $admin, $extra);
$setState = static function (callable $fn) use ($state): void {
    $s = json_decode((string) file_get_contents($state), true);
    $fn($s);
    file_put_contents($state, json_encode($s, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
};
$fault = static fn (array $faults) => $setState(static function (array &$s) use ($faults): void { $s['faults'] = $faults; });
$reqCount = static fn (string $needle = '') => count(array_filter(explode("\n", (string) @file_get_contents($reqLog)), static fn ($l) => $l !== '' && ($needle === '' || str_contains($l, $needle))));
$form = static fn (array $over = []) => $over + ['name' => 'pve-lab', 'host' => "127.0.0.1:{$fakePort}", 'token_id' => 'roxipam@pve!sync', 'secret' => SECRET, 'verify_tls' => false];
$vform = static fn (array $over = []) => $over + ['name' => 'virt-lab', 'host' => '127.0.0.1', 'key' => VKEY, 'pass' => VPASS];

// ---------------------------------------------------------------------------------------------
$step('SSRF through the API: forms refuse metadata, link-local and embedded addresses');
$before = $reqCount();
foreach (['169.254.169.254', '[::ffff:169.254.169.254]:8006', '[fe80::1]:8006', 'metadata.google.internal', '100.100.100.200:443', '0.0.0.0:8006', '[::]:8006'] as $h) {
    $r = $as('POST', '/api/proxmox/servers', $form(['name' => 'evil', 'host' => $h]));
    $ok($r['status'] === 422 && str_contains((string) ($r['json']['error'] ?? ''), 'Refused to contact'), "Proxmox server at {$h} is refused ({$r['status']} " . ($r['json']['error'] ?? $r['body']) . ')');
    $r = $as('POST', '/api/proxmox/servers/test', $form(['name' => 'evil', 'host' => $h]));
    $ok($r['status'] === 422, "Test against {$h} is refused before any request ({$r['status']})");
}
foreach (['169.254.169.254', 'fd00:ec2::254', 'metadata', '224.0.0.251'] as $h) {
    $r = $as('POST', '/api/virtualizor/servers', $vform(['name' => 'evil', 'host' => $h]));
    $ok($r['status'] === 422 && str_contains((string) ($r['json']['error'] ?? ''), 'Refused to contact'), "Virtualizor server at {$h} is refused ({$r['status']})");
}
$ok($reqCount() === $before, 'none of those reached the fake API');

$r = $as('POST', '/api/proxmox/servers', $form());
$ok($r['status'] === 201, "a server on an allowed address is added ({$r['status']} {$r['body']})") || exit(1);
$sid = (int) $r['json']['id'];
$r = $as('POST', '/api/virtualizor/servers', $vform());
$ok($r['status'] === 201, "a Virtualizor server is added ({$r['status']} {$r['body']})") || exit(1);
$vid = (int) $r['json']['id'];
$r = $as('POST', '/api/proxmox/sync');
$ok($r['status'] === 200, "first Proxmox sync ok ({$r['status']})");
$r = $as('POST', '/api/virtualizor/sync');
$ok($r['status'] === 200, "first Virtualizor sync ok ({$r['status']} " . substr($r['body'], 0, 300) . ')');

$step('Power and console are off on every new server; an admin turns them on per server');
$sw = $q('SELECT id, provider, power_enabled, console_enabled FROM virtualizor_servers WHERE id IN (?, ?) ORDER BY id', [$sid, $vid])->fetchAll();
$ok(count($sw) === 2 && array_sum(array_map(static fn ($r) => (int) $r['power_enabled'] + (int) $r['console_enabled'], $sw)) === 0, 'both new servers start with power and console off: ' . json_encode($sw));
$pg = (int) $q("SELECT id FROM virtualizor_vps WHERE server_id = ? AND vpsid = '102'", [$sid])->fetchColumn();
$vg = (int) $q("SELECT id FROM virtualizor_vps WHERE server_id = ? AND vpsid = '301'", [$vid])->fetchColumn();
$before = $reqCount();
$r1 = $as('POST', "/api/proxmox/guests/{$pg}/power", ['action' => 'start']);
$r2 = $as('POST', "/api/proxmox/guests/{$pg}/console");
$r3 = $as('POST', "/api/virtualizor/guests/{$vg}/power", ['action' => 'start']);
$r4 = $as('POST', "/api/virtualizor/guests/{$vg}/console");
$ok([$r1['status'], $r2['status'], $r3['status'], $r4['status']] === [403, 403, 403, 403], 'power and console refused on both providers while off (' . implode(',', [$r1['status'], $r2['status'], $r3['status'], $r4['status']]) . ')');
$ipV = (int) $q("SELECT id FROM ip_addresses WHERE tenant_id = ? AND ip = '192.0.2.60'", [$tid])->fetchColumn();
$r = $as('POST', "/api/virtualizor/sso/{$ipV}");
$ok($r['status'] === 200 && ($r['json']['sso'] ?? true) === false && str_contains((string) ($r['json']['reason'] ?? ''), 'Console access is turned off') && !str_contains((string) ($r['json']['url'] ?? ''), 'stubtoken'),
    'the IP page\'s Virtualizor SSO hands out no session while console is off, only the panel link');
$ssoBefore = substr_count((string) @file_get_contents($stubLog), "sso \n");
$r = $as('POST', "/api/virtualizor/servers/{$vid}/sso");
$ok($r['status'] === 200 && ($r['json']['sso'] ?? true) === false && ($r['json']['url'] ?? '') === 'https://127.0.0.1:4085/' && str_contains((string) ($r['json']['reason'] ?? ''), 'Console access is turned off'),
    "nor does a server row's Login: the panel's login page, with why: {$r['body']}");
$ok(substr_count((string) @file_get_contents($stubLog), "sso \n") === $ssoBefore, 'and the panel was not asked for a session');
$ok($reqCount() === $before, 'nothing reached the fake Proxmox');
$r = $as('PUT', "/api/proxmox/servers/{$sid}", $form(['power_enabled' => true, 'console_enabled' => true]));
$r2 = $as('PUT', "/api/virtualizor/servers/{$vid}", $vform(['power_enabled' => true, 'console_enabled' => true]));
$ok($r['status'] === 200 && $r2['status'] === 200 && (int) $q('SELECT SUM(power_enabled + console_enabled) FROM virtualizor_servers WHERE id IN (?, ?)', [$sid, $vid])->fetchColumn() === 4, 'turned on for both servers');

$step('SSRF: a stored server re-pointed at the metadata address (row edited, credentials re-sealed) is refused at request time');
$q('UPDATE virtualizor_servers SET host = ?, credentials = ? WHERE id = ?', ['169.254.169.254', Sealer::seal(Sealer::ad('proxmox', $sid, '169.254.169.254'), ['token_id' => 'roxipam@pve!sync', 'secret' => SECRET]), $sid]);
$r = $as('POST', '/api/proxmox/sync');
$err = (string) $q('SELECT last_sync_error FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn();
$ok($r['status'] === 502 && str_contains($err, 'Refused to contact') && str_contains($err, 'link-local'), "the sync fails with the refusal, nothing sent: {$err}");
$q('UPDATE virtualizor_servers SET host = ?, credentials = ?, last_sync_status = NULL, failing_since = NULL WHERE id = ?', ['127.0.0.1', Sealer::seal(Sealer::ad('proxmox', $sid, '127.0.0.1'), ['token_id' => 'roxipam@pve!sync', 'secret' => SECRET]), $sid]);

$step('SSRF: redirects are never followed');
$fault(['GET /version' => "redirect:https://127.0.0.1:{$fakePort}/api2/json/nodes"]);
$before = $reqCount('/nodes');
$r = $as('POST', "/api/proxmox/test/{$sid}");
$ok(($r['json']['ok'] ?? true) === false && str_contains((string) ($r['json']['error'] ?? ''), 'HTTP 302'), 'a 302 is reported, not followed: ' . ($r['json']['error'] ?? $r['body']));
$ok($reqCount('/nodes') === $before, 'the redirect target was never requested');
$fault(['GET /cluster/resources' => 'redirect:https://169.254.169.254/latest/meta-data/iam/security-credentials/']);
$r = $as('POST', '/api/proxmox/sync');
$ok($r['status'] === 502 && str_contains(json_encode($r['json']), 'HTTP 302'), 'a sync redirected to the metadata service fails with HTTP 302');
$fault([]);
$setVps(['_fault' => 'redirect:https://169.254.169.254/latest/meta-data/', VKEY => [['vpsid' => 301, 'hostname' => 'vps301.example.com', 'ips' => ['192.0.2.60']]]]);
$r = $as('POST', '/api/virtualizor/sync');
$ok($r['status'] === 502 && str_contains(json_encode($r['json']), 'HTTP 302'), 'a Virtualizor panel that redirects is reported as HTTP 302: ' . substr($r['body'], 0, 300));

// ---------------------------------------------------------------------------------------------
$step('Credentials echoed back by a hostile API never leave the server');
$setVps(['_fault' => 'echo', VKEY => []]);
$r = $as('POST', '/api/virtualizor/sync');
$vErr = (string) $q('SELECT last_sync_error FROM virtualizor_servers WHERE id = ?', [$vid])->fetchColumn();
$ok($r['status'] === 502 && str_contains($vErr, '[redacted]'), "Virtualizor echo: the error is kept, scrubbed: {$vErr}");
$fault(['GET /cluster/resources' => 'echo-auth', 'GET /version' => 'echo-auth']);
$r = $as('POST', '/api/proxmox/sync');
$pErr = (string) $q('SELECT last_sync_error FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn();
$ok($r['status'] === 502 && str_contains($pErr, 'HTTP 401') && str_contains($pErr, '[redacted]'), "Proxmox echo on a 401: the error is kept, scrubbed: {$pErr}");
$t = $as('POST', '/api/proxmox/servers/test', $form(['secret' => '99999999-0000-4000-8000-000000000000']));
$ok(($t['json']['ok'] ?? true) === false && !str_contains($t['body'], '99999999-0000-4000-8000-000000000000'), 'Test with a typed secret: the 401 echo is scrubbed in the answer');
$t2 = $as('POST', "/api/proxmox/test/{$sid}");
$fault(['GET /version' => 'echo-reason']);
$t3 = $as('POST', "/api/proxmox/test/{$sid}");
$ok(($t3['json']['ok'] ?? true) === false && str_contains((string) ($t3['json']['error'] ?? ''), 'HTTP 401') && !str_contains($t3['body'], substr(SECRET, 0, 8)),
    'a 401 whose long status line ends in the secret: no part of the secret survives (the whole line is scrubbed before it is cut)');
$t2['body'] .= $t3['body'];
$fault([]);
$setVps([VKEY => [['vpsid' => 301, 'hostname' => 'vps301.example.com', 'ips' => ['192.0.2.60']]]]);
$surfaces = [
    'sync answers' => $r['body'] . $t['body'] . $t2['body'],
    'server lists' => $as('GET', '/api/proxmox/servers')['body'] . $as('GET', '/api/virtualizor/servers')['body'],
    'guest and VPS lists' => $as('GET', '/api/proxmox/guests')['body'] . $as('GET', '/api/virtualizor/vps')['body'],
    'audit log' => json_encode($q('SELECT * FROM audit_log')->fetchAll()),
    'audit API' => $as('GET', '/api/audit')['body'],
    'notifications' => json_encode($q('SELECT * FROM notifications')->fetchAll()),
    'server rows (outside credentials)' => json_encode(array_map(static fn ($r) => array_diff_key($r, ['credentials' => 1]), $q('SELECT * FROM virtualizor_servers')->fetchAll())),
    'app and PHP error log' => (string) @file_get_contents($appLog),
];
foreach ($surfaces as $where => $text) {
    $ok(!str_contains($text, SECRET) && !str_contains($text, VKEY) && !str_contains($text, VPASS) && !str_contains($text, '99999999-0000-4000-8000-000000000000'), "no credential in the {$where}");
}
$ok(!str_contains($surfaces['server lists'], '"credentials"') && !str_contains($surfaces['guest and VPS lists'], '"credentials"'), 'no endpoint returns the credentials column');
$sealed = (string) $q('SELECT credentials FROM virtualizor_servers WHERE id = ?', [$vid])->fetchColumn();
$ok(str_starts_with($sealed, 'v1:') && !str_contains($sealed, VKEY), 'Virtualizor credentials are sealed at rest');

// ---------------------------------------------------------------------------------------------
$step('Authorization: viewer, operator and client cannot act; CSRF; tenant B stays invisible');
$q("UPDATE virtualizor_servers SET failing_since = NULL WHERE id IN (?, ?)", [$sid, $vid]);
$r = $as('POST', '/api/proxmox/sync');
$r = $as('POST', '/api/virtualizor/sync');
$guestId = static fn (string $vmid) => (int) $q('SELECT id FROM virtualizor_vps WHERE server_id = ? AND vpsid = ?', [$sid, $vmid])->fetchColumn();
$ipId = (int) $q("SELECT id FROM ip_addresses WHERE tenant_id = ? AND ip = '192.0.2.60'", [$tid])->fetchColumn();
$ok($guestId('102') > 0 && $ipId > 0, 'guests and a Virtualizor-linked IP exist');
$routes = [
    ['POST', '/api/proxmox/guests/' . $guestId('102') . '/power', ['action' => 'start']],
    ['POST', '/api/proxmox/guests/' . $guestId('100') . '/console', null],
    ['POST', '/api/proxmox/sync', null], ['POST', '/api/virtualizor/sync', null],
    ['POST', "/api/proxmox/test/{$sid}", null], ['POST', "/api/virtualizor/test/{$vid}", null],
    ['POST', '/api/proxmox/servers/test', $form()], ['POST', '/api/proxmox/servers', $form(['name' => 'x2', 'host' => 'pve-x.example.com'])],
    ['PUT', "/api/proxmox/servers/{$sid}", $form()], ['DELETE', "/api/proxmox/servers/{$sid}", null], ['DELETE', "/api/virtualizor/servers/{$vid}", null],
    ['PUT', '/api/proxmox/guests/' . $guestId('101') . '/ips', ['ips' => ['192.0.2.99']]],
    ['POST', "/api/virtualizor/sso/{$ipId}", null], ['POST', "/api/virtualizor/servers/{$vid}/sso", null], ['GET', '/api/proxmox/guests', null], ['GET', '/api/virtualizor/vps', null],
    ['GET', '/api/proxmox/servers', null], ['GET', '/api/virtualizor/servers', null], ['GET', '/api/virtualizor/status', null],
    ['PUT', '/api/proxmox/settings', ['interval' => 1]],
    ['GET', '/api/proxmox/guests/' . $guestId('100') . '/detail', null],
    ['PUT', '/api/proxmox/guests/' . $guestId('100') . '/notes', ['notes' => 'x']],
    ['PUT', '/api/proxmox/guests/' . $guestId('100') . '/tags', ['tags' => ['x']]],
    ['GET', "/api/virtualizor/guests/{$vg}/detail", null],
    ['POST', "/api/virtualizor/guests/{$vg}/power", ['action' => 'start']],
    ['POST', "/api/virtualizor/guests/{$vg}/console", null],
    ['PUT', "/api/virtualizor/guests/{$vg}/notes", ['notes' => 'x']],
    ['PUT', "/api/virtualizor/guests/{$vg}/tags", ['tags' => ['x']]],
];
$stubLogLines = static fn (string $needle = '') => count(array_filter(explode("\n", (string) @file_get_contents($stubLog)), static fn ($l) => $l !== '' && ($needle === '' || str_contains($l, $needle))));
$stubBefore = $stubLogLines();
$before = $reqCount();
foreach (['hv-viewer', 'hv-operator', 'hv-client'] as $user) {
    $cookie = $login($user);
    $ok($cookie !== null, "{$user} logs in");
    foreach ($routes as [$m, $p, $b]) {
        $r = $http($m, $p, $b, $cookie);
        $ok($r['status'] === 403, "{$user}: {$m} {$p} is 403 ({$r['status']})");
    }
}
$ok($reqCount() === $before, 'no role without the permission made the panel contact a hypervisor');
$ok($stubLogLines() === $stubBefore, 'nor the Virtualizor panel');
$notesBefore = $q('SELECT COUNT(*) FROM virtualizor_vps WHERE notes IS NOT NULL')->fetchColumn();
foreach (["/api/proxmox/guests/{$guestId('100')}/notes", "/api/virtualizor/guests/{$vg}/notes"] as $p) {
    $r = $as('PUT', $p, ['notes' => 'csrf'], []);
    $ok($r['status'] === 403, "a note write without X-Requested-With is refused: {$p} ({$r['status']})");
    $r = $as('PUT', $p, ['notes' => 'csrf'], ['X-Requested-With: XMLHttpRequest', 'Origin: https://evil.example.com']);
    $ok($r['status'] === 403, "a note write from another origin is refused: {$p} ({$r['status']})");
}
$ok($q('SELECT COUNT(*) FROM virtualizor_vps WHERE notes IS NOT NULL')->fetchColumn() === $notesBefore, 'no note was written by them');
foreach (['GET' => "/api/proxmox/guests/{$guestB}/detail", 'PUT' => "/api/proxmox/guests/{$guestB}/notes"] as $m => $p) {
    $r = $as($m, $p, $m === 'PUT' ? ['notes' => 'cross-tenant'] : null);
    $ok($r['status'] === 404, "tenant B's guest is a 404 for {$m} {$p} ({$r['status']})");
}
$p = '/api/proxmox/guests/' . $guestId('102') . '/power';
$r = $as('POST', $p, ['action' => 'start'], []);
$ok($r['status'] === 403, "a power POST without X-Requested-With (a cross-site form) is refused ({$r['status']})");
$r = $as('POST', $p, ['action' => 'start'], ['X-Requested-With: XMLHttpRequest', 'Origin: https://evil.example.com']);
$ok($r['status'] === 403, "a power POST from another origin is refused ({$r['status']})");
$r = $as('GET', $p);
$ok($r['status'] === 404 || $r['status'] === 405, "GET on the power route does nothing ({$r['status']})");
$ok($reqCount() === $before, 'none of them reached the fake API');
$r = $as('POST', "/api/proxmox/guests/{$guestB}/power", ['action' => 'stop']);
$ok($r['status'] === 404, "tenant B's guest is a 404 for tenant A's admin ({$r['status']})");
$r = $as('POST', "/api/proxmox/guests/{$guestB}/console");
$ok($r['status'] === 404, "and so is its console ({$r['status']})");
$r = $as('POST', '/api/proxmox/servers', $form(['name' => 'same-host-as-b', 'host' => 'pve-shared.example.com']));
$ok($r['status'] === 201, "a host tenant B already uses is not refused, so it cannot be probed ({$r['status']})");
if ($r['status'] === 201) {
    $as('DELETE', '/api/proxmox/servers/' . (int) $r['json']['id']);
}
$lists = $as('GET', '/api/proxmox/servers')['body'] . $as('GET', '/api/virtualizor/servers')['body'] . $as('GET', '/api/proxmox/guests')['body'] . $as('GET', '/api/virtualizor/vps')['body'];
$ok(!str_contains($lists, 'pve-b') && !str_contains($lists, 'b-guest') && !str_contains($lists, 'B-ONLY-ERROR-MARKER') && !str_contains($lists, 'pve-shared'),
    "tenant A's lists show nothing of tenant B (names, guests, sync errors)");
$ok($reqCount() === $before, 'still nothing sent');

// ---------------------------------------------------------------------------------------------
$step('Hostile strings from the hypervisor are stored as text (escaped only at render)');
$setState(static function (array &$s): void {
    $s['version'] = '8.3.2' . XSS;
    $s['nodes'][] = ['node' => 'pve9' . XSS, 'status' => '"><svg onload="window.__xss=1">'];
    foreach ($s['guests'] as &$g) {
        if ((int) $g['vmid'] === 100) {
            $g['name'] = 'web' . XSS;
            $g['tags'] = 'web;<script>window.__xss=1</script>';
            $g['pool'] = 'pool' . XSS;
            $g['config']['ostype'] = 'l26' . XSS;
        }
        if ((int) $g['vmid'] === 200) {
            $g['config']['hostname'] = 'dns' . XSS;
        }
    }
});
$setVps([VKEY => [['vpsid' => 301, 'hostname' => 'host' . XSS, 'vps_name' => 'v' . XSS, 'os_name' => 'ubuntu' . XSS, 'os_distro' => 'd' . XSS,
    'suspend_reason' => 'r' . XSS, 'email' => 'e' . XSS . '@example.com', 'ips' => ['192.0.2.60'], 'state' => 'suspended']]]);
$r = $as('POST', '/api/proxmox/sync');
$ok(in_array($r['status'], [200, 502], true), "sync with hostile strings completes ({$r['status']})");
$r = $as('POST', '/api/virtualizor/sync');
$ok($r['status'] === 200, "Virtualizor sync with hostile strings completes ({$r['status']})");
$g = $as('GET', '/api/proxmox/guests')['json'];
$names = array_column($g['guests'] ?? [], 'vps_name');
$ok(in_array('web' . XSS, $names, true), 'the guest name is returned verbatim in JSON (not double-escaped), for the page to escape');
$fault(['GET /nodes/pve2/qemu/102/config' => '500']);
$setState(static function (array &$s): void {
    foreach ($s['guests'] as &$g) {
        if ((int) $g['vmid'] === 102) {
            $g['name'] = 'app' . XSS;
        }
    }
});
$as('POST', '/api/proxmox/sync');
$fault([]);

// ---------------------------------------------------------------------------------------------
$step('Power actions: a failure changes no state, everything is audited, repeats are throttled');
$q("UPDATE virtualizor_vps SET state = 'stopped' WHERE id = ?", [$guestId('102')]);
$fault(['POST /nodes/pve2/qemu/102/status/start' => '500']);
$before = $reqCount('POST /api2/json/nodes/pve2/qemu/102/status/start');
$r = $as('POST', '/api/proxmox/guests/' . $guestId('102') . '/power', ['action' => 'start']);
$ok($r['status'] === 502 && ($r['json']['ok'] ?? true) === false, "a failing start answers 502 ({$r['status']})");
$ok((string) $q('SELECT state FROM virtualizor_vps WHERE id = ?', [$guestId('102')])->fetchColumn() === 'stopped', 'the guest is still recorded stopped');
$audit = $q("SELECT * FROM audit_log WHERE action = 'proxmox.guest.start' ORDER BY id DESC LIMIT 1")->fetch();
$det = json_decode((string) ($audit['details'] ?? ''), true) ?: [];
$ok($audit && $audit['username'] === 'hv-admin' && $audit['target'] === 'guest:102' && ($det['ok'] ?? null) === false && str_contains((string) ($det['error'] ?? ''), 'HTTP 500'),
    'the audit entry names the user, the guest and the failed outcome: ' . json_encode($audit));
$fault([]);
$r = $as('POST', '/api/proxmox/guests/' . $guestId('102') . '/power', ['action' => 'start']);
$ok($r['status'] === 429, "the same guest again within 10 s is refused ({$r['status']} " . ($r['json']['error'] ?? '') . ')');
$ok($reqCount('POST /api2/json/nodes/pve2/qemu/102/status/start') === $before + 1, 'only one start reached the API');
$r = $as('POST', '/api/proxmox/guests/' . $guestId('200') . '/power', ['action' => 'reboot']);
$ok($r['status'] === 200, "another guest is not held up ({$r['status']})");
$audit = $q("SELECT * FROM audit_log WHERE action = 'proxmox.guest.reboot' ORDER BY id DESC LIMIT 1")->fetch();
$ok($audit && (json_decode((string) $audit['details'], true)['ok'] ?? null) === true && $audit['target'] === 'guest:200', 'a successful action is audited as ok');
$limited = null;
for ($i = 1; $i <= 25; $i++) {
    $r = $as('POST', '/api/proxmox/guests/' . $guestId('101') . '/console');
    if ($r['status'] === 429) {
        $limited = $i;
        break;
    }
}
$ok($limited !== null && $limited <= 20, "a user's 21st action within a minute is refused (refused at request {$limited})");
$r = $as('POST', '/api/proxmox/guests/' . $guestId('101') . '/power', ['action' => 'shutdown']);
$ok($r['status'] === 429, "power is refused too while the user is limited ({$r['status']})");
$other = $login('hv-admin2');
$r = $http('POST', '/api/proxmox/guests/' . $guestId('101') . '/console', null, $other);
$ok($r['status'] === 200, "another admin is not affected ({$r['status']})");
$mh = curl_multi_init();
$handles = [];
$sessions = array_map(static fn () => $login('hv-admin2'), range(1, 4));
for ($i = 0; $i < 4; $i++) {
    $h = curl_init($base . '/api/proxmox/guests/' . $guestId('201') . '/power');
    curl_setopt_array($h, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode(['action' => 'reboot']), CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 60,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json', 'X-Requested-With: XMLHttpRequest', 'Cookie: ' . $sessions[$i]]]);
    curl_multi_add_handle($mh, $h);
    $handles[] = $h;
}
$before = $reqCount('POST /api2/json/nodes/pve1/lxc/201/status/reboot');
do {
    curl_multi_exec($mh, $running);
    curl_multi_select($mh, 0.1);
} while ($running > 0);
$codes = array_map(static fn ($h) => (int) curl_getinfo($h, CURLINFO_RESPONSE_CODE), $handles);
sort($codes);
$ok(count(array_filter($codes, static fn ($c) => $c === 200)) === 1 && count(array_filter($codes, static fn ($c) => $c === 429)) === 3,
    '4 concurrent reboots of one guest from 4 sessions: exactly one is sent, 3 are refused (' . implode(',', $codes) . ')');
$ok($reqCount('POST /api2/json/nodes/pve1/lxc/201/status/reboot') === $before + 1, 'and the API saw exactly one');
$limited = null;
for ($i = 1; $i <= 25; $i++) {
    $r = $http('POST', '/api/proxmox/servers/test', $form(), $other);
    if ($r['status'] === 429) {
        $limited = $i;
        break;
    }
}
$ok($limited !== null && $limited <= 21, "connection tests are limited per user (refused at request {$limited})");


// ---------------------------------------------------------------------------------------------
$step('Guest features: request allowlists keep every destructive call out of both clients');
$allow = $unit(<<<'PHP'
use App\Proxmox\Client as P;
use App\Virtualizor\Client as V;
$g = '/nodes/pve1/qemu/100';
echo json_encode([
    'p_delete' => P::allowedCall('DELETE', $g, []), 'p_snapshot' => P::allowedCall('POST', "{$g}/snapshot", []), 'p_rollback' => P::allowedCall('POST', "{$g}/snapshot/s1/rollback", []),
    'p_migrate' => P::allowedCall('POST', "{$g}/migrate", []), 'p_resize' => P::allowedCall('PUT', "{$g}/resize", ['disk' => 'scsi0', 'size' => '+1G']),
    'p_template' => P::allowedCall('POST', "{$g}/template", []), 'p_backup' => P::allowedCall('POST', '/nodes/pve1/vzdump', ['vmid' => '100']),
    'p_storage' => P::allowedCall('DELETE', '/nodes/pve1/storage/local/content/local:iso/x.iso', []), 'p_cfg_disk' => P::allowedCall('PUT', "{$g}/config", ['scsi0' => 'local:0']),
    'p_cfg_delete_disk' => P::allowedCall('PUT', "{$g}/config", ['delete' => 'scsi0']), 'p_cfg_iso' => P::allowedCall('PUT', "{$g}/config", ['ide2' => 'local:iso/x.iso,media=cdrom']),
    'p_post_config' => P::allowedCall('POST', "{$g}/config", ['description' => 'x']), 'p_start_with_form' => P::allowedCall('POST', "{$g}/status/start", ['skiplock' => 1]),
    'p_traversal' => P::allowedCall('POST', '/nodes/pve1/qemu/100/../../../access/users/status/start', []), 'p_get_dotdot' => P::allowedCall('GET', '/nodes/../access', []),
    'p_start' => P::allowedCall('POST', "{$g}/status/start", []), 'p_vnc' => P::allowedCall('POST', "{$g}/vncproxy", []),
    'p_cfg_desc' => P::allowedCall('PUT', "{$g}/config", ['description' => 'x', 'digest' => 'abc']), 'p_cfg_tags_delete' => P::allowedCall('PUT', "{$g}/config", ['delete' => 'tags']),
    'v_delete' => V::allowedCall(['act' => 'vs', 'delete' => '5']), 'v_action_delete' => V::allowedCall(['act' => 'vs', 'action' => 'delete', 'vpsid' => '5']),
    'v_editvs' => V::allowedCall(['act' => 'editvs', 'vpsid' => '5']), 'v_rebuild' => V::allowedCall(['act' => 'rebuild', 'vpsid' => '5']),
    'v_vnc' => V::allowedCall(['act' => 'vnc', 'novnc' => '5']), 'v_vnc_extra' => V::allowedCall(['act' => 'vnc', 'novnc' => '5', 'vncpass' => 'x']), 'v_backup' => V::allowedCall(['act' => 'vpsbackups']), 'v_extra' => V::allowedCall(['act' => 'vs', 'action' => 'start', 'vpsid' => '5', 'osreinstall' => '1']),
    'v_bad_id' => V::allowedCall(['act' => 'vs', 'action' => 'start', 'vpsid' => '5,6']),
    'v_start' => V::allowedCall(['act' => 'vs', 'action' => 'start', 'vpsid' => '5']), 'v_list' => V::allowedCall(['page' => 1, 'reslen' => 50]),
    'v_stats' => V::allowedCall(['act' => 'vps_stats', 'svs' => '5', 'show' => '202612']), 'v_sso' => V::allowedCall(['act' => 'sso']),
]);
PHP);
$deny = array_filter($allow ?? [], static fn ($v, $k) => !in_array($k, ['p_start', 'p_vnc', 'p_cfg_desc', 'p_cfg_tags_delete', 'v_start', 'v_list', 'v_stats', 'v_sso', 'v_vnc'], true), ARRAY_FILTER_USE_BOTH);
$ok(is_array($allow) && count($deny) === 23 && !in_array(true, $deny, true), 'every destructive or unknown call is refused: ' . json_encode(array_keys(array_filter($deny))));
$ok(is_array($allow) && $allow['p_start'] && $allow['p_vnc'] && $allow['p_cfg_desc'] && $allow['p_cfg_tags_delete'] && $allow['v_start'] && $allow['v_list'] && $allow['v_stats'] && $allow['v_sso'] && $allow['v_vnc'], 'and the calls the features need are allowed (act=vnc for one VPS, for the console relay)');
$before = $reqCount();
$refused = $unit('echo json_encode(App\Proxmox\Client::request(["host" => "127.0.0.1", "api_port" => ' . $fakePort . ', "verify_tls" => 0, "token_id" => "roxipam@pve!sync", "secret" => "' . SECRET . '"], "DELETE", "/nodes/pve1/qemu/100"));', ['HYPERVISOR_ALLOW_LOOPBACK' => 'true']);
$ok(($refused['kind'] ?? '') === 'refused' && ($refused['attempts'] ?? -1) === 0 && $reqCount() === $before, 'Client::request refuses a DELETE before anything is sent: ' . json_encode($refused));

$step('Guest features: the Open in Proxmox URL builder and guest API paths');
$urls = $unit(<<<'PHP'
use App\Proxmox\Client as P;
$hostile = 'pve1&console=shell#x"><script>';
echo json_encode([
    'v6' => P::guestUrl('2001:db8::5', null, 'qemu', '100'),
    'guest' => P::guestUrl('pve.example.com', null, 'qemu', '100'), 'guest_lxc' => P::guestUrl('pve.example.com', 8443, 'lxc', '200'),
    'guest_odd' => P::guestUrl('pve.example.com', null, 'qemu', '1/../2#x'),
    'path_hostile' => P::guestPath($hostile, 'qemu', '100'), 'path_slash' => P::guestPath('pve1/../access', 'qemu', '100'),
    'path_type' => P::guestPath('pve1', 'openvz', '100'), 'path_vmid' => P::guestPath('pve1', 'qemu', '100/../1'), 'path_ok' => P::guestPath('pve1', 'lxc', '200'),
]);
PHP);
$ok(($urls['v6'] ?? '') === 'https://[2001:db8::5]:8006/#v1:0:=qemu%2F100:4:::::::', 'an IPv6 host is bracketed in the guest link');
$ok(($urls['guest'] ?? '') === 'https://pve.example.com:8006/#v1:0:=qemu%2F100:4:::::::' && ($urls['guest_lxc'] ?? '') === 'https://pve.example.com:8443/#v1:0:=lxc%2F200:4:::::::'
    && !str_contains((string) ($urls['guest_odd'] ?? '#x'), '#x') && substr_count((string) ($urls['guest_odd'] ?? ''), '#') === 1, 'the guest deep link encodes type and VM ID into one fragment: ' . ($urls['guest_odd'] ?? ''));
$ok(is_array($urls) && array_intersect_key($urls, array_flip(['path_hostile', 'path_slash', 'path_type', 'path_vmid'])) === ['path_hostile' => null, 'path_slash' => null, 'path_type' => null, 'path_vmid' => null] && ($urls['path_ok'] ?? '') === '/nodes/pve1/lxc/200',
    'no ticket is ever asked for a hostile node, type or VM ID: the API path is refused');

// ---------------------------------------------------------------------------------------------
$step('Guest features: the Proxmox detail panel against a hostile API');
$admin3 = $login('hv-admin3');
$as3 = static fn (string $method, string $path, ?array $body = null, array $extra = ['X-Requested-With: XMLHttpRequest']) => $http($method, $path, $body, $admin3, $extra);
$g100 = $guestId('100');
$fresh = static fn () => $q('UPDATE virtualizor_vps SET stats_cache = NULL, stats_at = NULL');
$detail = static function (string $path = '') use ($as3, $g100, $fresh): array {
    $fresh();
    return $as3('GET', "/api/proxmox/guests/{$g100}/detail{$path}");
};
$G = 'GET /nodes/pve1/qemu/100';
$fault(["{$G}/status/current" => 'json:{"data":{"status":"running","cpu":"lots","mem":-5,"maxmem":"x","uptime":[1],"netin":{"a":1},"cpus":1e308,"disk":"NaN"}}']);
$r = $detail();
$d = $r['json']['stats'] ?? [];
$nul = static fn (mixed $a, string $k): bool => is_array($a) && array_key_exists($k, $a) && $a[$k] === null;
$ok($r['status'] === 200 && $nul($d, 'cpu') && $nul($d, 'ram') && $nul($d, 'uptime') && $nul($d['net'] ?? null, 'in_total') && isset($d['unavailable']['cpu']),
    'wrong types in the live figures become "unavailable", never numbers: ' . json_encode(array_intersect_key($d, array_flip(['cpu', 'ram', 'uptime', 'unavailable']))));
$fault(["{$G}/status/current" => 'json:{"data":"pwned"}', "{$G}/rrddata" => 'json:{"data":{"not":"a list"}}']);
$r = $detail();
$d = $r['json']['stats'] ?? [];
$ok(($d['source'] ?? '') === 'sync' && str_contains((string) ($d['unavailable']['live'] ?? ''), 'No live figures') && $nul($d, 'history') && str_contains((string) ($d['history_reason'] ?? ''), 'not a list'),
    'a status that is not a map falls back to the last sync, a history that is not a list is explained');
$fault(["{$G}/rrddata" => 'json:{"data":[{"time":"x"},{"time":-1},{"time":1700000000,"cpu":-3,"mem":"a","netin":[1]},"junk",{"time":1700000060,"cpu":0.5}]}']);
$r = $detail();
$pts = $r['json']['stats']['history']['points'] ?? [];
$ok(count($pts) === 2 && $pts[0] === [1700000000, null, null, null, null, null] && $pts[1][1] == 50, 'history points with a bad time are dropped, bad values become null: ' . json_encode($pts));
$big = str_repeat('<img src=x onerror="window.__xss=1">\'', 600);
$fault(["{$G}/config" => 'json:' . json_encode(['data' => ['description' => $big, 'tags' => 'a;b', 'digest' => str_repeat('0', 40)]])]);
$r = $detail();
$d = $r['json']['stats'] ?? [];
$ok(($d['notes_truncated'] ?? false) === true && strlen((string) ($d['notes'] ?? '')) <= 8192 && str_starts_with((string) $d['notes'], '<img src=x') && mb_check_encoding((string) $d['notes'], 'UTF-8'),
    'a ' . strlen($big) . '-byte description is cut to 8 KiB on a character boundary and flagged');
$ok(($r['json']['controls']['notes']['editable'] ?? true) === false && str_contains((string) ($r['json']['controls']['notes']['reason'] ?? ''), 'only be edited in Proxmox')
    && ($r['json']['controls']['tags']['editable'] ?? false) === true, 'a cut description is read-only (saving the excerpt would delete the rest); tags stay editable');
$fault(["{$G}/config" => 'json:{"data":{"description":["x"],"tags":{"a":1}}}']);
$r = $detail();
$ok(str_contains((string) ($r['json']['stats']['config_reason'] ?? ''), 'not text') && ($r['json']['controls']['notes']['editable'] ?? true) === false, 'a description that is not text disables note editing, with the reason');
$fault(["{$G}/status/current" => 'echo-auth', "{$G}/rrddata" => 'echo-reason', "{$G}/config" => 'echo-auth']);
$r = $detail();
$ok(str_contains((string) ($r['json']['stats']['unavailable']['live'] ?? ''), 'HTTP 401') && str_contains($r['body'], '[redacted]') && !str_contains($r['body'], SECRET) && !str_contains($r['body'], substr(SECRET, 0, 8)),
    '401s that echo the token: explained, scrubbed, no part of the secret in the answer');
$ok(!str_contains((string) $q('SELECT stats_cache FROM virtualizor_vps WHERE id = ?', [$g100])->fetchColumn(), substr(SECRET, 0, 8)), 'nor in the stats cache');
$fault(["{$G}/status/current" => '500', "{$G}/rrddata" => 'redirect:https://169.254.169.254/latest/meta-data/', "{$G}/config" => 'giant']);
$r = $detail();
$d = $r['json']['stats'] ?? [];
$ok(str_contains((string) ($d['unavailable']['live'] ?? ''), 'HTTP 500') && str_contains((string) ($d['history_reason'] ?? ''), 'HTTP 302') && str_contains((string) ($d['config_reason'] ?? ''), 'larger than'),
    '500, a redirect to the metadata address (not followed) and a giant answer are each explained: ' . json_encode([$d['unavailable']['live'] ?? null, $d['history_reason'] ?? null, $d['config_reason'] ?? null]));
$fault(["{$G}/status/current" => 'timeout:4']);
$r = $detail();
$ok($r['status'] === 200 && $r['secs'] < 9 && str_contains((string) ($r['json']['stats']['unavailable']['live'] ?? ''), 'No answer'), sprintf('a status read that hangs is cut off (%.1fs) and explained', $r['secs']));
sleep(3);
$fault([]);
$r = $as('PUT', "/api/proxmox/servers/{$sid}", $form(['token_id' => 'bare@pve!none', 'secret' => 'cccccccc-dddd-4eee-8fff-000000000000']));
$r = $detail();
$d = $r['json']['stats'] ?? [];
$ok(str_contains((string) ($d['unavailable']['live'] ?? ''), 'VM.Audit') && str_contains((string) ($d['unavailable']['live'] ?? ''), 'guest list and stats') && str_contains((string) ($d['history_reason'] ?? ''), 'VM.Audit')
    && ($d['source'] ?? '') === 'sync', 'a token without VM.Audit: every part says VM.Audit is missing and what it is for, and the last synced figures are shown');
$as('PUT', "/api/proxmox/servers/{$sid}", $form());
$ok(!str_contains((string) @file_get_contents($appLog), 'PHP Warning') && !str_contains((string) @file_get_contents($appLog), 'PHP Fatal'), 'no PHP warning from any hostile answer');

$step('Guest features: cache, one reader per guest, and the stats rate limit');
$fresh();
$P = '/nodes/pve1/qemu/100';
$before = $reqCount("{$P}/status/current");
$mh = curl_multi_init();
$handles = [];
foreach (array_map(static fn () => $login('hv-admin3'), range(1, 4)) as $c) {
    $h = curl_init($base . "/api/proxmox/guests/{$g100}/detail");
    curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 60, CURLOPT_HTTPHEADER => ['Accept: application/json', 'X-Requested-With: XMLHttpRequest', 'Cookie: ' . $c]]);
    curl_multi_add_handle($mh, $h);
    $handles[] = $h;
}
do {
    curl_multi_exec($mh, $running);
    curl_multi_select($mh, 0.1);
} while ($running > 0);
$codes = array_map(static fn ($h) => (int) curl_getinfo($h, CURLINFO_RESPONSE_CODE), $handles);
$ok($codes === [200, 200, 200, 200] && $reqCount("{$P}/status/current") === $before + 1, '4 concurrent readers of one guest: all answered, Proxmox asked once (' . ($reqCount("{$P}/status/current") - $before) . ')');
$before = $reqCount();
for ($i = 0; $i < 10; $i++) {
    $as3('GET', "/api/proxmox/guests/{$g100}/detail");
}
$ok($reqCount() === $before, '10 more reads inside the cache time send nothing');
$limited = null;
$g200 = $guestId('201');
for ($i = 1; $i <= 40; $i++) {
    $r = $as3('GET', "/api/proxmox/guests/{$g200}/detail?timeframe=" . ($i % 2 ? 'day' : 'week'));
    if ($r['status'] === 429) {
        $limited = $i;
        break;
    }
}
$ok($limited !== null && $limited <= 31 && str_contains((string) ($r['json']['error'] ?? ''), 'live reads'), "uncached reads are limited per user (refused at read {$limited}, after the earlier ones this minute)");
$r = $as3('GET', "/api/proxmox/guests/{$g100}/detail");
$ok($r['status'] === 200 && ($r['json']['stats']['cached'] ?? false) === true, 'a cached answer is still served to a limited user');
$fresh();
$lock = 'roxipam:' . substr(hash('sha256', 'hv-detail:' . $tid . ':' . $g100), 0, 40);
$ok((int) $q('SELECT GET_LOCK(?, 0)', [$lock])->fetchColumn() === 1, 'another reader holds the guest\'s lock');
$before = $reqCount();
$r = $as3('GET', "/api/proxmox/guests/{$g100}/detail");
$q('SELECT RELEASE_LOCK(?)', [$lock]);
$ok($r['status'] === 200 && ($r['json']['stats']['source'] ?? '') === 'sync' && str_contains((string) ($r['json']['stats']['unavailable']['live'] ?? ''), 'Another read of this guest') && $reqCount() === $before,
    sprintf('a reader whose lock wait times out (%.0fs) shows the last sync and sends nothing to Proxmox', $r['secs'] ?? 0));

$step('Guest features: console targets pass the egress policy');
$q('UPDATE virtualizor_servers SET host = ?, credentials = ? WHERE id = ?', ['169.254.169.254', Sealer::seal(Sealer::ad('proxmox', $sid, '169.254.169.254'), ['token_id' => 'roxipam@pve!sync', 'secret' => SECRET]), $sid]);
$before = $reqCount();
$r = $http('POST', '/api/proxmox/guests/' . $guestId('100') . '/console', null, $login('hv-admin2'));
$ok($r['status'] === 409 && str_contains((string) ($r['json']['error'] ?? ''), 'Refused to contact') && !isset($r['json']['url']), "a Proxmox server re-pointed at the metadata address gets no console link ({$r['status']})");
$ok($reqCount() === $before, 'and no ticket was asked for');
$pl = array_column($http('GET', '/api/proxmox/servers', null, $login('hv-admin2'))['json']['servers'] ?? [], 'panel_url', 'id');
$gl = array_column($http('GET', '/api/proxmox/guests', null, $login('hv-admin2'))['json']['guests'] ?? [], 'link', 'vpsid');
$r = $http('GET', '/api/proxmox/guests/' . $guestId('100') . '/detail', null, $login('hv-admin2'));
$ok(array_key_exists($sid, $pl) && $pl[$sid] === null && array_key_exists('100', $gl) && $gl['100'] === null && array_key_exists('link', $r['json']['guest'] ?? []) && $r['json']['guest']['link'] === null,
    'and no Open in Proxmox link either: server row, guest row and detail panel all null');
$q('UPDATE virtualizor_servers SET host = ?, credentials = ? WHERE id = ?', ['127.0.0.1', Sealer::seal(Sealer::ad('proxmox', $sid, '127.0.0.1'), ['token_id' => 'roxipam@pve!sync', 'secret' => SECRET]), $sid]);
$pl = array_column($http('GET', '/api/proxmox/servers', null, $login('hv-admin2'))['json']['servers'] ?? [], 'panel_url', 'id');
$ok(str_starts_with((string) ($pl[$sid] ?? ''), 'https://127.0.0.1:'), 'back on an allowed host, the link returns');
$q('UPDATE virtualizor_servers SET host = ?, credentials = ? WHERE id = ?', ['169.254.169.254', App\Virtualizor\Servers::seal($vid, '169.254.169.254', VKEY, VPASS), $vid]);
$stubBefore = $stubLogLines();
$r = $http('POST', "/api/virtualizor/guests/{$vg}/console", null, $login('hv-admin2'));
$ok($r['status'] === 409 && !isset($r['json']['url']) && $stubLogLines() === $stubBefore, "a Virtualizor server re-pointed at the metadata address: no console, nothing sent ({$r['status']})");
$r = $http('POST', "/api/virtualizor/servers/{$vid}/sso", null, $login('hv-admin2'));
$ok($r['status'] === 409 && !isset($r['json']['url']) && str_contains((string) ($r['json']['error'] ?? ''), 'Refused to contact') && $stubLogLines() === $stubBefore, "nor a Login on its row, not even the login page's link ({$r['status']})");
$vl = array_column($http('GET', '/api/virtualizor/servers', null, $login('hv-admin2'))['json']['servers'] ?? [], 'panel_url', 'id');
$ok(array_key_exists($vid, $vl) && $vl[$vid] === null, 'and no Open in Virtualizor link on its row');
$q('UPDATE virtualizor_servers SET host = ?, credentials = ? WHERE id = ?', ['127.0.0.1', App\Virtualizor\Servers::seal($vid, '127.0.0.1', VKEY, VPASS), $vid]);

$step('Guest features: Virtualizor power, console, stats, notes and tags against a hostile panel');
$admin4 = $login('hv-admin4');
$as3 = static fn (string $method, string $path, ?array $body = null, array $extra = ['X-Requested-With: XMLHttpRequest']) => $http($method, $path, $body, $admin4, $extra);
$setVps([VKEY => [
    ['vpsid' => 301, 'hostname' => 'vps301.example.com', 'ips' => ['192.0.2.60'], 'state' => 'stopped'],
    ['vpsid' => 302, 'hostname' => 'vps302.example.com', 'ips' => ['192.0.2.62'], 'state' => 'running'],
    ['vpsid' => 303, 'hostname' => 'vps303.example.com', 'ips' => ['192.0.2.63'], 'state' => 'running'],
    ['vpsid' => 304, 'hostname' => 'vps304.example.com', 'ips' => ['192.0.2.64'], 'state' => 'running'],
]]);
$r = $as3('POST', '/api/virtualizor/sync');
$vps = static fn (int|string $id) => (int) $q('SELECT id FROM virtualizor_vps WHERE server_id = ? AND vpsid = ?', [$vid, $id])->fetchColumn();
$vstate = static fn (int|string $id) => (string) $q('SELECT state FROM virtualizor_vps WHERE server_id = ? AND vpsid = ?', [$vid, $id])->fetchColumn();
$ok($vps('304') > 0 && $vstate('301') === 'stopped', 'four VPS synced, 301 stopped');
$r = $as3('GET', '/api/virtualizor/guests/' . $vps('302') . '/detail');
$d = $r['json']['stats'] ?? [];
$ok($r['status'] === 200 && ($d['source'] ?? '') === 'live' && ($d['cpu']['percent'] ?? 0) == 12.5 && ($d['ram']['used'] ?? 0) == 768 * 1048576 && ($d['ram']['total'] ?? 0) == 2048 * 1048576
    && ($d['net']['in_sample'] ?? 0) == 123456 && count($d['history']['points'] ?? []) >= 12 && ($d['calls'] ?? 0) === 2 && isset($d['unavailable']['uptime']),
    'live figures from vs_status and a series from vps_stats in two calls; uptime explained as unavailable: ' . substr($r['body'], 0, 300));
$ok(!str_contains($r['body'], VKEY) && !str_contains($r['body'], VPASS) && ($r['json']['controls']['notes']['where'] ?? '') === 'roxipam', 'no credential in the answer; notes are ROXIPAM\'s own');
$stubBefore = $stubLogLines('action=');
$r = $as3('POST', '/api/virtualizor/guests/' . $vps('301') . '/power', ['action' => 'start']);
$ok($r['status'] === 200 && $vstate('301') === 'running' && $stubLogLines('action=start') === 1, "start 301: sent once, confirmed, stored running ({$r['status']} " . ($r['json']['message'] ?? $r['body']) . ')');
$audit = $q("SELECT * FROM audit_log WHERE action = 'virtualizor.vps.start' ORDER BY id DESC LIMIT 1")->fetch();
$ok($audit && $audit['username'] === 'hv-admin4' && $audit['target'] === 'vps:301' && (json_decode((string) $audit['details'], true)['ok'] ?? null) === true, 'audited: user, VPS, outcome');
$r = $as3('POST', '/api/virtualizor/guests/' . $vps('301') . '/power', ['action' => 'stop']);
$ok($r['status'] === 429 && $stubLogLines('action=') === $stubBefore + 1, 'a second action on the same VPS within 10 s is refused before it is sent');
foreach (['302' => ['error', 'refused this power'], '303' => ['nodone', 'did not confirm'], '304' => ['echo', '[redacted]']] as $id => [$f, $needle]) {
    $cfg = json_decode((string) file_get_contents($vpsFile), true);
    $cfg['_faults'] = ['power' => $f];
    $setVps($cfg);
    $r = $as3('POST', '/api/virtualizor/guests/' . $vps($id) . '/power', ['action' => 'stop']);
    $det = json_decode((string) $q("SELECT details FROM audit_log WHERE action = 'virtualizor.vps.stop' AND target = ? ORDER BY id DESC LIMIT 1", ["vps:{$id}"])->fetchColumn(), true);
    $ok($r['status'] === 502 && str_contains((string) ($r['json']['error'] ?? ''), $needle) && $vstate($id) === 'running' && ($det['ok'] ?? null) === false && !str_contains($r['body'] . json_encode($det), VKEY),
        "power fault \"{$f}\": 502 \"{$needle}\", state unchanged, audited as failed, no credential (" . ($r['json']['error'] ?? $r['body']) . ')');
}
$cfg = json_decode((string) file_get_contents($vpsFile), true);
$cfg['_faults'] = ['status' => 'json:{"status":{"302":{"status":"1","used_cpu":"NaN","used_ram":-4,"ram":[1]}}}', 'stats' => 'json:{"vps_stats":"none"}'];
$setVps($cfg);
$fresh();
$r = $as3('GET', '/api/virtualizor/guests/' . $vps('302') . '/detail');
$d = $r['json']['stats'] ?? [];
$ok($r['status'] === 200 && $nul($d, 'cpu') && $nul($d['ram'] ?? null, 'used') && $nul($d, 'history') && str_contains((string) ($d['history_reason'] ?? ''), 'no usage series'),
    'wrong types from vs_status and vps_stats: no number invented, the history explained');
$cfg['_faults'] = ['sso' => 'json:{"url":"https://evil.example.com/steal","sso":"https://169.254.169.254/x"}'];
$setVps($cfg);
$r = $as3('POST', '/api/virtualizor/guests/' . $vps('302') . '/console');
$ok($r['status'] === 200 && ($r['json']['console'] ?? true) === false && str_starts_with((string) ($r['json']['url'] ?? ''), 'https://127.0.0.1:4085/index.php?act=') && !str_contains($r['body'], 'evil') && !str_contains($r['body'], '169.254'),
    'an SSO answer pointing elsewhere is never handed out: the panel\'s own VPS page instead: ' . ($r['json']['url'] ?? $r['body']));
$cfg['_faults'] = ['sso' => 'redirect:https://169.254.169.254/latest/meta-data/'];
$setVps($cfg);
$r = $as3('POST', '/api/virtualizor/guests/' . $vps('303') . '/console');
$ok(($r['json']['console'] ?? true) === false && !str_contains($r['body'], '169.254'), 'an SSO call that redirects to the metadata address is not followed');
unset($cfg['_faults']);
$setVps($cfg);
$r = $as3('POST', '/api/virtualizor/guests/' . $vps('304') . '/console');
$ok(($r['json']['console'] ?? false) === true && str_starts_with((string) $r['json']['url'], 'https://127.0.0.1:4085/stubtoken/') && !str_contains($r['body'], VKEY), 'a good SSO session is handed out, on the panel\'s own host, without credentials');
$vnote = 'Rack 4 <img src=x onerror="window.__xss=1"> it\'s "quoted"';
$r = $as3('PUT', '/api/virtualizor/guests/' . $vps('302') . '/notes', ['notes' => $vnote]);
$ok($r['status'] === 200 && $q('SELECT notes FROM virtualizor_vps WHERE id = ?', [$vps('302')])->fetchColumn() === $vnote, 'a Virtualizor note is stored verbatim (escaped only at render)');
$r = $as3('PUT', '/api/virtualizor/guests/' . $vps('302') . '/tags', ['tags' => 'db, prod;db']);
$ok($r['status'] === 200 && ($r['json']['tags'] ?? null) === ['db', 'prod'], 'tags from a string, deduplicated');
foreach ([['tags' => ['<svg onload=1>']], ['notes' => str_repeat('é', 4097)]] as $bad) {
    $r = $as3('PUT', '/api/virtualizor/guests/' . $vps('302') . '/' . array_key_first($bad), $bad);
    $ok($r['status'] === 422, 'refused: ' . substr(json_encode($bad), 0, 40) . " ({$r['status']})");
}
$list = $as3('GET', '/api/virtualizor/vps')['json']['vps'] ?? [];
$row = array_values(array_filter($list, static fn ($v) => $v['vpsid'] === '302'))[0] ?? [];
$ok(($row['tags'] ?? null) === ['db', 'prod'] && ($row['has_notes'] ?? false) === true && !array_key_exists('notes', $row) && !array_key_exists('stats_cache', $row), 'the VPS list shows the tags and flags the note, without the note or the cache');
$r = $as3('POST', '/api/virtualizor/sync');
$ok($q('SELECT notes FROM virtualizor_vps WHERE id = ?', [$vps('302')])->fetchColumn() === $vnote && $q('SELECT tags FROM virtualizor_vps WHERE id = ?', [$vps('302')])->fetchColumn() === 'db,prod', 'a sync keeps ROXIPAM\'s notes and tags');
$audit = $q("SELECT details FROM audit_log WHERE action = 'virtualizor.vps.notes' ORDER BY id DESC LIMIT 1")->fetchColumn();
$ok(str_contains((string) $audit, '"bytes":' . strlen($vnote)) && !str_contains((string) $audit, 'onerror'), 'the note write is audited by size, without its text');
$as('PUT', "/api/virtualizor/servers/{$vid}", $vform(['power_enabled' => false, 'console_enabled' => false]));
$r = $as3('POST', '/api/virtualizor/guests/' . $vps('304') . '/power', ['action' => 'reboot']);
$r2 = $as3('POST', '/api/virtualizor/guests/' . $vps('304') . '/console');
$ok($r['status'] === 403 && $r2['status'] === 403, 'turned off again: power and console refused');
$as('PUT', "/api/virtualizor/servers/{$vid}", $vform(['power_enabled' => true, 'console_enabled' => true]));

$step('Virtualizor server Login: an admin SSO session per server, or the login page with why');
$admin5 = $login('hv-admin5');
$ssoPath = "/api/virtualizor/servers/{$vid}/sso";
$as5 = static fn (string $path, array $extra = ['X-Requested-With: XMLHttpRequest'], string $method = 'POST') => $http($method, $path, null, $admin5, $extra);
$ssoAudit = static fn () => $q("SELECT * FROM audit_log WHERE action = 'virtualizor.server.sso' ORDER BY id DESC LIMIT 1")->fetch() ?: [];
$ssoFault = static function (?string $f) use ($vpsFile, $setVps): void {
    $cfg = json_decode((string) file_get_contents($vpsFile), true);
    unset($cfg['_faults']);
    $setVps($cfg + ($f === null ? [] : ['_faults' => ['sso' => $f]]));
};
$ssoFault(null);
$sent = $stubLogLines('sso');
$r = $as5($ssoPath);
$ok($r['status'] === 200 && ($r['json']['sso'] ?? null) === true && ($r['json']['url'] ?? '') === 'https://127.0.0.1:4085/stubtoken/index.php?as=stubsid' && !isset($r['json']['reason'])
    && !str_contains($r['body'], VKEY) && !str_contains($r['body'], VPASS) && $stubLogLines('sso') === $sent + 1, "a session on the panel's own host, asked for once, without credentials: {$r['body']}");
$a = $ssoAudit();
$ok(($a['username'] ?? '') === 'hv-admin5' && ($a['target'] ?? '') === 'virt-lab' && json_decode((string) ($a['details'] ?? ''), true) == ['id' => $vid, 'sso' => true, 'console_enabled' => true],
    'audited: user, server, outcome: ' . json_encode($a));
foreach ([
    'an API error' => 'error',
    'an Access Denied page (a key without the sso permission)' => 'json:{"title":"Access Denied","fatal_error_text":"You do not have enough access privileges for this page."}',
    'a URL on another host' => 'json:{"url":"https://evil.example.com/steal","sso":"https://169.254.169.254/x"}',
    'a plain http URL' => 'json:{"url":"http://127.0.0.1:4085/stubtoken/"}',
    'a URL carrying the API key' => 'json:{"url":"https://127.0.0.1:4085/?k=' . VKEY . '"}',
    'a redirect to the metadata address' => 'redirect:https://169.254.169.254/latest/meta-data/',
    'an echo of the request' => 'echo',
] as $what => $f) {
    $ssoFault($f);
    $r = $as5($ssoPath);
    $ok($r['status'] === 200 && ($r['json']['sso'] ?? null) === false && ($r['json']['url'] ?? '') === 'https://127.0.0.1:4085/' && str_contains((string) ($r['json']['reason'] ?? ''), 'Single Sign On')
        && !str_contains($r['body'], VKEY) && (json_decode((string) ($ssoAudit()['details'] ?? ''), true)['sso'] ?? null) === false, "{$what}: the login page and why, audited as no session: {$r['body']}");
}
$ssoFault(null);
$sealedCreds = $q('SELECT credentials FROM virtualizor_servers WHERE id = ?', [$vid])->fetchColumn();
$sent = $stubLogLines();
$q("UPDATE virtualizor_servers SET credentials = 'v1:broken' WHERE id = ?", [$vid]);
$r = $as5($ssoPath);
$q('UPDATE virtualizor_servers SET credentials = ? WHERE id = ?', [$sealedCreds, $vid]);
$ok($r['status'] === 200 && ($r['json']['sso'] ?? null) === false && ($r['json']['url'] ?? '') === 'https://127.0.0.1:4085/' && str_contains((string) ($r['json']['reason'] ?? ''), 'credentials') && $stubLogLines() === $sent,
    "credentials that do not open: the login page and why, nothing sent: {$r['body']}");
$vidB = (int) $q("SELECT id FROM virtualizor_servers WHERE tenant_id = ? AND provider = 'virtualizor'", [$tidB])->fetchColumn();
foreach (["tenant B's server" => $vidB, 'a Proxmox server' => $sid, 'a server that does not exist' => 999999] as $what => $id) {
    $r = $as5("/api/virtualizor/servers/{$id}/sso");
    $ok($id > 0 && $r['status'] === 404 && !isset($r['json']['url']), "{$what} is a 404 ({$r['status']})");
}
$r = $as5($ssoPath, []);
$r2 = $as5($ssoPath, ['X-Requested-With: XMLHttpRequest', 'Origin: https://evil.example.com']);
$r3 = $as5($ssoPath, ['X-Requested-With: XMLHttpRequest'], 'GET');
$ok($r['status'] === 403 && $r2['status'] === 403 && in_array($r3['status'], [404, 405], true) && $stubLogLines() === $sent, "a cross-site form, a foreign origin and a GET get nothing ({$r['status']}, {$r2['status']}, {$r3['status']})");
$codes = [];
for ($i = 0; $i < 21 && end($codes) !== 429; $i++) {
    $r = $as5($ssoPath);
    $codes[] = $r['status'];
}
$sent = $stubLogLines();
$r2 = $as5("/api/virtualizor/sso/{$ipV}");
$ok(end($codes) === 429 && count($codes) === 12 && !isset($r['json']['url']) && $r2['status'] === 429 && $stubLogLines() === $sent,
    'the 21st action in a minute is refused, in one budget with the IP page\'s SSO: ' . json_encode($codes) . " {$r2['status']}");
$ok(!str_contains((string) json_encode($q('SELECT * FROM audit_log')->fetchAll()) . @file_get_contents($appLog), 'stubtoken'), 'no session URL in the audit log or the PHP log');

// ---------------------------------------------------------------------------------------------
$step('Hostile VM IDs and node names never reach an API path');
$before = $reqCount();
$q("UPDATE virtualizor_vps SET node = '../../access' WHERE id = ?", [$guestId('200')]);
$r = $http('POST', '/api/proxmox/guests/' . $guestId('200') . '/power', ['action' => 'stop'], $login('hv-admin2'));
$ok($r['status'] === 409, "a stored guest with node ../../access is refused ({$r['status']})");
$q("UPDATE virtualizor_vps SET node = 'pve2', vpsid = '1/../../../cluster' WHERE id = ?", [$guestId('200')]);
$r = $http('POST', '/api/proxmox/guests/' . $q("SELECT id FROM virtualizor_vps WHERE vpsid = '1/../../../cluster'")->fetchColumn() . '/console', null, $login('hv-admin2'));
$ok($r['status'] === 409, "a stored vmid 1/../../../cluster is refused ({$r['status']})");
$q("DELETE FROM virtualizor_vps WHERE vpsid = '1/../../../cluster'");
$ok($reqCount() === $before, 'neither reached the fake API');
$setState(static function (array &$s): void {
    $s['guests'][] = ['vmid' => '../../access/users', 'type' => 'qemu', 'node' => 'pve1', 'name' => 'traversal', 'status' => 'running'];
});
$r = $as('POST', '/api/proxmox/sync');
$err = (string) $q('SELECT last_sync_error FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn();
$ok($r['status'] === 502 && str_contains($err, 'malformed'), "a guest list with vmid ../../access/users fails the sync as malformed: {$err}");
$setState(static function (array &$s): void {
    array_pop($s['guests']);
    $s['guests'][] = ['vmid' => 150, 'type' => 'qemu', 'node' => '../../nodes', 'name' => 'traversal', 'status' => 'running'];
});
$r = $as('POST', '/api/proxmox/sync');
$ok($r['status'] === 502, "a node named ../../nodes fails it too ({$r['status']})");
$ok($reqCount('..') === 0, 'no request path with ".." was ever sent');
$setState(static function (array &$s): void { array_pop($s['guests']); });
$setVps([VKEY => [['vpsid' => '301/../x', 'hostname' => 'evil', 'ips' => ['192.0.2.61']]]]);
$r = $as('POST', '/api/virtualizor/sync');
$vErr = (string) $q('SELECT last_sync_error FROM virtualizor_servers WHERE id = ?', [$vid])->fetchColumn();
$ok($r['status'] === 502 && str_contains($vErr, 'malformed'), "a Virtualizor VPS id that is not a number fails the sync: {$vErr}");

// ---------------------------------------------------------------------------------------------
$step('Input validation on the server forms');
foreach ([
    ['host' => 'pve.example.com:99999'], ['host' => "pve.example.com\r\nX-Injected: 1"], ['host' => str_repeat('a', 300) . '.example.com'],
    ['host' => 'user@pve.example.com'], ['host' => 'pve example.com'], ['name' => "pve\nlab"], ['name' => str_repeat('n', 65)],
    ['token_id' => "roxipam@pve!sync\r\nX: 1"], ['token_id' => 'roxipam@pve!sync=evil'], ['secret' => '1111 2222-3333'], ['secret' => str_repeat('a', 200)],
] as $bad) {
    $r = $as('POST', '/api/proxmox/servers', $form($bad + ['name' => 'bad-input']));
    $ok($r['status'] === 422, 'Proxmox form refuses ' . json_encode($bad) . " ({$r['status']})");
}
foreach ([['key' => 'has space'], ['key' => str_repeat('k', 200)], ['pass' => "line\nbreak"], ['name' => "v\x07"], ['host' => '127.0.0.1/../../etc']] as $bad) {
    $r = $as('POST', '/api/virtualizor/servers', $vform($bad + ['name' => 'bad-input']));
    $ok($r['status'] === 422 || ($r['status'] === 409 && isset($bad['host'])), 'Virtualizor form refuses ' . json_encode($bad) . " ({$r['status']})");
}

// ---------------------------------------------------------------------------------------------
$step('Blast radius: giant, deep, slow and header-flood answers; address floods');
$setVps([VKEY => [['vpsid' => 301, 'hostname' => 'vps301.example.com', 'ips' => ['192.0.2.60']]]]);
$rows = static fn () => json_encode($q('SELECT id, ip, status, vmid, virt_server_id, virt_orphaned_at FROM ip_addresses ORDER BY id')->fetchAll());
$ipsBefore = $rows();
foreach (['giant' => 'larger than 16 MiB', 'giant500' => 'larger than 16 MiB', 'deep' => 'not Proxmox API JSON', 'headers' => 'headers are larger'] as $kind => $expect) {
    $fault(['GET /cluster/resources' => $kind]);
    $r = $as('POST', '/api/proxmox/sync');
    $err = (string) $q('SELECT last_sync_error FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn();
    $ok($r['status'] === 502 && str_contains($err, $expect) && strlen($err) < 1000, "{$kind}: the sync fails with \"{$expect}\" in " . round($r['secs'], 1) . "s: {$err}");
}
$ok($rows() === $ipsBefore, 'no IP row changed through any of them');
$r = $as('GET', '/api/proxmox/servers');
$ok($r['status'] === 200, 'the app still answers');
$ok(!str_contains((string) @file_get_contents($appLog), 'Allowed memory size'), 'no request ran out of memory');
$fault(['GET /version' => 'drip:8']);
$r = $as('POST', "/api/proxmox/test/{$sid}");
$ok(($r['json']['ok'] ?? true) === false && $r['secs'] < 15, 'an API that drips one byte a second is cut off by the timeout (' . round($r['secs'], 1) . 's): ' . ($r['json']['error'] ?? $r['body']));
sleep(2);
$fault([]);
$setVps(['_fault' => 'giant', VKEY => []]);
$r = $as('POST', '/api/virtualizor/sync');
$vErr = (string) $q('SELECT last_sync_error FROM virtualizor_servers WHERE id = ?', [$vid])->fetchColumn();
$ok($r['status'] === 502 && str_contains($vErr, 'larger than'), "a giant Virtualizor answer is refused: {$vErr}");
// The flood uses the IPv6 documentation prefix: 1500 distinct addresses, all of them documentation
// addresses, which crosses the 1024-address cap without inventing private space to filter.
$flood = array_map(static fn ($i) => '2001:db8::' . dechex($i), range(1, 1500));
$setVps([VKEY => [['vpsid' => 301, 'hostname' => 'vps301.example.com', 'ips' => array_merge(['192.0.2.60'], $flood)]]]);
$r = $as('POST', '/api/virtualizor/sync');
$v = $q('SELECT s.last_sync_status, s.last_sync_error, v.ipv4, v.ipv6 FROM virtualizor_servers s JOIN virtualizor_vps v ON v.server_id = s.id WHERE s.id = ?', [$vid])->fetch();
$ok($v && $v['last_sync_status'] === 'partial' && str_contains((string) $v['last_sync_error'], 'more than 1024')
    && count(json_decode((string) $v['ipv6'], true)) === 1024 && json_decode((string) $v['ipv4'], true) === ['192.0.2.60'],
    'a VPS claiming 1501 addresses keeps 1024 of them and its one IPv4, and makes the sync incomplete (nothing reconciled): ' . ($v['last_sync_error'] ?? ''));
$setState(static function (array &$s) use ($flood): void {
    foreach ($s['guests'] as &$g) {
        if ((int) $g['vmid'] === 100) {
            $g['agent'] = [['name' => 'eth0', 'ip-addresses' => array_map(static fn ($ip) => ['ip-address' => $ip, 'ip-address-type' => 'ipv6', 'prefix' => 64], $flood)]];
            // The config still reads fine, so name and OS follow it even though the address read is
            // capped and incomplete.
            $g['name'] = 'flood-renamed';
            $g['config']['ostype'] = 'win11';
        }
    }
});
$r = $as('POST', '/api/proxmox/sync');
$p = $q('SELECT s.last_sync_status, s.last_sync_error, v.ipv4, v.ipv6 FROM virtualizor_servers s JOIN virtualizor_vps v ON v.server_id = s.id AND v.vpsid = ? WHERE s.id = ?', ['100', $sid])->fetch();
$kept = count(json_decode((string) ($p['ipv4'] ?? '[]'), true) ?: []) + count(json_decode((string) ($p['ipv6'] ?? '[]'), true) ?: []);
$ok($p && $p['last_sync_status'] === 'partial' && str_contains((string) $p['last_sync_error'], 'more than 1024') && $kept === 1024,
    'a guest agent reporting 1500 addresses keeps the first 1024 and makes the sync incomplete: ' . json_encode([$p['last_sync_status'] ?? null, $p['last_sync_error'] ?? null, $kept]) . ' ' . substr($r['body'], 0, 400));
$meta = $q("SELECT hostname, os_name FROM virtualizor_vps WHERE server_id = ? AND vpsid = '100'", [$sid])->fetch();
$ok($meta['hostname'] === 'flood-renamed' && $meta['os_name'] === 'win11', 'a capped address read still takes the name and OS its config reports: ' . json_encode($meta));
$setState(static function (array &$s): void {
    foreach ($s['guests'] as &$g) {
        if ((int) $g['vmid'] === 100) {
            $g['agent'] = [['name' => 'eth0', 'ip-addresses' => [['ip-address' => '192.0.2.10', 'ip-address-type' => 'ipv4', 'prefix' => 24]]]];
            $g['name'] = 'web' . XSS;
            $g['config']['ostype'] = 'l26' . XSS;
        }
    }
});
$as('POST', '/api/proxmox/sync');
$setVps([VKEY => [['vpsid' => 301, 'hostname' => 'vps301.example.com', 'ips' => ['192.0.2.60']]]]);

// ---------------------------------------------------------------------------------------------
$step('Scheduled syncs back off from a failing server');
$fault(['GET /cluster/resources' => '401']);
$q("UPDATE virtualizor_servers SET failing_since = NULL WHERE id = ?", [$sid]);
$as('POST', '/api/proxmox/sync');
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'virtualizor_sync_interval', '1') ON DUPLICATE KEY UPDATE value = '1'", [$tid]);
$q("DELETE FROM tenant_settings WHERE tenant_id = ? AND `key` IN ('proxmox_sync_started_at', 'virtualizor_sync_started_at')", [$tid]);
$before = $reqCount('/cluster/resources');
[$code, $out] = $sh('bin/worker.php --once');
$ok($reqCount('/cluster/resources') > $before, 'the first scheduled attempt after a failure still runs');
$q("UPDATE virtualizor_servers SET failing_since = UTC_TIMESTAMP() - INTERVAL 60 MINUTE, last_sync_at = UTC_TIMESTAMP() - INTERVAL 10 MINUTE WHERE id = ?", [$sid]);
$q("DELETE FROM tenant_settings WHERE tenant_id = ? AND `key` IN ('proxmox_sync_started_at', 'virtualizor_sync_started_at')", [$tid]);
$before = $reqCount();
$lastBefore = (string) $q('SELECT last_sync_at FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn();
[$code, $out] = $sh('bin/worker.php --once');
$ok($reqCount() === $before, 'failing for 50 min at the last attempt 10 min ago: the scheduled sync does not contact it');
$ok((string) $q('SELECT last_sync_at FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn() === $lastBefore, 'and does not touch its row');
$r = $as('POST', '/api/proxmox/sync');
$ok($reqCount() > $before, 'a manual sync still tries it');
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'virtualizor_sync_interval', '0') ON DUPLICATE KEY UPDATE value = '0'", [$tid]);
$fault([]);
$q("UPDATE virtualizor_servers SET failing_since = NULL WHERE id = ?", [$sid]);
$as('POST', '/api/proxmox/sync');

// ---------------------------------------------------------------------------------------------
$step('A permission gap on a server with a hostile name: named, counted from stored rows');
$setState(static function (array &$s): void { $s['tokens']['narrow@pve!agent'] = ['secret' => NARROW_SECRET, 'privs' => ['VM.GuestAgent.Audit']]; });
$permForm = static fn (array $over = []) => $form($over + ['name' => 'perm' . XSS, 'host' => "localhost:{$fakePort}"]);
$r = $as('POST', '/api/proxmox/servers', $permForm());
$permId = (int) ($r['json']['id'] ?? 0);
$ok($r['status'] === 201 && $q('SELECT name FROM virtualizor_servers WHERE id = ?', [$permId])->fetchColumn() === 'perm' . XSS, "a server named with markup is stored verbatim ({$r['status']})");
$as('POST', '/api/proxmox/sync');
$stored = (int) $q('SELECT COUNT(*) FROM virtualizor_vps WHERE server_id = ? AND removed_at IS NULL', [$permId])->fetchColumn();
$r = $as('PUT', "/api/proxmox/servers/{$permId}", $permForm(['token_id' => 'narrow@pve!agent', 'secret' => NARROW_SECRET]));
$ok($r['status'] === 200 && $stored > 0, "switched to a token without VM.Audit after a sync stored {$stored} guests");
$r = $as('POST', '/api/proxmox/sync');
$perm = array_values(array_filter($r['json']['servers'] ?? [], static fn ($x) => (int) $x['id'] === $permId))[0] ?? [];
$ok(($perm['status'] ?? '') === 'failed' && ($perm['problem']['privilege'] ?? '') === 'VM.Audit', 'the sync names the missing VM.Audit: ' . ($perm['error'] ?? $r['body']));
$row = array_values(array_filter($as('GET', '/api/proxmox/servers')['json']['servers'] ?? [], static fn ($x) => (int) $x['id'] === $permId))[0] ?? [];
$ok(($row['name'] ?? '') === 'perm' . XSS && ($row['guest_count'] ?? null) === $stored && (int) $q('SELECT vps_count FROM virtualizor_servers WHERE id = ?', [$permId])->fetchColumn() === $stored,
    'the server row returns the name verbatim (escaped only at render) and still counts its stored guests: ' . json_encode([$row['guest_count'] ?? null, $stored]));

// ---------------------------------------------------------------------------------------------
$step('Tenant guard');
$guard = is_file($guardLog) ? (string) file_get_contents($guardLog, false, null, $guardLogStart) : '';
$ok(!str_contains($guard, 'TenantScopeError'), 'the guard log holds no TenantScopeError');

if ($renderState !== null) {
    $step('Leaving the app up for the render check, with hostile strings in every hypervisor field');
    $setVps([VKEY => [['vpsid' => 301, 'hostname' => 'host' . XSS, 'vps_name' => 'v' . XSS, 'os_name' => 'ubuntu' . XSS, 'os_distro' => 'd' . XSS,
        'suspend_reason' => 'r' . XSS, 'email' => 'e' . XSS . '@example.com', 'ips' => ['192.0.2.60'], 'state' => 'suspended']]]);
    $as('POST', '/api/virtualizor/sync');
    $setVps([VKEY => []]);
    $as('POST', '/api/virtualizor/sync');
    $fault(['GET /nodes/pve2/lxc/200/config' => 'echo-auth']);
    $as('POST', '/api/proxmox/sync');
    $fault([]);
    $setState(static function (array &$s): void {
        foreach ($s['guests'] as &$g) {
            if ((int) $g['vmid'] === 100) {
                $g['config']['description'] = "note <img src=x onerror=\"window.__xss=(window.__xss||0)+1\"> it's <script>window.__xss=1</script>";
            }
        }
    });
    $q('UPDATE virtualizor_vps SET stats_cache = NULL, stats_at = NULL');
    $q("DELETE FROM auth_throttle WHERE kind = 'hv-action-user'");
    $pveIp = (int) $q("SELECT id FROM ip_addresses WHERE tenant_id = ? AND ip = '192.0.2.10'", [$tid])->fetchColumn();
    file_put_contents($renderState, json_encode(['base' => $base, 'cookie' => $admin, 'ip_id' => $ipId, 'pve_ip_id' => $pveIp,
        'guest_ids' => [$guestId('100'), $guestId('102'), $guestId('200')], 'checks' => $checks, 'failed' => count($failures),
        'details' => [['proxmox', $guestId('100')], ['proxmox', $guestId('200')], ['virtualizor', $vps('302')], ['virtualizor', $vps('301')]]]));
    for ($i = 0; $i < 600 && is_file($renderState); $i++) {
        usleep(250_000);
        clearstatcache(true, $renderState);
    }
}

fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed.\n");
exit($failures ? 1 : 0);
