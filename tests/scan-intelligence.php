<?php

declare(strict_types=1);

/*
 * Scan intelligence (ZOR-1117): the services inventory, service-change alerts and certificate
 * expiry alerts, on a fresh database and the real app (php -S, TENANT_GUARD enforcing):
 *
 *   1. install; the defaults of both alert settings;
 *   2. changes through Scanner::persistResults(): the first scan is silent, an unchanged scan too,
 *      then opened, closed, service, version, certificate, title, banner and OS changes, each with
 *      its history line, notification type and severity; greetings that only differ in a date or an
 *      id are no change;
 *   3. what a scan does not cover never counts: Quick after Deep, a port only Deep looks at, a host
 *      that timed out, an address that went silent, one lost UDP answer, another node's view;
 *   4. the switches: all off, one kind off, another severity, the per-scan cap; history stays;
 *   5. certificate alerts: thresholds, no repeats, the nearest threshold only, expired, a replaced
 *      certificate starts over, a closed port, offline addresses, all switches, two workers at once;
 *   6. the settings API: validation, partial updates, audit, roles;
 *   7. a multi-node scan through the worker and the agent API with hostile values;
 *   8. the inventory API: filters, sorting, paging, software totals, exposure, exports (CSV formulas
 *      defused, the row limit), roles, clients refused, tenants apart.
 *
 *   scripts/check-scan-intelligence.sh     (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/scan-intelligence.php        (DB_* must point at a missing or empty database)
 *
 * --render-state=<file> writes what tests/scan-intelligence-render-check.mjs needs (Chromium).
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'APP_KEY' => base64_encode(random_bytes(32)), 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32))];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Controllers\InventoryController;
use App\Scanner\Scanner;
use App\Scanner\ServiceAlerts;
use App\Scanner\ServiceTracker;
use App\Support\Database;
use App\Support\Migrator;
use App\Support\Notifications;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Support\Uuid;

const PASSWORD = 'scan-intel-pass-1';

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
$tmp = sys_get_temp_dir() . '/roxipam-scan-intel-' . getmypid();
@mkdir($tmp, 0700);
$procs = [];
register_shutdown_function(static function () use (&$procs, $tmp): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    exec('rm -rf ' . escapeshellarg($tmp));
});
$sh = static function (string $command, ?string $stdin = null, array $extraEnv = []) use ($root, $appEnv): array {
    $prefix = '';
    foreach ($appEnv + $extraEnv as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open('env ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$freePort = static function (): int {
    $s = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr((string) strrchr((string) stream_socket_get_name($s, false), ':'), 1);
    fclose($s);
    return $port;
};
$spawn = static function (array $cmd, string $log, array $env = []) use ($root, &$procs) {
    $p = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']], $pipes, $root, $env + getenv());
    $procs[] = $p;
    return $p;
};
$waitPort = static function (int $port): bool {
    for ($i = 0; $i < 100; $i++) {
        if (@fsockopen('127.0.0.1', $port)) {
            return true;
        }
        usleep(100_000);
    }
    return false;
};
$setEnv = static function (array $vars): void {
    foreach ($vars as $k => $v) {
        if ($v === null) {
            putenv($k);
            unset($_ENV[$k]);
        } else {
            putenv("{$k}={$v}");
            $_ENV[$k] = $v;
        }
    }
};
$silently = static function (callable $fn) {
    ob_start();
    try {
        return $fn();
    } finally {
        ob_end_clean();
    }
};


// ---------------------------------------------------------------------------------------------
$step('1. Install: migrate, admin, two tenants, the defaults');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && Tenant::system(Migrator::storedVersion(...)) === Migrator::VERSION, "migrate.php exited {$code}: " . substr($out, -400)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php si-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
$in = static fn (callable $fn, ?int $tenant = null) => Tenant::run($tenant ?? $tA, $fn);
$subnetA = (int) $in(static fn () => Database::run("INSERT INTO subnets (tenant_id, cidr, name) VALUES (@tenant, '192.0.2.0/24', 'TEST-NET-1 <b>lab</b>')")->lastInsertRowid);
$subnetA2 = (int) $in(static fn () => Database::run("INSERT INTO subnets (tenant_id, cidr, name) VALUES (@tenant, '198.51.100.0/24', 'TEST-NET-2')")->lastInsertRowid);
$in(static fn () => Database::run("INSERT INTO subnets (tenant_id, cidr, name) VALUES (@tenant, '192.0.2.0/24', 'B net')"), $tB);
$localNode = (int) $q('SELECT id FROM scanner_nodes WHERE tenant_id = ? AND is_local = 1', [$tA])->fetchColumn();
$agentToken = 'rxa_' . bin2hex(random_bytes(20));
$agentNode = (int) $in(static fn () => Database::run(
    "INSERT INTO scanner_nodes (tenant_id, name, is_local, token_hash, enabled, kind, version, last_heartbeat_at) VALUES (@tenant, 'edge-1', 0, ?, 1, 'internal', ?, UTC_TIMESTAMP())",
    [hash('sha256', $agentToken), \App\Scanner\NodeInfo::VERSION]
)->lastInsertRowid);
$changesDefault = $in(ServiceAlerts::changeSettings(...));
$ok($changesDefault['enabled'] && array_keys(array_filter($changesDefault['kinds'], static fn ($k) => $k['on'])) === ['opened', 'service', 'version', 'tls', 'os'],
    'change alerts default on for opened, service, version, tls and os; off for closed, title and banner');
$ok($in(ServiceAlerts::certSettings(...)) === ['enabled' => true, 'expired' => true, 'days' => [30, 14, 7]], 'certificate alerts default on at 30, 14 and 7 days and once expired');
$ok(array_diff(array_column(ServiceAlerts::KINDS, 0), Notifications::KNOWN_TYPES) === [] && in_array('cert_expiry', Notifications::KNOWN_TYPES, true), 'every alert type is a known notification type');

$jobNo = 1000;
$clock = time() - 20 * 86400;
/** One scan of one address through Scanner::persistResults(). $views: node => [scan type, privileged, scanned, ports]. */
$scan = static function (string $ip, array $ports, array $o = []) use (&$jobNo, &$clock, $silently, $in, $localNode, $tA): int {
    $job = ++$jobNo;
    $clock += 3600;
    $type = $o['type'] ?? 'standard';
    $views = [];
    foreach ($o['views'] ?? [$localNode => [$type, false, $o['scanned'] ?? true, $ports]] as $node => [$t, $privileged, $scanned, $seen]) {
        $views[$node] = ServiceTracker::view($t, $o['params'] ?? null, $privileged, $scanned, $seen);
    }
    $silently(static fn () => $in(static fn () => Scanner::persistResults($job, [$ip], empty($o['down']) ? [[
        'ip' => $ip, 'hostname' => $o['hostname'] ?? '', 'status' => 'in_use', 'os' => $o['os'] ?? 'unknown', 'ports' => $ports, 'latency' => 1, 'scan_reason' => 'test', 'details' => [], '_score' => 80,
        'views' => $views, 'thorough' => in_array($type, ['standard', 'deep'], true),
    ]] : [], $o['pre'] ?? [], null, false, gmdate('Y-m-d H:i:s', $o['at'] ?? $clock)), $o['tenant'] ?? $tA));
    return $job;
};
$svc = static fn (int $port, string $service, string $product = '', string $version = '', array $more = []): array => $more + [
    'port' => $port, 'proto' => 'tcp', 'service' => $service, 'product' => $product, 'version' => $version, 'extrainfo' => '', 'detect' => 'probed',
];
$cert = static fn (string $cn, int $days, string $fp, string $issuer = 'Example CA'): array => ['tunnel' => 'ssl', 'info' => [
    'tls_subject' => "commonName={$cn}/organizationName=Example", 'tls_issuer' => "commonName={$issuer}/organizationName=Example", 'tls_san' => "DNS:{$cn}, DNS:www.{$cn}",
    'tls_not_before' => gmdate('Y-m-d\TH:i:s', time() - 300 * 86400), 'tls_not_after' => gmdate('Y-m-d\TH:i:s', time() + $days * 86400 + 3600), 'tls_key' => 'rsa 2048', 'tls_sig' => 'sha256WithRSAEncryption', 'tls_fingerprint' => "SHA-1 {$fp}",
]];
$ipId = static fn (string $ip, ?int $tenant = null): int => (int) $q('SELECT id FROM ip_addresses WHERE tenant_id = ? AND ip = ?', [$tenant ?? $tA, $ip])->fetchColumn();
/** The notifications of one address since the last call, as "type severity title". */
$seen = [];
$alerts = static function (string $ip, ?int $tenant = null) use ($q, $tA, &$seen): array {
    $rows = $q('SELECT id, type, severity, title, message, target_url, group_key FROM notifications WHERE tenant_id = ? AND subject = ? AND type NOT IN (\'new_device\', \'ip_offline\', \'ip_online\', \'device_discovered\', \'exposure\') AND id > ? ORDER BY id', [$tenant ?? $tA, $ip, $seen[$ip] ?? 0])->fetchAll();
    if ($rows) {
        $seen[$ip] = (int) end($rows)['id'];
    }
    return $rows;
};
$brief = static fn (array $rows): array => array_map(static fn ($r) => "{$r['type']}/{$r['severity']}", $rows);
$history = static fn (string $ip, int $job): string => implode(' | ', $q("SELECT details FROM ip_history WHERE ip_id = ? AND details LIKE ? ORDER BY id", [$ipId($ip), "Scan #{$job}: %"])->fetchAll(PDO::FETCH_COLUMN));
$known = static fn (string $ip): array => $q("SELECT CONCAT(port, '/', proto) FROM ip_services WHERE ip_id = ? ORDER BY proto, port", [$ipId($ip)])->fetchAll(PDO::FETCH_COLUMN);
$setAlerts = static fn (array $body) => $in(static fn () => ServiceAlerts::save($body));

// ---------------------------------------------------------------------------------------------
$step('2. Changes: baseline, no repeats, then every kind');
$ip = '192.0.2.50';
$web = $svc(443, 'http', 'nginx', '1.24.0', $cert('shop.example.com', 200, 'AAAA 1111'));
$web['info']['title'] = 'Shop';
$ssh = $svc(22, 'ssh', 'OpenSSH', '9.6p1', ['info' => ['banner' => 'SSH-2.0-OpenSSH_9.6p1']]);
$smtp = $svc(25, 'smtp', 'Postfix smtpd', '', ['info' => ['banner' => '220 mail.example.com ESMTP Mon, 21 Dec 2026 10:00:00 +0000']]);
$job = $scan($ip, [$ssh, $web, $smtp], ['os' => 'ubuntu']);
$ok($alerts($ip) === [] && $history($ip, $job) === '' && $known($ip) === ['22/tcp', '25/tcp', '443/tcp'], 'the first scan records three services and says nothing: ' . json_encode($known($ip)));
for ($i = 0; $i < 3; $i++) {
    $smtp['info']['banner'] = "220 mail.example.com ESMTP Mon, 21 Dec 2026 1{$i}:00:00 +0000";
    $job = $scan($ip, [$ssh, $web, $smtp], ['os' => 'ubuntu']);
    $ok($alerts($ip) === [] && $history($ip, $job) === '', 'an unchanged scan says nothing, though the SMTP greeting has another time');
}
$row = $q('SELECT * FROM ip_services WHERE ip_id = ? AND port = 443', [$ipId($ip)])->fetch();
$ok($row['cert_subject'] === 'commonName=shop.example.com/organizationName=Example' && $row['cert_not_after'] !== null && (int) $row['tls'] === 1 && $row['title'] === 'Shop' && $row['first_seen'] < $row['last_seen'], 'the certificate, title and first/last seen are kept');

$redis = $svc(6379, 'redis', 'Redis key-value store', '7.2.4');
$job = $scan($ip, [$ssh, $web, $smtp, $svc(3306, 'mysql', 'MariaDB', '10.11.6')], ['os' => 'ubuntu']);
$a = $alerts($ip);
$ok($brief($a) === ['port_opened/warning'] && str_contains($a[0]['title'], '3306/tcp opened') && str_contains($a[0]['message'], 'MariaDB 10.11.6') && str_contains($history($ip, $job), 'opened 3306/tcp mysql MariaDB 10.11.6'), 'a new port on a covered port: port_opened, warning, and a history line: ' . json_encode($a));
$ok(($a[0]['target_url'] ?? '') === "/ip/detail?id={$ipId($ip)}" && ($a[0]['group_key'] ?? '') === "changes:{$ip}", 'the alert opens the address and is grouped by it');
$job = $scan($ip, [$ssh, $web, $smtp], ['os' => 'ubuntu']);
$ok($alerts($ip) === [] && str_contains($history($ip, $job), 'closed 3306/tcp') && !in_array('3306/tcp', $known($ip), true), 'a closed port: in the history, no alert by default');

$ssh2 = $svc(22, 'ssh', 'OpenSSH', '9.8p1', ['info' => ['banner' => 'SSH-2.0-OpenSSH_9.8p1']]);
$job = $scan($ip, [$ssh2, $web, $smtp], ['os' => 'ubuntu']);
$a = $alerts($ip);
$ok($brief($a) === ['version_changed/info'] && str_contains($a[0]['message'], 'OpenSSH 9.6p1 → ssh OpenSSH 9.8p1') && str_contains($history($ip, $job), 'changed 22/tcp'), 'a version change is one alert, not a banner change too: ' . json_encode($a));
$job = $scan($ip, [$svc(22, 'ssh', 'Dropbear sshd', '2022.83'), $web, $smtp], ['os' => 'ubuntu']);
$ok($brief($alerts($ip)) === ['service_changed/warning'] && str_contains($history($ip, $job), 'Dropbear'), 'another product: service_changed, warning');
$scan($ip, [$ssh2, $web, $smtp], ['os' => 'ubuntu']);
$alerts($ip);
$web2 = $svc(443, 'http', 'nginx', '1.24.0', $cert('shop.example.com', 365, 'BBBB 2222'));
$web2['info']['title'] = 'Shop';
$job = $scan($ip, [$ssh2, $web2, $smtp], ['os' => 'ubuntu']);
$a = $alerts($ip);
$ok($brief($a) === ['tls_changed/info'] && str_contains($a[0]['message'], 'shop.example.com (until ') && str_contains($history($ip, $job), 'TLS certificate on 443/tcp'), 'a renewed certificate: tls_changed: ' . json_encode($a));
$web3 = $web2;
$web3['info']['title'] = 'Shop is closed';
$smtp['info']['banner'] = '220 relay.example.net ready';
$job = $scan($ip, [$ssh2, $web3, $smtp], ['os' => 'ubuntu']);
$ok($alerts($ip) === [] && str_contains($history($ip, $job), 'HTTP title on 443/tcp: "Shop" → "Shop is closed"') && str_contains($history($ip, $job), 'banner on 25/tcp'), 'title and banner changes: in the history, no alert by default: ' . $history($ip, $job));
$scan($ip, [$ssh2, $web3, $smtp], ['os' => 'debian']);
$a = $alerts($ip);
$ok($brief($a) === ['os_changed/warning'] && str_contains($a[0]['message'], 'ubuntu → debian') || $a === [], 'an OS change is one alert at most: ' . json_encode($a));
$scan($ip, [$ssh2, $web3, $smtp], ['os' => 'windows']);
$a = $alerts($ip);
$ok($brief($a) === ['os_changed/warning'] && str_contains($a[0]['message'], '→ windows'), 'ubuntu or debian to windows: os_changed, warning: ' . json_encode($a));
$plain = $svc(443, 'http', 'nginx', '1.24.0', ['info' => ['title' => 'Shop is closed']]);
$scan($ip, [$ssh2, $plain, $smtp], ['os' => 'windows']);
$a = $alerts($ip);
$ok($brief($a) === ['tls_changed/info'] && str_contains($a[0]['title'], 'TLS removed') && $q('SELECT cert_subject FROM ip_services WHERE ip_id = ? AND port = 443', [$ipId($ip)])->fetchColumn() === null, 'TLS gone: tls_changed, and the certificate is dropped: ' . json_encode($a));

// ---------------------------------------------------------------------------------------------
$step('3. What a scan does not cover never counts');
$ip = '192.0.2.51';
$scan($ip, [$ssh, $svc(8888, 'http', 'Jupyter', '7')], ['type' => 'deep']);
$job = $scan($ip, [['detect' => 'table'] + $svc(22, 'ssh')], ['type' => 'quick']);
$ok($alerts($ip) === [] && $history($ip, $job) === '' && $known($ip) === ['22/tcp', '8888/tcp'], 'a Quick scan after Deep closes nothing and forgets no version: ' . json_encode($known($ip)));
$ok($q('SELECT product FROM ip_services WHERE ip_id = ? AND port = 22', [$ipId($ip)])->fetchColumn() === 'OpenSSH', 'the product Deep read is kept');
$ip = '192.0.2.52';
$scan($ip, [$ssh], ['type' => 'standard']);
$job = $scan($ip, [$ssh, $svc(8888, 'http', 'Jupyter', '7')], ['type' => 'deep']);
$ok($alerts($ip) === [] && $known($ip) === ['22/tcp', '8888/tcp'], 'a port only Deep looks at is a discovery on the first Deep scan, not newly opened');
$scan($ip, [$ssh, $svc(8888, 'http', 'Jupyter', '7'), $svc(9000, 'http', 'Portainer')], ['type' => 'deep']);
$ok($brief($alerts($ip)) === ['port_opened/warning'], '... and newly opened on the second');
$job = $scan($ip, [], ['type' => 'deep', 'scanned' => false]);
$ok($history($ip, $job) === '' && count($known($ip)) === 3, 'a host nmap did not finish closes nothing');
$scan($ip, [], ['down' => true]);
$ok(count($known($ip)) === 3 && $q('SELECT open_ports FROM ip_addresses WHERE id = ?', [$ipId($ip)])->fetchColumn() === '[]', 'an address that went silent keeps its known services');
$job = $scan($ip, [$ssh, $svc(8888, 'http', 'Jupyter', '7'), $svc(9000, 'http', 'Portainer')], ['type' => 'deep']);
$ok($alerts($ip) === [] && !str_contains($history($ip, $job), 'opened'), '... so nothing is new when it is back');

$ip = '192.0.2.53';
$ntp = ['port' => 123, 'proto' => 'udp', 'service' => 'ntp', 'product' => 'NTP', 'version' => ''];
$scan($ip, [$ssh, $ntp]);
$job = $scan($ip, [$ssh]);
$ok($history($ip, $job) === '' && in_array('123/udp', $known($ip), true), 'one unanswered UDP probe closes nothing');
$job = $scan($ip, [$ssh]);
$ok(str_contains($history($ip, $job), 'closed 123/udp') && !in_array('123/udp', $known($ip), true), 'the second in a row does');

$ip = '192.0.2.54';
$both = static fn (array $l, array $e, bool $edgeScanned = true): array => ['views' => [$localNode => ['standard', false, true, $l], $agentNode => ['standard', false, $edgeScanned, $e]]];
$db = $svc(5432, 'postgresql', 'PostgreSQL DB', '16.1');
$scan($ip, [$ssh, $db], $both([$ssh, $db], [$ssh]));
$job = $scan($ip, [$ssh], ['views' => [$agentNode => ['standard', false, true, [$ssh]]]]);
$ok($history($ip, $job) === '' && in_array('5432/tcp', $known($ip), true), 'a port only the local node reaches is not closed by the agent missing it');
$job = $scan($ip, [$ssh, $db], $both([$ssh, $db], [$ssh, $db]));
$ok($alerts($ip) === [] && $history($ip, $job) === '', 'nor newly opened when the agent sees it too');
$job = $scan($ip, [$ssh], $both([$ssh], [$ssh]));
$ok(str_contains($history($ip, $job), 'closed 5432/tcp'), 'closed once the nodes that found it miss it');
$ip = '192.0.2.55';
$scan($ip, [$ssh], ['views' => [$localNode => ['standard', false, true, [$ssh]]]]);
$scan($ip, [$ssh, $db], $both([$ssh], [$ssh, $db]));
$ok($alerts($ip) === [], "a node's first look at an address is a discovery");
$scan($ip, [$ssh, $db, $svc(3306, 'mysql', 'MySQL', '8.0')], $both([$ssh, $svc(3306, 'mysql', 'MySQL', '8.0')], [$ssh, $db]));
$ok($brief($alerts($ip)) === ['port_opened/warning'], '... and only its next one can find a new port');

$ip = '192.0.2.56';
$edge = $svc(443, 'http', 'Apache httpd', '2.4.62', $cert('edge.example.com', 5, 'EDGE'));
$inner = $svc(443, 'http', 'nginx', '1.24.0', $cert('inner.example.com', 5, 'INNER'));
$from = static fn (int $node, array $port): array => ['views' => [$node => ['standard', false, true, [$port]]]];
$certAlerts = static fn (): int => $in(static fn () => ServiceAlerts::checkCertificates());
$scan($ip, [$inner], $from($localNode, $inner));
$certAlerts();
$alerts($ip);
foreach ([[$agentNode, $edge], [$localNode, $inner], [$agentNode, $edge], [$localNode, $inner]] as [$node, $port]) {
    $job = $scan($ip, [$port], $from($node, $port));
    $ok($alerts($ip) === [] && $history($ip, $job) === '' && $certAlerts() === 0, 'two nodes answered by different servers: no change and no repeated certificate alert');
}
$product = static fn (string $ip) => $q('SELECT product FROM ip_services WHERE ip_id = ?', [$ipId($ip)])->fetchColumn();
$ok($product($ip) === 'nginx', "the first node's answer stays on show");
$edge2 = ['version' => '2.4.66'] + $edge;
$scan($ip, [$edge2], $from($agentNode, $edge2));
$a = $alerts($ip);
$ok($brief($a) === ['version_changed/info'] && str_contains($a[0]['message'], 'Apache httpd 2.4.62 → http Apache httpd 2.4.66'), 'a node seeing something else than it saw before is a change: ' . json_encode($a));
$scan($ip, [$edge2], ['views' => [$localNode => ['standard', false, true, []], $agentNode => ['standard', false, true, [$edge2]]]]);
$ok($product($ip) === 'Apache httpd', 'once the first node no longer reaches the port, the other answer is shown');
$scan($ip, [], ['down' => true]);

$ip = '192.0.2.59';
$scan($ip, [$svc(25, 'smtp', 'Postfix smtpd', '', ['info' => $cert('mail.example.com', 5, 'MAIL')['info']])]);
$scan($ip, [$svc(25, 'ftp', 'vsftpd', '3.0.5')]);
$ok($brief($alerts($ip)) === ['service_changed/warning'] && $q('SELECT cert_subject FROM ip_services WHERE ip_id = ?', [$ipId($ip)])->fetchColumn() === null && $certAlerts() === 0,
    'a STARTTLS certificate goes with the service that offered it');

// ---------------------------------------------------------------------------------------------
$step('4. The switches');
$ip = '192.0.2.57';
$scan($ip, [$ssh]);
$ok($setAlerts(['changes' => ['enabled' => false]]) === null, 'change alerts off');
$job = $scan($ip, [$ssh, $db]);
$ok($alerts($ip) === [] && str_contains($history($ip, $job), 'opened 5432/tcp'), 'all off: no alert, the history line stays');
$setAlerts(['changes' => ['enabled' => true, 'kinds' => ['opened' => ['on' => false], 'closed' => ['on' => true, 'severity' => 'danger']]]]);
$scan($ip, [$ssh, $svc(3306, 'mysql', 'MySQL', '8.0')]);
$a = $alerts($ip);
$ok($brief($a) === ['port_closed/danger'], 'opened off, closed on as critical: ' . json_encode($a));
$setAlerts(['changes' => ['kinds' => ['opened' => ['on' => true], 'closed' => ['on' => false, 'severity' => 'info'], 'title' => ['on' => true], 'banner' => ['on' => true]]]]);
$ip = '192.0.2.58';
$scan($ip, [$web, $smtp], ['type' => 'deep']);
$w = $web;
$w['info']['title'] = '<b>New</b>';
$s = $smtp;
$s['info']['banner'] = '220 other.example.net';
$scan($ip, [$w, $s], ['type' => 'deep']);
$ok($brief($alerts($ip)) === ['title_changed/info', 'banner_changed/info'], 'title and banner alerts once switched on');
$many = array_map(static fn (int $p) => $svc($p, 'http', 'x'), range(1021, 1060));
$job = $scan($ip, [$w, $s, ...$many], ['type' => 'deep']);
$a = $alerts($ip);
$ok(count($a) === 20 && str_contains(end($a)['title'], '21 more service changes'), '40 new ports make 20 alerts, the last one for the rest: ' . count($a) . ' ' . (end($a)['title'] ?? ''));

// ---------------------------------------------------------------------------------------------
$step('5. Certificate expiry');
$ip = '192.0.2.60';
$check = static fn (?int $now = null, ?int $tenant = null): int => $in(static fn () => ServiceAlerts::checkCertificates($now), $tenant);
$check();
$now = time();
$tls = static fn (int $days, string $fp, int $port = 443): array => $svc($port, 'http', 'nginx', '1.24.0', $cert('pay.example.com', $days, $fp));
$scan($ip, [$tls(60, 'C1')]);
$ok($check($now) === 0 && $alerts($ip) === [], '60 days left: nothing');
$ok($check($now + 31 * 86400) === 1, '29 days left: one alert');
$a = $alerts($ip);
$ok($brief($a) === ['cert_expiry/warning'] && $a[0]['title'] === "{$ip}:443 certificate expires in 29 days" && str_contains($a[0]['message'], 'pay.example.com, issued by Example CA,') && $a[0]['group_key'] === "cert:{$ip}:tcp/443", '... that says what, who and when: ' . json_encode($a));
$ok($check($now + 31 * 86400) === 0 && $check($now + 40 * 86400) === 0, 'not repeated for the same threshold');
$scan($ip, [$tls(60, 'C1')]);
$ok($check($now + 40 * 86400) === 0, '... nor after another scan of the same certificate');
$ok($check($now + 47 * 86400) === 1 && $check($now + 54 * 86400) === 1 && $brief($alerts($ip)) === ['cert_expiry/warning', 'cert_expiry/danger'], '14 days: warning; 7 days: critical');
$ok($check($now + 61 * 86400) === 1 && str_contains($alerts($ip)[0]['title'] ?? '', 'has expired') && $check($now + 90 * 86400) === 0, 'expired: once');
$scan($ip, [$tls(5, 'C2')]);
$alerts($ip);
$ok($check($now) === 1 && $check($now) === 0, 'another certificate starts over; past 30, 14 and 7 at once it is told about once');
$ok(str_contains($alerts($ip)[0]['title'] ?? '', 'expires in 5 days'), '... for the nearest threshold');
$ip = '192.0.2.61';
$scan($ip, [$tls(10, 'D1'), $tls(10, 'D1', 8443)]);
$ok($check($now) === 2, 'the same certificate on two ports is two alerts');
$alerts($ip);
$scan($ip, [$tls(10, 'D1', 8443)]);
$scan($ip, [$tls(10, 'D1'), $tls(10, 'D1', 8443)]);
$alerts($ip);
$ok($check($now) === 1, 'a port that closed and opened again starts over');
$scan($ip, [], ['down' => true]);
$ok($check($now + 5 * 86400) === 0, 'an address that does not answer is left out');
$scan($ip, [$tls(10, 'D1'), $tls(10, 'D1', 8443)]);
$ok($check($now) === 0 && $check($now + 5 * 86400) === 2, '... and keeps what was told about it once it is back');
$setAlerts(['certificates' => ['days' => [90, 3]]]);
$ip = '192.0.2.62';
$scan($ip, [$tls(80, 'E1')]);
$ok($check($now) >= 1 && str_contains(json_encode($alerts($ip)), 'expires in 80 days'), 'own thresholds (90 and 3) apply');
$setAlerts(['certificates' => ['days' => [30, 14, 7], 'expired' => false]]);
$scan($ip, [$tls(-3, 'E2')]);
$alerts($ip);
$ok($check($now) === 0, 'expired alerts off: silent');
$setAlerts(['certificates' => ['expired' => true, 'enabled' => false]]);
$ok($check($now) === 0, 'certificate alerts off: silent');
$setAlerts(['certificates' => ['enabled' => true]]);
$pids = [];
$code = 'require "bootstrap.php"; echo App\Support\Tenant::run(' . $tA . ', fn () => App\Scanner\ServiceAlerts::checkCertificates());';
for ($i = 0; $i < 4; $i++) {
    $pids[] = [proc_open([PHP_BINARY, '-r', $code], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $p, $root), $p];
}
$raised = 0;
foreach ($pids as [$proc, $p]) {
    $raised += (int) stream_get_contents($p[1]);
    proc_close($proc);
}
$ok($raised === 1 && count($alerts($ip)) === 1, "four workers at once raise the expired alert once ({$raised})");
$scan('192.0.2.60', [$tls(5, 'B1')], ['tenant' => $tB]);
$ok($check($now) === 0 && $check($now, $tB) === 1 && count($alerts('192.0.2.60', $tB)) === 1, "tenant B's certificate alerts tenant B only");

// ---------------------------------------------------------------------------------------------
$step('6. The settings API');
$port = $freePort();
$base = "http://127.0.0.1:{$port}";
$appLog = "{$tmp}/app.log";
$prefixEnv = $appEnv + ['APP_URL' => $base, 'PHP_CLI_SERVER_WORKERS' => '2'];
$spawn(['env', ...array_map(static fn ($k, $v) => "{$k}={$v}", array_keys($prefixEnv), $prefixEnv), PHP_BINARY, '-S', "127.0.0.1:{$port}", '-t', 'public', 'public/index.php'], $appLog);
$ok($waitPort($port), 'the app listens') || exit(1);
$cookie = null;
$http = static function (string $method, string $path, mixed $body = null, array $opts = []) use (&$cookie, $base): array {
    $ch = curl_init($base . $path);
    $headers = ['Accept: application/json', 'X-Requested-With: XMLHttpRequest'];
    if ($cookie !== null && empty($opts['anon'])) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    foreach ($opts['headers'] ?? [] as $h) {
        $headers[] = $h;
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
        curl_setopt($ch, CURLOPT_POSTFIELDS, is_string($body) ? $body : json_encode($body));
    }
    curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_TIMEOUT => 60]);
    $raw = (string) curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $hsize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    curl_close($ch);
    foreach (preg_split('/\r?\n/', substr($raw, 0, $hsize)) as $line) {
        if (empty($opts['anon']) && preg_match('/^set-cookie:\s*([^=;]+=[^;]+)/i', $line, $c)) {
            $cookie = $c[1];
        }
    }
    $text = substr($raw, $hsize);
    return ['status' => $status, 'json' => json_decode($text, true), 'body' => $text];
};
$agent = static fn (string $method, string $path, mixed $body = null) => $http($method, $path, $body, ['anon' => true, 'headers' => ['Authorization: Bearer ' . $agentToken]]);
$cookies = [];
$login = static function (string $user) use ($http, &$cookie, &$cookies, $ok): void {
    $cookie = null;
    $r = $http('POST', '/api/auth/login', ['username' => $user, 'password' => PASSWORD]);
    $ok($r['status'] === 200, "{$user} logs in ({$r['status']})");
    $cookies[$user] = $cookie;
};
$as = static function (string $user, string $method, string $path, mixed $body = null) use ($http, &$cookie, &$cookies): array {
    $cookie = $cookies[$user];
    return $http($method, $path, $body);
};
$group = (int) $in(static fn () => Database::run("INSERT INTO ip_groups (tenant_id, name) VALUES (@tenant, 'COLO-1')")->lastInsertRowid);
$in(static fn () => Database::run('INSERT INTO ip_group_members (tenant_id, group_id, ip_id) VALUES (@tenant, ?, ?)', [$group, $ipId('192.0.2.50')]));
foreach (['si-viewer' => 'viewer', 'si-client' => 'client'] as $user => $role) {
    $in(static fn () => Database::run('INSERT INTO users (uuid, tenant_id, username, password_hash, role, group_id) VALUES (?, @tenant, ?, ?, ?, ?)', [Uuid::v4(), $user, password_hash(PASSWORD, PASSWORD_BCRYPT), $role, $role === 'client' ? $group : null]));
}
foreach (['si-admin', 'si-viewer', 'si-client'] as $user) {
    $login($user);
}
$r = $as('si-admin', 'GET', '/api/settings/scan-alerts');
$ok($r['status'] === 200 && count($r['json']['kinds'] ?? []) === 8 && ($r['json']['certificates']['days'] ?? null) === [30, 14, 7], 'GET returns every kind with its label and the thresholds');
$before = $r['json'];
foreach ([
    [['certificates' => ['days' => []]], 'no thresholds'], [['certificates' => ['days' => [0]]], '0 days'], [['certificates' => ['days' => [366]]], '366 days'], [['certificates' => ['days' => ['x']]], 'a word'],
    [['certificates' => ['days' => 30]], 'a number instead of a list'], [['certificates' => ['days' => range(1, 11)]], 'eleven thresholds'], [['certificates' => ['days' => [1.5]]], 'a fraction'], [['certificates' => ['enabled' => 'yes']], 'enabled = "yes"'],
    [['changes' => 'x'], 'changes as text'], [['changes' => ['kinds' => ['nope' => ['on' => true]]]], 'an unknown kind'], [['changes' => ['kinds' => ['opened' => ['severity' => 'loud']]]], 'an unknown severity'], [['changes' => ['kinds' => ['opened' => ['on' => 1]]]], 'on = 1'],
    [['changes' => ['enabled' => false], 'certificates' => ['days' => [0]]], 'one good part, one bad'],
] as [$body, $what]) {
    $r = $as('si-admin', 'PUT', '/api/settings/scan-alerts', $body);
    $ok($r['status'] === 422 && ($r['json']['error'] ?? '') !== '', "PUT refuses {$what} ({$r['status']})");
}
$ok($as('si-admin', 'GET', '/api/settings/scan-alerts')['json'] === $before, 'a refused save changes nothing');
$r = $as('si-admin', 'PUT', '/api/settings/scan-alerts', ['certificates' => ['days' => [7, 45, 7, '21']]]);
$ok($r['status'] === 200 && $r['json']['certificates'] === ['enabled' => true, 'expired' => true, 'days' => [45, 21, 7]] && $r['json']['changes'] === $before['changes'], 'a partial save keeps the rest; thresholds come back unique, largest first');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'settings.update' AND target = 'Scan alerts'", [$tA])->fetchColumn() === 1, 'the save is in the audit log');
$as('si-admin', 'PUT', '/api/settings/scan-alerts', ['certificates' => ['days' => [30, 14, 7]]]);
$ok($as('si-viewer', 'PUT', '/api/settings/scan-alerts', ['changes' => ['enabled' => false]])['status'] === 403, 'a viewer cannot save');
$ok($as('si-client', 'GET', '/api/settings/scan-alerts')['status'] === 403, 'a client cannot read them');
$ok($in(ServiceAlerts::certSettings(...), $tB)['days'] === [30, 14, 7] && $in(ServiceAlerts::changeSettings(...), $tB)['kinds']['title']['on'] === false, "tenant B's settings are its own");

// ---------------------------------------------------------------------------------------------
$step('7. A multi-node scan through the worker and the agent API, with hostile values');
$workerEnv = ['NMAP_PATH' => $root . '/tests/stubs/nmap-xml', 'STUB_NMAP_XML' => $root . '/tests/fixtures/nmap/hostile.xml', 'PING_PATH' => $root . '/tests/stubs/ping', 'STUB_PING_HOSTS' => '192.0.2.10', 'SCAN_CHUNK_SIZE' => '16'];
$agent = static fn (string $method, string $path, mixed $body = null) => $http($method, $path, $body, ['anon' => true, 'headers' => ['Authorization: Bearer ' . $agentToken]]);
$fanOut = static function (string $xml, array $agentPorts) use ($as, $agent, $sh, $q, $ok, $localNode, $agentNode, $workerEnv, $root): int {
    $r = $as('si-admin', 'POST', '/api/scans', ['target' => '192.0.2.10', 'scan_type' => 'standard', 'nodes' => [$localNode, $agentNode]]);
    $job = (int) ($r['json']['id'] ?? 0);
    $claim = $agent('POST', '/api/agent/claim', [])['json']['assignment'] ?? [];
    $r = $agent('POST', '/api/agent/results', ['assignment_id' => $claim['id'] ?? 0, 'observations' => [['ip' => '192.0.2.10', 'status' => 'up', 'hostname' => '', 'latency' => 2, 'os' => 'unknown', 'reason' => 'syn-ack',
        'confidence' => ['score' => 90, 'listed' => true, 'nmap_up' => true, 'port_scanned' => true, 'ports_complete' => true], 'ports' => $agentPorts]], 'ips_done' => 1, 'done' => true]);
    $ok($r['status'] === 200, "the agent reports ({$r['status']})");
    for ($i = 0; $i < 4 && $q('SELECT status FROM scan_jobs WHERE id = ?', [$job])->fetchColumn() !== 'completed'; $i++) {
        [, $out] = $sh('bin/worker.php --once', null, ['STUB_NMAP_XML' => $root . '/tests/fixtures/nmap/' . $xml] + $workerEnv);
    }
    $ok($q('SELECT status FROM scan_jobs WHERE id = ?', [$job])->fetchColumn() === 'completed', 'the scan completes: ' . substr($out ?? '', -300));
    return $job;
};
$ip = '192.0.2.10';
$edgePort = ['port' => 8080, 'proto' => 'tcp', 'service' => 'http', 'product' => '=HYPERLINK("http://example.com")', 'version' => '1', 'extrainfo' => '', 'method' => 'probed', 'detect' => 'probed', 'conf' => 10];
$job = $fanOut('hostile.xml', [$edgePort]);
$ok($alerts($ip) === [] && $history($ip, $job) === '' && in_array('8080/tcp', $known($ip), true) && in_array('443/tcp', $known($ip), true) && !in_array('8443/tcp', $known($ip), true), 'the first scan is the baseline of both nodes, tcpwrapped ports left out: ' . json_encode($known($ip)));
$hostileCert = $q('SELECT * FROM ip_services WHERE ip_id = ? AND port = 443', [$ipId($ip)])->fetch();
$ok($hostileCert['cert_not_after'] === '2021-01-01 00:00:00' && str_contains($hostileCert['cert_subject'], '<svg onload') && $hostileCert['cert_fp'] !== null, 'the certificate is read from ssl-cert output, hostile text kept as text');
$job = $fanOut('hostile-rescan.xml', [$edgePort]);
$a = $alerts($ip);
$ok(in_array('port_opened/warning', $brief($a), true) && in_array('version_changed/info', $brief($a), true) && !in_array('port_closed/info', $brief($a), true), 'the rescan alerts on 5432 opened and OpenSSH upgraded: ' . json_encode(array_column($a, 'title')));
$ok(str_contains($history($ip, $job), 'closed 3306/tcp') && !str_contains($history($ip, $job), '8080/tcp'), 'a port only the agent sees is not closed by the local node');
$job = $fanOut('hostile-rescan.xml', [$edgePort]);
$ok($alerts($ip) === [] && $history($ip, $job) === '', 'the same scan again says nothing');

// ---------------------------------------------------------------------------------------------
$step('8. The inventory API');
$q("INSERT INTO exposure_findings (tenant_id, ip, port, proto, kind, subnet_id, severity, label, state, first_seen, last_seen, opened_at) VALUES (?, '192.0.2.10', 443, 'tcp', 'exposed_sensitive', ?, 'alert', 'x', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP())", [$tA, $subnetA]);
$scan('198.51.100.7', [$svc(22, 'ssh', 'OpenSSH', '9.6p1'), $svc(8080, 'http', 'Apache httpd', '2.4.62')], ['hostname' => 'app.example.com', 'os' => 'debian']);
$scan('192.0.2.99', [$svc(22, 'ssh', 'SecretOfB', '1')], ['tenant' => $tB]);
$get = static fn (string $path, string $user = 'si-admin'): array => $as($user, 'GET', "/api/inventory/{$path}");
$r = $get('services?limit=200');
$rows = $r['json']['services'] ?? [];
$total = (int) $q("SELECT COUNT(*) FROM ip_services s JOIN ip_addresses ia ON ia.id = s.ip_id WHERE s.tenant_id = ? AND ia.status <> 'free'", [$tA])->fetchColumn();
$ok($r['status'] === 200 && count($rows) === $total && $r['json']['pagination']['total'] === $total && !str_contains($r['body'], 'SecretOfB'), "every service of answering addresses, none of tenant B ({$total})");
$every = static fn (string $query, callable $test) => (static function (array $rows) use ($test): bool { return $rows !== [] && count(array_filter($rows, $test)) === count($rows); })($get("services?limit=200&{$query}")['json']['services'] ?? []);
$ok($every('service=ssh', static fn ($r) => $r['service'] === 'ssh'), 'filter: service');
$ok($every('product=OpenSSH&version=9.6', static fn ($r) => $r['product'] === 'OpenSSH' && str_starts_with($r['version'], '9.6')), 'filter: product and version prefix');
$ok(($get('services?version=%25')['json']['services'] ?? null) === [], 'filter: % in a version is text, not a wildcard');
$ok($every('port=8080', static fn ($r) => $r['port'] === 8080), 'filter: port');
$ok($every('os=debian', static fn ($r) => $r['os'] === 'debian'), 'filter: OS');
$ok($every("subnet_id={$subnetA2}", static fn ($r) => str_starts_with($r['ip'], '198.51.100.')), 'filter: subnet');
$tag = (int) $in(static fn () => Database::run("INSERT INTO tags (tenant_id, name) VALUES (@tenant, 'edge-tag')")->lastInsertRowid);
$in(static fn () => Database::run('INSERT INTO ip_tags (tenant_id, ip_id, tag_id) VALUES (@tenant, ?, ?)', [$ipId('198.51.100.7'), $tag]));
$ok($every("tag={$tag}", static fn ($r) => $r['ip'] === '198.51.100.7'), 'filter: tag');
$ok($every('search=app.example', static fn ($r) => $r['hostname'] === 'app.example.com'), 'search: hostname');
$ok($every('exposure=open', static fn ($r) => $r['ip'] === '192.0.2.10' && $r['exposure']['state'] === 'open') && $every('exposure=open&port=443', static fn ($r) => $r['exposure']['severity'] === 'alert') && $get('services?exposure=accepted')['json']['services'] === [], 'filter: open and accepted exposure findings');
$ips = array_column($get('services?sort=port&dir=desc&limit=200')['json']['services'], 'port');
$sorted = $ips;
rsort($sorted);
$ok($ips === $sorted, 'sort: port, descending');
$ok($get('services?sort=id;DROP&dir=x')['status'] === 200, 'an unknown sort falls back');
$p1 = $get('services?limit=5&page=1')['json']['services'];
$p2 = $get('services?limit=5&page=2')['json']['services'];
$key = static fn ($r) => "{$r['ip']}:{$r['port']}/{$r['proto']}";
$ok(count($p1) === 5 && array_intersect(array_map($key, $p1), array_map($key, $p2)) === [], 'paging does not repeat rows');
$offline = $ipId('192.0.2.57');
$q("UPDATE ip_addresses SET status = 'free' WHERE id = ?", [$offline]);
$ok(($get('services?search=192.0.2.57')['json']['services'] ?? null) === [] && count($get('services?search=192.0.2.57&offline=true')['json']['services']) > 0, 'offline addresses are hidden until asked for');
$soft = $get('software?product=OpenSSH&limit=200')['json']['software'] ?? [];
$want = (int) $q("SELECT COUNT(DISTINCT s.ip_id) FROM ip_services s JOIN ip_addresses ia ON ia.id = s.ip_id WHERE s.tenant_id = ? AND ia.status <> 'free' AND s.product = 'OpenSSH' AND s.version = '9.6p1'", [$tA])->fetchColumn();
$ok($want > 1 && (array_column($soft, 'hosts', 'version')['9.6p1'] ?? 0) === $want, "software: OpenSSH 9.6p1 on {$want} addresses");
$scan('198.51.100.10', [$svc(80, 'http', 'Caddy', '1.2')]);
$scan('198.51.100.11', [$svc(80, 'http', 'Caddy', '1.20')]);
$scan('198.51.100.12', [$svc(80, 'http', 'Caddy')]);
$caddy = static fn (string $query): array => array_column($get("services?service=http&product=Caddy{$query}")['json']['services'], 'ip');
$ok($caddy('&version=1.2') === ['198.51.100.10', '198.51.100.11'] && $caddy('&version=1.2&exact=true') === ['198.51.100.10'] && $caddy('&exact=true') === ['198.51.100.12'], 'exact: one software row and nothing else, also without a version');
$f = $get('filters')['json'];
$ok(in_array('ssh', array_column($f['services'], 'value'), true) && !in_array('SecretOfB', array_column($f['products'], 'value'), true) && $f['exposure'] === true, 'the filter menus list only what this tenant has');

$c = $get('certificates?limit=200')['json'];
$ok($c['counts']['expired'] >= 2 && $c['counts']['total'] === count($c['certificates']) && $c['alerts']['days'] === [30, 14, 7], 'certificates: counts and alert settings: ' . json_encode($c['counts']));
$left = array_column($c['certificates'], 'not_after');
$sorted = $left;
sort($sorted);
$ok($left === $sorted, 'soonest to expire first');
$ok(array_filter($get('certificates?state=expired')['json']['certificates'], static fn ($r) => $r['days_left'] >= 0) === [], 'filter: expired');
$exp = $get('certificates?state=expiring&days=20')['json']['certificates'];
$ok($exp !== [] && array_filter($exp, static fn ($r) => $r['days_left'] < 0 || $r['days_left'] > 20) === [], 'filter: expiring within 20 days');
$scan('198.51.100.8', [$svc(443, 'http', 'nginx', '1', $cert('self.example.com', 300, 'S1', 'self.example.com'))]);
$self = $get('certificates?state=self_signed')['json']['certificates'];
$ok(array_column($self, 'name') === ['self.example.com'] && $self[0]['self_signed'] === true, 'filter: self-signed');

$r = $get('services/export?format=csv');
$ok($r['status'] === 200 && str_contains($r['body'], "\"'=HYPERLINK(\"\"http://example.com\"\")\"") && count(explode("\n", $r['body'])) === count($get('services?limit=200')['json']['services']) + 1, 'CSV: every row, a formula in a product name defused');
$r = $get('services/export?format=json&service=ssh');
$ok(is_array($r['json']) && array_unique(array_column($r['json'], 'service')) === ['ssh'], 'JSON export follows the filters');
$r = $get('certificates/export?format=csv');
$ok(str_starts_with($r['body'], 'IP,Hostname,') && str_contains($r['body'], 'pay.example.com'), 'certificates CSV');

$ok($get('services', 'si-viewer')['status'] === 200, 'a viewer reads the inventory');
foreach (['services', 'services/export', 'software', 'certificates', 'certificates/export', 'filters'] as $path) {
    $ok($get($path, 'si-client')['status'] === 403, "a client is refused {$path}");
}
foreach (['/inventory', '/certificates'] as $page) {
    $ok($as('si-viewer', 'GET', $page)['status'] === 200 && !str_contains($as('si-client', 'GET', $page)['body'], 'inv-table'), "{$page}: for a viewer, not for a client");
}
$in(static fn () => Database::run("INSERT INTO role_permissions (tenant_id, role, resource, action, allowed) VALUES (@tenant, 'viewer', 'exposure', 'read', 0) ON DUPLICATE KEY UPDATE allowed = 0"));
$r = $get('services?exposure=open&limit=200', 'si-viewer');
$ok($r['json']['exposure'] === false && count($r['json']['services']) > 1 && array_filter(array_column($r['json']['services'], 'exposure')) === [], 'without exposure read, findings are neither shown nor usable as a filter');

$bulk = $ipId('198.51.100.7');
$q("INSERT INTO ip_services (tenant_id, ip_id, proto, port, service, first_seen, last_seen) SELECT ?, ?, 'bulk', seq, 'bulk', UTC_TIMESTAMP(), UTC_TIMESTAMP() FROM seq_1_to_" . (InventoryController::MAX_EXPORT + 1), [$tA, $bulk]);
$r = $get('services/export?format=csv');
$ok($r['status'] === 422 && str_contains($r['body'], 'Narrow it'), "an export above the limit is refused with a hint ({$r['status']})");
$t0 = microtime(true);
$ok($get('services')['status'] === 200 && microtime(true) - $t0 < 5, sprintf('50,000 services list in %.2f s', microtime(true) - $t0));
$q("DELETE FROM ip_services WHERE proto = 'bulk'");

// ---------------------------------------------------------------------------------------------
$appErrors = array_values(array_unique(array_filter(explode("\n", (string) @file_get_contents($appLog)), static fn ($l) => str_contains($l, 'PHP Fatal') || str_contains($l, 'Uncaught') || str_contains($l, 'PHP Warning'))));
$ok($appErrors === [], 'the app logged no errors or warnings' . ($appErrors ? ': ' . implode(' | ', array_slice($appErrors, 0, 3)) : ''));

if ($renderState !== null) {
    $scan('198.51.100.9', [$svc(443, 'http', 'nginx', '1.26.2', $cert('www.example.com', 11, 'R1')), $svc(8443, 'http', 'nginx', '1.26.2', $cert('api.example.com', 3, 'R2')), $db], ['hostname' => 'www.example.com', 'os' => 'ubuntu']);
    file_put_contents($renderState, json_encode(['base' => $base, 'cookie' => $cookies['si-admin'], 'viewer' => $cookies['si-viewer'], 'ip' => $ipId('192.0.2.10')]));
    for ($i = 0; $i < 1200 && is_file($renderState); $i++) {
        usleep(250_000);
        clearstatcache(true, $renderState);
    }
}

if ($failures !== []) {
    fwrite(STDOUT, "\nFAIL: " . count($failures) . " of {$checks} checks failed\n");
    exit(1);
}
fwrite(STDOUT, "\nPASS: scan intelligence (inventory, change alerts, certificate expiry), {$checks} checks\n");
exit(0);
