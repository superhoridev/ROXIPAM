<?php

declare(strict_types=1);

/*
 * Tenant split check (multi-tenancy phase 3): the example Acme split on the synthetic v1 fixture.
 *
 * DB_DATABASE must hold tests/fixtures/v1-sample.sql (scripts/check-tenant-split.sh loads it and
 * runs this with the fixture's DEPLOY_SECRET_KEY). The check:
 *   1. migrates to the current schema and records every table's rows;
 *   2. runs the example plan docs/examples/tenant-split.plan.json (written against the fixture)
 *      with bin/tenant.php: --dry-run prints the counts and changes nothing; apply; a re-run is a
 *      no-op;
 *   3. checks that row totals are unchanged apart from the new tenant's seed, that every moved row
 *      carries the acme tenant_id with its id and content unchanged, and what stays in Example Org;
 *   4. runs the reverse (apply-plan --reverse) and compares every row with the baseline, then
 *      applies the plan again;
 *   5. starts the app (php -S, TENANT_GUARD enforcing) and checks logins per host, the client's
 *      narrowing, super-admin switching, then a multi-node scan by Acme's nodes through the agent
 *      API, a classic scan, ping, notifications, exposure, entering the .env-era Virtualizor
 *      server's credentials, re-pointing both servers at the API stub and a sync: all land in acme,
 *      Example Org is untouched, and nothing raises TenantScopeError.
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
require $root . '/bootstrap.php';

use App\Support\Branding;
use App\Support\Migrator;
use App\Support\TenantGuard;

const PASSWORD = 'fixture-password';
const ACME_HOST = 'ipam.acme.example';
const DEFAULT_HOST = 'ipam.example.com';

$checks = 0;
$failures = [];
$ok = static function (bool $cond, string $what) use (&$checks, &$failures): bool {
    $checks++;
    if (!$cond) {
        $failures[] = $what;
        fwrite(STDOUT, "  FAIL {$what}\n");
    }
    return $cond;
};
$step = static fn (string $s) => fwrite(STDOUT, "== {$s}\n");

$dbName = (string) env('DB_DATABASE');
$pdo = new PDO(
    sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', env('DB_HOST', '127.0.0.1'), env('DB_PORT', '3306'), $dbName),
    (string) env('DB_USERNAME', 'root'),
    (string) env('DB_PASSWORD', ''),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
);
$q = static function (string $sql, array $params = []) use ($pdo): PDOStatement {
    $st = $pdo->prepare($sql);
    $st->execute($params);
    return $st;
};
$version = (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn();
if ($version !== 1 || (int) $q("SELECT COUNT(*) FROM users WHERE username = 'client-co'")->fetchColumn() !== 1) {
    fwrite(STDERR, "Refusing to run: `{$dbName}` must hold the schema-version-1 fixture (tests/fixtures/v1-sample.sql).\n");
    exit(1);
}

$sh = static function (string $command, array $env = []) use ($root): array {
    $prefix = '';
    foreach ($env as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open('exec env ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};

$guardLog = $root . '/' . TenantGuard::LOG_FILE;
$guardLogStart = is_file($guardLog) ? filesize($guardLog) : 0;

// The fixture names its Acme logo and favicon; put files there so the branding move is exercised.
$uploads = $root . '/' . Branding::UPLOAD_DIR;
@mkdir($uploads, 0775, true);
$brandFiles = ['ipam.acme.example-logo.png' => "\x89PNG fixture logo", 'ipam.acme.example-favicon.ico' => 'fixture favicon'];
$createdFiles = [];
foreach ($brandFiles as $f => $bytes) {
    if (!is_file("{$uploads}/{$f}")) {
        file_put_contents("{$uploads}/{$f}", $bytes);
        $createdFiles[] = "{$uploads}/{$f}";
    }
}
register_shutdown_function(static function () use (&$createdFiles): void {
    foreach ($createdFiles as $f) {
        @unlink($f);
    }
});

// ---------------------------------------------------------------------------------------------
$step('Migrate the v1 fixture to the current schema');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . substr($out, -400)) || exit(1);
$exampleOrg = (int) $q("SELECT id FROM tenants WHERE slug = 'example-org'")->fetchColumn();
$ok($exampleOrg > 0, 'the default tenant is example-org') || exit(1);

$tables = $q("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE' ORDER BY TABLE_NAME")->fetchAll(PDO::FETCH_COLUMN);
$pk = [];
foreach ($tables as $t) {
    $pk[$t] = $q("SELECT COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND CONSTRAINT_NAME = 'PRIMARY' ORDER BY ORDINAL_POSITION", [$t])->fetchAll(PDO::FETCH_COLUMN);
}
$hasTenant = array_values(array_filter($tables, static fn ($t) => (int) $q('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$t, 'tenant_id'])->fetchColumn() === 1));
$totals = static function () use ($tables, $q): array {
    $out = [];
    foreach ($tables as $t) {
        $out[$t] = (int) $q("SELECT COUNT(*) FROM `{$t}`")->fetchColumn();
    }
    return $out;
};
/** Rows of $t keyed by primary key, without the columns in $drop; $where narrows the rows. */
$rowsOf = static function (string $t, array $drop = ['tenant_id'], string $where = '1', array $params = []) use ($q, $pk): array {
    $order = $pk[$t] ? implode(', ', array_map(static fn ($c) => "`{$c}`", $pk[$t])) : '1';
    $out = [];
    foreach ($q("SELECT * FROM `{$t}` WHERE {$where} ORDER BY {$order}", $params)->fetchAll() as $r) {
        $keyCols = array_diff($pk[$t] ?: array_keys($r), $drop);
        $key = implode('|', array_map(static fn ($c) => (string) $r[$c], $keyCols));
        $out[$key] = array_diff_key($r, array_flip($drop));
    }
    return $out;
};
$digest = static fn (array $rows): string => md5(json_encode($rows));
$byTenant = static function (string $t) use ($q): array {
    return array_map('intval', array_column($q("SELECT tenant_id, COUNT(*) n FROM `{$t}` GROUP BY tenant_id")->fetchAll(), 'n', 'tenant_id'));
};

$skipDigest = ['audit_log', 'tenants', 'schema_meta'];
$baseTotals = $totals();
$baseRows = [];
foreach ($tables as $t) {
    if (!in_array($t, $skipDigest, true)) {
        $baseRows[$t] = $rowsOf($t, $t === 'users' ? ['is_super_admin'] : []);
    }
}
$baseNoTenant = [];
foreach ($hasTenant as $t) {
    if (!in_array($t, $skipDigest, true)) {
        $baseNoTenant[$t] = $rowsOf($t, $t === 'users' ? ['tenant_id', 'is_super_admin'] : ['tenant_id']);
    }
}
$baseTags = $q('SELECT it.id, it.ip_id, t.name FROM ip_tags it JOIN tags t ON t.id = it.tag_id ORDER BY it.id')->fetchAll();
$q("DELETE FROM audit_log WHERE action LIKE 'tenant.%' OR action LIKE 'domain.%'");
fwrite(STDOUT, '  baseline: ' . count($tables) . ' tables, ' . array_sum($baseTotals) . " rows\n");

// ---------------------------------------------------------------------------------------------
$step('The example plan');
$plan = json_decode((string) file_get_contents($root . '/docs/examples/tenant-split.plan.json'), true);
$ok(is_array($plan) && ($plan['from'] ?? '') === 'example-org' && ($plan['to'] ?? '') === 'acme', 'docs/examples/tenant-split.plan.json moves example-org -> acme') || exit(1);
$planFile = sys_get_temp_dir() . '/roxipam-split-plan-' . getmypid() . '.json';
file_put_contents($planFile, json_encode($plan, JSON_PRETTY_PRINT));
register_shutdown_function(static fn () => @unlink($planFile));
$moves = array_values(array_filter($plan['steps'], static fn ($s) => str_starts_with($s['op'], 'move-')));
$ok(count($moves) === 14, '14 moves: 4 users, 4 nodes, 2 Virtualizor servers, 2 groups, 2 pools');

$wrongPlan = $plan;
foreach ($wrongPlan['steps'] as &$st) {
    if ($st['op'] === 'move-subnet') {
        $st['expect']['ips'] = 999;
        break;
    }
}
unset($st);
$wrongFile = $planFile . '.wrong';
file_put_contents($wrongFile, json_encode($wrongPlan));
[$code, $out] = $sh('bin/tenant.php apply-plan ' . escapeshellarg($wrongFile) . ' --dry-run');
@unlink($wrongFile);
$ok($code === 1 && str_contains($out, 'expected ips = 999'), 'a plan whose expected counts do not match stops: ' . trim($out));

// ---------------------------------------------------------------------------------------------
$step('Dry run, apply, re-run');
$snapshot = static function () use ($tables, $rowsOf): string {
    $all = [];
    foreach ($tables as $t) {
        $all[$t] = $rowsOf($t, []);
    }
    return md5(serialize($all));
};
$before = $snapshot();
[$code, $out] = $sh('bin/tenant.php apply-plan ' . escapeshellarg($planFile) . ' --dry-run');
fwrite(STDOUT, preg_replace('/^/m', '    ', trim($out)) . "\n");
$ok($code === 0 && str_contains($out, 'DRY RUN') && preg_match('/moved\s+ip_addresses\s+80\b/', $out) && preg_match('/moved\s+users\s+4\b/', $out), 'the dry run prints the per-table counts');
$ok($snapshot() === $before, 'the dry run changed nothing');

[$code, $out] = $sh('bin/tenant.php apply-plan ' . escapeshellarg($planFile));
$ok($code === 0 && str_contains($out, "\ndone"), 'apply-plan succeeds: ' . substr(trim($out), -300)) || exit(1);
$acme = (int) $q("SELECT id FROM tenants WHERE slug = 'acme'")->fetchColumn();
$afterApply = $snapshot();
[$code, $out] = $sh('bin/tenant.php apply-plan ' . escapeshellarg($planFile));
$ok($code === 0 && str_contains($out, 'no changes (already applied)') && $snapshot() === $afterApply, 're-running the plan is a no-op: ' . substr(trim($out), -200));
[$code, $out] = $sh('bin/tenant.php apply-plan ' . escapeshellarg($planFile) . ' --dry-run');
$ok($code === 0 && str_contains($out, 'no changes'), 'and so is its dry run');

// ---------------------------------------------------------------------------------------------
$step('Rows after the split');
$checkSplit = static function () use ($ok, $q, $totals, $baseTotals, $byTenant, $rowsOf, $baseNoTenant, $baseTags, $hasTenant, $exampleOrg, $acme): void {
    $now = $totals();
    $seedTables = ['tenants', 'tenant_settings', 'tags', 'exposure_rules', 'custom_ports', 'role_permissions', 'roles', 'audit_log'];
    $changed = [];
    foreach ($now as $t => $n) {
        if (!in_array($t, $seedTables, true) && $n !== $baseTotals[$t]) {
            $changed[] = "{$t} {$baseTotals[$t]} -> {$n}";
        }
    }
    $ok(!$changed, 'row totals are unchanged in every data table: ' . implode(', ', $changed));
    $ok($now['tenants'] === $baseTotals['tenants'] + 1, 'one tenant more');
    $ok($now['tags'] === $baseTotals['tags'] + 8, 'tags: only the 8 default tags of the new tenant are new (' . ($now['tags'] - $baseTotals['tags']) . ')');
    $ok($now['exposure_rules'] === $baseTotals['exposure_rules'] + 18, 'exposure_rules: only the 18 default rules of the new tenant are new');
    $ok($now['custom_ports'] === $baseTotals['custom_ports'] * 2, 'custom_ports: Example Org\'s 6 ports copied to acme');
    $ok($now['roles'] === $baseTotals['roles'], 'roles: no custom role needed copying');
    $acmeSettings = (int) $q('SELECT COUNT(*) FROM tenant_settings WHERE tenant_id = ?', [$acme])->fetchColumn();
    $ok($now['tenant_settings'] === $baseTotals['tenant_settings'] + $acmeSettings - 21, "tenant_settings: acme's own settings plus the 21 branding rows that moved ({$acmeSettings} in acme)");

    foreach ([
        'ip_addresses', 'subnets', 'ip_history', 'ip_tags', 'ip_groups', 'ip_group_members', 'ping_targets', 'ping_history',
        'exposure_findings', 'exposure_ports', 'exposure_hosts', 'ip_services', 'ip_service_hosts', 'scan_jobs', 'scan_assignments', 'scan_observations',
        'scanner_deploys', 'scanner_perspectives', 'scanner_ip_perspectives', 'virtualizor_servers', 'virtualizor_vps',
        'notifications', 'notification_groups',
    ] as $t) {
        $split = $byTenant($t);
        $ok(($split[$exampleOrg] ?? 0) === 0 && ($split[$acme] ?? 0) > 0, "every {$t} row moved to acme (" . json_encode($split) . ')');
    }
    $ok($q('SELECT name FROM scanner_nodes WHERE tenant_id = ? ORDER BY name', [$exampleOrg])->fetchAll(PDO::FETCH_COLUMN) === ['local'], 'Example Org keeps only the local node');
    $ok($q('SELECT username FROM users WHERE tenant_id = ? ORDER BY username', [$exampleOrg])->fetchAll(PDO::FETCH_COLUMN) === ['alice'], 'Example Org keeps only alice');
    $ok($q('SELECT username FROM users WHERE is_super_admin = 1')->fetchAll(PDO::FETCH_COLUMN) === ['alice'], 'alice is the only super-admin; the moved admins lost the flag');
    $ok($q('SELECT username, role FROM users WHERE tenant_id = ? ORDER BY username', [$acme])->fetchAll(PDO::FETCH_KEY_PAIR)
        === ['admin' => 'admin', 'bob@example.test' => 'admin', 'client-co' => 'client', 'test' => 'viewer'], 'the moved users keep their roles');
    $ok((int) $q('SELECT COUNT(*) FROM api_keys WHERE tenant_id = ?', [$exampleOrg])->fetchColumn() === 1, "alice's API key stays with her");
    $ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND username IN ('admin', 'bob@example.test')", [$exampleOrg])->fetchColumn() === 0
        && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND username = 'alice'", [$acme])->fetchColumn() === 0, 'audit entries follow their user');
    $ok($q('SELECT domain, tenant_id, is_primary FROM domains ORDER BY domain')->fetchAll()
        === [['domain' => 'ipam.acme.example', 'tenant_id' => $acme, 'is_primary' => 1], ['domain' => 'ipam.example.com', 'tenant_id' => $exampleOrg, 'is_primary' => 1]], 'each domain points at its tenant as the primary');
    $ok((int) $q("SELECT COUNT(*) FROM tenant_settings WHERE `key` LIKE 'branding\\_d\\_%'")->fetchColumn() === 0
        && $q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'branding_site_name'", [$acme])->fetchColumn() === 'Acme IPAM', "acme adopted the domain's 21 branding keys as its own");
    $ok($q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'branding_logo_file'", [$acme])->fetchColumn() === "t{$acme}_ipam.acme.example-logo.png", "acme's logo is its own t{$acme}_ copy");
    foreach (['auto_scan_enabled', 'ping_monitor_enabled', 'virtualizor_sync_interval', 'notify_dedupe_minutes'] as $k) {
        $ok($q('SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = ?', [$acme, $k])->fetchColumn() === $q('SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = ?', [$exampleOrg, $k])->fetchColumn(), "acme runs with Example Org's {$k}");
    }
    $ok($q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'ripe_atlas_enabled'", [$acme])->fetchColumn() === 'false', 'acme starts with RIPE Atlas off');

    $same = [];
    foreach ($hasTenant as $t) {
        if (in_array($t, ['audit_log', 'tenant_settings', 'tags', 'exposure_rules', 'custom_ports', 'role_permissions', 'roles', 'domains', 'ip_tags'], true)) {
            continue;
        }
        $nowRows = $rowsOf($t, $t === 'users' ? ['tenant_id', 'is_super_admin'] : ['tenant_id']);
        if ($nowRows !== $baseNoTenant[$t]) {
            $same[] = $t;
        }
    }
    $ok(!$same, 'every moved row kept its id and content (only tenant_id changed): ' . implode(', ', $same));
    $tagsNow = $q('SELECT it.id, it.ip_id, t.name FROM ip_tags it JOIN tags t ON t.id = it.tag_id AND t.tenant_id = it.tenant_id ORDER BY it.id')->fetchAll();
    $ok($tagsNow === $baseTags, 'every IP keeps its tags, now pointing at acme\'s tags of the same name');
    $ok((int) $q('SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = ? AND virt_server_id IS NOT NULL', [$acme])->fetchColumn() === 32, 'the 32 Virtualizor links stay intact');
};
$checkSplit();
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action = 'tenant.move'")->fetchColumn() === 1
    && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'tenant.move_in'", [$acme])->fetchColumn() === 1
    && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'tenant.move_out'", [$exampleOrg])->fetchColumn() === 1, 'the split is audited once as a platform event and in both tenants');
foreach (array_keys($brandFiles) as $f) {
    $ok(is_file("{$uploads}/t{$acme}_{$f}"), "the upload {$f} was copied to t{$acme}_{$f}");
    $createdFiles[] = "{$uploads}/t{$acme}_{$f}";
}

// ---------------------------------------------------------------------------------------------
$step('Reverse, then apply again');
[$code, $out] = $sh('bin/tenant.php apply-plan ' . escapeshellarg($planFile) . ' --reverse --dry-run');
$ok($code === 0 && str_contains($out, 'DRY RUN'), 'the reverse dry run prints its counts');
[$code, $out] = $sh('bin/tenant.php apply-plan ' . escapeshellarg($planFile) . ' --reverse');
$ok($code === 0 && str_contains($out, "\ndone"), 'apply-plan --reverse succeeds: ' . substr(trim($out), -300));
$diffs = [];
foreach ($baseRows as $t => $base) {
    $where = in_array($t, $hasTenant, true) && $t !== 'audit_log' ? 'tenant_id <> ' . $acme : '1';
    $nowRows = $rowsOf($t, $t === 'users' ? ['is_super_admin'] : [], $where);
    if ($nowRows !== $base) {
        $diffs[] = $t;
    }
}
$ok(!$diffs, 'after the reverse every row outside the emptied acme tenant equals the baseline (super-admin flags aside): ' . implode(', ', $diffs));
$left = [];
foreach (['users', 'subnets', 'ip_addresses', 'ip_groups', 'scanner_nodes', 'virtualizor_servers', 'scan_jobs', 'notifications', 'api_keys'] as $t) {
    $n = (int) $q("SELECT COUNT(*) FROM `{$t}` WHERE tenant_id = ?", [$acme])->fetchColumn();
    if ($n) {
        $left[] = "{$t} {$n}";
    }
}
$ok(!$left, 'acme is empty again: ' . implode(', ', $left));
$ok((int) $q("SELECT COUNT(*) FROM tenant_settings WHERE tenant_id = ? AND `key` LIKE 'branding\\_d\\_ipam.acme.example\\_%'", [$exampleOrg])->fetchColumn() === 21
    && $q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'branding_d_ipam.acme.example_logo_file'", [$exampleOrg])->fetchColumn() === 'ipam.acme.example-logo.png', 'the 21 branding keys went back to Example Org under their original names');
[$code, $out] = $sh('bin/tenant.php apply-plan ' . escapeshellarg($planFile) . ' --reverse');
$ok($code === 0 && str_contains($out, 'no changes'), 'a second reverse is a no-op');
$q('UPDATE users SET is_super_admin = 0 WHERE username <> ?', ['alice']);
[$code, $out] = $sh('bin/tenant.php apply-plan ' . escapeshellarg($planFile));
$ok($code === 0 && str_contains($out, "\ndone"), 'the plan applies again after a reverse: ' . substr(trim($out), -200)) || exit(1);
$checkSplit();

// ---------------------------------------------------------------------------------------------
$step('Conflicts stop a move before it changes anything');
$q("INSERT INTO ip_groups (tenant_id, name, description) VALUES (?, 'ACME', 'a second Acme group in example-org')", [$exampleOrg]);
$clash = (int) $pdo->lastInsertId();
$before = $snapshot();
[$code, $out] = $sh('bin/tenant.php move-group Acme --from example-org --to acme');
$ok($code === 1 && str_contains($out, "IP group 'ACME' already exists in 'acme'") && $snapshot() === $before, 'a source group whose name exists in the destination is a clash, not "already moved": ' . trim($out));
$q('DELETE FROM ip_groups WHERE id = ?', [$clash]);
$q("INSERT INTO subnets (tenant_id, name, cidr) VALUES (?, 'Low half', '10.0.0.0/25'), (?, 'High half', '10.0.0.128/25')", [$exampleOrg, $exampleOrg]);
$q("INSERT INTO scan_jobs (tenant_id, target, scan_type, status) VALUES (?, '10.0.0.0/24', 'quick', 'running')", [$exampleOrg]);
$spanJob = (int) $pdo->lastInsertId();
$before = $snapshot();
[$code, $out] = $sh("bin/tenant.php move-subnet 'Low half' --to acme --dry-run");
$ok($code === 1 && str_contains($out, 'still running') && $snapshot() === $before, 'a running scan that spans a moving and a staying subnet stops the move: ' . trim($out));
$q("UPDATE scan_jobs SET status = 'completed' WHERE id = ?", [$spanJob]);
[$code, $out] = $sh("bin/tenant.php move-subnet 'Low half' --to acme --dry-run");
$ok($code === 0 && str_contains($out, 'target both moving and staying subnets'), 'once finished, it stays in the source and is listed: ' . trim($out));
$q('DELETE FROM scan_jobs WHERE id = ?', [$spanJob]);
$q("DELETE FROM subnets WHERE tenant_id = ? AND name IN ('Low half', 'High half')", [$exampleOrg]);

// ---------------------------------------------------------------------------------------------
$step('Start the app (php -S, guard enforcing)');
$stubs = $root . '/tests/stubs';
$probe = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
fclose($probe);
$base = "http://127.0.0.1:{$port}";
$appEnv = [
    'PHP_CLI_SERVER_WORKERS' => '4', 'NMAP_PATH' => $stubs . '/nmap', 'PING_PATH' => $stubs . '/ping', 'APP_URL' => $base,
    'TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => (string) env('DEPLOY_SECRET_KEY'), 'HYPERVISOR_ALLOW_LOOPBACK' => 'true',
];
$envPrefix = '';
foreach ($appEnv as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg($v) . ' ';
}
$serverLog = sys_get_temp_dir() . '/roxipam-split-server-' . getmypid() . '.log';
$server = proc_open(
    'exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', $serverLog, 'a'], 2 => ['file', $serverLog, 'a']],
    $serverPipes,
    $root
);
register_shutdown_function(static function () use ($server, $serverLog): void {
    if (is_resource($server)) {
        proc_terminate($server);
    }
    @unlink($serverLog);
});
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100_000);
}
$ok(@fsockopen('127.0.0.1', $port) !== false, "the app answers on {$port}: " . substr((string) @file_get_contents($serverLog), 0, 800)) || exit(1);

/** @return array{status: int, body: string, cookie: ?string} */
$http = static function (string $method, string $path, ?array $body = null, array $who = []) use ($base): array {
    $headers = ['Accept: application/json', 'Host: ' . ($who['host'] ?? DEFAULT_HOST)];
    if (isset($who['session'])) {
        $headers[] = 'Cookie: ' . $who['session'];
        $headers[] = 'X-Requested-With: XMLHttpRequest';
    }
    if (isset($who['agent'])) {
        $headers[] = 'Authorization: Bearer ' . $who['agent'];
    }
    $content = null;
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
        $content = json_encode($body);
    }
    $ctx = stream_context_create(['http' => ['method' => $method, 'header' => implode("\r\n", $headers), 'content' => $content, 'ignore_errors' => true, 'timeout' => 60]]);
    $resp = @file_get_contents($base . $path, false, $ctx);
    $status = 0;
    $cookie = null;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        }
        if (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            $cookie = $m[1];
        }
    }
    return ['status' => $status, 'body' => (string) $resp, 'cookie' => $cookie];
};
$login = static function (string $user, string $host, string $password = PASSWORD) use ($http): array {
    $r = $http('POST', '/api/auth/login', ['username' => $user, 'password' => $password], ['host' => $host]);
    return $r + ['who' => ['session' => (string) $r['cookie'], 'host' => $host]];
};

// ---------------------------------------------------------------------------------------------
$step('Logins per host');
$branding = static fn (string $host) => json_decode($http('GET', '/api/branding', null, ['host' => $host])['body'], true) ?: [];
$ok(($branding(ACME_HOST)['site_name'] ?? '') === 'Acme IPAM' && str_contains((string) ($branding(ACME_HOST)['logo_url'] ?? ''), '/logo.png'), ACME_HOST . ' shows the Acme branding before login');
$ok(($branding(DEFAULT_HOST)['site_name'] ?? '') === 'ROXIPAM', DEFAULT_HOST . ' shows the Example Org branding');
$logoAcme = $http('GET', '/logo.png', null, ['host' => ACME_HOST]);
$ok($logoAcme['body'] === $brandFiles['ipam.acme.example-logo.png'], ACME_HOST . '/logo.png serves the Acme logo');

$pools = ['Pool 203.0.113.x', 'Pool 198.51.100.x'];
$acmeAdmin = null;
foreach (['admin', 'bob@example.test', 'test'] as $user) {
    $l = $login($user, ACME_HOST);
    $ok($l['status'] === 200, "{$user} logs in at " . ACME_HOST . " ({$l['status']} " . substr($l['body'], 0, 100) . ')');
    $subnets = $http('GET', '/api/subnets', null, $l['who']);
    $ok($subnets['status'] === 200 && str_contains($subnets['body'], $pools[0]) && str_contains($subnets['body'], $pools[1]), "{$user} sees both pools");
    $nodes = $http('GET', '/api/scanners', null, $l['who']);
    $ok($nodes['status'] === 200 && str_contains($nodes['body'], 'edge-4') && str_contains($nodes['body'], '"edge-1"') && !str_contains($nodes['body'], '"local"'), "{$user} sees the four Acme nodes and not local");
    $virt = $http('GET', '/api/virtualizor/servers', null, $l['who']);
    $ok($virt['status'] === 200 && str_contains($virt['body'], 'Virt-1') && str_contains($virt['body'], 'Virt-2'), "{$user} sees both Virtualizor servers");
    if ($user === 'admin') {
        $acmeAdmin = $l['who'];
    }
}
$client = $login('client-co', ACME_HOST);
$ok($client['status'] === 200, 'client-co logs in at ' . ACME_HOST);
$ipsSeen = static function (string $body): array {
    preg_match_all('/\b(?:203\.0\.113|198\.51\.100)\.\d+\b/', $body, $m);
    $ips = array_values(array_unique($m[0]));
    sort($ips);
    return $ips;
};
$colo = $q("SELECT ia.ip FROM ip_group_members m JOIN ip_addresses ia ON ia.id = m.ip_id JOIN ip_groups g ON g.id = m.group_id WHERE g.name = '#COLO-01' ORDER BY ia.ip")->fetchAll(PDO::FETCH_COLUMN);
$seen = $ipsSeen($http('GET', '/api/ips/all?limit=500', null, $client['who'])['body']);
$ok($seen === $colo && count($colo) === 6, 'client-co still sees only #COLO-01\'s IPs (' . implode(',', $seen) . ')');
$ok($ipsSeen($http('GET', '/api/dashboard/client', null, $client['who'])['body']) === $colo, 'and its dashboard shows only those');

foreach (['admin', 'test', 'bob@example.test', 'client-co'] as $user) {
    $wrong = $login($user, DEFAULT_HOST);
    $bad = $login($user, DEFAULT_HOST, 'not-the-password');
    $ok($wrong['status'] === 401 && $wrong['body'] === $bad['body'] && str_contains($wrong['body'], 'Invalid credentials'), "{$user} at " . DEFAULT_HOST . " is refused with the generic Invalid credentials ({$wrong['status']} " . trim($wrong['body']) . ')');
    $q('DELETE FROM auth_throttle');
}

$aliceA = $login('alice', DEFAULT_HOST);
$aliceB = $login('alice', ACME_HOST);
$ok($aliceA['status'] === 200 && $aliceB['status'] === 200, 'alice logs in at both hosts');
$tenantOf = static fn (array $who) => json_decode($http('GET', '/api/auth/me', null, $who)['body'], true)['tenant']['slug'] ?? null;
$ok($tenantOf($aliceA['who']) === 'example-org' && $tenantOf($aliceB['who']) === 'acme', 'she acts in Example Org at ' . DEFAULT_HOST . ' and in acme at ' . ACME_HOST);
$ok(!str_contains($http('GET', '/api/subnets', null, $aliceA['who'])['body'], 'Pool 203'), 'in Example Org she sees no pools (they moved)');
$r = $http('POST', '/api/tenants/switch', ['slug' => 'acme'], $aliceA['who']);
$sub = $http('GET', '/api/subnets', null, $aliceA['who']);
$ok($r['status'] === 200 && $tenantOf($aliceA['who']) === 'acme' && str_contains($sub['body'], $pools[0]), 'she switches to acme at ' . DEFAULT_HOST . ' and sees the pools');
$r = $http('POST', '/api/tenants/switch', ['slug' => 'example-org'], $aliceA['who']);
$ok($r['status'] === 200 && $tenantOf($aliceA['who']) === 'example-org', 'and switches back');
$tl = json_decode($http('GET', '/api/tenants', null, $aliceA['who'])['body'], true)['tenants'] ?? [];
$ok(count($tl) === 2, 'GET /api/tenants lists Example Org and acme');

// ---------------------------------------------------------------------------------------------
$step('Operations after the split land in acme');
// The worker heartbeats the local node (Example Org's) on every loop; those columns are not data.
$orgRows = static function () use ($hasTenant, $rowsOf, $exampleOrg): array {
    $all = [];
    foreach ($hasTenant as $t) {
        if ($t !== 'audit_log') {
            $drop = $t === 'scanner_nodes' ? ['last_heartbeat_at', 'version', 'capabilities', 'network', 'network_at', 'is_shared'] : [];
            $all[$t] = md5(serialize($rowsOf($t, $drop, 'tenant_id = ?', [$exampleOrg])));
        }
    }
    return $all;
};
$orgBefore = $orgRows();
$count = static fn (string $t, int $tenant, string $extra = '1') => (int) $q("SELECT COUNT(*) FROM `{$t}` WHERE tenant_id = ? AND {$extra}", [$tenant])->fetchColumn();
$notesBefore = $count('notifications', $acme);
$workerEnv = $appEnv + ['STUB_PING_DOWN' => '198.51.100.11'];
unset($workerEnv['PHP_CLI_SERVER_WORKERS']);

$poolCidr = (string) $q('SELECT cidr FROM subnets WHERE id = 1')->fetchColumn();
// The fixture's tokens are fixture-token-<name>, 20 characters: the agent API's minimum.
$nodeIds = array_map('intval', $q("SELECT id FROM scanner_nodes WHERE name IN ('edge-1', 'edge-4') ORDER BY name")->fetchAll(PDO::FETCH_COLUMN));
$r = $http('PUT', '/api/subnets/1/perspective', ['node_id' => $nodeIds[0], 'perspective' => 'external'], $acmeAdmin);
$ok($r['status'] === 200 && $count('scanner_perspectives', $acme, "node_id = {$nodeIds[0]} AND subnet_id = 1 AND perspective = 'external'") === 1, "the Acme admin marks edge-1 external for the pool ({$r['status']})");
$r = $http('POST', '/api/scans', ['target' => $poolCidr, 'scan_type' => 'quick', 'nodes' => $nodeIds], $acmeAdmin);
$multi = (int) (json_decode($r['body'], true)['id'] ?? json_decode($r['body'], true)['job_id'] ?? 0);
$ok(in_array($r['status'], [200, 201, 202], true) && $multi > 0 && $count('scan_jobs', $acme, "id = {$multi}") === 1, "the Acme admin starts a multi-node scan of a pool on edge-1 and edge-4 ({$r['status']} " . substr($r['body'], 0, 160) . ')');
foreach (['edge-1', 'edge-4'] as $node) {
    $agent = ['agent' => "fixture-token-{$node}", 'host' => '127.0.0.1'];
    $r = $http('POST', '/api/agent/claim', [], $agent);
    $as = json_decode($r['body'], true)['assignment'] ?? null;
    $ok($r['status'] === 200 && $as !== null && (int) $as['job_id'] === $multi, "{$node} claims its assignment through the agent API ({$r['status']} " . substr($r['body'], 0, 160) . ')');
    if ($as) {
        $obs = [];
        foreach ($as['ips'] as $i => $ip) {
            $obs[] = $i < 3
                ? ['ip' => $ip, 'status' => 'up', 'hostname' => '', 'ports' => [['port' => 3306, 'protocol' => 'tcp', 'state' => 'open', 'service' => 'mysql']], 'latency' => 3, 'os' => 'linux', 'reason' => 'syn-ack']
                : ['ip' => $ip, 'status' => 'down'];
        }
        $r = $http('POST', '/api/agent/results', ['assignment_id' => $as['id'], 'observations' => $obs, 'ips_done' => count($obs), 'done' => true], $agent);
        $ok($r['status'] === 200, "{$node} posts its results ({$r['status']} " . substr($r['body'], 0, 160) . ')');
    }
}
for ($i = 0; $i < 4 && (string) $q('SELECT status FROM scan_jobs WHERE id = ?', [$multi])->fetchColumn() !== 'completed'; $i++) {
    [$code, $out] = $sh('bin/worker.php --once', $workerEnv);
}
$ok((string) $q('SELECT status FROM scan_jobs WHERE id = ?', [$multi])->fetchColumn() === 'completed', 'the multi-node scan completed');
$ok($count('scan_observations', $acme, "job_id = {$multi}") > 0 && $count('scan_assignments', $acme, "job_id = {$multi}") === 2, 'its assignments and observations are in acme');
$ok($count('exposure_ports', $acme, "job_id = {$multi}") + $count('exposure_hosts', $acme, "last_job_id = {$multi}") > 0, 'exposure analysis of the scan wrote acme rows');

$r = $http('POST', '/api/scans', ['target' => '203.0.113.11', 'scan_type' => 'quick'], $acmeAdmin);
$ok($r['status'] === 400 && str_contains($r['body'], 'No scanner available'), "before local is shared, an Acme classic scan gets 'No scanner available' ({$r['status']} " . substr($r['body'], 0, 160) . ')');
$nodesOf = static fn (array $who): array => array_column(json_decode($http('GET', '/api/scanners', null, $who)['body'], true) ?: [], null, 'name');
$ok(!isset($nodesOf($acmeAdmin)['local']), "and Acme's scanner picker has no local");
[$code, $out] = $sh('bin/tenant.php node share local --dry-run');
$ok($code === 0 && (int) $q("SELECT is_shared FROM scanner_nodes WHERE name = 'local'")->fetchColumn() === 0, 'node share local --dry-run changes nothing: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php node share local');
$ok($code === 0 && (int) $q("SELECT is_shared FROM scanner_nodes WHERE name = 'local' AND tenant_id = ?", [$exampleOrg])->fetchColumn() === 1, 'bin/tenant.php node share local: ' . trim($out));
$local = $nodesOf($acmeAdmin)['local'] ?? [];
$ok(($local['owned'] ?? null) === false && ($local['owner'] ?? '') === 'Example Org' && !isset($local['transport']) && !isset($local['deploy_defaults']), 'ACME now sees local in its scanner list as shared by Example Org, without owner-only fields');

$r = $http('POST', '/api/scans', ['target' => '203.0.113.11', 'scan_type' => 'quick'], $acmeAdmin);
$classic = (int) (json_decode($r['body'], true)['id'] ?? json_decode($r['body'], true)['job_id'] ?? 0);
$ok($classic > 0, "the Acme admin starts a classic scan of a pool IP on the shared local ({$r['status']} " . substr($r['body'], 0, 160) . ')');
for ($i = 0; $i < 3 && (string) $q('SELECT status FROM scan_jobs WHERE id = ?', [$classic])->fetchColumn() !== 'completed'; $i++) {
    [$code, $out] = $sh('bin/worker.php --once', $workerEnv);
}
$ok((string) $q('SELECT status FROM scan_jobs WHERE id = ? AND tenant_id = ?', [$classic, $acme])->fetchColumn() === 'completed', 'the classic scan completed in acme: ' . substr($out, -200));

// The consensus scan Lilith asked for: Acme's four nodes plus Example Org's shared local.
$fiveIds = [];
foreach (['edge-1', 'edge-2', 'edge-3', 'edge-4', 'local'] as $n) {
    $fiveIds[$n] = (int) $q('SELECT id FROM scanner_nodes WHERE name = ?', [$n])->fetchColumn();
}
$tokens = [];
foreach (['edge-1', 'edge-2', 'edge-3', 'edge-4'] as $n) {
    $tokens[$n] = "fixture-token-{$n}";
}
$r = $http('POST', '/api/scans', ['target' => $poolCidr, 'scan_type' => 'quick', 'nodes' => array_values($fiveIds)], $acmeAdmin);
$consensus = (int) (json_decode($r['body'], true)['id'] ?? 0);
$ok(in_array($r['status'], [200, 201], true) && $consensus > 0, "the Acme admin starts a consensus scan of the pool on edge-1, edge-2, edge-3, edge-4 and local ({$r['status']} " . substr($r['body'], 0, 200) . ')');
foreach ($tokens as $node => $token) {
    $agent = ['agent' => $token, 'host' => '127.0.0.1'];
    $r = $http('POST', '/api/agent/claim', [], $agent);
    $as = json_decode($r['body'], true)['assignment'] ?? null;
    $ok($r['status'] === 200 && $as !== null && (int) $as['job_id'] === $consensus, "{$node} claims its assignment ({$r['status']} " . substr($r['body'], 0, 120) . ')');
    if ($as) {
        $obs = [];
        foreach ($as['ips'] as $i => $ip) {
            $obs[] = $i < 2
                ? ['ip' => $ip, 'status' => 'up', 'hostname' => '', 'ports' => [['port' => 443, 'proto' => 'tcp', 'service' => 'https']], 'latency' => 5, 'os' => 'linux', 'reason' => 'syn-ack']
                : ['ip' => $ip, 'status' => 'down'];
        }
        $r = $http('POST', '/api/agent/results', ['assignment_id' => $as['id'], 'observations' => $obs, 'ips_done' => count($obs), 'done' => true], $agent);
        $ok($r['status'] === 200, "{$node} posts its results ({$r['status']} " . substr($r['body'], 0, 120) . ')');
    }
}
for ($i = 0; $i < 4 && (string) $q('SELECT status FROM scan_jobs WHERE id = ?', [$consensus])->fetchColumn() !== 'completed'; $i++) {
    [$code, $out] = $sh('bin/worker.php --once', $workerEnv);
}
$ok((string) $q('SELECT status FROM scan_jobs WHERE id = ? AND tenant_id = ?', [$consensus, $acme])->fetchColumn() === 'completed', 'the five-node consensus scan completed in acme: ' . substr($out, -200));
$done = $q("SELECT node_id FROM scan_assignments WHERE job_id = ? AND status = 'completed' ORDER BY node_id", [$consensus])->fetchAll(PDO::FETCH_COLUMN);
$want = array_values($fiveIds);
sort($want);
$ok(array_map('intval', $done) === $want, 'all five nodes completed their part, local included (' . json_encode($done) . ')');
$summary = json_decode((string) $q('SELECT result_summary FROM scan_jobs WHERE id = ?', [$consensus])->fetchColumn(), true) ?: [];
$ok(count($summary['nodes'] ?? []) === 5, 'the consensus summary covers five nodes');
foreach (['scan_jobs' => 'id', 'scan_assignments' => 'job_id', 'scan_observations' => 'job_id', 'exposure_ports' => 'job_id'] as $t => $col) {
    $tenants = array_map('intval', $q("SELECT DISTINCT tenant_id FROM `{$t}` WHERE {$col} = ?", [$consensus])->fetchAll(PDO::FETCH_COLUMN));
    $ok($tenants === [] ? $t === 'exposure_ports' : $tenants === [$acme], "every {$t} row of the consensus scan is in acme (" . json_encode($tenants) . ')');
}
$ok((int) $q('SELECT COUNT(DISTINCT node_id) FROM scan_observations WHERE job_id = ? AND tenant_id = ?', [$consensus, $acme])->fetchColumn() === 5, 'acme holds the observations of all five nodes');
$cmp = $http('GET', "/api/scans/{$consensus}/comparison", null, $acmeAdmin);
$ok($cmp['status'] === 200 && str_contains($cmp['body'], '"local"') && str_contains($cmp['body'], '"edge-4"'), "Acme's comparison of the scan names local beside its own nodes");

$localId = $fiveIds['local'];
foreach ([
    ['PUT', "/api/scanners/{$localId}", ['kind' => 'external']],
    ['PUT', "/api/scanners/{$localId}/sharing", ['shared' => false]],
    ['POST', "/api/scanners/{$localId}/rotate", null],
    ['DELETE', "/api/scanners/{$localId}", null],
    ['POST', "/api/scanners/{$localId}/deploy", ['method' => 'ssh_key', 'host' => '127.0.0.1', 'port' => 22, 'username' => 'root']],
    ['GET', "/api/scanners/{$localId}/deploys", null],
] as [$m, $p, $bd]) {
    $r = $http($m, $p, $bd, $acmeAdmin);
    $ok(in_array($r['status'], [403, 404], true), "ACME cannot {$m} {$p} ({$r['status']})");
}
$ok((string) $q('SELECT kind FROM scanner_nodes WHERE id = ?', [$localId])->fetchColumn() === 'internal' && (int) $q('SELECT is_shared FROM scanner_nodes WHERE id = ?', [$localId])->fetchColumn() === 1, 'local is unchanged');

$fresh = "checked_at >= UTC_TIMESTAMP() - INTERVAL 5 MINUTE";
$ph = $count('ping_history', $acme, $fresh);
[$code, $out] = $sh('bin/ping-monitor.php --once', $workerEnv);
$ok($code === 0 && $count('ping_history', $acme, $fresh) === $ph + 20, 'the ping monitor pings acme\'s 20 targets into acme (' . ($count('ping_history', $acme, $fresh) - $ph) . ' new rows): ' . substr($out, -200));
$ok($count('notifications', $acme) > $notesBefore, 'notifications from the scans and pings land in acme (' . ($count('notifications', $acme) - $notesBefore) . ' new)');

$vpsFile = sys_get_temp_dir() . '/roxipam-split-vps-' . getmypid() . '.json';
file_put_contents($vpsFile, json_encode([
    'k-virt1' => [['vpsid' => 101, 'hostname' => 'vps1.example.test', 'ips' => ['198.51.100.10']]],
    'k-virt2' => [['vpsid' => 102, 'hostname' => 'vps2.example.test', 'ips' => ['198.51.100.11']]],
]));
$stub = proc_open(
    'exec env STUB_VPS_FILE=' . escapeshellarg($vpsFile) . ' ' . escapeshellarg(PHP_BINARY) . ' tests/stubs/virtualizor-api.php --tls',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'a'], 2 => ['file', '/dev/null', 'a']],
    $stubPipes,
    $root
);
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', 4085); $i++) {
    usleep(100_000);
}
$q("INSERT INTO settings (`key`, value) VALUES ('virtualizor_verify_tls', 'false') ON DUPLICATE KEY UPDATE value = VALUES(value)");
$list = json_decode($http('GET', '/api/virtualizor/servers', null, $acmeAdmin)['body'], true)['servers'] ?? [];
$byName = array_column($list, null, 'name');
$ok(isset($byName['Virt-1'], $byName['Virt-2']) && $byName['Virt-1']['has_credentials'] === false && str_contains((string) $byName['Virt-1']['credential_problem'], '.env slot 1')
    && $byName['Virt-2']['has_credentials'] === true && $byName['Virt-2']['credential_problem'] === null,
    'after the upgrade the .env-era Virt-1 asks for credentials and the UI-added Virt-2 opens its sealed ones: ' . json_encode(array_map(static fn ($s) => [$s['has_credentials'] ?? null, $s['credential_problem'] ?? null], $byName)));
$r = $http('PUT', '/api/virtualizor/servers/' . ($byName['Virt-2']['id'] ?? 0), ['name' => 'Virt-2', 'host' => 'localhost'], $acmeAdmin);
$ok($r['status'] === 422 && str_contains($r['body'], 'needs the API key and password again'), 'moving Virt-2 to another host without credentials is refused: ' . $r['body']);
foreach ([['Virt-1', '127.0.0.1', 'k-virt1'], ['Virt-2', 'localhost', 'k-virt2']] as [$name, $host, $apiKey]) {
    $r = $http('PUT', '/api/virtualizor/servers/' . ($byName[$name]['id'] ?? 0), ['name' => $name, 'host' => $host, 'key' => $apiKey, 'pass' => 'fixture'], $acmeAdmin);
    $ok($r['status'] === 200, "acme's admin points {$name} at the API stub ({$host}) with its credentials: {$r['status']} {$r['body']}");
}
$r = $http('POST', '/api/virtualizor/sync', null, $acmeAdmin);
$servers = json_decode($r['body'], true)['servers'] ?? [];
$okServers = array_filter($servers, static fn ($s) => ($s['status'] ?? '') === 'ok');
$ok(count($okServers) === 2, 'a Virtualizor sync from acme reaches both servers (' . substr($r['body'], 0, 300) . ')');
$ok($count('virtualizor_servers', $exampleOrg) === 0 && $count('virtualizor_vps', $acme) >= 32, 'the synced servers and VPS stay in acme');
$ok((int) $q('SELECT COUNT(*) FROM virtualizor_servers WHERE tenant_id = ? AND last_sync_status = ?', [$acme, 'ok'])->fetchColumn() === 2, 'their sync state is recorded in acme');
proc_terminate($stub);
@unlink($vpsFile);

$orgAfter = $orgRows();
$ok($orgAfter === $orgBefore, 'none of it touched an Example Org row (audit entries aside): ' . implode(', ', array_keys(array_diff_assoc($orgAfter, $orgBefore))));
$ok($count('scan_jobs', $exampleOrg) === 0 && $count('notifications', $exampleOrg) === 0 && $count('ping_history', $exampleOrg) === 0, 'Example Org holds no scans, notifications or ping history');

// ---------------------------------------------------------------------------------------------
$step('Example Org next to the shared local, then unsharing it');
$acmeRows = static function () use ($hasTenant, $rowsOf, $acme): array {
    $all = [];
    foreach ($hasTenant as $t) {
        if ($t !== 'audit_log') {
            $drop = $t === 'scanner_nodes' ? ['last_heartbeat_at', 'version', 'capabilities', 'network', 'network_at', 'last_ip'] : [];
            $all[$t] = md5(serialize($rowsOf($t, $drop, 'tenant_id = ?', [$acme])));
        }
    }
    return $all;
};
$acmeBefore = $acmeRows();
$orgWho = $aliceA['who'];
$r = $http('POST', '/api/scans', ['target' => '192.0.2.10', 'scan_type' => 'quick'], $orgWho);
$orgScan = (int) (json_decode($r['body'], true)['id'] ?? 0);
$ok(in_array($r['status'], [200, 201], true) && $orgScan > 0, "alice starts an Example Org scan on local ({$r['status']} " . substr($r['body'], 0, 160) . ')');
for ($i = 0; $i < 3 && (string) $q('SELECT status FROM scan_jobs WHERE id = ?', [$orgScan])->fetchColumn() !== 'completed'; $i++) {
    [$code, $out] = $sh('bin/worker.php --once', $workerEnv);
}
$ok((string) $q('SELECT status FROM scan_jobs WHERE id = ? AND tenant_id = ?', [$orgScan, $exampleOrg])->fetchColumn() === 'completed', 'the Example Org scan with local completed in Example Org: ' . substr($out, -200));
$ok($acmeRows() === $acmeBefore, 'it touched no acme row: ' . implode(', ', array_keys(array_diff_assoc($acmeRows(), $acmeBefore))));
$orgList = json_decode($http('GET', '/api/scans?limit=500', null, $orgWho)['body'], true) ?: [];
$ok(array_map('intval', array_column($orgList, 'id')) === [$orgScan], 'Example Org lists only its own scan, none of the acme scans that ran on local');
$ok($http('GET', "/api/scans/{$consensus}", null, $orgWho)['status'] === 404 && $http('GET', "/api/scans/{$consensus}/comparison", null, $orgWho)['status'] === 404, "Example Org cannot open acme's consensus scan");
$orgLocal = $nodesOf($orgWho)['local'] ?? [];
$ok(($orgLocal['owned'] ?? null) === true && ($orgLocal['is_shared'] ?? null) === true && (int) ($orgLocal['total_assignments'] ?? -1) === 0, "Example Org manages local, sees it shared, and counts none of acme's work on it");
$ok(!str_contains($http('GET', '/api/ips/all?search=203.0.113&limit=50', null, $orgWho)['body'], '203.0.113.'), "Example Org sees no acme IP through local's scans");

// Unsharing with Acme work queued on local.
$r = $http('POST', '/api/scans', ['target' => $poolCidr, 'scan_type' => 'quick', 'nodes' => [$fiveIds['local'], $fiveIds['edge-1']]], $acmeAdmin);
$queued = (int) (json_decode($r['body'], true)['id'] ?? 0);
$r = $http('POST', '/api/scans', ['target' => '203.0.113.12', 'scan_type' => 'quick'], $acmeAdmin);
$queuedClassic = (int) (json_decode($r['body'], true)['id'] ?? 0);
$ok($queued > 0 && $queuedClassic > 0, 'acme queues a multi-node scan using local and a classic scan');
[$code, $out] = $sh('bin/tenant.php node unshare local');
$ok($code === 0 && (int) $q("SELECT is_shared FROM scanner_nodes WHERE name = 'local'")->fetchColumn() === 0, 'bin/tenant.php node unshare local: ' . trim($out));
$ok(!isset($nodesOf($acmeAdmin)['local']), "local is gone from Acme's scanner picker");
$a = $q('SELECT status, error FROM scan_assignments WHERE job_id = ? AND node_id = ?', [$queued, $fiveIds['local']])->fetch();
$ok(($a['status'] ?? '') === 'failed' && ($a['error'] ?? '') === 'Node no longer shared', "acme's queued assignment on local failed cleanly (" . json_encode($a) . ')');
$c = $q('SELECT status, error_message FROM scan_jobs WHERE id = ?', [$queuedClassic])->fetch();
$ok(($c['status'] ?? '') === 'failed' && ($c['error_message'] ?? '') === 'Node no longer shared', "acme's queued classic scan failed cleanly (" . json_encode($c) . ')');
$r = $http('POST', '/api/scans', ['target' => $poolCidr, 'scan_type' => 'quick', 'nodes' => [$fiveIds['local'], $fiveIds['edge-1']]], $acmeAdmin);
$ok($r['status'] === 400, "a new acme job on local is refused ({$r['status']})");
$r = $http('POST', '/api/scans', ['target' => '203.0.113.12', 'scan_type' => 'quick'], $acmeAdmin);
$ok($r['status'] === 400 && str_contains($r['body'], 'No scanner available'), "a new acme classic scan is refused ({$r['status']})");
$r = $http('POST', '/api/agent/claim', [], ['agent' => 'fixture-token-edge-1', 'host' => '127.0.0.1']);
$as = json_decode($r['body'], true)['assignment'] ?? null;
if ($as) {
    $http('POST', '/api/agent/results', ['assignment_id' => $as['id'], 'observations' => [], 'ips_done' => count($as['ips']), 'done' => true], ['agent' => 'fixture-token-edge-1', 'host' => '127.0.0.1']);
}
for ($i = 0; $i < 3 && (string) $q('SELECT status FROM scan_jobs WHERE id = ?', [$queued])->fetchColumn() !== 'completed'; $i++) {
    [$code, $out] = $sh('bin/worker.php --once', $workerEnv);
}
$ok((string) $q('SELECT status FROM scan_jobs WHERE id = ?', [$queued])->fetchColumn() === 'completed', "acme's job reconciled on edge-1 alone");
$r = $http('POST', '/api/scans', ['target' => '192.0.2.11', 'scan_type' => 'quick'], $orgWho);
$ok(in_array($r['status'], [200, 201], true), "Example Org still scans with local after unsharing ({$r['status']})");
$q("UPDATE scan_jobs SET status = 'completed' WHERE id = ?", [(int) (json_decode($r['body'], true)['id'] ?? 0)]);

// Schema version 3 is reversible: --down 2 unshares and drops the column, up restores it.
[$code, $out] = $sh('bin/tenant.php node share local');
$r = $http('POST', '/api/scans', ['target' => $poolCidr, 'scan_type' => 'quick', 'nodes' => [$fiveIds['local'], $fiveIds['edge-1']]], $acmeAdmin);
$beforeDown = (int) (json_decode($r['body'], true)['id'] ?? 0);
proc_terminate($server);
[$code, $out] = $sh('database/migrate.php --down 2');
$cols = $q("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'scanner_nodes' AND COLUMN_NAME = 'is_shared'")->fetchColumn();
$ok($code === 0 && (int) $cols === 0 && (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() === 2, 'migrate.php --down 2 drops scanner_nodes.is_shared and records version 2: ' . trim($out));
$a = $q('SELECT status, error FROM scan_assignments WHERE job_id = ? AND node_id = ?', [$beforeDown, $fiveIds['local']])->fetch();
$ok(($a['status'] ?? '') === 'failed' && str_contains((string) ($a['error'] ?? ''), 'Node no longer shared'), "the down migration first failed acme's queued work on local (" . json_encode($a) . ')');
$ok((int) $q('SELECT COUNT(*) FROM scanner_perspectives p JOIN scanner_nodes n ON n.id = p.node_id WHERE n.tenant_id <> p.tenant_id')->fetchColumn() === 0, 'no cross-tenant perspective override is left for version 2');
[$code, $out] = $sh('database/migrate.php');
$cols = $q("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'scanner_nodes' AND COLUMN_NAME = 'is_shared'")->fetchColumn();
$ok($code === 0 && (int) $cols === 1 && (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() === Migrator::VERSION && (int) $q('SELECT COUNT(*) FROM scanner_nodes WHERE is_shared = 1')->fetchColumn() === 0, 'migrating up again restores version ' . Migrator::VERSION . ' with nothing shared: ' . substr(trim($out), -200));

$appended = is_file($guardLog) ? (string) file_get_contents($guardLog, false, null, $guardLogStart) : '';
$ok(!str_contains($appended, 'TenantScopeError'), 'no TenantScopeError in storage/logs/tenant-guard.log');
$serverOut = (string) @file_get_contents($serverLog);
$ok(!str_contains($serverOut, 'TenantScopeError') && !str_contains($serverOut, 'PHP Fatal'), 'the web server logged no TenantScopeError or fatal error');

printf("\n%d checks, %d failed.\n", $checks, count($failures));
exit($failures ? 1 : 0);
