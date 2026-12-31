<?php

declare(strict_types=1);

/*
 * Fresh-install check: proves a brand-new install starts with no data, and that the first
 * admin brings exactly one default tenant with its defaults.
 *
 * Point DB_* (environment or .env) at a MariaDB/MySQL server where DB_DATABASE is missing or
 * has no tables. The check
 *   1. runs `php database/migrate.php`, the same setup a new install runs, and asserts that
 *      every table is empty except the system settings and the schema version;
 *   2. calls Setup::createFirstAdmin() (what /setup does) and asserts one default tenant, one
 *      super-admin, that tenant's default settings, tags and sensitive-port rules and the
 *      `local` scanner node, and nothing else; a re-run of migrate.php then changes nothing;
 *   3. repeats step 2 in a second database the way install.sh does it: migrate.php
 *      --schema-only, bin/create-admin.php with the password on stdin, then migrate.php;
 *   4. repeats it in a third database through the real /setup form (php -S): an empty
 *      organisation name is refused, then the organisation name entered becomes the default
 *      tenant's name and slug, the first admin is signed in, and /setup locks.
 * It refuses to touch a database that already has tables.
 *
 *   php tests/fresh-install-check.php
 *   scripts/check-fresh-install.sh      (throwaway MariaDB in Docker)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
require $root . '/bootstrap.php';

use App\Scanner\ExposurePolicy;
use App\Support\Database;
use App\Support\Migrator;
use App\Support\Settings;
use App\Support\Setup;
use App\Support\SystemSettings;
use App\Support\Tenants;

$failures = [];
$fail = static function (string $msg) use (&$failures): void {
    $failures[] = $msg;
};

$dbName = (string) env('DB_DATABASE', 'roxy_ipam');
$installDb = $dbName . '_installer';
$setupDb = $dbName . '_setup';
$server = new PDO(
    sprintf('mysql:host=%s;port=%s;charset=utf8mb4', (string) env('DB_HOST', '127.0.0.1'), (string) env('DB_PORT', '3306')),
    (string) env('DB_USERNAME', 'root'),
    (string) env('DB_PASSWORD', ''),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
);
$q = static function (string $sql, array $params = []) use ($server): PDOStatement {
    $st = $server->prepare($sql);
    $st->execute($params);
    return $st;
};
foreach ([$dbName, $installDb, $setupDb] as $schema) {
    $existing = (int) $q('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?', [$schema])->fetchColumn();
    if ($existing > 0) {
        fwrite(STDERR, "Refusing to run: database `{$schema}` already has {$existing} tables. Point DB_DATABASE at a missing or empty database.\n");
        exit(1);
    }
}

$run = static function (string $database, string $command, ?string $stdin = null) use ($root): array {
    $proc = proc_open(
        'DB_DATABASE=' . escapeshellarg($database) . ' ' . escapeshellarg(PHP_BINARY) . ' ' . $command,
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes,
        $root
    );
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};

/** Row counts of every table in $schema. */
$counts = static function (string $schema) use ($q): array {
    $out = [];
    foreach ($q('SELECT TABLE_NAME AS t FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME', [$schema])->fetchAll() as $r) {
        $out[$r['t']] = (int) $q("SELECT COUNT(*) FROM `{$schema}`.`{$r['t']}`")->fetchColumn();
    }
    return $out;
};

$table = static function (array $rows): void {
    $w = max(array_map(static fn (array $r) => strlen($r[0]), $rows)) + 2;
    echo str_pad('table', $w) . str_pad('rows', 7) . str_pad('expected', 10) . "result\n" . str_repeat('-', $w + 25) . "\n";
    foreach ($rows as [$t, $n, $e, $ok]) {
        echo str_pad($t, $w) . str_pad((string) $n, 7) . str_pad((string) $e, 10) . ($ok ? 'ok' : 'FAIL') . "\n";
    }
};

$expectCounts = static function (string $label, string $schema, array $seeds) use ($counts, $fail, $table): void {
    $rows = [];
    foreach ($counts($schema) as $t => $n) {
        $e = $seeds[$t] ?? 0;
        if ($n !== $e) {
            $fail("{$label}: {$t}: {$n} rows, expected {$e}");
        }
        $rows[] = [$t, $n, $e, $n === $e];
    }
    echo "\n";
    $table($rows);
};

/** The state right after the first admin exists: one default tenant with exactly its defaults. */
$expectFirstAdmin = static function (string $label, string $schema, string $username, string $org = 'Default', array $extra = []) use ($q, $fail, $expectCounts): void {
    $tenantSettings = count(Settings::TENANT_DEFAULTS) + 1;
    $expectCounts($label, $schema, $extra + [
        'tenants' => 1, 'users' => 1, 'tenant_settings' => $tenantSettings, 'settings' => count(SystemSettings::DEFAULTS),
        'tags' => count(Tenants::DEFAULT_TAGS), 'exposure_rules' => count(ExposurePolicy::DEFAULTS), 'scanner_nodes' => 1, 'schema_meta' => 1,
    ]);
    $t = $q("SELECT * FROM `{$schema}`.tenants")->fetchAll();
    if (count($t) !== 1 || (int) $t[0]['is_default'] !== 1 || (int) $t[0]['scan_any_target'] !== 1 || $t[0]['slug'] !== Tenants::slugFor($org) || $t[0]['name'] !== $org || $t[0]['status'] !== 'active') {
        $fail("{$label}: expected one active default tenant `" . Tenants::slugFor($org) . "` named {$org} with scan_any_target, got " . json_encode($t));
        return;
    }
    $tid = (int) $t[0]['id'];
    $u = $q("SELECT * FROM `{$schema}`.users")->fetch();
    if (($u['username'] ?? '') !== $username || $u['role'] !== 'admin' || (int) $u['is_super_admin'] !== 1 || (int) $u['tenant_id'] !== $tid) {
        $fail("{$label}: the first user should be {$username}, admin, super-admin, in tenant {$tid}: " . json_encode($u));
    }
    foreach (['tenant' => $t[0]['uuid'] ?? null, 'user' => $u['uuid'] ?? null] as $what => $uuid) {
        if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', (string) $uuid) !== 1) {
            $fail("{$label}: the first {$what} has no version 4 UUID: " . var_export($uuid, true));
        }
    }
    $settings = [];
    foreach ($q("SELECT `key`, value FROM `{$schema}`.tenant_settings WHERE tenant_id = ?", [$tid])->fetchAll() as $s) {
        $settings[$s['key']] = $s['value'];
    }
    unset($settings['exposure_policy_seeded']);
    ksort($settings);
    $defaults = Settings::TENANT_DEFAULTS;
    ksort($defaults);
    if ($settings !== $defaults) {
        $fail("{$label}: tenant_settings differ from Settings::TENANT_DEFAULTS");
    }
    $tags = $q("SELECT CONCAT(name, ' ', color) FROM `{$schema}`.tags WHERE tenant_id = ? ORDER BY name", [$tid])->fetchAll(PDO::FETCH_COLUMN);
    $defaultTags = array_map(static fn (array $x) => $x[0] . ' ' . $x[1], Tenants::DEFAULT_TAGS);
    sort($defaultTags);
    if ($tags !== $defaultTags) {
        $fail("{$label}: tags differ from Tenants::DEFAULT_TAGS");
    }
    $ruleTuple = static fn (array $r): string => implode('|', array_map('strval', $r));
    $rules = array_map(
        static fn (array $r) => $ruleTuple([$r['tenant_id'], $r['scope'], $r['subnet_id'] ?? 'null', $r['ip'] ?? 'null', $r['port_from'], $r['port_to'], $r['action'], $r['severity'], $r['label'], $r['note'], $r['created_by'] ?? 'null']),
        $q("SELECT * FROM `{$schema}`.exposure_rules")->fetchAll()
    );
    $defaultRules = array_map(static fn (array $d) => $ruleTuple([$tid, 'global', 'null', 'null', $d[0], $d[1], 'sensitive', $d[2], $d[3], 'default', 'null']), ExposurePolicy::DEFAULTS);
    sort($rules);
    sort($defaultRules);
    foreach (array_diff($rules, $defaultRules) as $extra) {
        $fail("{$label}: exposure_rules: rule not in ExposurePolicy::DEFAULTS: {$extra}");
    }
    foreach (array_diff($defaultRules, $rules) as $missing) {
        $fail("{$label}: exposure_rules: default rule missing: {$missing}");
    }
    $nodes = $q("SELECT * FROM `{$schema}`.scanner_nodes")->fetchAll();
    if (count($nodes) !== 1 || $nodes[0]['name'] !== 'local') {
        $fail("{$label}: scanner_nodes: expected only the built-in `local` node");
    } else {
        $nodeDefaults = ['tenant_id' => (string) $tid, 'name' => 'local', 'is_local' => '1', 'enabled' => '1', 'kind' => 'internal', 'transport' => 'public', 'privileged_desired' => '0', 'is_shared' => '0'];
        foreach ($nodes[0] as $col => $value) {
            if ($col === 'id' || $col === 'created_at') {
                continue;
            }
            $expected = $nodeDefaults[$col] ?? null;
            if (($value === null ? null : (string) $value) !== $expected) {
                $fail("{$label}: scanner_nodes: `local`.{$col} = " . var_export($value, true) . ', fresh-install default is ' . var_export($expected, true));
            }
        }
    }
};

$checksum = static function (string $schema) use ($q): string {
    $parts = [];
    foreach ($q('SELECT TABLE_NAME AS t FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME', [$schema])->fetchAll() as $r) {
        if ($r['t'] !== 'schema_meta') {
            $parts[] = $r['t'] . ':' . $q("CHECKSUM TABLE `{$schema}`.`{$r['t']}`")->fetch()['Checksum'];
        }
    }
    return implode(',', $parts);
};

echo "== 1. php database/migrate.php (database `{$dbName}`)\n";
passthru(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($root . '/database/migrate.php'), $rc);
if ($rc !== 0) {
    fwrite(STDERR, "database/migrate.php exited with {$rc}\n");
    exit(1);
}

preg_match_all('/CREATE TABLE IF NOT EXISTS\s+`?(\w+)`?/i', (string) file_get_contents($root . '/database/schema.sql'), $m);
$schemaTables = array_values(array_unique($m[1]));
$dbTables = array_keys($counts($dbName));
foreach (array_diff($schemaTables, $dbTables) as $missing) {
    $fail("table {$missing} from database/schema.sql was not created");
}
$expectCounts('after migrate', $dbName, ['settings' => count(SystemSettings::DEFAULTS), 'schema_meta' => 1]);
foreach ($q("SELECT `key`, value FROM `{$dbName}`.settings")->fetchAll() as $s) {
    if (!SystemSettings::isSystem($s['key'])) {
        $fail("settings: unexpected key {$s['key']}");
    } elseif ((string) $s['value'] !== SystemSettings::DEFAULTS[$s['key']]) {
        $fail("settings: {$s['key']} = '{$s['value']}', default is '" . SystemSettings::DEFAULTS[$s['key']] . "'");
    }
}
$meta = $q("SELECT name, value FROM `{$dbName}`.schema_meta")->fetchAll();
if (count($meta) !== 1 || $meta[0]['name'] !== 'version' || (int) $meta[0]['value'] !== Migrator::VERSION) {
    $fail('schema_meta: expected only version = ' . Migrator::VERSION);
}
echo "\n" . count($dbTables) . ' tables (' . count($schemaTables) . " in database/schema.sql)\n";

echo "\n== 2. Setup::createFirstAdmin() (what /setup does)\n";
$user = Setup::createFirstAdmin('first-admin', password_hash('fresh-install-check', PASSWORD_BCRYPT), null);
if (!is_array($user) || ($user['username'] ?? '') !== 'first-admin') {
    $fail('createFirstAdmin did not return the new user: ' . json_encode($user));
}
$expectFirstAdmin('after createFirstAdmin', $dbName, 'first-admin');
if (Setup::createFirstAdmin('second-admin', password_hash('x', PASSWORD_BCRYPT), null) !== null) {
    $fail('a second createFirstAdmin() was not refused');
}
$q("UPDATE `{$dbName}`.users SET is_super_admin = 0");
if (!Setup::adminExists()) {
    $fail('with no super-admin left, an admin must still keep /setup locked');
}
$q("UPDATE `{$dbName}`.users SET is_super_admin = 1");
$before = $checksum($dbName);
[$rc, $out] = $run($dbName, 'database/migrate.php');
if ($rc !== 0) {
    $fail("migrate.php after the first admin exited with {$rc}: {$out}");
} elseif ($checksum($dbName) !== $before) {
    $fail("migrate.php after the first admin changed rows:\n{$out}");
} else {
    echo "\nre-running migrate.php changed nothing\n";
}

echo "\n== 3. install.sh's order (database `{$installDb}`): migrate.php --schema-only, bin/create-admin.php, migrate.php\n";
foreach ([
    ['database/migrate.php --schema-only', null],
    ['bin/create-admin.php installer-admin admin@example.test', "installer-password\n"],
    ['database/migrate.php', null],
] as [$cmd, $stdin]) {
    [$rc, $out] = $run($installDb, $cmd, $stdin);
    echo '$ php ' . $cmd . "\n" . preg_replace('/^/m', '    ', rtrim($out)) . "\n";
    if ($rc !== 0) {
        $fail("{$cmd} exited with {$rc}");
    }
}
$expectFirstAdmin('install.sh order', $installDb, 'installer-admin');
$hash = (string) $q("SELECT password_hash FROM `{$installDb}`.users WHERE username = 'installer-admin'")->fetchColumn();
if (!password_verify('installer-password', $hash)) {
    $fail('bin/create-admin.php did not store the password from stdin');
}
[$rc, $out] = $run($installDb, 'bin/create-admin.php installer-admin', "a-new-password\n");
$hash = (string) $q("SELECT password_hash FROM `{$installDb}`.users WHERE username = 'installer-admin'")->fetchColumn();
if ($rc !== 0 || !password_verify('a-new-password', $hash) || (int) $q("SELECT COUNT(*) FROM `{$installDb}`.tenants")->fetchColumn() !== 1) {
    $fail("re-running bin/create-admin.php did not reset the password in place: {$out}");
} else {
    echo "re-running bin/create-admin.php reset the password and created nothing\n";
}
$q("DROP DATABASE `{$installDb}`");

echo "\n== 4. The /setup form (database `{$setupDb}`, php -S): organisation name\n";
[$rc, $out] = $run($setupDb, 'database/migrate.php');
if ($rc !== 0) {
    $fail("migrate.php for the /setup database exited with {$rc}: {$out}");
}
$port = random_int(20000, 40000);
$log = sys_get_temp_dir() . '/roxipam-fresh-setup-' . getmypid() . '.log';
$web = proc_open(
    'exec env DB_DATABASE=' . escapeshellarg($setupDb) . ' APP_URL=http://127.0.0.1:' . $port . ' ' . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']],
    $webPipes,
    $root
);
for ($i = 0; $i < 150 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100_000);
}
if (!@fsockopen('127.0.0.1', $port)) {
    $fail("php -S did not start on port {$port}: " . substr((string) @file_get_contents($log), 0, 300));
}
$cookie = '';
$req = static function (string $method, string $path, ?array $form = null) use ($port, &$cookie): array {
    $headers = ['Host: setup.example.test'];
    if ($cookie !== '') {
        $headers[] = 'Cookie: ' . $cookie;
    }
    if ($form !== null) {
        $headers[] = 'Content-Type: application/x-www-form-urlencoded';
    }
    $ctx = stream_context_create(['http' => ['method' => $method, 'header' => implode("\r\n", $headers), 'content' => $form !== null ? http_build_query($form) : null, 'ignore_errors' => true, 'follow_location' => 0]]);
    $body = (string) @file_get_contents("http://127.0.0.1:{$port}{$path}", false, $ctx);
    $status = 0;
    $location = '';
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        } elseif (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            $cookie = $m[1];
        } elseif (preg_match('/^Location:\s*(\S+)/i', $line, $m)) {
            $location = $m[1];
        }
    }
    return [$status, $body, $location];
};
[$st, $body] = $req('GET', '/setup');
preg_match('/name="csrf" value="([^"]+)"/', $body, $m);
$csrf = $m[1] ?? '';
if ($st !== 200 || $csrf === '' || !str_contains($body, 'name="org_name"')) {
    $fail("GET /setup did not show the form with an organisation name field ({$st})");
}
$org = 'Acme Networks';
$form = ['csrf' => $csrf, 'org_name' => '  ', 'username' => 'acme-admin', 'email' => '', 'password' => 'setup-password-1', 'password_confirm' => 'setup-password-1'];
[$st, $body] = $req('POST', '/setup', $form);
if ($st !== 422 || !str_contains($body, 'Organisation name')) {
    $fail("POST /setup with a blank organisation name was not refused ({$st})");
}
if ((int) $q("SELECT COUNT(*) FROM `{$setupDb}`.tenants")->fetchColumn() !== 0) {
    $fail('the refused /setup created a tenant');
}
[$st, $body, $location] = $req('POST', '/setup', ['org_name' => $org] + $form);
if ($st !== 303 || $location !== '/') {
    $fail("POST /setup did not create the admin ({$st} {$location}): " . substr(strip_tags($body), 0, 200));
}
$expectFirstAdmin('/setup form', $setupDb, 'acme-admin', $org, ['audit_log' => 1, 'user_sessions' => 1]);
[$st, $body] = $req('GET', '/api/auth/me');
$me = json_decode($body, true) ?: [];
if ($st !== 200 || ($me['username'] ?? '') !== 'acme-admin' || ($me['tenant']['name'] ?? '') !== $org || ($me['is_super_admin'] ?? false) !== true) {
    $fail("after /setup the admin is not signed in to {$org} as a super-admin ({$st} {$body})");
}
[$st, , $location] = $req('GET', '/setup');
if ($st !== 303 || $location !== '/login') {
    $fail("/setup did not lock after the first admin ({$st} {$location})");
}
proc_terminate($web);
$serverLog = (string) @file_get_contents($log);
@unlink($log);
if (str_contains($serverLog, 'PHP Fatal') || str_contains($serverLog, 'TenantScopeError')) {
    $fail('the /setup server logged an error: ' . substr($serverLog, 0, 400));
}
if (!$failures) {
    echo "/setup created the default tenant '" . Tenants::slugFor($org) . "' ({$org}) with its first super-admin, signed in, and locked\n";
}
$q("DROP DATABASE `{$setupDb}`");

if ($failures) {
    echo "\nFAIL: fresh install is not as expected\n";
    foreach ($failures as $f) {
        echo "  - {$f}\n";
    }
    exit(1);
}
echo "\nPASS: fresh install holds no data (only the system settings and the schema version); the first admin, from /setup or install.sh, adds exactly one default tenant with its settings, tags, sensitive-port rules and the `local` scanner node\n";
