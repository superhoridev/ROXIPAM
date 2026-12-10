<?php

declare(strict_types=1);

/*
 * Fresh-install check: proves a brand-new install starts with no data.
 *
 * Point DB_* (environment or .env) at a MariaDB/MySQL server where DB_DATABASE
 * is missing or has no tables. The check runs `php database/migrate.php`, the
 * same setup a new install runs, then asserts that every table outside the
 * generic seeds is empty and that the seeds hold only the defaults from code.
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

$failures = [];
$fail = static function (string $msg) use (&$failures): void {
    $failures[] = $msg;
};

$dbName = (string) env('DB_DATABASE', 'roxy_ipam');
$server = new PDO(
    sprintf('mysql:host=%s;port=%s;charset=utf8mb4', (string) env('DB_HOST', '127.0.0.1'), (string) env('DB_PORT', '3306')),
    (string) env('DB_USERNAME', 'root'),
    (string) env('DB_PASSWORD', ''),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
);
$stmt = $server->prepare('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?');
$stmt->execute([$dbName]);
$existing = (int) $stmt->fetchColumn();
$server = null;
if ($existing > 0) {
    fwrite(STDERR, "Refusing to run: database `{$dbName}` already has {$existing} tables. Point DB_DATABASE at a missing or empty database.\n");
    exit(1);
}

echo "== php database/migrate.php (database `{$dbName}`)\n";
passthru(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($root . '/database/migrate.php'), $rc);
if ($rc !== 0) {
    fwrite(STDERR, "database/migrate.php exited with {$rc}\n");
    exit(1);
}

preg_match_all('/CREATE TABLE IF NOT EXISTS\s+`?(\w+)`?/i', (string) file_get_contents($root . '/database/schema.sql'), $m);
$schemaTables = array_values(array_unique($m[1]));
$dbTables = array_column(
    Database::all('SELECT TABLE_NAME AS t FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME'),
    't'
);
foreach (array_diff($schemaTables, $dbTables) as $missing) {
    $fail("table {$missing} from database/schema.sql was not created");
}

$settingKeys = array_keys(Migrator::DEFAULT_SETTINGS);
$settingKeys[] = 'exposure_policy_seeded';
$seeds = [
    'settings' => count($settingKeys),
    'tags' => count(Migrator::DEFAULT_TAGS),
    'exposure_rules' => count(ExposurePolicy::DEFAULTS),
    'scanner_nodes' => 1,
    'schema_meta' => 1,
];

$rows = [];
foreach ($dbTables as $table) {
    $count = (int) Database::scalar("SELECT COUNT(*) FROM `{$table}`");
    $expected = $seeds[$table] ?? 0;
    $ok = $count === $expected;
    if (!$ok) {
        $fail("{$table}: {$count} rows, expected {$expected}");
    }
    $rows[] = [$table, $count, $expected, isset($seeds[$table]) ? 'default seed' : 'must be empty', $ok ? 'ok' : 'FAIL'];
}

foreach (Database::all('SELECT `key`, value FROM settings') as $s) {
    if ($s['key'] === 'exposure_policy_seeded') {
        continue;
    }
    if (!array_key_exists($s['key'], Migrator::DEFAULT_SETTINGS)) {
        $fail("settings: unexpected key {$s['key']}");
    } elseif ((string) $s['value'] !== Migrator::DEFAULT_SETTINGS[$s['key']]) {
        $fail("settings: {$s['key']} = '{$s['value']}', default is '" . Migrator::DEFAULT_SETTINGS[$s['key']] . "'");
    }
}

$tags = array_map(static fn (array $t) => $t['name'] . ' ' . $t['color'], Database::all('SELECT name, color FROM tags ORDER BY name'));
$defaultTags = array_map(static fn (array $t) => $t[0] . ' ' . $t[1], Migrator::DEFAULT_TAGS);
sort($defaultTags);
if ($tags !== $defaultTags) {
    $fail('tags differ from Migrator::DEFAULT_TAGS');
}

$ruleTuple = static fn (array $r): string => implode('|', array_map('strval', $r));
$rules = array_map(
    static fn (array $r) => $ruleTuple([$r['scope'], $r['subnet_id'] ?? 'null', $r['ip'] ?? 'null', $r['port_from'], $r['port_to'], $r['action'], $r['severity'], $r['label'], $r['note'], $r['created_by'] ?? 'null']),
    Database::all('SELECT * FROM exposure_rules')
);
$defaultRules = array_map(
    static fn (array $d) => $ruleTuple(['global', 'null', 'null', $d[0], $d[1], 'sensitive', $d[2], $d[3], 'default', 'null']),
    ExposurePolicy::DEFAULTS
);
sort($rules);
sort($defaultRules);
foreach (array_diff($rules, $defaultRules) as $extra) {
    $fail("exposure_rules: rule not in ExposurePolicy::DEFAULTS: {$extra}");
}
foreach (array_diff($defaultRules, $rules) as $missing) {
    $fail("exposure_rules: default rule missing: {$missing}");
}

$nodes = Database::all('SELECT * FROM scanner_nodes');
if (count($nodes) !== 1 || $nodes[0]['name'] !== 'local') {
    $fail('scanner_nodes: expected only the built-in `local` node, found ' . implode(', ', array_column($nodes, 'name')));
} else {
    $nodeDefaults = ['name' => 'local', 'is_local' => '1', 'enabled' => '1', 'kind' => 'internal', 'transport' => 'public', 'privileged_desired' => '0'];
    foreach ($nodes[0] as $col => $value) {
        if ($col === 'id' || $col === 'created_at') {
            continue;
        }
        $expected = $nodeDefaults[$col] ?? null;
        if (($value === null ? null : (string) $value) !== $expected) {
            $fail("scanner_nodes: `local`.{$col} = " . var_export($value, true) . ', fresh-install default is ' . var_export($expected, true));
        }
    }
}

$meta = Database::all('SELECT name, value FROM schema_meta');
if (count($meta) !== 1 || $meta[0]['name'] !== 'version' || (int) $meta[0]['value'] !== Migrator::VERSION) {
    $fail('schema_meta: expected only version = ' . Migrator::VERSION);
}

$w = max(array_map(static fn (array $r) => strlen($r[0]), $rows)) + 2;
echo "\n" . str_pad('table', $w) . str_pad('rows', 7) . str_pad('expected', 10) . str_pad('kind', 15) . "result\n";
echo str_repeat('-', $w + 38) . "\n";
foreach ($rows as [$table, $count, $expected, $kind, $result]) {
    echo str_pad($table, $w) . str_pad((string) $count, 7) . str_pad((string) $expected, 10) . str_pad($kind, 15) . $result . "\n";
}
echo "\n" . count($rows) . ' tables (' . count($schemaTables) . " in database/schema.sql)\n";

if ($failures) {
    echo "\nFAIL: fresh install is not empty\n";
    foreach ($failures as $f) {
        echo "  - {$f}\n";
    }
    exit(1);
}
echo "PASS: fresh install holds no data; only default settings, tags, sensitive-port rules, the `local` scanner node and the schema version\n";
