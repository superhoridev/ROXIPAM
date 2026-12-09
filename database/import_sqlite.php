<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use App\Support\Database;

$args = array_values(array_filter(array_slice($argv, 1), fn ($a) => !str_starts_with($a, '--')));
$sqlitePath = $args[0] ?? env('SQLITE_PATH');
if (!isset($args[0]) && !$sqlitePath) {
    $sqlitePath = base_path('data/roxipam.db');
    if (!is_file($sqlitePath) && is_file(base_path('data/acme.db'))) {
        $sqlitePath = base_path('data/acme.db');
    }
}

if (!extension_loaded('pdo_sqlite')) {
    fwrite(STDERR, "ERROR: the pdo_sqlite PHP extension is required.\n  Debian/Ubuntu: apt-get install php-sqlite3\n");
    exit(1);
}
if (!is_file($sqlitePath)) {
    fwrite(STDERR, "ERROR: SQLite file not found: {$sqlitePath}\n");
    fwrite(STDERR, "Pass the path explicitly:  php database/import_sqlite.php /path/to/roxipam.db\n");
    exit(1);
}

fwrite(STDOUT, "SQLite source : {$sqlitePath}\n");
fwrite(STDOUT, 'MySQL target  : ' . env('DB_DATABASE') . ' @ ' . env('DB_HOST') . "\n\n");

fwrite(STDOUT, "Ensuring MySQL schema exists...\n");
passthru(PHP_BINARY . ' ' . escapeshellarg(base_path('database/migrate.php')) . ' --schema-only', $rc);
if ($rc !== 0) {
    fwrite(STDERR, "Schema migration failed; aborting import.\n");
    exit(1);
}
fwrite(STDOUT, "\n");

$sqlite = new PDO('sqlite:' . $sqlitePath, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$sqlite->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);

$mysql = Database::connection();

$tables = [
    'ip_groups', 'users', 'subnets', 'ip_addresses', 'scan_jobs', 'settings',
    'ip_group_members', 'audit_log', 'ip_history', 'notifications', 'api_keys',
    'tags', 'ip_tags', 'ping_targets', 'ping_history', 'custom_ports',
];

$mysql->exec('SET FOREIGN_KEY_CHECKS = 0');

fwrite(STDOUT, "Clearing existing MySQL rows before import...\n");
foreach (array_reverse($tables) as $t) {
    $mysql->exec("DELETE FROM `{$t}`");
}
$mysql->exec('DELETE FROM notification_groups');

$totals = [];
foreach ($tables as $table) {
    if (!sqliteHasTable($sqlite, $table)) {
        fwrite(STDOUT, sprintf("  %-18s skipped (not in SQLite)\n", $table));
        continue;
    }

    $sqliteCols = sqliteColumns($sqlite, $table);
    $mysqlCols = mysqlColumns($mysql, $table);
    $cols = array_values(array_intersect($sqliteCols, $mysqlCols));
    if (empty($cols)) {
        fwrite(STDOUT, sprintf("  %-18s skipped (no common columns)\n", $table));
        continue;
    }

    $rows = $sqlite->query('SELECT * FROM "' . $table . '"')->fetchAll();
    if (empty($rows)) {
        fwrite(STDOUT, sprintf("  %-18s 0 rows\n", $table));
        $totals[$table] = 0;
        continue;
    }

    $colList = implode(', ', array_map(fn ($c) => "`{$c}`", $cols));
    $placeholders = implode(', ', array_fill(0, count($cols), '?'));
    $stmt = $mysql->prepare("INSERT INTO `{$table}` ({$colList}) VALUES ({$placeholders})");

    $count = 0;
    $mysql->beginTransaction();
    try {
        foreach ($rows as $row) {
            $values = [];
            foreach ($cols as $c) {
                $values[] = normalizeValue($row[$c] ?? null);
            }
            $stmt->execute($values);
            $count++;
        }
        $mysql->commit();
    } catch (\Throwable $e) {
        $mysql->rollBack();
        fwrite(STDERR, "\nERROR importing {$table}: " . $e->getMessage() . "\n");
        $mysql->exec('SET FOREIGN_KEY_CHECKS = 1');
App\Support\Notifications::backfill(static fn (string $line) => fwrite(STDOUT, $line . "\n"));
        exit(1);
    }

    $totals[$table] = $count;
    fwrite(STDOUT, sprintf("  %-18s %d rows\n", $table, $count));
}

foreach ($tables as $table) {
    if (($totals[$table] ?? 0) > 0 && in_array('id', mysqlColumns($mysql, $table), true)) {
        $max = (int) $mysql->query("SELECT COALESCE(MAX(id),0) FROM `{$table}`")->fetchColumn();
        $mysql->exec("ALTER TABLE `{$table}` AUTO_INCREMENT = " . ($max + 1));
    }
}

$mysql->exec('SET FOREIGN_KEY_CHECKS = 1');
App\Support\Notifications::backfill(static fn (string $line) => fwrite(STDOUT, $line . "\n"));

fwrite(STDOUT, "\n✓ Import complete. " . array_sum($totals) . " rows across " . count(array_filter($totals)) . " tables.\n");

function sqliteHasTable(PDO $sqlite, string $table): bool
{
    $stmt = $sqlite->prepare("SELECT name FROM sqlite_master WHERE type='table' AND name = ?");
    $stmt->execute([$table]);
    return (bool) $stmt->fetchColumn();
}

function sqliteColumns(PDO $sqlite, string $table): array
{
    $cols = [];
    foreach ($sqlite->query('PRAGMA table_info("' . $table . '")')->fetchAll() as $c) {
        $cols[] = $c['name'];
    }
    return $cols;
}

function mysqlColumns(PDO $mysql, string $table): array
{
    static $cache = [];
    if (isset($cache[$table])) {
        return $cache[$table];
    }
    $cols = [];
    foreach ($mysql->query("SHOW COLUMNS FROM `{$table}`")->fetchAll() as $c) {
        $cols[] = $c['Field'];
    }
    return $cache[$table] = $cols;
}

function normalizeValue(mixed $value): mixed
{
    if ($value === null) {
        return null;
    }
    if (is_string($value) && preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/', $value)) {

        $ts = strtotime($value);
        if ($ts !== false) {
            return gmdate('Y-m-d H:i:s', $ts);
        }
    }
    return $value;
}
