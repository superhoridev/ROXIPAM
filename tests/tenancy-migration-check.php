<?php

declare(strict_types=1);

/*
 * Tenancy migration check (schema version 1 -> 18 -> 17 -> 18 -> 16 -> 18 -> ... -> 1 -> 18) on the synthetic v1 fixture.
 *
 * DB_DATABASE must already hold tests/fixtures/v1-sample.sql (scripts/check-tenancy-migration.sh
 * loads it into a throwaway MariaDB). The check snapshots every table (SHOW CREATE TABLE, row
 * count and a checksum of all rows in primary-key order), then runs `php database/migrate.php`:
 *
 *   up      row counts and every original column unchanged, every row in the one default
 *           tenant (Example Org), settings split into system keys and tenant_settings, nothing lost;
 *           the .env-era Virtualizor server (env_slot 1) becomes a server without credentials and
 *           env_slot is gone, while the UI-added one keeps credentials that still open
 *   re-run  no change at all
 *   uuids   every tenant and user has its own version 4 UUID, NOT NULL and unique; the re-run keeps them;
 *           UUIDs are left out of the row checksums, because every up after a down makes new ones
 *   down 17 (`--down 17`) drops only the version 18 columns and indexes (UUIDs); a migration that stopped
 *           half way finishes without replacing a UUID already given
 *   down 16 (`--down 16`) drops only the version 17 tables (single sign-on) and the password sign-in
 *           setting, saying how many accounts have no password; up again equals the first up
 *   down 15 (`--down 15`) drops only the version 16 table (daemon heartbeats), the ping history
 *           retention index and the retention and health threshold settings, keeping the version 15,
 *           14, 13 and 12 objects; up again equals the first up
 *   down 14 (`--down 14`) drops the version 16 objects first if present, then only the version 15
 *           tables (notification delivery) and its settings; up again equals the first up
 *   down 13 (`--down 13`) drops the versions 16 and 15 objects first if present, then only the version
 *           14 table, columns, index and settings (reservation end dates, address requests, per-subnet
 *           scan schedules), counting them, keeping every address reserved; up again equals the first up
 *   down 12 (`--down 12`) refuses while a user has a role name the older column cannot hold; then
 *           drops the versions 16, 15 and 14 objects if present, then the version 13 table and columns
 *           (sessions, API key revocation), the revoked keys and the sign-in policy settings, saying
 *           what goes and keeping the live keys; up again equals the first up
 *   down 11 (`--down 11`) drops the versions 16, 15, 14 and 13 objects too (if present), then the version 12
 *           tables (the services inventory) and the change and certificate alert settings, keeping
 *           every address's open ports; up again fills the inventory from them exactly as the first up did
 *   down 10 (`--down 10`) drops only the version 11 columns (OS provenance and scan host details)
 *           and the service-metadata setting, saying what goes, keeping every OS value and open
 *           ports; up again equals the first up (the OS provenance is backfilled the same way)
 *   down 9  (`--down 9`) drops only the version 10 tables and columns (email sign-in codes and
 *           address verification), saying how many users lose them, keeping the addresses; up again
 *           equals the first up
 *   down 8  (`--down 8`) drops only the version 9 column (the guest address cache timestamp), keeping
 *           the cached addresses; up again equals the first up
 *   down 7  (`--down 7`) drops only the version 8 columns (guest-aware alerting) and its setting; up
 *           again equals the first up
 *   down 6  (`--down 6`) drops only the version 7 columns (power/console switches, guest notes, stats
 *           cache), says how many notes go with them; up again equals the first up
 *   down 5  (`--down 5`) brings env_slot back and puts the .env-era server on slot 1 again; up again
 *           equals the first up
 *   down 4  (`--down 4`) refuses while a Proxmox server exists; once it is gone, reverses version 6
 *           and drops the version 5 columns, keeping the Virtualizor servers; up again equals the first up
 *   down 3  (`--down 3`) drops the sign-in factor tables (version 4) only; up again equals the first up
 *   down 2  (`--down 2`) drops shared scanner nodes (version 3) only; up again equals the first up
 *   down    (`--down 1`) SHOW CREATE TABLE and checksums equal the original v1 database
 *   up      equal to the first up
 *
 * It also proves `--down 1` refuses while another tenant owns a row, that a fresh install
 * of database/schema.sql has the same columns, keys and foreign keys as the migrated database,
 * and that the schema.sql of every older commit (from git history, when present) upgrades to
 * that same structure. Scratch databases get a random suffix and only those are dropped.
 *
 *   --scale=live   first grow the fixture to the live box's size (about 60k ping_history rows,
 *                  1,633 scan jobs holding 28 MB of result summaries) and report the timing.
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
require $root . '/bootstrap.php';

use App\Support\Migrator;
use App\Support\Settings;
use App\Support\SystemSettings;
use App\Support\TenancyMigration;
use App\Virtualizor\Migration as VirtualizorMigration;
use App\Virtualizor\Servers;

$scaleLive = in_array('--scale=live', $argv, true);
$db = (string) env('DB_DATABASE', 'roxy_ipam');
$scratch = static fn (string $what): string => $db . '_' . $what . '_' . bin2hex(random_bytes(4));
$failures = [];
$fail = static function (string $msg) use (&$failures): void {
    $failures[] = $msg;
    echo "  FAIL {$msg}\n";
};
$pdo = new PDO(
    sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', (string) env('DB_HOST', '127.0.0.1'), (string) env('DB_PORT', '3306'), $db),
    (string) env('DB_USERNAME', 'root'),
    (string) env('DB_PASSWORD', ''),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::MYSQL_ATTR_USE_BUFFERED_QUERY => true]
);
$q = static fn (string $sql, array $p = []) => (static function () use ($pdo, $sql, $p) {
    $st = $pdo->prepare($sql);
    $st->execute($p);
    return $st;
})();

$migrate = static function (string $database, string $args = '') use ($root): array {
    $cmd = 'DB_DATABASE=' . escapeshellarg($database) . ' ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($root . '/database/migrate.php') . ($args !== '' ? ' ' . $args : '') . ' 2>&1';
    $started = microtime(true);
    exec($cmd, $out, $rc);
    return [$rc, implode("\n", $out), microtime(true) - $started];
};

$tables = static function (string $schema) use ($q): array {
    return array_column($q('SELECT TABLE_NAME AS t FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME', [$schema])->fetchAll(), 't');
};

/** SHOW CREATE TABLE, row count and checksum per table; $columns limits the checksum to those columns. */
$snapshot = static function (?array $columns = null) use ($q, $db, $tables): array {
    $out = [];
    foreach ($tables($db) as $t) {
        $create = (string) $q("SHOW CREATE TABLE `{$t}`")->fetch()['Create Table'];
        $pk = array_column($q(
            "SELECT COLUMN_NAME AS c FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND INDEX_NAME = 'PRIMARY' ORDER BY SEQ_IN_INDEX",
            [$db, $t]
        )->fetchAll(), 'c');
        $cols = $columns[$t] ?? array_column($q(
            'SELECT COLUMN_NAME AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION',
            [$db, $t]
        )->fetchAll(), 'c');
        $skip = ['schema_meta' => ['updated_at'], 'tenants' => ['created_at', 'uuid'], 'users' => ['uuid']][$t] ?? [];
        $cols = array_values(array_diff($cols, $skip));
        $list = implode(', ', array_map(static fn ($c) => "`{$c}`", $cols));
        $order = implode(', ', array_map(static fn ($c) => "`{$c}`", $pk ?: $cols));
        $hash = hash_init('sha256');
        $n = 0;
        $st = $q("SELECT {$list} FROM `{$t}` ORDER BY {$order}");
        while ($row = $st->fetch(PDO::FETCH_NUM)) {
            hash_update($hash, json_encode($row) . "\n");
            $n++;
        }
        $out[$t] = ['create' => $create, 'rows' => $n, 'sum' => hash_final($hash), 'cols' => $cols];
    }
    return $out;
};

$compare = static function (string $label, array $a, array $b, bool $create = true) use ($fail): void {
    $bad = 0;
    foreach (array_diff(array_keys($a), array_keys($b)) as $t) {
        $fail("{$label}: table {$t} missing");
        $bad++;
    }
    foreach (array_diff(array_keys($b), array_keys($a)) as $t) {
        $fail("{$label}: unexpected table {$t}");
        $bad++;
    }
    foreach (array_intersect_key($a, $b) as $t => $x) {
        if ($create && $x['create'] !== $b[$t]['create']) {
            $fail("{$label}: SHOW CREATE TABLE {$t} differs");
            $bad++;
            foreach (array_diff(explode("\n", $b[$t]['create']), explode("\n", $x['create'])) as $line) {
                echo "         now: {$line}\n";
            }
            foreach (array_diff(explode("\n", $x['create']), explode("\n", $b[$t]['create'])) as $line) {
                echo "         was: {$line}\n";
            }
        }
        if ($x['rows'] !== $b[$t]['rows'] || $x['sum'] !== $b[$t]['sum']) {
            $fail("{$label}: {$t} rows {$x['rows']} -> {$b[$t]['rows']}" . ($x['rows'] === $b[$t]['rows'] ? ', checksum differs' : ''));
            $bad++;
        }
    }
    if ($bad === 0) {
        echo "  ok   {$label}: " . count($a) . " tables identical (SHOW CREATE TABLE" . ($create ? '' : ' not compared') . ", row counts, checksums)\n";
    }
};

/** Columns (in order), indexes and foreign keys from information_schema, for the fresh-vs-migrated comparison. */
$structure = static function (string $schema) use ($q, $tables): array {
    $out = [];
    foreach ($tables($schema) as $t) {
        $cols = [];
        foreach ($q('SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT, EXTRA FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION', [$schema, $t])->fetchAll() as $c) {
            $cols[] = implode(' ', array_map('strval', $c));
        }
        $idx = [];
        foreach ($q('SELECT INDEX_NAME, NON_UNIQUE, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS cols FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? GROUP BY INDEX_NAME, NON_UNIQUE', [$schema, $t])->fetchAll() as $i) {
            $idx[] = ($i['NON_UNIQUE'] ? 'KEY ' : 'UNIQUE ') . $i['INDEX_NAME'] . ' (' . $i['cols'] . ')';
        }
        sort($idx);
        $fks = [];
        foreach ($q(
            'SELECT k.CONSTRAINT_NAME AS n, GROUP_CONCAT(k.COLUMN_NAME ORDER BY k.ORDINAL_POSITION) AS cols, k.REFERENCED_TABLE_NAME AS rt,
                    GROUP_CONCAT(k.REFERENCED_COLUMN_NAME ORDER BY k.ORDINAL_POSITION) AS rc, r.UPDATE_RULE AS ur, r.DELETE_RULE AS dr
             FROM information_schema.KEY_COLUMN_USAGE k
             JOIN information_schema.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME AND r.TABLE_NAME = k.TABLE_NAME
             WHERE k.TABLE_SCHEMA = ? AND k.TABLE_NAME = ? AND k.REFERENCED_TABLE_NAME IS NOT NULL
             GROUP BY k.CONSTRAINT_NAME, k.REFERENCED_TABLE_NAME, r.UPDATE_RULE, r.DELETE_RULE',
            [$schema, $t]
        )->fetchAll() as $f) {
            $fks[] = "{$f['n']} ({$f['cols']}) -> {$f['rt']} ({$f['rc']}) ON DELETE {$f['dr']} ON UPDATE {$f['ur']}";
        }
        sort($fks);
        $checks = [];
        foreach ($q('SELECT CONSTRAINT_NAME AS n, CHECK_CLAUSE AS c FROM information_schema.CHECK_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = ? AND TABLE_NAME = ? ORDER BY CONSTRAINT_NAME', [$schema, $t])->fetchAll() as $c) {
            $checks[] = "{$c['n']} CHECK ({$c['c']})";
        }
        $out[$t] = ['columns' => $cols, 'indexes' => $idx, 'fks' => $fks, 'checks' => $checks];
    }
    return $out;
};

if ($tables($db) === [] || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 1 || in_array('tenants', $tables($db), true)) {
    fwrite(STDERR, "Refusing to run: `{$db}` must hold the schema-version-1 fixture (tests/fixtures/v1-sample.sql).\n");
    exit(1);
}

if ($scaleLive) {
    echo "== growing the fixture to the live size\n";
    $q('SET SESSION max_statement_time = 0');
    $ipIds = array_column($q('SELECT ip_id FROM ping_targets ORDER BY ip_id')->fetchAll(), 'ip_id');
    $need = 59782 - (int) $q('SELECT COUNT(*) FROM ping_history')->fetchColumn();
    $q("INSERT INTO ping_history (ip_id, latency, reachable, checked_at)
        SELECT ELT(1 + seq % " . count($ipIds) . ', ' . implode(', ', $ipIds) . "), 1 + seq % 50, seq % 23 > 0, '2026-12-03 00:00:00' + INTERVAL (seq DIV 20) * 30 SECOND
        FROM seq_1_to_{$need}");
    $summary = str_repeat('{"ip":"198.51.100.10","status":"online","ports":[22,80,443],"os":"Linux","latency":4},', 220);
    $need = 1633 - (int) $q('SELECT COUNT(*) FROM scan_jobs')->fetchColumn();
    $q("INSERT INTO scan_jobs (target, scan_type, status, progress, progress_text, started_at, completed_at, scan_params, result_summary)
        SELECT 'custom:1733097600_2', 'standard', 'completed', 100, 'Done', '2026-11-01 00:00:00' + INTERVAL seq HOUR, '2026-11-01 00:01:00' + INTERVAL seq HOUR,
               '{\"ports\":\"top-1000\"}', CONCAT('{\"hosts\":[', ?, '{}]}')
        FROM seq_1_to_{$need}", [$summary]);
    $mb = $q('SELECT ROUND(SUM(LENGTH(result_summary)) / 1048576, 1) FROM scan_jobs')->fetchColumn();
    echo '  ping_history ' . $q('SELECT COUNT(*) FROM ping_history')->fetchColumn() . ' rows, scan_jobs ' . $q('SELECT COUNT(*) FROM scan_jobs')->fetchColumn() . " rows ({$mb} MB of result summaries)\n";
}

$v1Version = $q("SELECT VERSION()")->fetchColumn();
echo "== MariaDB {$v1Version}, database `{$db}`\n";
$s0 = $snapshot();
$v1Columns = array_map(static fn (array $t) => $t['cols'], $s0);
// Version 6 drops virtualizor_servers.env_slot and rewrites source/credentials of the .env-era row (checked on their own below).
$v1Columns['virtualizor_servers'] = array_values(array_diff($v1Columns['virtualizor_servers'], ['source', 'env_slot', 'credentials']));
$s0kept = $snapshot($v1Columns);
$v1Servers = $q('SELECT id, source, env_slot, name, host, credentials FROM virtualizor_servers ORDER BY id')->fetchAll();
$v1Settings = [];
foreach ($q('SELECT `key`, value FROM settings')->fetchAll() as $r) {
    $v1Settings[$r['key']] = $r['value'];
}
ksort($v1Settings);
$branding = array_filter(array_keys($v1Settings), static fn (string $k) => str_starts_with($k, 'branding_'));
$acmeKeys = array_filter($branding, static fn (string $k) => str_starts_with($k, 'branding_d_ipam.acme.example_'));
echo '  v1 fixture: ' . count($s0) . ' tables, ' . array_sum(array_column($s0, 'rows')) . ' rows, ' . count($branding) . ' branding keys (' . count($acmeKeys) . " for ipam.acme.example)\n";

echo "\n== 1. up: php database/migrate.php\n";
[$rc, $out, $secs] = $migrate($db);
echo preg_replace('/^/m', '     | ', $out) . "\n";
if ($rc !== 0) {
    $fail("migrate.php exited with {$rc}");
    exit(1);
}
printf("  migration took %.2fs\n", $secs);
$s1 = $snapshot();
if ((int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== Migrator::VERSION) {
    $fail('schema_meta.version is not ' . Migrator::VERSION);
}
$tenants = $q('SELECT * FROM tenants')->fetchAll();
if (count($tenants) !== 1 || (int) $tenants[0]['is_default'] !== 1 || $tenants[0]['name'] !== 'Example Org' || $tenants[0]['slug'] !== 'example-org' || (int) $tenants[0]['scan_any_target'] !== 1) {
    $fail('expected exactly one tenant: the default Example Org (slug example-org, scan_any_target 1), got ' . json_encode($tenants));
} else {
    echo "  ok   one tenant: Example Org (id {$tenants[0]['id']}, slug example-org, default, scan_any_target)\n";
}
$defaultId = (int) ($tenants[0]['id'] ?? 0);

$s1orig = $snapshot($v1Columns);
$changed = [];
foreach ($s0 as $t => $x) {
    if (in_array($t, ['settings', 'schema_meta'], true)) {
        continue;
    }
    $x = $s0kept[$t];
    if ($x['rows'] !== $s1orig[$t]['rows'] || $x['sum'] !== $s1orig[$t]['sum']) {
        $changed[] = "{$t} ({$x['rows']} -> {$s1orig[$t]['rows']} rows)";
    }
}
$changed ? $fail('original columns changed in: ' . implode(', ', $changed)) : print("  ok   row counts and every v1 column unchanged in " . (count($s0) - 2) . " tables\n");

/** The version-6 shape: no env_slot, `source` only 'ui', the .env-era server marked, the UI one still opening. */
$checkV6 = static function (string $label) use ($q, $db, $fail, $v1Servers, $pdo): void {
    $bad = 0;
    if ((int) $q("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'virtualizor_servers' AND COLUMN_NAME = 'env_slot'", [$db])->fetchColumn() !== 0) {
        $fail("{$label}: virtualizor_servers.env_slot still exists");
        $bad++;
    }
    $now = array_column($q('SELECT id, source, credentials FROM virtualizor_servers ORDER BY id')->fetchAll(), null, 'id');
    foreach ($v1Servers as $v) {
        $r = $now[$v['id']] ?? null;
        $want = $v['source'] === 'env' ? VirtualizorMigration::ENV_SLOT_MARK . $v['env_slot'] : $v['credentials'];
        if ($r === null || $r['source'] !== 'ui' || $r['credentials'] !== $want) {
            $fail("{$label}: server {$v['name']} is " . json_encode($r) . ", expected source ui with credentials " . json_encode($want));
            $bad++;
        }
        if ($v['source'] === 'ui' && Servers::open((int) $v['id'], (string) $v['host'], $r['credentials'] ?? null) !== ['key' => 'k-virt2', 'pass' => 'fixture']) {
            $fail("{$label}: the UI server {$v['name']}'s sealed credentials no longer open with DEPLOY_SECRET_KEY");
            $bad++;
        }
    }
    try {
        $pdo->exec("UPDATE virtualizor_servers SET source = 'env' WHERE id = " . (int) $v1Servers[0]['id']);
        $fail("{$label}: source = 'env' was accepted");
        $bad++;
        $pdo->exec("UPDATE virtualizor_servers SET source = 'ui' WHERE id = " . (int) $v1Servers[0]['id']);
    } catch (PDOException $e) {
        if (!str_contains($e->getMessage(), 'chk_virt_source')) {
            $fail("{$label}: source = 'env' failed for another reason: " . $e->getMessage());
            $bad++;
        }
    }
    if ($bad === 0) {
        echo "  ok   {$label}: env_slot gone, source only 'ui' (CHECK), " . count(array_filter($v1Servers, static fn ($v) => $v['source'] === 'env'))
            . " .env-era server(s) kept without credentials, the UI server's sealed credentials still open\n";
    }
};
$checkV6('up');

$uuids = static fn (): array => array_map(
    static fn (string $t): array => $q("SELECT id, uuid FROM {$t} ORDER BY id")->fetchAll(PDO::FETCH_KEY_PAIR),
    array_combine(Migrator::V18_TABLES, Migrator::V18_TABLES)
);
$uuidRows = static fn (): int => count(array_merge(...array_values($uuids())));
$checkUuids = static function (string $label) use ($q, $db, $uuids, $fail): void {
    $all = array_merge(...array_values($uuids()));
    $bad = array_filter($all, static fn (?string $u): bool => preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', (string) $u) !== 1);
    $shape = $q("SELECT CONCAT(c.TABLE_NAME, ' ', c.COLUMN_TYPE, ' ', c.IS_NULLABLE, ' ', s.NON_UNIQUE) AS x FROM information_schema.COLUMNS c JOIN information_schema.STATISTICS s
        ON s.TABLE_SCHEMA = c.TABLE_SCHEMA AND s.TABLE_NAME = c.TABLE_NAME AND s.COLUMN_NAME = c.COLUMN_NAME
        WHERE c.TABLE_SCHEMA = ? AND c.COLUMN_NAME = 'uuid' ORDER BY c.TABLE_NAME", [$db])->fetchAll(PDO::FETCH_COLUMN);
    $bad || count(array_unique($all)) !== count($all) || $shape !== ['tenants char(36) NO 0', 'users char(36) NO 0']
        ? $fail("{$label}: UUIDs " . json_encode($uuids()) . ', columns ' . json_encode($shape))
        : print("  ok   {$label}: " . count($all) . " tenants and users each have their own version 4 UUID, NOT NULL and unique\n");
};
$checkUuids('up');

$owned = 0;
foreach (array_merge(array_keys(TenancyMigration::TABLES), ['tenant_settings']) as $t) {
    $ids = array_map('intval', array_column($q("SELECT DISTINCT tenant_id AS t FROM `{$t}`")->fetchAll(), 't'));
    $rows = (int) $q("SELECT COUNT(*) FROM `{$t}`")->fetchColumn();
    if ($rows > 0 && $ids !== [$defaultId]) {
        $fail("{$t}: tenant ids " . json_encode($ids) . ", expected only {$defaultId}");
    }
    $owned += $rows;
}
echo "  ok   all {$owned} rows in " . (count(TenancyMigration::TABLES) + 1) . " tenant tables belong to Example Org\n";

$settings = array_column($q('SELECT `key` FROM settings ORDER BY `key`')->fetchAll(), 'key');
$extra = array_diff($settings, array_keys(SystemSettings::DEFAULTS));
$extra ? $fail('settings holds non-system keys: ' . implode(', ', $extra)) : print('  ok   settings holds only system keys: ' . implode(', ', $settings) . "\n");
$merged = [];
foreach ($q('SELECT `key`, value FROM settings UNION ALL SELECT `key`, value FROM tenant_settings')->fetchAll() as $r) {
    $merged[$r['key']] = $r['value'];
}
ksort($merged);
if ($merged !== $v1Settings) {
    $fail('settings + tenant_settings differ from the v1 settings: ' . json_encode(array_merge(array_diff_assoc($merged, $v1Settings), array_diff_assoc($v1Settings, $merged))));
} else {
    echo '  ok   settings + tenant_settings hold exactly the ' . count($v1Settings) . " v1 settings, values unchanged\n";
}
$tsBranding = (int) $q("SELECT COUNT(*) FROM tenant_settings WHERE `key` LIKE 'branding\\_%'")->fetchColumn();
$tsAcme = (int) $q("SELECT COUNT(*) FROM tenant_settings WHERE `key` LIKE 'branding\\_d\\_ipam.acme.example\\_%'")->fetchColumn();
if ($tsBranding !== count($branding) || $tsAcme !== count($acmeKeys) || $tsAcme !== 21) {
    $fail("tenant_settings holds {$tsBranding} branding keys ({$tsAcme} for ipam.acme.example), expected " . count($branding) . ' (21)');
} else {
    echo "  ok   tenant_settings holds all {$tsBranding} branding keys, 21 of them branding_d_ipam.acme.example_*\n";
}
foreach (array_keys(Settings::TENANT_DEFAULTS) as $k) {
    if (!array_key_exists($k, $merged) || in_array($k, $settings, true)) {
        $fail("tenant default {$k} is not in tenant_settings");
    }
}
$supers = $q("SELECT username FROM users WHERE is_super_admin = 1 ORDER BY username")->fetchAll(PDO::FETCH_COLUMN);
$admins = $q("SELECT username FROM users WHERE role = 'admin' ORDER BY username")->fetchAll(PDO::FETCH_COLUMN);
$supers !== $admins ? $fail('is_super_admin should mark exactly the admins') : print('  ok   is_super_admin = the ' . count($admins) . " admins\n");
$client = $q("SELECT u.group_id, g.name FROM users u JOIN ip_groups g ON g.id = u.group_id WHERE u.role = 'client'")->fetch();
($client['name'] ?? '') !== '#COLO-01' ? $fail('the client lost its group') : print("  ok   the client still points at #COLO-01\n");

/** Databases this run created; only these are dropped. */
$created = [];
$createDb = static function (string $what) use ($q, $scratch, &$created): string {
    $name = $scratch($what);
    $q("CREATE DATABASE `{$name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
    $created[] = $name;
    return $name;
};
$structureDiff = static function (array $a, array $b, bool $columnOrder = true): array {
    $diff = [];
    foreach (array_unique(array_merge(array_keys($a), array_keys($b))) as $t) {
        foreach (['columns', 'indexes', 'fks', 'checks'] as $part) {
            $x = $a[$t][$part] ?? [];
            $y = $b[$t][$part] ?? [];
            if (!$columnOrder && $part === 'columns') {
                sort($x);
                sort($y);
            }
            if ($x !== $y) {
                $diff[] = "{$t} {$part}: first-only " . json_encode(array_values(array_diff($x, $y))) . ', second-only ' . json_encode(array_values(array_diff($y, $x))) . (array_diff($x, $y) || array_diff($y, $x) ? '' : ' (order)');
            }
        }
    }
    return $diff;
};

$freshDb = $createDb('fresh');
$freshStructure = null;
[$rc, $out] = $migrate($freshDb);
if ($rc !== 0) {
    $fail("fresh install into {$freshDb} failed:\n{$out}");
} else {
    $a = $structure($db);
    $freshStructure = $structure($freshDb);
    $diff = $structureDiff($a, $freshStructure);
    $diff ? $fail("migrated v1 and a fresh install differ:\n         " . implode("\n         ", $diff)) : print('  ok   a fresh install of database/schema.sql has the same columns, keys and foreign keys (' . count($a) . " tables)\n");
}

echo "\n== 1b. upgrade from every older database/schema.sql in git history\n";
exec('git -C ' . escapeshellarg($root) . ' log --format=%h 1f7ac64 -- database/schema.sql 2>/dev/null', $commits, $gitRc);
if ($gitRc !== 0 || !$commits) {
    echo "  skip no git history here\n";
} elseif ($freshStructure !== null) {
    $dsn = sprintf('mysql:host=%s;port=%s;charset=utf8mb4', (string) env('DB_HOST', '127.0.0.1'), (string) env('DB_PORT', '3306'));
    foreach ($commits as $commit) {
        $old = $createDb('old');
        $sql = (string) shell_exec('git -C ' . escapeshellarg($root) . ' show ' . escapeshellarg($commit . ':database/schema.sql'));
        $conn = new PDO($dsn . ";dbname={$old}", (string) env('DB_USERNAME', 'root'), (string) env('DB_PASSWORD', ''), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $conn->exec($sql);
        $conn = null;
        [$rc, $out] = $migrate($old);
        if ($rc !== 0) {
            $fail("upgrading the schema of {$commit} failed:\n{$out}");
            continue;
        }
        $diff = $structureDiff($structure($old), $freshStructure, false);
        $diff ? $fail("{$commit} upgraded differs from a fresh install:\n         " . implode("\n         ", $diff)) : print("  ok   {$commit}: upgrades to the fresh-install structure\n");
    }
}
foreach ($created as $name) {
    $q("DROP DATABASE `{$name}`");
}

echo "\n== 2. re-run: php database/migrate.php\n";
$firstUuids = $uuids();
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("re-run exited with {$rc}:\n{$out}") : null;
$compare('re-run vs first up', $s1, $snapshot());
$uuids() === $firstUuids ? print("  ok   the re-run kept every UUID\n") : $fail('the re-run changed UUIDs');

echo "\n== 2-----------. down to version 17 (UUIDs), then up\n";
$rows18 = $uuidRows();
[$rc, $out] = $migrate($db, '--down 17');
$left = (int) $q("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME IN ('tenants', 'users') AND COLUMN_NAME = 'uuid'", [$db])->fetchColumn();
$indexes = (int) $q("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND INDEX_NAME LIKE 'uniq%uuid'", [$db])->fetchColumn();
if ($rc !== 0 || $left || $indexes || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 17 || array_diff(Migrator::V17_TABLES, $tables($db))) {
    $fail("--down 17 (exit {$rc}) did not drop exactly the version 18 columns and indexes at version 17:\n{$out}");
} else {
    echo "  ok   --down 17 dropped both uuid columns and their indexes, version 17, the version 17 tables kept\n";
}
$diff17 = array_keys(array_filter($snapshot(), static fn (array $x, string $t) => $x['sum'] !== ($s1[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
$diff17 ? $fail('--down 17 changed other data: ' . implode(', ', $diff17)) : print("  ok   --down 17 changed no other column of any table\n");
[$rc, $out] = $migrate($db, '--down 17');
($rc !== 0 || str_contains($out, 'Reversing schema version 18')) ? $fail("a second --down 17 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 17 changes nothing\n");
// The state an up leaves when it stops in the middle of the backfill (DDL commits at once).
$kept = '11111111-2222-4333-8444-555555555555';
$firstUser = (int) $q('SELECT MIN(id) FROM users')->fetchColumn();
$q('ALTER TABLE users ADD COLUMN uuid CHAR(36) NULL');
$q('UPDATE users SET uuid = ? WHERE id = ?', [$kept, $firstUser]);
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after an interrupted version 18 exited with {$rc}:\n{$out}") : null;
$q('SELECT uuid FROM users WHERE id = ?', [$firstUser])->fetchColumn() === $kept && $uuidRows() === $rows18
    ? print("  ok   an interrupted up finishes and keeps the UUID already given\n") : $fail("the resumed up replaced a UUID already given:\n{$out}");
$checkUuids('down 17 + up');
$compare('down 17 + up vs first up', $s1, $snapshot());

echo "\n== 2----------. down to version 16 (single sign-on), then up\n";
$uid17 = (int) $q('SELECT id FROM users ORDER BY id LIMIT 1')->fetchColumn();
$hash17 = $q('SELECT password_hash FROM users WHERE id = ?', [$uid17])->fetchColumn();
$s17 = $snapshot();
$q("INSERT INTO oidc_providers (tenant_id, slug, type, label, issuer, client_id, scopes) VALUES (?, 'corp', 'oidc', 'Corp', 'https://id.example.com', 'c', 'openid')", [$defaultId]);
$q("INSERT INTO user_identities (tenant_id, provider_id, user_id, subject, subject_hash) VALUES (?, ?, ?, 's', REPEAT('a', 64))", [$defaultId, (int) $pdo->lastInsertId(), $uid17]);
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'sso_password_login', 'false')", [$defaultId]);
$q("UPDATE users SET password_hash = '!sso:x' WHERE id = ?", [$uid17]);
[$rc, $out] = $migrate($db, '--down 16');
if ($rc !== 0 || array_intersect(Migrator::V17_TABLES, $tables($db)) || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 16
    || !str_contains($out, '1 account(s) have no password') || !str_contains($out, 'deleted 1 password sign-in setting(s)')
    || !str_contains($out, 'dropped table user_identities (1 row(s))') || !str_contains($out, 'dropped table oidc_providers (1 row(s))')) {
    $fail("--down 16 (exit {$rc}) did not drop exactly the version 17 tables and setting at version 16, counting what goes:\n{$out}");
} else {
    echo '  ok   --down 16 dropped ' . implode(', ', Migrator::V17_TABLES) . " and the setting, version 16, said what was lost\n";
}
$q('UPDATE users SET password_hash = ? WHERE id = ?', [$hash17, $uid17]);
$diff16 = array_keys(array_filter($snapshot(), static fn (array $x, string $t) => $x['sum'] !== ($s17[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
$diff16 ? $fail('--down 16 changed other tables: ' . implode(', ', $diff16)) : print("  ok   --down 16 changed no other table\n");
[$rc, $out] = $migrate($db, '--down 16');
($rc !== 0 || str_contains($out, 'Reversing schema version 17')) ? $fail("a second --down 16 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 16 changes nothing\n");
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 16 exited with {$rc}:\n{$out}") : null;
$compare('down 16 + up vs first up', $s1, $snapshot());

echo "\n== 2---------. down to version 15 (daemon heartbeats, ping history index and settings), then up\n";
$q("INSERT INTO daemon_heartbeats (daemon, last_run_at, details) VALUES ('worker', UTC_TIMESTAMP(), '{\"pid\":1}')");
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES ({$defaultId}, 'ping_history_keep_days', '30'), ({$defaultId}, 'health_worker_stale_seconds', '60')");
$s16 = $snapshot();
[$rc, $out] = $migrate($db, '--down 15');
$v16Table = (int) $q("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'daemon_heartbeats'", [$db])->fetchColumn();
$v16Index = (int) $q("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'ping_history' AND INDEX_NAME = 'idx_pinghist_tenant_time'", [$db])->fetchColumn();
$v16Settings = (int) $q("SELECT COUNT(*) FROM tenant_settings WHERE `key` IN ('ping_history_keep_days', 'health_worker_stale_seconds')")->fetchColumn();
if ($rc !== 0 || $v16Table || $v16Index || $v16Settings !== 0 || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 15
    || array_intersect(Migrator::V12_TABLES, $tables($db)) !== Migrator::V12_TABLES
    || array_intersect(Migrator::V13_TABLES, $tables($db)) !== Migrator::V13_TABLES
    || array_intersect(Migrator::V14_TABLES, $tables($db)) !== Migrator::V14_TABLES
    || array_intersect(Migrator::V15_TABLES, $tables($db)) !== Migrator::V15_TABLES
    || !str_contains($out, 'Reversing schema version 16') || !str_contains($out, 'dropped table daemon_heartbeats (1 row(s))')
    || !str_contains($out, 'dropped index ping_history.idx_pinghist_tenant_time')
    || !str_contains($out, 'deleted 2 ping history retention and health threshold setting(s)')) {
    $fail("--down 15 (exit {$rc}) did not drop exactly the version 16 table, index and settings at version 15, keeping the other version objects:\n{$out}");
} else {
    echo "  ok   --down 15 dropped daemon_heartbeats, the ping history index and 2 settings, version 15, earlier objects kept\n";
}
$diff15 = array_keys(array_filter($snapshot(), static fn (array $x, string $t) => $x['sum'] !== ($s16[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff15, ['tenant_settings']) ? $fail('--down 15 changed tables other than tenant_settings: ' . implode(', ', $diff15)) : print("  ok   --down 15 changed only tenant_settings besides the dropped table\n");
[$rc, $out] = $migrate($db, '--down 15');
($rc !== 0 || str_contains($out, 'Reversing schema version 16') || str_contains($out, 'Reversing schema version 15')) ? $fail("a second --down 15 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 15 changes nothing\n");
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 15 exited with {$rc}:\n{$out}") : null;
$compare('down 15 + up vs first up', $s1, $snapshot());
$restored = (int) $q("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'daemon_heartbeats'", [$db])->fetchColumn() === 1
    && (int) $q("SELECT COUNT(DISTINCT INDEX_NAME) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'ping_history' AND INDEX_NAME = 'idx_pinghist_tenant_time'", [$db])->fetchColumn() === 1;
$restored ? print("  ok   up after --down 15 restored the daemon_heartbeats table and the ping history index\n") : $fail('up after --down 15 did not restore the version 16 table and index');

echo "\n== 2---------. down to version 14 (notification delivery), then up\n";
$q("INSERT INTO notification_outbox (tenant_id, channel, type, severity, title, created_at) VALUES ({$defaultId}, 'email', 'exposure', 'info', 'x', '2026-01-01 00:00:00')");
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES ({$defaultId}, 'notify_delivery', '{}')");
$s15 = $snapshot();
[$rc, $out] = $migrate($db, '--down 14');
$v15Left = array_filter(Migrator::V15_TABLES, static fn (string $t) => (int) $q('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?', [$db, $t])->fetchColumn() > 0);
if ($rc !== 0 || $v15Left || array_intersect(Migrator::V16_TABLES, $tables($db)) || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 14
    || !str_contains($out, 'Reversing schema version 16') || !str_contains($out, 'dropped table notification_outbox (1 row(s))') || !str_contains($out, 'deleted 1 notification delivery setting(s)')) {
    $fail("--down 14 (exit {$rc}) did not drop the version 16 objects and exactly the version 15 tables and settings at version 14:\n{$out}");
} else {
    echo '  ok   --down 14 dropped version 16 first, then ' . count(Migrator::V15_TABLES) . " version 15 tables and the settings, version 14\n";
}
$diff14 = array_keys(array_filter($snapshot(), static fn (array $x, string $t) => $x['sum'] !== ($s15[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff14, ['tenant_settings']) ? $fail('--down 14 changed other tables: ' . implode(', ', $diff14)) : print("  ok   --down 14 changed no other table\n");
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 14 exited with {$rc}:\n{$out}") : null;
$compare('down 14 + up vs first up', $s1, $snapshot());

echo "\n== 2--------. down to version 13 (reservation expiry, address requests, per-subnet scan schedules), then up\n";
$ip14 = $q('SELECT id, tenant_id, subnet_id, status FROM ip_addresses ORDER BY id LIMIT 1')->fetch();
$sub14 = $q('SELECT * FROM subnets WHERE id = ?', [$ip14['subnet_id']])->fetch();
$uid14 = (int) $q('SELECT id FROM users WHERE tenant_id = ? ORDER BY id LIMIT 1', [$ip14['tenant_id']])->fetchColumn();
$q("UPDATE ip_addresses SET status = 'reserved', reserved_until = '2027-01-31', reservation_notice = 'reminded' WHERE id = ?", [$ip14['id']]);
$q("UPDATE subnets SET auto_scan_mode = 'custom', auto_scan_interval = '1h', auto_scan_type = 'deep', client_requests = 1 WHERE id = ?", [$sub14['id']]);
$q("INSERT INTO ip_requests (tenant_id, user_id, subnet_id, note) VALUES (?, ?, ?, 'down test')", [$ip14['tenant_id'], $uid14, $sub14['id']]);
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES ({$defaultId}, 'reservation_expiry_action', 'free'), ({$defaultId}, 'ip_requests_enabled', 'true')");
$s14 = $snapshot();
[$rc, $out] = $migrate($db, '--down 13');
$v14Left = array_merge(
    array_intersect(Migrator::V14_TABLES, $tables($db)),
    array_filter(Migrator::V14_COLUMNS, static fn (array $c) => (int) $q('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$db, $c[0], $c[1]])->fetchColumn() > 0)
);
if ($rc !== 0 || $v14Left || array_intersect(Migrator::V15_TABLES, $tables($db)) || array_intersect(Migrator::V16_TABLES, $tables($db)) || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 13
    || !str_contains($out, 'Reversing schema version 16') || !str_contains($out, 'Reversing schema version 15') || !str_contains($out, 'Reversing schema version 14')
    || !str_contains($out, '1 reservation(s) lose their end date') || !str_contains($out, '1 subnet(s) lose their own scan schedule')
    || !str_contains($out, 'dropped table ip_requests (1 row(s))') || !str_contains($out, 'deleted 2 reservation and address request setting(s)')
    || $q('SELECT status FROM ip_addresses WHERE id = ?', [$ip14['id']])->fetchColumn() !== 'reserved') {
    $fail("--down 13 (exit {$rc}) did not drop exactly the version 14 table, columns and settings at version 13, counting what goes and keeping the address reserved:\n{$out}");
} else {
    echo '  ok   --down 13 dropped ' . implode(', ', Migrator::V14_TABLES) . ' and ' . count(Migrator::V14_COLUMNS) . " version 14 columns and the settings, version 13, said what was lost, the address still reserved\n";
}
$diff13 = array_keys(array_filter($snapshot(), static fn (array $x, string $t) => $x['sum'] !== ($s14[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff13, ['tenant_settings', ...array_column(Migrator::V14_COLUMNS, 0)]) ? $fail('--down 13 changed tables other than tenant_settings and those with version 14 columns: ' . implode(', ', $diff13)) : print("  ok   --down 13 changed only tenant_settings and the version 14 columns (and dropped ip_requests)\n");
[$rc, $out] = $migrate($db, '--down 13');
($rc !== 0 || str_contains($out, 'Reversing schema version 16') || str_contains($out, 'Reversing schema version 15') || str_contains($out, 'Reversing schema version 14')) ? $fail("a second --down 13 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 13 changes nothing\n");
$q('UPDATE ip_addresses SET status = ? WHERE id = ?', [$ip14['status'], $ip14['id']]);
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 13 exited with {$rc}:\n{$out}") : null;
$compare('down 13 + up vs first up', $s1, $snapshot());
// The state a --down 13 leaves when it stops between two dropped columns.
$q('DROP TABLE ip_requests');
$q('ALTER TABLE subnets DROP COLUMN client_requests, DROP COLUMN auto_scan_type');
[$rc, $out] = $migrate($db, '--down 13');
($rc !== 0 || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 13) ? $fail("re-running an interrupted --down 13 (exit {$rc}) did not finish:\n{$out}") : print("  ok   re-running --down 13 after it stopped half way finishes it\n");
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after the resumed --down 13 exited with {$rc}:\n{$out}") : null;
$compare('resumed down 13 + up vs first up', $s1, $snapshot());

echo "\n== 2-------. down to version 12 (sessions, API key revocation, custom roles, sign-in policy), then up\n";
$uid13 = (int) $q('SELECT id FROM users ORDER BY id LIMIT 1')->fetchColumn();
$u13 = $q('SELECT tenant_id, role FROM users WHERE id = ?', [$uid13])->fetch();
$q('UPDATE users SET role = ?, sessions_revoked_at = UTC_TIMESTAMP() WHERE id = ?', [str_repeat('r', 33), $uid13]);
[$rc, $out] = $migrate($db, '--down 12');
($rc === 0 || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== Migrator::VERSION || !in_array('user_sessions', $tables($db), true) || !in_array('daemon_heartbeats', $tables($db), true))
    ? $fail("--down 12 with a 33-character role on a user (exit {$rc}) did not refuse before changing anything:\n{$out}") : print("  ok   --down 12 refuses while a user has a role name longer than 32 characters, nothing changed\n");
$q('UPDATE users SET role = ? WHERE id = ?', [$u13['role'], $uid13]);
$keys13 = (int) $q('SELECT COUNT(*) FROM api_keys')->fetchColumn();
$q("INSERT INTO api_keys (tenant_id, name, key_hash, prefix, user_id, revoked_at, revoked_by) VALUES (?, 'old', REPEAT('a', 64), 'roxy_old...', ?, UTC_TIMESTAMP(), 'admin')", [$u13['tenant_id'], $uid13]);
$q("INSERT INTO user_sessions (tenant_id, user_id, key_hash, method, ip, user_agent) VALUES (?, ?, REPEAT('b', 64), 'password', '192.0.2.1', 'x')", [$u13['tenant_id'], $uid13]);
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES ({$defaultId}, 'require_2fa', 'all'), ({$defaultId}, 'session_lifetime_hours', '8')");
$s13 = $snapshot();
[$rc, $out] = $migrate($db, '--down 12');
$v13Left = array_merge(
    array_intersect(Migrator::V13_TABLES, $tables($db)),
    array_filter(Migrator::V13_COLUMNS, static fn (array $c) => (int) $q('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$db, $c[0], $c[1]])->fetchColumn() > 0)
);
if ($rc !== 0 || $v13Left || array_intersect(Migrator::V14_TABLES, $tables($db)) || array_intersect(Migrator::V15_TABLES, $tables($db)) || array_intersect(Migrator::V16_TABLES, $tables($db)) || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 12
    || !str_contains($out, 'Reversing schema version 16') || !str_contains($out, 'Reversing schema version 15') || !str_contains($out, 'Reversing schema version 14')
    || !str_contains($out, 'deleted 1 revoked API key(s)') || !str_contains($out, 'deleted 2 sign-in policy setting(s)') || !str_contains($out, 'dropped table user_sessions (1 row(s))')
    || (int) $q('SELECT COUNT(*) FROM api_keys')->fetchColumn() !== $keys13) {
    $fail("--down 12 (exit {$rc}) did not drop exactly the version 14 objects, then the version 13 table, columns, revoked keys and settings at version 12, keeping the live keys:\n{$out}");
} else {
    echo '  ok   --down 12 dropped version 14 first, then ' . implode(', ', Migrator::V13_TABLES) . ' and ' . count(Migrator::V13_COLUMNS) . " columns, the revoked key and the policy, version 12, said what was lost, the live keys kept\n";
}
$diff12 = array_keys(array_filter($snapshot(), static fn (array $x, string $t) => $x['sum'] !== ($s13[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff12, ['users', 'api_keys', 'tenant_settings', ...array_column(Migrator::V14_COLUMNS, 0)]) ? $fail('--down 12 changed tables other than users, api_keys and tenant_settings: ' . implode(', ', $diff12)) : print("  ok   --down 12 changed only users, api_keys and tenant_settings\n");
[$rc, $out] = $migrate($db, '--down 12');
($rc !== 0 || str_contains($out, 'Reversing schema version 16') || str_contains($out, 'Reversing schema version 15') || str_contains($out, 'Reversing schema version 14') || str_contains($out, 'Reversing schema version 13')) ? $fail("a second --down 12 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 12 changes nothing\n");
preg_match('/AUTO_INCREMENT=(\d+)/', $s1['api_keys']['create'], $m);
$q('ALTER TABLE api_keys AUTO_INCREMENT = ' . (int) ($m[1] ?? 1));
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 12 exited with {$rc}:\n{$out}") : null;
$compare('down 12 + up vs first up', $s1, $snapshot());

echo "\n== 2-----. down to version 11 (services inventory, and versions 16, 15, 14 and 13 first), then up\n";
$services = (int) $q('SELECT COUNT(*) FROM ip_services')->fetchColumn();
$portRows = 0;
foreach ($q("SELECT open_ports FROM ip_addresses WHERE open_ports IS NOT NULL")->fetchAll(PDO::FETCH_COLUMN) as $json) {
    $keys = [];
    foreach (json_decode((string) $json, true) ?: [] as $p) {
        if (empty($p['wrapped'])) {
            $keys[(($p['proto'] ?? 'tcp') === 'udp' ? 'udp' : 'tcp') . '/' . (int) $p['port']] = true;
        }
    }
    $portRows += count($keys);
}
$services === 0 || $services !== $portRows ? $fail("the inventory holds {$services} services, the addresses {$portRows} open ports") : print("  ok   the first up took over all {$services} open ports into the inventory\n");
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES ({$defaultId}, 'service_change_alerts', '{}'), ({$defaultId}, 'cert_expiry_alerts', '{}')");
$s12 = $snapshot();
[$rc, $out] = $migrate($db, '--down 11');
if ($rc !== 0 || array_intersect(Migrator::V12_TABLES, $tables($db)) || array_intersect(Migrator::V13_TABLES, $tables($db)) || array_intersect(Migrator::V14_TABLES, $tables($db)) || array_intersect(Migrator::V15_TABLES, $tables($db)) || array_intersect(Migrator::V16_TABLES, $tables($db)) || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 11
    || !str_contains($out, 'Reversing schema version 16') || !str_contains($out, 'Reversing schema version 15') || !str_contains($out, 'Reversing schema version 14') || !str_contains($out, 'Reversing schema version 13')
    || !str_contains($out, "dropped table ip_services ({$services} row(s))") || !str_contains($out, 'deleted 2 change and certificate alert setting(s)')) {
    $fail("--down 11 (exit {$rc}) did not drop exactly the version 16 to 13 objects and version 12 tables and settings at version 11, counting what goes:\n{$out}");
} else {
    echo '  ok   --down 11 dropped versions 16, 15, 14 and 13 first, then ' . count(Migrator::V12_TABLES) . " version 12 tables and the two settings, version 11, said what was lost\n";
}
$diff11 = array_keys(array_filter($snapshot(), static fn (array $x, string $t) => $x['sum'] !== ($s12[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff11, ['tenant_settings', ...array_column(Migrator::V13_COLUMNS, 0), ...array_column(Migrator::V14_COLUMNS, 0)]) ? $fail('--down 11 changed tables other than tenant_settings and those with version 13 or 14 columns: ' . implode(', ', $diff11)) : print("  ok   --down 11 changed only tenant_settings and the version 13/14 columns besides the dropped tables\n");
[$rc, $out] = $migrate($db, '--down 11');
($rc !== 0 || str_contains($out, 'Reversing schema version 16') || str_contains($out, 'Reversing schema version 15') || str_contains($out, 'Reversing schema version 14') || str_contains($out, 'Reversing schema version 13') || str_contains($out, 'Reversing schema version 12')) ? $fail("a second --down 11 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 11 changes nothing\n");
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 11 exited with {$rc}:\n{$out}") : null;
$compare('down 11 + up vs first up', $s1, $snapshot());

echo "\n== 2-----. down to version 10 (OS provenance and scan host details), then up\n";
$ip11 = (int) $q('SELECT id FROM ip_addresses ORDER BY id LIMIT 1')->fetchColumn();
$ip11Before = $q('SELECT os, os_source, open_ports, host_details FROM ip_addresses WHERE id = ?', [$ip11])->fetch();
$q("UPDATE ip_addresses SET os = 'rocky', os_source = 'scan', host_details = '{\"mac\":\"02:00:00:00:00:01\"}' WHERE id = ?", [$ip11]);
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES ({$defaultId}, 'scan_nse_metadata', 'false')");
$s11 = $snapshot();
[$rc, $out] = $migrate($db, '--down 10');
$v11Left = array_filter(Migrator::V11_COLUMNS, static fn (array $c) => (int) $q('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$db, $c[0], $c[1]])->fetchColumn() > 0);
if ($rc !== 0 || $v11Left || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 10
    || !str_contains($out, 'scan-detected OS value(s) lose their protection') || !str_contains($out, '1 address(es) lose their scan host details')
    || !str_contains($out, 'deleted 1 service-metadata scan setting(s)')
    || $q('SELECT os FROM ip_addresses WHERE id = ?', [$ip11])->fetchColumn() !== 'rocky') {
    $fail("--down 10 (exit {$rc}) did not drop exactly the version 11 columns and setting at version 10, counting what goes and keeping the OS:\n{$out}");
} else {
    echo '  ok   --down 10 dropped ' . count(Migrator::V11_COLUMNS) . " version 11 columns and the setting, version 10, said what was lost, the OS value kept\n";
}
$diff10 = array_keys(array_filter($snapshot(), static fn (array $x, string $t) => $x['sum'] !== ($s11[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff10, ['ip_addresses', 'scan_observations', 'tenant_settings', ...array_column(Migrator::V13_COLUMNS, 0), ...array_column(Migrator::V14_COLUMNS, 0)]) ? $fail('--down 10 changed tables other than ip_addresses, scan_observations and tenant_settings: ' . implode(', ', $diff10)) : print("  ok   --down 10 changed only ip_addresses, scan_observations and tenant_settings\n");
[$rc, $out] = $migrate($db, '--down 10');
($rc !== 0 || str_contains($out, 'Reversing schema version 11')) ? $fail("a second --down 10 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 10 changes nothing\n");
$q('UPDATE ip_addresses SET os = ? WHERE id = ?', [$ip11Before['os'], $ip11]);
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 10 exited with {$rc}:\n{$out}") : null;
$compare('down 10 + up vs first up', $s1, $snapshot());

echo "\n== 2----. down to version 9 (email sign-in codes and address verification), then up\n";
$uid10 = (int) $q('SELECT id FROM users ORDER BY id LIMIT 1')->fetchColumn();
$tid10 = (int) $q('SELECT tenant_id FROM users WHERE id = ?', [$uid10])->fetchColumn();
$email10 = $q('SELECT email FROM users WHERE id = ?', [$uid10])->fetchColumn();
$q("UPDATE users SET email = 'v10@example.com', email_verified_at = UTC_TIMESTAMP(), email_2fa = 1 WHERE id = ?", [$uid10]);
$q("INSERT INTO email_login_codes (tenant_id, user_id, code_hash, salt, binding, expires_at) VALUES (?, ?, REPEAT('a', 64), REPEAT('b', 32), REPEAT('c', 64), UTC_TIMESTAMP() + INTERVAL 10 MINUTE)", [$tid10, $uid10]);
$s10 = $snapshot();
[$rc, $out] = $migrate($db, '--down 9');
$v10Left = array_merge(
    array_intersect(Migrator::V10_TABLES, $tables($db)),
    array_filter(Migrator::V10_COLUMNS, static fn (array $c) => (int) $q('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$db, $c[0], $c[1]])->fetchColumn() > 0)
);
if ($rc !== 0 || $v10Left || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 9
    || !str_contains($out, '1 user(s) lose emailed sign-in codes') || !str_contains($out, 'dropped table email_login_codes (1 row(s))')
    || $q('SELECT email FROM users WHERE id = ?', [$uid10])->fetchColumn() !== 'v10@example.com') {
    $fail("--down 9 (exit {$rc}) did not drop exactly the version 10 tables and columns at version 9, counting what goes and keeping the address:\n{$out}");
} else {
    echo '  ok   --down 9 dropped ' . implode(', ', Migrator::V10_TABLES) . ' and ' . count(Migrator::V10_COLUMNS) . " users columns, version 9, said what was lost, the address kept\n";
}
$diff9 = array_keys(array_filter($snapshot(), static fn (array $x, string $t) => $x['sum'] !== ($s10[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff9, ['users', ...array_column(Migrator::V11_COLUMNS, 0), ...array_column(Migrator::V13_COLUMNS, 0), ...array_column(Migrator::V14_COLUMNS, 0)]) ? $fail('--down 9 changed tables other than users (and the version 11 columns): ' . implode(', ', $diff9)) : print("  ok   --down 9 changed only users and the version 11 columns (and dropped the version 10 tables)\n");
[$rc, $out] = $migrate($db, '--down 9');
($rc !== 0 || str_contains($out, 'Reversing schema version 10')) ? $fail("a second --down 9 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 9 changes nothing\n");
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 9 exited with {$rc}:\n{$out}") : null;
$q('UPDATE users SET email = ? WHERE id = ?', [$email10, $uid10]);
$compare('down 9 + up vs first up', $s1, $snapshot());

echo "\n== 2--. down to version 8 (the guest address cache), then up\n";
[$rc, $out] = $migrate($db, '--down 8');
$v9Left = array_filter(Migrator::V9_COLUMNS, static fn (array $c) => (int) $q('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$db, $c[0], $c[1]])->fetchColumn() > 0);
if ($rc !== 0 || $v9Left || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 8 || !str_contains($out, 'Reversing schema version 9')) {
    $fail("--down 8 (exit {$rc}) did not drop exactly the version 9 column at version 8:\n{$out}");
} else {
    echo '  ok   --down 8 dropped ' . count(Migrator::V9_COLUMNS) . " version 9 column, version 8, the cached address sets kept\n";
}
$down8 = $snapshot();
$diff8 = array_keys(array_filter($down8, static fn (array $x, string $t) => $x['sum'] !== ($s1[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff8, ['virtualizor_vps', 'users', ...array_column(Migrator::V11_COLUMNS, 0), ...array_column(Migrator::V13_COLUMNS, 0), ...array_column(Migrator::V14_COLUMNS, 0)]) ? $fail('--down 8 changed tables other than virtualizor_vps (and users, the version 10 columns): ' . implode(', ', $diff8)) : print("  ok   --down 8 changed only virtualizor_vps (and users, the version 10 columns)\n");
[$rc, $out] = $migrate($db, '--down 8');
($rc !== 0 || str_contains($out, 'Reversing schema version 9')) ? $fail("a second --down 8 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 8 changes nothing\n");
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 8 exited with {$rc}:\n{$out}") : null;
$compare('down 8 + up vs first up', $s1, $snapshot());

echo "\n== 2---. down to version 7 (guest-aware alerting), then up\n";
$q("UPDATE ip_addresses SET guest_alert = 'expected:1:101' ORDER BY id LIMIT 1");
$q("UPDATE notifications SET guest = 'guest v101 (#101) on Virt-1', guest_power = 'stopped' ORDER BY id LIMIT 1");
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES ({$defaultId}, 'guest_stopped_alerts', 'notify')");
$s8 = $snapshot();
[$rc, $out] = $migrate($db, '--down 7');
$v8Left = array_filter(Migrator::V8_COLUMNS, static fn (array $c) => (int) $q('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$db, $c[0], $c[1]])->fetchColumn() > 0);
if ($rc !== 0 || $v8Left || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 7
    || !str_contains($out, '1 notification(s) lose the guest') || !str_contains($out, 'deleted 1 stopped-guest alert setting(s)')) {
    $fail("--down 7 (exit {$rc}) did not drop exactly the version 8 columns and setting at version 7, counting what goes:\n{$out}");
} else {
    echo '  ok   --down 7 dropped ' . count(Migrator::V8_COLUMNS) . " version 8 columns and the setting, version 7, and said what was lost\n";
}
$diff7 = array_keys(array_filter($snapshot(), static fn (array $x, string $t) => $x['sum'] !== ($s8[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff7, ['ip_addresses', 'notifications', 'tenant_settings', 'virtualizor_vps', 'users', ...array_column(Migrator::V11_COLUMNS, 0), ...array_column(Migrator::V13_COLUMNS, 0), ...array_column(Migrator::V14_COLUMNS, 0)]) ? $fail('--down 7 changed tables other than ip_addresses, notifications, tenant_settings and virtualizor_vps (the version 9 column): ' . implode(', ', $diff7)) : null;
(int) $q('SELECT COUNT(*) FROM notifications')->fetchColumn() !== (int) $s8['notifications']['rows'] ? $fail('--down 7 lost notification rows') : print("  ok   --down 7 kept every notification row\n");
[$rc, $out] = $migrate($db, '--down 7');
($rc !== 0 || str_contains($out, 'Reversing schema version 8')) ? $fail("a second --down 7 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 7 changes nothing\n");
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 7 exited with {$rc}:\n{$out}") : null;
$compare('down 7 + up vs first up', $s1, $snapshot());

echo "\n== 2-. down to version 6 (hypervisor guest features), then up\n";
$q("UPDATE virtualizor_vps SET notes = 'fixture note' ORDER BY id LIMIT 1");
$q('UPDATE virtualizor_servers SET power_enabled = 1 ORDER BY id LIMIT 1');
[$rc, $out] = $migrate($db, '--down 6');
$v7Left = array_filter(Migrator::V7_COLUMNS, static fn (array $c) => (int) $q('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?', [$db, $c[0], $c[1]])->fetchColumn() > 0);
$hasVps = (int) $q('SELECT COUNT(*) FROM virtualizor_vps')->fetchColumn() > 0;
if ($rc !== 0 || $v7Left || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 6
    || ($hasVps && !str_contains($out, '1 guest note(s) are dropped')) || !str_contains($out, '1 server(s) had power or console turned on')) {
    $fail("--down 6 (exit {$rc}) did not drop exactly the version 7 columns at version 6, counting what goes:\n{$out}");
} else {
    echo '  ok   --down 6 dropped ' . count(Migrator::V7_COLUMNS) . " version 7 columns, version 6, and said what was lost\n";
}
$down6 = $snapshot();
$diff6 = array_keys(array_filter($down6, static fn (array $x, string $t) => $x['sum'] !== ($s1[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff6, ['virtualizor_servers', 'virtualizor_vps', 'users', ...array_column(Migrator::V8_COLUMNS, 0), ...array_column(Migrator::V11_COLUMNS, 0), ...array_column(Migrator::V13_COLUMNS, 0), ...array_column(Migrator::V14_COLUMNS, 0)]) ? $fail('--down 6 changed tables other than virtualizor_servers, virtualizor_vps and the version 8 columns: ' . implode(', ', $diff6)) : null;
$checkV6('down 6');
[$rc, $out] = $migrate($db, '--down 6');
($rc !== 0 || str_contains($out, 'Reversing schema version 7')) ? $fail("a second --down 6 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 6 changes nothing\n");
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 6 exited with {$rc}:\n{$out}") : null;
$compare('down 6 + up vs first up', $s1, $snapshot());
$sw = $q('SELECT COUNT(*) FROM virtualizor_servers WHERE power_enabled = 1 OR console_enabled = 1')->fetchColumn();
(int) $sw !== 0 ? $fail('after down 6 + up a server has a switch on') : print("  ok   after down 6 + up every switch is off again (the default)\n");

echo "\n== 2a. down to version 5 (Virtualizor servers from the database only), then up\n";
[$rc, $out] = $migrate($db, '--down 5');
$back = $q('SELECT id, source, env_slot, name, host, credentials FROM virtualizor_servers ORDER BY id')->fetchAll();
$hasV4 = array_intersect(Migrator::V4_TABLES, $tables($db));
if ($rc !== 0 || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 5 || $back !== $v1Servers || count($hasV4) !== count(Migrator::V4_TABLES)) {
    $fail("--down 5 (exit {$rc}) did not restore env_slot and the .env-era server at version 5 (servers now " . json_encode($back) . "):\n{$out}");
} else {
    echo "  ok   --down 5 restored virtualizor_servers.env_slot and slot 1 of Virt-1, version 5, the sign-in factor tables kept\n";
}
$down5 = $snapshot();
$diff5 = array_keys(array_filter($down5, static fn (array $x, string $t) => $x['sum'] !== ($s1[$t]['sum'] ?? '') && $t !== 'schema_meta', ARRAY_FILTER_USE_BOTH));
array_diff($diff5, ['virtualizor_servers', 'virtualizor_vps', 'users', ...array_column(Migrator::V8_COLUMNS, 0), ...array_column(Migrator::V11_COLUMNS, 0), ...array_column(Migrator::V13_COLUMNS, 0), ...array_column(Migrator::V14_COLUMNS, 0)]) || !in_array('virtualizor_servers', $diff5, true) ? $fail('--down 5 changed tables other than virtualizor_servers (and the version 7 and 8 columns): ' . implode(', ', $diff5)) : null;
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 5 exited with {$rc}:\n{$out}") : null;
$compare('down 5 + up vs first up', $s1, $snapshot());
$checkV6('down 5 + up');

echo "\n== 2b. an interrupted --down 5 resumes\n";
// The state a --down 5 leaves when it stops right after the column comes back (DDL commits at once).
$q('ALTER TABLE virtualizor_servers DROP CONSTRAINT chk_virt_source');
$q('ALTER TABLE virtualizor_servers ADD COLUMN env_slot INT NULL AFTER source');
[$rc, $out] = $migrate($db, '--down 5');
$back = $q('SELECT id, source, env_slot, name, host, credentials FROM virtualizor_servers ORDER BY id')->fetchAll();
if ($rc !== 0 || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 5 || $back !== $v1Servers) {
    $fail("re-running an interrupted --down 5 (exit {$rc}) did not finish the restore (servers now " . json_encode($back) . "):\n{$out}");
} else {
    echo "  ok   re-running --down 5 after it stopped half way adds the unique key, puts Virt-1 back on slot 1 and stamps version 5\n";
}
$compare('resumed down 5 vs clean down 5', $down5, $snapshot());
[$rc, $out] = $migrate($db, '--down 5');
($rc !== 0 || str_contains($out, 'Reversing schema version 6')) ? $fail("a third --down 5 was not a no-op (exit {$rc}):\n{$out}") : print("  ok   a further --down 5 changes nothing\n");
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after the resumed --down 5 exited with {$rc}:\n{$out}") : null;
$compare('resumed down 5 + up vs first up', $s1, $snapshot());

echo "\n== 2c. down to version 4 (Proxmox VE), then up\n";
$tid = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$q("INSERT INTO virtualizor_servers (tenant_id, source, provider, name, host, api_port, token_name, verify_tls) VALUES (?, 'ui', 'proxmox', 'pve-fixture', 'pve.example.test', 8443, 'roxipam@pve!sync', 0)", [$tid]);
$pveId = (int) $pdo->lastInsertId();
$q("INSERT INTO virtualizor_vps (tenant_id, server_id, vpsid, vps_name, state, virt, node, tags, pool, ip_source, ip_override) VALUES (?, ?, '100', 'web', 'running', 'qemu', 'pve1', 'web', 'prod', 'override', '[\"192.0.2.99\"]')", [$tid, $pveId]);
$pveIp = (int) $q("SELECT id FROM ip_addresses WHERE tenant_id = ? AND vmid IS NULL AND virt_server_id IS NULL AND virtualizor_link IS NULL AND virt_orphaned_at IS NULL AND status <> 'reserved' ORDER BY id LIMIT 1", [$tid])->fetchColumn();
$q("UPDATE ip_addresses SET vmid = '100', vname = 'web', vserver = 'pve-fixture', virt_server_id = ?, virtualizor_link = 'https://pve.example.test:8443/#v1:0:=qemu%2F100:4:::::::' WHERE id = ?", [$pveId, $pveIp]);
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'proxmox_last_sync', '2026-01-01T00:00:00+00:00')", [$tid]);
[$rc, $out] = $migrate($db, '--down 4');
$stillThere = (int) $q("SELECT COUNT(*) FROM virtualizor_servers WHERE provider = 'proxmox'")->fetchColumn() === 1
    && $q('SELECT virt_server_id FROM ip_addresses WHERE id = ?', [$pveIp])->fetchColumn() !== null
    && (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() === Migrator::VERSION;
if ($rc === 0 || !$stillThere || !str_contains($out, 'Refusing to reverse schema version 5')) {
    $fail("--down 4 with a Proxmox server configured (exit {$rc}) did not refuse before changing anything:\n{$out}");
} else {
    echo "  ok   --down 4 refuses while a Proxmox server exists, nothing changed\n";
}
[$rc, $out] = $migrate($db, '--down 5');
$pveLeft = (int) $q("SELECT COUNT(*) FROM virtualizor_servers WHERE provider = 'proxmox'")->fetchColumn();
if ($rc !== 0 || $pveLeft !== 1 || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 5) {
    $fail("--down 5 with a Proxmox server configured (exit {$rc}) did not reverse version 6 alone:\n{$out}");
} else {
    echo "  ok   --down 5 still works with a Proxmox server configured and leaves it alone\n";
}
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 5 with a Proxmox server exited with {$rc}:\n{$out}") : null;
$q('UPDATE ip_addresses SET vmid = NULL, vname = NULL, vserver = NULL, virtualizor_link = NULL, virt_server_id = NULL WHERE id = ?', [$pveIp]);
$q('DELETE FROM virtualizor_vps WHERE server_id = ?', [$pveId]);
$q('DELETE FROM virtualizor_servers WHERE id = ?', [$pveId]);
[$rc, $out] = $migrate($db, '--down 4');
$v5Left = (int) $q("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND ((TABLE_NAME = 'virtualizor_servers' AND COLUMN_NAME IN ('provider', 'api_port', 'token_name', 'verify_tls')) OR (TABLE_NAME = 'virtualizor_vps' AND COLUMN_NAME IN ('node', 'tags', 'pool', 'ip_source', 'ip_override')))", [$db])->fetchColumn();
$ipAfter = $q('SELECT vmid, virt_server_id, virtualizor_link FROM ip_addresses WHERE id = ?', [$pveIp])->fetch();
$virtAfter = $q('SELECT id, source, env_slot, name, host, credentials FROM virtualizor_servers ORDER BY id')->fetchAll();
if ($rc !== 0 || $v5Left !== 0 || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 4
    || !str_contains($out, 'deleted 1 Proxmox tenant setting(s)') || $ipAfter['vmid'] !== null || $ipAfter['virt_server_id'] !== null
    || $virtAfter !== $v1Servers || array_intersect(Migrator::V4_TABLES, $tables($db)) !== Migrator::V4_TABLES) {
    $fail("--down 4 (exit {$rc}) did not remove the Proxmox settings and the version 5 columns at version 4, keeping the rest:\n{$out}");
} else {
    echo '  ok   --down 4 after removing the server: reversed version 6, deleted the Proxmox settings, dropped ' . count(Migrator::V5_COLUMNS) . ' columns, version 4, Virtualizor servers (Virt-1 back on slot 1) and the version 4 tables kept' . "\n";
}
foreach (['virtualizor_servers', 'virtualizor_vps'] as $t) {
    preg_match('/AUTO_INCREMENT=(\d+)/', $s1[$t]['create'], $m);
    $q("ALTER TABLE `{$t}` AUTO_INCREMENT = " . (int) ($m[1] ?? 1));
}
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 4 exited with {$rc}:\n{$out}") : null;
$compare('down 4 + up vs first up', $s1, $snapshot());

echo "\n== 2d. down to version 3 (sign-in factors), then up\n";
$uid = (int) $q('SELECT id FROM users WHERE tenant_id = ? ORDER BY id LIMIT 1', [$tid])->fetchColumn();
$q('INSERT INTO user_totp (tenant_id, user_id, secret_enc, enabled_at) VALUES (?, ?, ?, UTC_TIMESTAMP())', [$tid, $uid, 'k1:fixture']);
$q('INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, user_handle, rp_id, name, public_key) VALUES (?, ?, ?, ?, ?, ?, ?)', [$tid, $uid, 'fixture-cred', 'fixture-handle', 'ipam.example.test', 'fixture', 'pem']);
[$rc, $out] = $migrate($db, '--down 3');
$left = array_intersect(Migrator::V4_TABLES, $tables($db));
if ($rc !== 0 || $left || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 3 || !str_contains($out, 'dropped table webauthn_credentials (1 row(s))')) {
    $fail("--down 3 (exit {$rc}) did not drop the sign-in factor tables at version 3 (left: " . implode(',', $left) . "):\n{$out}");
} else {
    echo "  ok   --down 3 dropped " . implode(', ', Migrator::V4_TABLES) . ", version 3, scanner_nodes.is_shared kept\n";
}
$hasShared = (int) $q("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'scanner_nodes' AND COLUMN_NAME = 'is_shared'", [$db])->fetchColumn();
$hasShared !== 1 ? $fail('--down 3 dropped scanner_nodes.is_shared') : null;
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 3 exited with {$rc}:\n{$out}") : null;
$compare('down 3 + up vs first up', $s1, $snapshot());

echo "\n== 2e. down to version 2 (shared scanner nodes), then up\n";
$q('UPDATE scanner_nodes SET is_shared = 1 WHERE is_local = 1');
[$rc, $out] = $migrate($db, '--down 2');
$hasShared = (int) $q("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'scanner_nodes' AND COLUMN_NAME = 'is_shared'", [$db])->fetchColumn();
if ($rc !== 0 || $hasShared !== 0 || (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 2 || !str_contains($out, "unshared node 'local'")) {
    $fail("--down 2 (exit {$rc}) did not unshare local and drop scanner_nodes.is_shared at version 2:\n{$out}");
} else {
    echo "  ok   --down 2 unshared local, dropped scanner_nodes.is_shared, version 2\n";
}
[$rc, $out] = $migrate($db);
$rc !== 0 ? $fail("up after --down 2 exited with {$rc}:\n{$out}") : null;
$compare('down 2 + up vs first up', $s1, $snapshot());

echo "\n== 3. down refuses while another tenant owns rows\n";
$q("INSERT INTO tenants (slug, name, uuid) VALUES ('other', 'Other', UUID())");
$other = (int) $pdo->lastInsertId();
$q("INSERT INTO tags (tenant_id, name, color) VALUES (?, 'other-tag', '#000000')", [$other]);
[$rc, $out] = $migrate($db, '--down 1');
if ($rc === 0 || !str_contains($out, 'tags: 1')) {
    $fail("down did not refuse (exit {$rc}):\n{$out}");
} else {
    echo "  ok   refused, listing `tags: 1`\n";
}
$q('DELETE FROM tags WHERE tenant_id = ?', [$other]);
$q('DELETE FROM tenants WHERE id = ?', [$other]);
foreach (['tenants', 'tags'] as $t) {
    preg_match('/AUTO_INCREMENT=(\d+)/', $s1[$t]['create'], $m);
    $q("ALTER TABLE `{$t}` AUTO_INCREMENT = " . (int) ($m[1] ?? 1));
}
$compare('after the refused down', $s1, $snapshot());

echo "\n== 4. down: php database/migrate.php --down 1\n";
[$rc, $out, $secs] = $migrate($db, '--down 1');
echo preg_replace('/^/m', '     | ', $out) . "\n";
$rc !== 0 ? $fail("down exited with {$rc}") : printf("  down took %.2fs\n", $secs);
$compare('down vs original v1', $s0, $snapshot());

echo "\n== 5. up again\n";
[$rc, $out, $secs] = $migrate($db);
$rc !== 0 ? $fail("second up exited with {$rc}:\n{$out}") : printf("  migration took %.2fs\n", $secs);
$compare('second up vs first up', $s1, $snapshot());
$checkUuids('second up');

echo "\n";
if ($failures) {
    echo 'FAIL: ' . count($failures) . " check(s) failed\n";
    exit(1);
}
echo "PASS: v1 -> v18 -> re-run -> v17 -> v18 -> v16 -> v18 -> v15 -> v18 -> v14 -> v18 -> v13 -> v18 -> v12 -> v18 -> v11 -> v18 -> v10 -> v18 -> v9 -> v18 -> v8 -> v18 -> v7 -> v18 -> v6 -> v18 -> v5 -> v18 -> v4 -> v18 -> v3 -> v18 -> v2 -> v18 -> v1 -> v18 on MariaDB {$v1Version}" . ($scaleLive ? ' (live-size fixture)' : '') . "\n";
