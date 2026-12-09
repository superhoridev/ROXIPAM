<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use App\Scanner\ExposurePolicy;
use App\Support\Database;
use App\Support\Settings;

fwrite(STDOUT, "→ Applying schema...\n");
$schema = file_get_contents(__DIR__ . '/schema.sql');
if ($schema === false) {
    fwrite(STDERR, "Cannot read schema.sql\n");
    exit(1);
}

$stripped = preg_replace('!/\*.*?\*/!s', '', $schema);
$stripped = preg_replace('/^\s*--.*$/m', '', (string) $stripped);
$statements = array_filter(
    array_map('trim', explode(';', (string) $stripped)),
    static fn (string $s): bool => $s !== ''
);

$applied = 0;
foreach ($statements as $statement) {
    try {
        Database::exec($statement);
        $applied++;
    } catch (\Throwable $e) {
        $msg = $e->getMessage();
        $benign = str_contains($msg, 'Duplicate key name')
            || str_contains($msg, 'already exists')
            || str_contains($msg, 'Duplicate column name')
            || str_contains($msg, 'Multiple primary key');
        if (!$benign) {
            fwrite(STDERR, 'Schema error on statement: ' . substr(preg_replace('/\s+/', ' ', $statement), 0, 120) . "\n");
            fwrite(STDERR, '  ' . $msg . "\n");
            exit(1);
        }
    }
}
fwrite(STDOUT, "  schema OK ({$applied} statements applied)\n");

$addColumn = static function (string $table, string $column, string $definition): void {
    $exists = Database::get(
        'SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
        [$table, $column]
    );
    if (!$exists) {
        Database::exec("ALTER TABLE {$table} ADD COLUMN {$column} {$definition}");
        fwrite(STDOUT, "  added column {$table}.{$column}\n");
    }
};
$addColumn('scan_jobs', 'scan_params', 'TEXT NULL');
$addColumn('scan_jobs', 'result_summary', 'MEDIUMTEXT NULL');
$addColumn('ip_addresses', 'vmid', 'VARCHAR(32) NULL');
$addColumn('ip_addresses', 'vname', 'VARCHAR(255) NULL');
$addColumn('ip_addresses', 'vserver', 'VARCHAR(191) NULL');
$addColumn('scan_jobs', 'multi_node', 'TINYINT(1) NOT NULL DEFAULT 0');
$addColumn('scan_jobs', 'consensus', 'VARCHAR(32) NULL');
$addColumn('scanner_nodes', 'deleted_at', 'DATETIME NULL');
$addColumn('scanner_nodes', 'pending_token_hash', 'CHAR(64) NULL');
$addColumn('scanner_nodes', 'transport', "VARCHAR(16) NOT NULL DEFAULT 'public'");
$addColumn('scanner_nodes', 'server_url', 'VARCHAR(255) NULL');
$addColumn('scanner_nodes', 'reported_url', 'VARCHAR(255) NULL');
$addColumn('scanner_nodes', 'url_error', 'VARCHAR(255) NULL');
$addColumn('scanner_nodes', 'update_error', 'VARCHAR(255) NULL');
$addColumn('scanner_nodes', 'host_key_target', 'VARCHAR(270) NULL');
$addColumn('scanner_nodes', 'host_key_type', 'VARCHAR(64) NULL');
$addColumn('scanner_nodes', 'host_key_fingerprint', 'VARCHAR(128) NULL');
$addColumn('scanner_nodes', 'deploy_method', 'VARCHAR(16) NULL');
$addColumn('scanner_nodes', 'deploy_host', 'VARCHAR(255) NULL');
$addColumn('scanner_nodes', 'deploy_port', 'INT NULL');
$addColumn('scanner_nodes', 'deploy_user', 'VARCHAR(64) NULL');
$addColumn('scanner_nodes', 'deploy_credentials', 'TEXT NULL');
$addColumn('scanner_nodes', 'privileged_desired', 'TINYINT(1) NOT NULL DEFAULT 0');
$addColumn('scanner_nodes', 'network', 'TEXT NULL');
$addColumn('scanner_nodes', 'network_at', 'DATETIME NULL');
$addColumn('scanner_nodes', 'public_addresses', 'TEXT NULL');
$addColumn('subnets', 'auto_scan_nodes', 'TEXT NULL');
$addColumn('subnets', 'auto_scan_external', 'TINYINT(1) NOT NULL DEFAULT 0');
$addColumn('subnets', 'last_external_scan_at', 'DATETIME NULL');
$addColumn('notifications', 'group_key', 'VARCHAR(191) NULL');
$addColumn('notifications', 'subject', 'VARCHAR(191) NULL');
$addColumn('notifications', 'state', 'VARCHAR(16) NULL');
$addColumn('notifications', 'occurrence_id', 'INT NULL');
$addColumn('notifications', 'repeats', 'INT NOT NULL DEFAULT 0');
$addColumn('notifications', 'flaps', 'INT NOT NULL DEFAULT 0');
$addColumn('notifications', 'dismissed', 'TINYINT NOT NULL DEFAULT 0');
$addColumn('notifications', 'last_event_at', 'DATETIME NULL');
$addColumn('scanner_deploys', 'privileged', 'TINYINT(1) NULL');
$addColumn('exposure_findings', 'service_fps', 'TEXT NULL');
$addColumn('exposure_findings', 'accepted_fps', 'TEXT NULL');
$addColumn('exposure_ports', 'ext_nodes', 'TEXT NULL');
foreach (['banner_sig', 'accepted_sig'] as $column) {
    if (Database::get('SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?', ['exposure_findings', $column])) {
        Database::exec("ALTER TABLE exposure_findings DROP COLUMN {$column}");
        fwrite(STDOUT, "  dropped column exposure_findings.{$column}\n");
    }
}

$addIndex = static function (string $table, string $index, string $definition): void {
    $exists = Database::get(
        'SELECT INDEX_NAME FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?',
        [$table, $index]
    );
    if (!$exists) {
        Database::exec("ALTER TABLE {$table} ADD {$definition}");
        fwrite(STDOUT, "  added index {$table}.{$index}\n");
    }
};
$addIndex('scanner_nodes', 'uniq_scanner_pending_token', 'UNIQUE KEY uniq_scanner_pending_token (pending_token_hash)');
$addIndex('notifications', 'idx_notif_group', 'INDEX idx_notif_group (group_key)');
$addIndex('notifications', 'idx_notif_occurrence', 'INDEX idx_notif_occurrence (occurrence_id, last_event_at)');
$addIndex('notifications', 'idx_notif_type_occ', 'INDEX idx_notif_type_occ (type, occurrence_id)');
$addIndex('notifications', 'idx_notif_sev_occ', 'INDEX idx_notif_sev_occ (severity, occurrence_id)');
App\Support\Notifications::backfill(static fn (string $line) => fwrite(STDOUT, $line . "\n"));

App\Virtualizor\Migration::apply(static fn (string $line) => fwrite(STDOUT, $line . "\n"));

if (in_array('--schema-only', $argv, true)) {
    fwrite(STDOUT, "✓ Schema ready (seeding skipped).\n");
    exit(0);
}

$admin = Database::get('SELECT id FROM users WHERE username = ?', ['admin']);
if (!$admin) {
    $hash = password_hash('admin', PASSWORD_BCRYPT);
    Database::run('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)', ['admin', $hash, 'admin']);
    fwrite(STDOUT, "  seeded default admin (admin/admin) - change this immediately\n");
}

$defaultSettings = [
    'default_scan_type' => 'standard',
    'max_concurrent_scans' => '3',
    'scan_timeout' => '30',
    'timezone' => 'UTC',
    'date_format' => 'YYYY-MM-DD HH:mm',
    'auto_scan_enabled' => 'false',
    'auto_scan_interval' => 'disabled',
    'auto_scan_time' => '03:00',
    'theme' => 'dark',
    'alert_subnet_threshold' => '80',
    'alert_offline_critical' => 'true',
    'discord_webhook' => '',
    'ping_monitor_enabled' => 'false',
    'ping_monitor_interval' => '60',
    'ripe_atlas_enabled' => 'false',
    'ripe_atlas_api_key' => '',
    'ripe_atlas_probe_count' => '5',
    'ripe_atlas_min_confirm' => '3',
    'ripe_atlas_use_for_ambiguous' => 'true',
    'scanner_consensus' => 'majority',
];
foreach ($defaultSettings as $k => $v) {
    Database::run('INSERT IGNORE INTO settings (`key`, value) VALUES (?, ?)', [$k, $v]);
}
fwrite(STDOUT, "  seeded default settings\n");

$defaultTags = [
    ['production', '#ef4444'], ['staging', '#f59e0b'], ['development', '#22c55e'],
    ['game-server', '#8b5cf6'], ['web-server', '#3b82f6'], ['database', '#06b6d4'],
    ['backup', '#64748b'], ['monitoring', '#ec4899'],
];
foreach ($defaultTags as [$name, $color]) {
    Database::run('INSERT IGNORE INTO tags (name, color) VALUES (?, ?)', [$name, $color]);
}
fwrite(STDOUT, "  seeded default tags\n");

if (Settings::get('exposure_policy_seeded') === null) {
    $seeded = ExposurePolicy::seedDefaults();
    Settings::set('exposure_policy_seeded', gmdate('Y-m-d H:i:s'));
    fwrite(STDOUT, "  seeded {$seeded} default sensitive-port rules\n");
}

fwrite(STDOUT, "✓ Migration complete.\n");
