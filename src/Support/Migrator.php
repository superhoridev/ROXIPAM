<?php

declare(strict_types=1);

namespace App\Support;

use App\Scanner\ExposurePolicy;
use App\Virtualizor\Migration as VirtualizorMigration;
use RuntimeException;

/**
 * The schema and its required rows, applied idempotently. Bump VERSION with
 * every change to database/schema.sql or to this class: installs whose stored
 * version is lower upgrade themselves on the next request or daemon start.
 */
final class Migrator
{
    public const VERSION = 1;

    private const COLUMNS = [
        ['scan_jobs', 'scan_params', 'TEXT NULL'],
        ['scan_jobs', 'result_summary', 'MEDIUMTEXT NULL'],
        ['ip_addresses', 'vmid', 'VARCHAR(32) NULL'],
        ['ip_addresses', 'vname', 'VARCHAR(255) NULL'],
        ['ip_addresses', 'vserver', 'VARCHAR(191) NULL'],
        ['scan_jobs', 'multi_node', 'TINYINT(1) NOT NULL DEFAULT 0'],
        ['scan_jobs', 'consensus', 'VARCHAR(32) NULL'],
        ['scanner_nodes', 'deleted_at', 'DATETIME NULL'],
        ['scanner_nodes', 'pending_token_hash', 'CHAR(64) NULL'],
        ['scanner_nodes', 'transport', "VARCHAR(16) NOT NULL DEFAULT 'public'"],
        ['scanner_nodes', 'server_url', 'VARCHAR(255) NULL'],
        ['scanner_nodes', 'reported_url', 'VARCHAR(255) NULL'],
        ['scanner_nodes', 'url_error', 'VARCHAR(255) NULL'],
        ['scanner_nodes', 'update_error', 'VARCHAR(255) NULL'],
        ['scanner_nodes', 'host_key_target', 'VARCHAR(270) NULL'],
        ['scanner_nodes', 'host_key_type', 'VARCHAR(64) NULL'],
        ['scanner_nodes', 'host_key_fingerprint', 'VARCHAR(128) NULL'],
        ['scanner_nodes', 'deploy_method', 'VARCHAR(16) NULL'],
        ['scanner_nodes', 'deploy_host', 'VARCHAR(255) NULL'],
        ['scanner_nodes', 'deploy_port', 'INT NULL'],
        ['scanner_nodes', 'deploy_user', 'VARCHAR(64) NULL'],
        ['scanner_nodes', 'deploy_credentials', 'TEXT NULL'],
        ['scanner_nodes', 'privileged_desired', 'TINYINT(1) NOT NULL DEFAULT 0'],
        ['scanner_nodes', 'network', 'TEXT NULL'],
        ['scanner_nodes', 'network_at', 'DATETIME NULL'],
        ['scanner_nodes', 'public_addresses', 'TEXT NULL'],
        ['subnets', 'auto_scan_nodes', 'TEXT NULL'],
        ['subnets', 'auto_scan_external', 'TINYINT(1) NOT NULL DEFAULT 0'],
        ['subnets', 'last_external_scan_at', 'DATETIME NULL'],
        ['notifications', 'group_key', 'VARCHAR(191) NULL'],
        ['notifications', 'subject', 'VARCHAR(191) NULL'],
        ['notifications', 'state', 'VARCHAR(16) NULL'],
        ['notifications', 'occurrence_id', 'INT NULL'],
        ['notifications', 'repeats', 'INT NOT NULL DEFAULT 0'],
        ['notifications', 'flaps', 'INT NOT NULL DEFAULT 0'],
        ['notifications', 'dismissed', 'TINYINT NOT NULL DEFAULT 0'],
        ['notifications', 'last_event_at', 'DATETIME NULL'],
        ['scanner_deploys', 'privileged', 'TINYINT(1) NULL'],
        ['exposure_findings', 'service_fps', 'TEXT NULL'],
        ['exposure_findings', 'accepted_fps', 'TEXT NULL'],
        ['exposure_ports', 'ext_nodes', 'TEXT NULL'],
        ['users', 'email', 'VARCHAR(191) NULL'],
    ];

    private const DROPPED_COLUMNS = [
        ['exposure_findings', 'banner_sig'],
        ['exposure_findings', 'accepted_sig'],
    ];

    private const INDEXES = [
        ['scanner_nodes', 'uniq_scanner_pending_token', 'UNIQUE KEY uniq_scanner_pending_token (pending_token_hash)'],
        ['notifications', 'idx_notif_group', 'INDEX idx_notif_group (group_key)'],
        ['notifications', 'idx_notif_occurrence', 'INDEX idx_notif_occurrence (occurrence_id, last_event_at)'],
        ['notifications', 'idx_notif_type_occ', 'INDEX idx_notif_type_occ (type, occurrence_id)'],
        ['notifications', 'idx_notif_sev_occ', 'INDEX idx_notif_sev_occ (severity, occurrence_id)'],
    ];

    public const DEFAULT_SETTINGS = [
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

    public const DEFAULT_TAGS = [
        ['production', '#ef4444'], ['staging', '#f59e0b'], ['development', '#22c55e'],
        ['game-server', '#8b5cf6'], ['web-server', '#3b82f6'], ['database', '#06b6d4'],
        ['backup', '#64748b'], ['monitoring', '#ec4899'],
    ];

    /**
     * Apply the schema, then (unless $seed is false) the default rows. Never
     * creates a user: the first admin comes from /setup or the installer.
     *
     * @param callable(string): void $say
     */
    public static function run(callable $say, bool $seed = true): void
    {
        $say('→ Applying schema...');
        try {
            $applied = self::applySchemaFile();
        } finally {
            Database::exec('SET FOREIGN_KEY_CHECKS = 1');
        }
        $say("  schema OK ({$applied} statements applied)");

        foreach (self::COLUMNS as [$table, $column, $definition]) {
            if (!self::columnExists($table, $column)) {
                Database::exec("ALTER TABLE {$table} ADD COLUMN {$column} {$definition}");
                $say("  added column {$table}.{$column}");
            }
        }
        foreach (self::DROPPED_COLUMNS as [$table, $column]) {
            if (self::columnExists($table, $column)) {
                Database::exec("ALTER TABLE {$table} DROP COLUMN {$column}");
                $say("  dropped column {$table}.{$column}");
            }
        }
        foreach (self::INDEXES as [$table, $index, $definition]) {
            $exists = Database::get(
                'SELECT INDEX_NAME FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?',
                [$table, $index]
            );
            if (!$exists) {
                Database::exec("ALTER TABLE {$table} ADD {$definition}");
                $say("  added index {$table}.{$index}");
            }
        }
        Notifications::backfill($say);
        VirtualizorMigration::apply($say);

        if (!$seed) {
            $say('✓ Schema ready (seeding skipped).');
            return;
        }

        foreach (self::DEFAULT_SETTINGS as $k => $v) {
            Database::run('INSERT IGNORE INTO settings (`key`, value) VALUES (?, ?)', [$k, $v]);
        }
        $say('  seeded default settings');

        foreach (self::DEFAULT_TAGS as [$name, $color]) {
            Database::run('INSERT IGNORE INTO tags (name, color) VALUES (?, ?)', [$name, $color]);
        }
        $say('  seeded default tags');

        if (Settings::get('exposure_policy_seeded') === null) {
            $seeded = ExposurePolicy::seedDefaults();
            Settings::set('exposure_policy_seeded', gmdate('Y-m-d H:i:s'));
            $say("  seeded {$seeded} default sensitive-port rules");
        }

        self::stamp();
        $say('✓ Migration complete (schema version ' . self::VERSION . ').');
    }

    /** The version recorded by the last complete run; 0 when none was recorded. */
    public static function storedVersion(): int
    {
        if (!Database::tableExists('schema_meta')) {
            return 0;
        }
        return (int) Database::scalar("SELECT value FROM schema_meta WHERE name = 'version'", [], 0);
    }

    /** VERSION as written in this file on disk now, which a deploy may have changed under a running daemon. */
    public static function diskVersion(): int
    {
        $src = @file_get_contents(__FILE__);
        if ($src !== false && preg_match('/public const VERSION = (\d+);/', $src, $m)) {
            return (int) $m[1];
        }
        return self::VERSION;
    }

    private static function stamp(): void
    {
        Database::run(
            "INSERT INTO schema_meta (name, value) VALUES ('version', ?)
             ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = CURRENT_TIMESTAMP",
            [(string) self::VERSION]
        );
    }

    private static function applySchemaFile(): int
    {
        $schema = file_get_contents(base_path('database/schema.sql'));
        if ($schema === false) {
            throw new RuntimeException('Cannot read database/schema.sql');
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
                    throw new RuntimeException(
                        'Schema error on statement: ' . substr((string) preg_replace('/\s+/', ' ', $statement), 0, 120) . "\n  " . $msg,
                        0,
                        $e
                    );
                }
            }
        }
        return $applied;
    }

    private static function columnExists(string $table, string $column): bool
    {
        return Database::get(
            'SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
            [$table, $column]
        ) !== null;
    }
}
