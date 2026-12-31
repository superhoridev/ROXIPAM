<?php

declare(strict_types=1);

namespace App\Support;

use App\Notify\DeliveryConfig;
use App\Scanner\Nodes;
use App\Scanner\ServiceAlerts;
use App\Scanner\ServiceTracker;
use App\Virtualizor\Migration as VirtualizorMigration;
use RuntimeException;

/**
 * The schema and its required rows, applied idempotently. Bump VERSION with
 * every change to database/schema.sql or to this class: installs whose stored
 * version is lower upgrade themselves on the next request or daemon start.
 */
final class Migrator
{
    public const VERSION = 18;

    /** Tables added by schema version 4 (sign-in factors), dropped by --down 3. */
    public const V4_TABLES = ['webauthn_credentials', 'user_recovery_codes', 'user_totp', 'auth_throttle'];

    /**
     * Columns added by schema version 5 (Proxmox VE servers live in virtualizor_servers with
     * provider = 'proxmox', their guests in virtualizor_vps), dropped by --down 4.
     */
    public const V5_COLUMNS = [
        ['virtualizor_servers', 'provider', "VARCHAR(16) NOT NULL DEFAULT 'virtualizor'"],
        ['virtualizor_servers', 'api_port', 'INT NULL'],
        ['virtualizor_servers', 'token_name', 'VARCHAR(191) NULL'],
        ['virtualizor_servers', 'verify_tls', 'TINYINT(1) NULL'],
        ['virtualizor_vps', 'node', 'VARCHAR(64) NULL'],
        ['virtualizor_vps', 'tags', 'VARCHAR(255) NULL'],
        ['virtualizor_vps', 'pool', 'VARCHAR(64) NULL'],
        ['virtualizor_vps', 'ip_source', 'VARCHAR(16) NULL'],
        ['virtualizor_vps', 'ip_override', 'TEXT NULL'],
    ];

    /**
     * Columns added by schema version 7 (hypervisor guest features), dropped by --down 6: the
     * per-server power and console switches (off unless an admin turns them on), the guest notes
     * (Virtualizor notes live only here; for Proxmox this is the last description read) and the
     * short-lived stats cache of the guest detail panel.
     */
    public const V7_COLUMNS = [
        ['virtualizor_servers', 'power_enabled', 'TINYINT(1) NOT NULL DEFAULT 0'],
        ['virtualizor_servers', 'console_enabled', 'TINYINT(1) NOT NULL DEFAULT 0'],
        ['virtualizor_vps', 'notes', 'TEXT NULL'],
        ['virtualizor_vps', 'stats_cache', 'MEDIUMTEXT NULL'],
        ['virtualizor_vps', 'stats_at', 'DATETIME NULL'],
    ];

    /**
     * Columns added by schema version 8 (guest-aware alerting), dropped by --down 7: the last
     * guest-aware alert condition raised for an IP (so a stopped guest's IP alerts once per
     * transition, not per probe) and, on each notification, the guest and power state it was about.
     */
    public const V8_COLUMNS = [
        ['ip_addresses', 'guest_alert', 'VARCHAR(80) NULL'],
        ['notifications', 'guest', 'VARCHAR(191) NULL'],
        ['notifications', 'guest_power', 'VARCHAR(16) NULL'],
    ];

    /**
     * Columns added by schema version 9 (the guest address cache): when a guest's addresses were
     * last confirmed by a read, dropped by --down 8.
     */
    public const V9_COLUMNS = [
        ['virtualizor_vps', 'ip_read_at', 'DATETIME NULL'],
    ];

    /**
     * Schema version 10 (email sign-in codes and address verification): the tables, created from
     * database/schema.sql, and the users columns, dropped by --down 9.
     */
    public const V10_TABLES = ['email_login_codes', 'email_verifications'];
    public const V10_COLUMNS = [
        ['users', 'email_verified_at', 'DATETIME NULL'],
        ['users', 'email_2fa', 'TINYINT(1) NOT NULL DEFAULT 0'],
    ];

    /**
     * Columns added by schema version 11 (scan depth and OS provenance), dropped by --down 10: who
     * set an address's OS (scan, manual, virtualizor or proxmox; NULL before version 11), so a
     * hypervisor sync never replaces an OS a scan detected, and the host-level facts of the last scan
     * (OS matches with accuracy, MAC and vendor, uptime, host scripts) on the address and on each
     * node's observation. They are host-level, so they have no place in the open_ports port list.
     */
    public const V11_COLUMNS = [
        ['ip_addresses', 'os_source', 'VARCHAR(16) NULL'],
        ['ip_addresses', 'host_details', 'TEXT NULL'],
        ['scan_observations', 'host_details', 'TEXT NULL'],
    ];

    /**
     * Tables added by schema version 12 (the services inventory: what change detection, the Inventory
     * and Certificates pages and certificate expiry alerts read), created from database/schema.sql,
     * filled once from open_ports and dropped by --down 11.
     */
    public const V12_TABLES = ['ip_services', 'ip_service_hosts'];

    /**
     * Schema version 13 (custom roles on users, API key revocation, sessions and the sign-in policy):
     * the table, created from database/schema.sql, the columns, and users.role widened to the length
     * of a role name. Dropped by --down 12, with the tenants' sign-in policy settings.
     */
    public const V13_TABLES = ['user_sessions'];
    public const V13_COLUMNS = [
        ['users', 'sessions_revoked_at', 'DATETIME NULL'],
        ['api_keys', 'revoked_at', 'DATETIME NULL'],
        ['api_keys', 'revoked_by', 'VARCHAR(191) NULL'],
    ];
    private const V13_ROLE = "ALTER TABLE users MODIFY COLUMN role VARCHAR(64) NOT NULL DEFAULT 'viewer'";

    /**
     * Schema version 14 (address lifecycle), dropped by --down 13: reservation expiry on addresses,
     * the per-subnet scan schedule, the subnets clients may request from, the client requests and the
     * group memberships they gave, and whether a guest's stored address set is all it has
     * (the table is created from database/schema.sql).
     */
    public const V14_TABLES = ['ip_requests'];
    public const V14_COLUMNS = [
        ['ip_addresses', 'reserved_until', 'DATE NULL'],
        ['ip_addresses', 'reservation_notice', 'VARCHAR(16) NULL'],
        ['subnets', 'auto_scan_mode', "VARCHAR(16) NOT NULL DEFAULT 'inherit'"],
        ['subnets', 'auto_scan_interval', 'VARCHAR(16) NULL'],
        ['subnets', 'auto_scan_time', 'VARCHAR(5) NULL'],
        ['subnets', 'auto_scan_type', 'VARCHAR(32) NULL'],
        ['subnets', 'client_requests', 'TINYINT(1) NOT NULL DEFAULT 0'],
        ['ip_group_members', 'from_request', 'TINYINT(1) NOT NULL DEFAULT 0'],
        ['virtualizor_vps', 'ip_complete', 'TINYINT(1) NOT NULL DEFAULT 0'],
    ];
    private const V14_INDEX = 'idx_ip_reserved_until';

    /**
     * Schema version 15 (notification delivery by email and webhook): the tables, created from
     * database/schema.sql, dropped by --down 14. The never-used `discord_webhook` setting becomes the
     * sealed webhook URL (Notify\DeliveryConfig::adoptDiscordWebhook()).
     */
    public const V15_TABLES = ['notification_outbox', 'notification_deliveries'];

    /**
     * Schema version 16 adds daemon_heartbeats (the scan worker's and ping monitor's last run for
     * the Health page) and the ping_history (tenant_id, checked_at) index used by retention pruning,
     * dropped by --down 15.
     */
    public const V16_TABLES = ['daemon_heartbeats'];

    /** Tables added by schema version 17 (single sign-on), created from database/schema.sql and dropped by --down 16. */
    public const V17_TABLES = ['user_identities', 'oidc_providers'];

    /**
     * Schema version 18 adds a unique, immutable `uuid` (a version 4 UUID, set by the code on every
     * insert) to these tables, dropped by --down 17.
     */
    public const V18_TABLES = ['tenants', 'users'];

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
        ['scanner_nodes', 'is_shared', 'TINYINT(1) NOT NULL DEFAULT 0'],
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

    /**
     * Apply the schema, then (unless $seed is false) the default rows. Never
     * creates a user: the first admin comes from /setup or the installer.
     *
     * @param callable(string): void $say
     */
    public static function run(callable $say, bool $seed = true): void
    {
        Tenant::system(static function () use ($say, $seed): void {
            self::apply($say, $seed);
        });
    }

    private static function apply(callable $say, bool $seed): void
    {
        $say('→ Applying schema...');
        $deferred = [];
        try {
            $applied = self::applySchemaFile($deferred);
        } finally {
            Database::exec('SET FOREIGN_KEY_CHECKS = 1');
        }
        $say("  schema OK ({$applied} statements applied)");

        foreach ([...self::COLUMNS, ...self::V5_COLUMNS, ...self::V7_COLUMNS] as [$table, $column, $definition]) {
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
        self::upUuid('tenants', $say);
        TenancyMigration::up($say);
        if (!Database::get(
            "SELECT INDEX_NAME FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ping_history' AND INDEX_NAME = 'idx_pinghist_tenant_time'"
        )) {
            Database::exec('ALTER TABLE ping_history ADD INDEX idx_pinghist_tenant_time (tenant_id, checked_at)');
            $say('  added index ping_history.idx_pinghist_tenant_time');
        }
        foreach ($deferred as [$table, $name, $clause]) {
            if (!self::foreignKeyExists($table, $name)) {
                Database::exec("ALTER TABLE `{$table}` ADD {$clause}");
                $say("  added foreign key {$table}.{$name}");
            }
        }
        $default = Tenant::defaultIdOrNull();
        Notifications::backfill($say, $default === null ? null : Tenant::run($default, Notifications::windowHours(...)));
        VirtualizorMigration::apply($say, $default);
        foreach ([...self::V8_COLUMNS, ...self::V9_COLUMNS, ...self::V10_COLUMNS] as [$table, $column, $definition]) {
            if (!self::columnExists($table, $column)) {
                Database::exec("ALTER TABLE {$table} ADD COLUMN {$column} {$definition}");
                $say("  added column {$table}.{$column}");
            }
        }
        $backfillOsSource = !self::columnExists('ip_addresses', 'os_source');
        foreach (self::V11_COLUMNS as [$table, $column, $definition]) {
            if (!self::columnExists($table, $column)) {
                Database::exec("ALTER TABLE {$table} ADD COLUMN {$column} {$definition}");
                $say("  added column {$table}.{$column}");
            }
        }
        if ($backfillOsSource) {
            self::backfillOsSource($say);
        }
        foreach (self::V14_COLUMNS as [$table, $column, $definition]) {
            if (!self::columnExists($table, $column)) {
                Database::exec("ALTER TABLE {$table} ADD COLUMN {$column} {$definition}");
                $say("  added column {$table}.{$column}");
            }
        }
        if (!self::indexExists('ip_addresses', self::V14_INDEX)) {
            Database::exec('ALTER TABLE ip_addresses ADD INDEX ' . self::V14_INDEX . ' (tenant_id, reserved_until)');
            $say('  added index ip_addresses.' . self::V14_INDEX);
        }
        self::adoptDiscordWebhooks($say);
        if (self::storedVersion() < 12) {
            ServiceTracker::backfill($say);
        }
        foreach (self::V13_COLUMNS as [$table, $column, $definition]) {
            if (!self::columnExists($table, $column)) {
                Database::exec("ALTER TABLE {$table} ADD COLUMN {$column} {$definition}");
                $say("  added column {$table}.{$column}");
            }
        }
        if (self::roleLength() < 64) {
            Database::exec(self::V13_ROLE);
            $say('  widened users.role to 64 characters (custom role names)');
        }
        self::upUuid('users', $say);

        if (!$seed) {
            $say('✓ Schema ready (seeding skipped).');
            return;
        }

        foreach (SystemSettings::DEFAULTS as $k => $v) {
            Database::run('INSERT IGNORE INTO settings (`key`, value) VALUES (?, ?)', [$k, $v]);
        }
        $say('  seeded default system settings');

        $tenants = array_map('intval', array_column(Database::all('SELECT id FROM tenants ORDER BY id'), 'id'));
        foreach ($tenants as $id) {
            $seeded = Tenant::run($id, static function () use ($id, $default): array {
                $seeded = Tenants::seed();
                $seeded['local'] = $id === $default && Tenants::ensureLocalNode();
                return $seeded;
            });
            $say(sprintf(
                '  tenant %d: seeded %d default setting(s), %d tag(s), %d sensitive-port rule(s)%s',
                $id, $seeded['settings'], $seeded['tags'], $seeded['rules'], $seeded['local'] ? ', the local scanner node' : ''
            ));
        }
        if (!$tenants) {
            $say('  no tenant yet: the first admin (/setup or bin/create-admin.php) creates the default tenant and its defaults');
        }

        if (PHP_SAPI === 'cli') {
            AppKey::ensure($say);
        }

        self::stamp(self::VERSION);
        $say('✓ Migration complete (schema version ' . self::VERSION . ').');
    }

    /**
     * Reverses the schema to $target: 18 -> 17 drops the UUIDs of tenants and users (migrating up again
     * gives them new ones), 17 -> 16 drops the single sign-on providers and account links,
     * 16 -> 15 drops daemon heartbeats, the ping history retention
     * index and its settings, 15 -> 14 drops notification delivery (what still waits, the delivery log
     * and the tenants' delivery settings), 14 -> 13 drops reservation expiry dates, client address
     * requests and per-subnet scan schedules (counted before they go), 13 -> 12 drops the session
     * list, deletes revoked API keys (older code would accept them again) and the sign-in policy
     * settings, and refuses while a role name on a user is longer than version 12 can hold,
     * 12 -> 11 drops the services inventory and the alert settings of its changes and certificates
     * (the next scans rebuild it), 11 -> 10 drops the OS provenance and scan host detail columns,
     * 10 -> 9 drops the email sign-in code and address verification
     * tables and the users columns (counting who loses emailed codes and verified addresses), 9 -> 8
     * drops the guest address cache timestamp, 8 -> 7 drops the guest-aware alert columns and the tenants'
     * stopped-guest alert setting (notifications keep their rows, without the guest they were about),
     * 7 -> 6 drops the power/console switches, the guest notes and
     * the stats cache (Virtualizor notes exist nowhere else, so they are counted before they go;
     * Proxmox descriptions stay on Proxmox), 6 -> 5 brings back virtualizor_servers.env_slot and puts
     * servers that came from a .env slot back on it, 5 -> 4 deletes every Proxmox VE server (its guests, and the
     * links of its IPs) and drops the provider columns, 4 -> 3 drops the sign-in factor tables (TOTP, recovery codes,
     * passkeys and the sign-in throttle), 3 -> 2 drops shared scanner nodes (every shared node is
     * unshared first, which fails other tenants' queued work on it), 2 -> 1 drops tenancy. The code
     * on disk must be put back to a release of that version right after, or the next request
     * migrates up again.
     */
    public static function down(callable $say, int $target): void
    {
        if (!in_array($target, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17], true)) {
            throw new RuntimeException("Only --down 17, --down 16, --down 15, --down 14, --down 13, --down 12, --down 11, --down 10, --down 9, --down 8, --down 7, --down 6, --down 5, --down 4, --down 3, --down 2 or --down 1 is supported (schema version {$target} requested)");
        }
        Tenant::system(static function () use ($say, $target): void {
            if ($target <= 4 && self::columnExists('virtualizor_servers', 'provider')) {
                self::assertV5Reversible($say);
            }
            if ($target === 1 && Database::tableExists('tenants')) {
                TenancyMigration::assertReversible($say);
            }
            if ($target <= 12) {
                self::assertV13Reversible();
            }
            if (self::downV18($say)) {
                self::stamp(17);
                $say('✓ Schema is at version 17.');
            }
            if ($target === 17) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV17($say)) {
                self::stamp(16);
                $say('✓ Schema is at version 16.');
            }
            if ($target === 16) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV16($say)) {
                self::stamp(15);
                $say('✓ Schema is at version 15.');
            }
            if ($target === 15) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV15($say)) {
                self::stamp(14);
                $say('✓ Schema is at version 14.');
            }
            if ($target === 14) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV14($say)) {
                self::stamp(13);
                $say('✓ Schema is at version 13.');
            }
            if ($target === 13) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV13($say)) {
                self::stamp(12);
                $say('✓ Schema is at version 12.');
            }
            if ($target === 12) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV12($say)) {
                self::stamp(11);
                $say('✓ Schema is at version 11.');
            }
            if ($target === 11) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV11($say)) {
                self::stamp(10);
                $say('✓ Schema is at version 10.');
            }
            if ($target === 10) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV10($say)) {
                self::stamp(9);
                $say('✓ Schema is at version 9.');
            }
            if ($target === 9) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV9($say)) {
                self::stamp(8);
                $say('✓ Schema is at version 8.');
            }
            if ($target === 8) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV8($say)) {
                self::stamp(7);
                $say('✓ Schema is at version 7.');
            }
            if ($target === 7) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (self::downV7($say)) {
                self::stamp(6);
                $say('✓ Schema is at version 6.');
            }
            if ($target === 6) {
                $say("Check out a release of schema version {$target} now.");
                return;
            }
            if (VirtualizorMigration::down($say) || self::storedVersion() > 5) {
                self::stamp(5);
                $say('✓ Schema is at version 5.');
            }
            if ($target <= 4 && self::columnExists('virtualizor_servers', 'provider')) {
                self::downV5($say);
            }
            $v4 = array_values(array_filter(self::V4_TABLES, static fn (string $t): bool => $target <= 3 && Database::tableExists($t)));
            if ($v4) {
                $say('→ Reversing schema version 4 (sign-in factors)...');
                foreach ($v4 as $table) {
                    $rows = (int) Database::scalar("SELECT COUNT(*) FROM `{$table}`");
                    Database::exec("DROP TABLE `{$table}`");
                    $say("  dropped table {$table} ({$rows} row(s))");
                }
                self::stamp(3);
                $say('✓ Schema is at version 3.');
            }
            if ($target <= 2 && self::columnExists('scanner_nodes', 'is_shared')) {
                $say('→ Reversing schema version 3 (shared scanner nodes)...');
                foreach (Database::all('SELECT id, name FROM scanner_nodes WHERE is_shared = 1 AND deleted_at IS NULL ORDER BY id') as $node) {
                    $result = Database::transaction(static fn (): array => Nodes::setShared((int) $node['id'], false, Nodes::NOT_SHARED . ' (schema downgrade)'));
                    $failed = ($result['counts']['failed']['scan_assignments'] ?? 0) + ($result['counts']['failed']['scan_jobs'] ?? 0);
                    $say("  unshared node '{$node['name']}' ({$failed} queued or running scan(s) of other tenants failed)");
                }
                Database::exec('ALTER TABLE scanner_nodes DROP COLUMN is_shared');
                $say('  dropped column scanner_nodes.is_shared');
                self::stamp(2);
                $say('✓ Schema is at version 2.');
            }
            if ($target === 1) {
                $say('→ Reversing schema version 2 (tenants)...');
                TenancyMigration::down($say);
                self::stamp(1);
                $say('✓ Schema is at version 1.');
            }
            $say("Check out a release of schema version {$target} now.");
        });
    }

    /**
     * Who set each existing OS, as far as it can be told: an address that is not linked to a
     * hypervisor guest and has been scanned got its OS from a scan; a linked one that no scan ever
     * saw got it from its hypervisor. Linked addresses that were also scanned stay NULL (either
     * could have written last); a hypervisor sync may still update those until the next scan
     * that recognises an OS claims them.
     */
    private static function backfillOsSource(callable $say): void
    {
        $scan = Tenant::system(static fn () => Database::run(
            "UPDATE ip_addresses SET os_source = 'scan'
             WHERE os_source IS NULL AND os <> 'unknown' AND last_seen IS NOT NULL AND (vmid IS NULL OR vmid = '')"
        )->changes);
        $hyper = 0;
        if (self::columnExists('ip_addresses', 'virt_server_id') && self::columnExists('virtualizor_servers', 'provider')) {
            $hyper = Tenant::system(static fn () => Database::run(
                "UPDATE ip_addresses ia JOIN virtualizor_servers vs ON vs.id = ia.virt_server_id AND vs.tenant_id = ia.tenant_id
                 SET ia.os_source = vs.provider
                 WHERE ia.tenant_id = vs.tenant_id AND ia.os_source IS NULL AND ia.os <> 'unknown' AND ia.last_seen IS NULL
                   AND ia.vmid IS NOT NULL AND ia.vmid <> ''"
            )->changes);
        }
        $say("  OS provenance: {$scan} address(es) marked as scan-detected, {$hyper} as set by their hypervisor");
    }

    /** Moves each tenant's `discord_webhook` into notification delivery (switched off), or keeps a value that cannot be. */
    private static function adoptDiscordWebhooks(callable $say): void
    {
        foreach (Tenant::system(static fn () => Database::all("SELECT tenant_id, value FROM tenant_settings WHERE `key` = 'discord_webhook' AND value <> ''")) as $row) {
            $tenant = (int) $row['tenant_id'];
            $url = trim((string) $row['value']);
            if (!Tenant::run($tenant, static fn (): bool => DeliveryConfig::adoptDiscordWebhook($url))) {
                $say("  tenant {$tenant}: discord_webhook left as is (not an allowed https URL, no DEPLOY_SECRET_KEY, or a webhook is already set)");
                continue;
            }
            Tenant::run($tenant, static fn () => Settings::delete('discord_webhook'));
            $say("  tenant {$tenant}: discord_webhook moved to Settings > Notification delivery, turned off");
        }
    }

    /**
     * 15 -> 14: notification delivery. A webhook URL in Discord format that still opens goes back to
     * `discord_webhook`. False when nothing to reverse.
     */
    private static function downV15(callable $say): bool
    {
        $tables = array_values(array_filter(self::V15_TABLES, static fn (string $t): bool => Database::tableExists($t)));
        if (!$tables) {
            return self::storedVersion() > 14;
        }
        $say('→ Reversing schema version 15 (notification delivery by email and webhook)...');
        foreach (array_map('intval', array_column(Database::all('SELECT id FROM tenants ORDER BY id'), 'id')) as $tenant) {
            $url = Tenant::run($tenant, static fn (): string => DeliveryConfig::load()['webhook']['format'] === 'discord' ? (string) DeliveryConfig::url() : '');
            if ($url !== '') {
                Tenant::run($tenant, static fn () => Settings::set('discord_webhook', $url));
            }
        }
        $settings = Tenant::system(static fn () => Database::run("DELETE FROM tenant_settings WHERE `key` IN ('notify_delivery', 'notify_delivery_url', 'notify_delivery_secret')")->changes);
        if ($settings) {
            $say("  deleted {$settings} notification delivery setting(s): notifications are shown in the app only again");
        }
        foreach ($tables as $table) {
            $rows = (int) Database::scalar("SELECT COUNT(*) FROM `{$table}`");
            Database::exec("DROP TABLE `{$table}`");
            $say("  dropped table {$table} ({$rows} row(s))");
        }
        return true;
    }

    /**
     * Gives every row of $table a UUID: the column is added nullable, filled for the rows without one,
     * and only then made NOT NULL and unique, so a run that stopped half way finishes on the next one
     * and a UUID a row already has is never replaced. For `tenants` this runs before
     * TenancyMigration::up(), which may insert the default tenant.
     */
    private static function upUuid(string $table, callable $say): void
    {
        if (!self::columnExists($table, 'uuid')) {
            Database::exec("ALTER TABLE {$table} ADD COLUMN uuid CHAR(36) NULL");
            $say("  added column {$table}.uuid");
        }
        $ids = array_column(Database::all("SELECT id FROM {$table} WHERE uuid IS NULL OR uuid = '' ORDER BY id"), 'id');
        if ($ids) {
            Database::transaction(static function () use ($table, $ids): void {
                foreach ($ids as $id) {
                    Database::run("UPDATE {$table} SET uuid = ? WHERE id = ? AND (uuid IS NULL OR uuid = '')", [Uuid::v4(), $id]);
                }
            });
            $say('  gave ' . count($ids) . " row(s) of {$table} a UUID");
        }
        $nullable = Database::scalar(
            "SELECT IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = 'uuid'",
            [$table]
        ) === 'YES';
        if ($nullable) {
            Database::exec("ALTER TABLE {$table} MODIFY COLUMN uuid CHAR(36) NOT NULL");
        }
        if (!self::indexExists($table, "uniq_{$table}_uuid")) {
            Database::exec("ALTER TABLE {$table} ADD UNIQUE KEY uniq_{$table}_uuid (uuid)");
            $say("  added index {$table}.uniq_{$table}_uuid");
        }
    }

    /** 18 -> 17: the UUIDs of tenants and users, with their indexes. False when nothing to reverse. */
    private static function downV18(callable $say): bool
    {
        $tables = array_values(array_filter(self::V18_TABLES, static fn (string $t): bool => self::columnExists($t, 'uuid')));
        if (!$tables) {
            return self::storedVersion() > 17;
        }
        $say('→ Reversing schema version 18 (UUIDs of tenants and users)...');
        foreach ($tables as $table) {
            $rows = (int) Database::scalar("SELECT COUNT(*) FROM {$table}");
            Database::exec("ALTER TABLE {$table} DROP COLUMN uuid");
            $say("  dropped column {$table}.uuid ({$rows} row(s)); migrating up again gives them new UUIDs");
        }
        return true;
    }

    /**
     * 17 -> 16: single sign-on. Every provider with its sealed secret, every account link and the
     * tenants' password sign-in switch go; accounts created by a provider stay but have no password,
     * so they are counted: an admin sets one before they can sign in. False when nothing to reverse.
     */
    private static function downV17(callable $say): bool
    {
        $tables = array_values(array_filter(self::V17_TABLES, static fn (string $t): bool => Database::tableExists($t)));
        if (!$tables) {
            return self::storedVersion() > 16;
        }
        $say('→ Reversing schema version 17 (single sign-on)...');
        $stranded = (int) Tenant::system(static fn () => Database::scalar("SELECT COUNT(*) FROM users WHERE password_hash LIKE '!sso:%'"));
        $say("  {$stranded} account(s) have no password and cannot sign in until an admin sets one");
        $settings = Tenant::system(static fn () => Database::run("DELETE FROM tenant_settings WHERE `key` = 'sso_password_login'")->changes);
        if ($settings) {
            $say("  deleted {$settings} password sign-in setting(s): passwords and passkeys work everywhere again");
        }
        foreach ($tables as $table) {
            $rows = (int) Tenant::system(static fn () => Database::scalar("SELECT COUNT(*) FROM `{$table}`"));
            Database::exec("DROP TABLE `{$table}`");
            $say("  dropped table {$table} ({$rows} row(s))");
        }
        return true;
    }

    private static function roleLength(): int
    {
        return (int) Database::scalar(
            "SELECT CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users' AND COLUMN_NAME = 'role'"
        );
    }

    private static function assertV13Reversible(): void
    {
        $long = (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM users WHERE CHAR_LENGTH(role) > 32'));
        if ($long > 0) {
            throw new RuntimeException("Refusing to reverse schema version 13: {$long} user(s) have a custom role whose name is longer than 32 characters. Give them another role on the Users page and run again.");
        }
    }

    /**
     * 14 -> 13: address lifecycle. Reserved addresses stay reserved without an end date, addresses
     * handed out to a client stay in the client's group, and every subnet follows the organisation's
     * scan schedule again. False when nothing to reverse.
     */
    private static function downV14(callable $say): bool
    {
        $tables = array_values(array_filter(self::V14_TABLES, static fn (string $t): bool => Database::tableExists($t)));
        $columns = array_values(array_filter(self::V14_COLUMNS, static fn (array $c): bool => self::columnExists($c[0], $c[1])));
        if (!$tables && !$columns) {
            return self::storedVersion() > 13;
        }
        $say('→ Reversing schema version 14 (reservation expiry, address requests, per-subnet scan schedules)...');
        if (self::columnExists('ip_addresses', 'reserved_until')) {
            $dated = (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM ip_addresses WHERE reserved_until IS NOT NULL'));
            $say("  {$dated} reservation(s) lose their end date (the addresses stay reserved)");
        }
        if (self::columnExists('subnets', 'auto_scan_type')) {
            $own = (int) Tenant::system(static fn () => Database::scalar("SELECT COUNT(*) FROM subnets WHERE auto_scan_mode <> 'inherit' OR auto_scan_type IS NOT NULL"));
            $say("  {$own} subnet(s) lose their own scan schedule or type and follow the organisation's again");
        }
        $keys = [...array_keys(Reservations::DEFAULTS), ...array_keys(IpRequests::DEFAULTS)];
        $settings = Tenant::system(static fn () => Database::run(
            'DELETE FROM tenant_settings WHERE `key` IN (' . implode(',', array_fill(0, count($keys), '?')) . ')',
            $keys
        )->changes);
        if ($settings) {
            $say("  deleted {$settings} reservation and address request setting(s)");
        }
        foreach ($tables as $table) {
            $rows = (int) Database::scalar("SELECT COUNT(*) FROM `{$table}`");
            Database::exec("DROP TABLE `{$table}`");
            $say("  dropped table {$table} ({$rows} row(s))");
        }
        if (self::indexExists('ip_addresses', self::V14_INDEX)) {
            Database::exec('ALTER TABLE ip_addresses DROP INDEX ' . self::V14_INDEX);
            $say('  dropped index ip_addresses.' . self::V14_INDEX);
        }
        foreach (array_reverse($columns) as [$table, $column]) {
            Database::exec("ALTER TABLE {$table} DROP COLUMN {$column}");
            $say("  dropped column {$table}.{$column}");
        }
        foreach (array_unique(array_column($columns, 0)) as $table) {
            // An instantly dropped column keeps counting towards MariaDB's row size limit until the table is rebuilt.
            Database::exec("ALTER TABLE {$table} FORCE");
        }
        return true;
    }

    private static function indexExists(string $table, string $index): bool
    {
        return Database::get(
            'SELECT INDEX_NAME FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?',
            [$table, $index]
        ) !== null;
    }

    /**
     * 13 -> 12: sessions, API key revocation and the sign-in policy. Revoked keys are deleted, since
     * older code knows no revocation and would accept them again. False when nothing to reverse.
     */
    private static function downV13(callable $say): bool
    {
        $tables = array_values(array_filter(self::V13_TABLES, static fn (string $t): bool => Database::tableExists($t)));
        $columns = array_values(array_filter(self::V13_COLUMNS, static fn (array $c): bool => self::columnExists($c[0], $c[1])));
        if (!$tables && !$columns) {
            return self::storedVersion() > 12;
        }
        $say('→ Reversing schema version 13 (custom roles, API key revocation, sessions, sign-in policy)...');
        if (self::columnExists('api_keys', 'revoked_at')) {
            $revoked = Tenant::system(static fn () => Database::run('DELETE FROM api_keys WHERE revoked_at IS NOT NULL')->changes);
            $say("  deleted {$revoked} revoked API key(s) (live keys stay)");
        }
        $keys = SignInPolicy::KEYS;
        $settings = Tenant::system(static fn () => Database::run('DELETE FROM tenant_settings WHERE `key` IN (' . implode(',', array_fill(0, count($keys), '?')) . ')', $keys)->changes);
        $say("  deleted {$settings} sign-in policy setting(s): two-factor sign-in is no longer required anywhere");
        foreach ($tables as $table) {
            $rows = (int) Database::scalar("SELECT COUNT(*) FROM `{$table}`");
            Database::exec("DROP TABLE `{$table}`");
            $say("  dropped table {$table} ({$rows} row(s)); open sessions stay signed in and can no longer be listed or revoked");
        }
        foreach (array_reverse($columns) as [$table, $column]) {
            Database::exec("ALTER TABLE {$table} DROP COLUMN {$column}");
            $say("  dropped column {$table}.{$column}");
        }
        Database::exec("ALTER TABLE users MODIFY COLUMN role VARCHAR(32) NOT NULL DEFAULT 'viewer'");
        return true;
    }

    /**
     * 14 -> 13: daemon heartbeats and the ping history retention index and settings. Heartbeats are
     * rewritten by the daemons on their next loop. False when nothing to reverse.
     */
    private static function downV16(callable $say): bool
    {
        $tables = array_values(array_filter(self::V16_TABLES, static fn (string $t): bool => Database::tableExists($t)));
        $hasIndex = (bool) Database::get(
            "SELECT INDEX_NAME FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ping_history' AND INDEX_NAME = 'idx_pinghist_tenant_time'"
        );
        $settings = (int) Tenant::system(static fn () => Database::scalar(
            "SELECT COUNT(*) FROM tenant_settings WHERE `key` IN ('ping_history_prune_enabled', 'ping_history_keep_days', 'ping_history_max_rows', 'health_worker_stale_seconds', 'health_ping_stale_seconds')",
            [],
            0
        ));
        if (!$tables && !$hasIndex && $settings === 0) {
            return self::storedVersion() > 15;
        }
        $say('→ Reversing schema version 16 (daemon heartbeats, ping history retention index and settings)...');
        foreach ($tables as $table) {
            $rows = (int) Database::scalar("SELECT COUNT(*) FROM `{$table}`");
            Database::exec("DROP TABLE `{$table}`");
            $say("  dropped table {$table} ({$rows} row(s))");
        }
        if ($hasIndex) {
            Database::exec('ALTER TABLE ping_history DROP INDEX idx_pinghist_tenant_time');
            $say('  dropped index ping_history.idx_pinghist_tenant_time');
        }
        if ($settings > 0) {
            Tenant::system(static fn () => Database::run(
                "DELETE FROM tenant_settings WHERE `key` IN ('ping_history_prune_enabled', 'ping_history_keep_days', 'ping_history_max_rows', 'health_worker_stale_seconds', 'health_ping_stale_seconds')"
            ));
            $say("  deleted {$settings} ping history retention and health threshold setting(s)");
        }
        return true;
    }

    /**
     * 12 -> 11: the services inventory. Open ports stay on each address (open_ports); first and last
     * seen times and which certificate alerts were sent are lost. False when nothing to reverse.
     */
    private static function downV12(callable $say): bool
    {
        $tables = array_values(array_filter(self::V12_TABLES, static fn (string $t): bool => Database::tableExists($t)));
        if (!$tables) {
            return self::storedVersion() > 11;
        }
        $say('→ Reversing schema version 12 (services inventory)...');
        foreach ($tables as $table) {
            $rows = (int) Database::scalar("SELECT COUNT(*) FROM `{$table}`");
            Database::exec("DROP TABLE `{$table}`");
            $say("  dropped table {$table} ({$rows} row(s))");
        }
        $settings = Tenant::system(static fn () => Database::run('DELETE FROM tenant_settings WHERE `key` IN (?, ?)', [ServiceAlerts::CHANGES, ServiceAlerts::CERTS])->changes);
        if ($settings) {
            $say("  deleted {$settings} change and certificate alert setting(s)");
        }
        return true;
    }

    /**
     * 11 -> 10: OS provenance and scan host details. Hypervisor syncs may overwrite scan-detected
     * OS values again; the per-port details inside open_ports stay (older code ignores them).
     * False when nothing to reverse.
     */
    private static function downV11(callable $say): bool
    {
        $columns = array_values(array_filter(self::V11_COLUMNS, static fn (array $c): bool => self::columnExists($c[0], $c[1])));
        if (!$columns) {
            return self::storedVersion() > 10;
        }
        $say('→ Reversing schema version 11 (scan host details and OS provenance)...');
        if (self::columnExists('ip_addresses', 'os_source')) {
            $scan = (int) Tenant::system(static fn () => Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE os_source = 'scan'"));
            $say("  {$scan} scan-detected OS value(s) lose their protection from hypervisor syncs (the values stay)");
        }
        if (self::columnExists('ip_addresses', 'host_details')) {
            $hosts = (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM ip_addresses WHERE host_details IS NOT NULL'));
            $say("  {$hosts} address(es) lose their scan host details (OS matches, MAC, uptime); open ports stay");
        }
        $settings = Tenant::system(static fn () => Database::run("DELETE FROM tenant_settings WHERE `key` = 'scan_nse_metadata'")->changes);
        if ($settings) {
            $say("  deleted {$settings} service-metadata scan setting(s)");
        }
        foreach (array_reverse($columns) as [$table, $column]) {
            Database::exec("ALTER TABLE {$table} DROP COLUMN {$column}");
            $say("  dropped column {$table}.{$column}");
        }
        return true;
    }

    /**
     * 10 -> 9: email sign-in codes and address verification. Users who chose emailed codes sign in
     * with their password alone afterwards (their recovery codes stay), and every address counts as
     * unverified again on the next upgrade; both are counted before they go. False when nothing to reverse.
     */
    private static function downV10(callable $say): bool
    {
        $tables = array_values(array_filter(self::V10_TABLES, static fn (string $t): bool => Database::tableExists($t)));
        $columns = array_values(array_filter(self::V10_COLUMNS, static fn (array $c): bool => self::columnExists($c[0], $c[1])));
        if (!$tables && !$columns) {
            return self::storedVersion() > 9;
        }
        $say('→ Reversing schema version 10 (email sign-in codes and address verification)...');
        if (self::columnExists('users', 'email_2fa')) {
            $on = (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM users WHERE email_2fa = 1'));
            $say("  {$on} user(s) lose emailed sign-in codes and sign in with their password alone (recovery codes kept)");
        }
        if (self::columnExists('users', 'email_verified_at')) {
            $verified = (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM users WHERE email_verified_at IS NOT NULL'));
            $say("  {$verified} verified address(es) lose their verification (the addresses themselves stay)");
        }
        foreach ($tables as $table) {
            $rows = (int) Database::scalar("SELECT COUNT(*) FROM `{$table}`");
            Database::exec("DROP TABLE `{$table}`");
            $say("  dropped table {$table} ({$rows} row(s))");
        }
        foreach ($columns as [$table, $column]) {
            Database::exec("ALTER TABLE {$table} DROP COLUMN {$column}");
            $say("  dropped column {$table}.{$column}");
        }
        return true;
    }

    /** 9 -> 8: the guest address cache timestamp only, so no data is lost with it; false when nothing to reverse. */
    private static function downV9(callable $say): bool
    {
        if (!self::columnExists('virtualizor_vps', 'ip_read_at')) {
            return self::storedVersion() > 8;
        }
        $say('→ Reversing schema version 9 (the guest address cache)...');
        Database::exec('ALTER TABLE virtualizor_vps DROP COLUMN ip_read_at');
        $say('  dropped column virtualizor_vps.ip_read_at (the cached address sets themselves stay)');
        return true;
    }

    /** 8 -> 7; false when there was nothing to reverse. */
    private static function downV8(callable $say): bool
    {
        $present = array_values(array_filter(self::V8_COLUMNS, static fn (array $c): bool => self::columnExists($c[0], $c[1])));
        if (!$present) {
            return self::storedVersion() > 7;
        }
        $say('→ Reversing schema version 8 (guest-aware alerting)...');
        if (self::columnExists('notifications', 'guest')) {
            $tagged = (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM notifications WHERE guest IS NOT NULL'));
            $say("  {$tagged} notification(s) lose the guest and power state they were about (their title and message still name the guest)");
        }
        $settings = Tenant::system(static fn () => Database::run("DELETE FROM tenant_settings WHERE `key` = 'guest_stopped_alerts'")->changes);
        if ($settings) {
            $say("  deleted {$settings} stopped-guest alert setting(s)");
        }
        foreach (array_reverse($present) as [$table, $column]) {
            Database::exec("ALTER TABLE {$table} DROP COLUMN {$column}");
            $say("  dropped column {$table}.{$column}");
        }
        return true;
    }

    /** 7 -> 6; false when there was nothing to reverse. */
    private static function downV7(callable $say): bool
    {
        $present = array_values(array_filter(self::V7_COLUMNS, static fn (array $c): bool => self::columnExists($c[0], $c[1])));
        if (!$present) {
            return self::storedVersion() > 6;
        }
        $say('→ Reversing schema version 7 (hypervisor power/console switches, guest notes, stats cache)...');
        if (self::columnExists('virtualizor_vps', 'notes')) {
            $notes = (int) Tenant::system(static fn () => Database::scalar("SELECT COUNT(*) FROM virtualizor_vps WHERE notes IS NOT NULL AND notes <> ''"));
            $say("  {$notes} guest note(s) are dropped with the column (Proxmox descriptions stay on Proxmox)");
        }
        if (self::columnExists('virtualizor_servers', 'power_enabled')) {
            $on = (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM virtualizor_servers WHERE power_enabled = 1 OR console_enabled = 1'));
            $say("  {$on} server(s) had power or console turned on; version 6 has no switch, so a downgrade to it is a release where Proxmox power and console are always available");
        }
        foreach (array_reverse($present) as [$table, $column]) {
            Database::exec("ALTER TABLE {$table} DROP COLUMN {$column}");
            $say("  dropped column {$table}.{$column}");
        }
        return true;
    }

    /**
     * 5 -> 4: Proxmox servers go first (their IPs are unlinked, guests and rows deleted), then the
     * v5 columns, so no Proxmox row is ever left behind looking like a Virtualizor one.
     */
    /**
     * Version 4 has no place for Proxmox servers, their sealed tokens, guests' IP overrides or their
     * links, and a sync cannot bring them back, so the downgrade refuses while any server is left.
     */
    private static function assertV5Reversible(callable $say): void
    {
        $rows = Tenant::system(static fn (): array => Database::all(
            "SELECT t.slug, COUNT(*) AS n FROM virtualizor_servers s LEFT JOIN tenants t ON t.id = s.tenant_id
             WHERE s.provider <> 'virtualizor' GROUP BY s.tenant_id, t.slug ORDER BY s.tenant_id"
        ));
        if ($rows) {
            $say('  Proxmox VE servers are still configured:');
            foreach ($rows as $r) {
                $say('    tenant ' . ($r['slug'] ?? '?') . ": {$r['n']} server(s)");
            }
            throw new RuntimeException('Refusing to reverse schema version 5: Proxmox VE servers exist. Remove them on the Proxmox VE page (this unlinks their IPs) and run again.');
        }
    }

    private static function downV5(callable $say): void
    {
        $say('→ Reversing schema version 5 (Proxmox VE)...');
        Tenant::system(static fn () => Database::transaction(static function () use ($say): void {
            $settings = Database::run("DELETE FROM tenant_settings WHERE `key` LIKE 'proxmox\\_%'")->changes;
            if ($settings) {
                $say("  deleted {$settings} Proxmox tenant setting(s)");
            }
        }));
        foreach (array_reverse(self::V5_COLUMNS) as [$table, $column]) {
            if (self::columnExists($table, $column)) {
                Database::exec("ALTER TABLE {$table} DROP COLUMN {$column}");
                $say("  dropped column {$table}.{$column}");
            }
        }
        self::stamp(4);
        $say('✓ Schema is at version 4.');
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

    private static function stamp(int $version): void
    {
        Database::run(
            "INSERT INTO schema_meta (name, value) VALUES ('version', ?)
             ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = CURRENT_TIMESTAMP",
            [(string) $version]
        );
    }

    /**
     * Creates the tables schema.sql has and the database lacks. A new table's foreign key to a
     * table that exists in an older shape (no tenant_id or no matching key yet) cannot be created
     * before TenancyMigration::up(), so it is left out and returned in $deferred to add after.
     *
     * @param list<array{string, string, string}> $deferred [table, constraint name, clause]
     */
    private static function applySchemaFile(array &$deferred): int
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
            if (preg_match('/^CREATE TABLE IF NOT EXISTS\s+`?(\w+)`?/i', $statement, $m) && !Database::tableExists($m[1])) {
                $statement = self::deferForeignKeys($m[1], $statement, $deferred);
            }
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

    /** @param list<array{string, string, string}> $deferred */
    private static function deferForeignKeys(string $table, string $statement, array &$deferred): string
    {
        $pattern = '/,\s*(CONSTRAINT\s+`?(\w+)`?\s+FOREIGN KEY\s*\([^)]*\)\s*REFERENCES\s+`?(\w+)`?\s*\(([^)]*)\)[^,)]*)/i';
        return (string) preg_replace_callback($pattern, static function (array $m) use ($table, &$deferred): string {
            [$whole, $clause, $name, $parent, $columns] = $m;
            if (!Database::tableExists($parent) || self::hasKeyOn($parent, array_map(
                static fn (string $c): string => trim($c, " `\n\r\t"),
                explode(',', $columns)
            ))) {
                return $whole;
            }
            $deferred[] = [$table, $name, trim((string) preg_replace('/\s+/', ' ', $clause))];
            return '';
        }, $statement);
    }

    /** @param list<string> $columns */
    private static function hasKeyOn(string $table, array $columns): bool
    {
        $rows = Database::all(
            'SELECT INDEX_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.STATISTICS
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY INDEX_NAME, SEQ_IN_INDEX',
            [$table]
        );
        $indexes = [];
        foreach ($rows as $row) {
            $indexes[$row['INDEX_NAME']][] = strtolower((string) $row['COLUMN_NAME']);
        }
        $want = array_map('strtolower', $columns);
        foreach ($indexes as $cols) {
            if (array_slice($cols, 0, count($want)) === $want) {
                return true;
            }
        }
        return false;
    }

    private static function foreignKeyExists(string $table, string $name): bool
    {
        return (bool) Database::get(
            "SELECT CONSTRAINT_NAME FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS
             WHERE CONSTRAINT_SCHEMA = DATABASE() AND TABLE_NAME = ? AND CONSTRAINT_NAME = ? AND CONSTRAINT_TYPE = 'FOREIGN KEY'",
            [$table, $name]
        );
    }

    private static function columnExists(string $table, string $column): bool
    {
        return Database::get(
            'SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
            [$table, $column]
        ) !== null;
    }
}
