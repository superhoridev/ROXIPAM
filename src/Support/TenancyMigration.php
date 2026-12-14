<?php

declare(strict_types=1);

namespace App\Support;

use RuntimeException;

/**
 * Schema version 2: tenants. Adds tenant_id, the per-tenant keys and the composite
 * (tenant_id, parent_id) foreign keys to every tenant table, puts every existing row in the
 * default tenant and moves the tenant settings out of `settings`. down() reverses all of it.
 *
 * Every step checks INFORMATION_SCHEMA before it acts, so a run that is interrupted or
 * repeated picks up where it stopped. database/schema.sql creates the same structure on a
 * fresh install; tests/tenancy-migration-check.php compares the two.
 */
final class TenancyMigration
{
    /**
     * Parent before child. Per table:
     *   after     column that tenant_id follows (null: first)
     *   nullable  tenant_id stays NULL-able (audit_log: NULL marks a platform event)
     *   tenant_fk FOREIGN KEY (tenant_id) REFERENCES tenants (id)
     *   unique_id UNIQUE (tenant_id, id), which composite foreign keys reference
     *   swap      old unique or primary key => [old definition, new name, new columns]
     *   keys      new name => columns
     *   fks       old single-column FK => [column, parent, ON DELETE rule, composite FK name]
     */
    public const TABLES = [
        'ip_groups' => ['tenant_fk' => true, 'unique_id' => true,
            'swap' => ['name' => ['UNIQUE KEY `name` (`name`)', 'uniq_group_tenant_name', 'tenant_id, name']]],
        'users' => ['tenant_fk' => true, 'unique_id' => true],
        'api_keys' => ['keys' => ['idx_apikey_t_user' => 'tenant_id, user_id'],
            'fks' => ['fk_apikey_user' => ['user_id', 'users', 'CASCADE', 'fk_apikey_user_t']]],
        'roles' => ['tenant_fk' => true,
            'swap' => ['uniq_role_name' => ['UNIQUE KEY `uniq_role_name` (`name`)', 'uniq_role_tenant_name', 'tenant_id, name']]],
        'role_permissions' => ['tenant_fk' => true,
            'swap' => ['uniq_role_res_act' => ['UNIQUE KEY `uniq_role_res_act` (`role`, `resource`, `action`)', 'uniq_roleperm_tenant', 'tenant_id, role, resource, action']]],
        'subnets' => ['tenant_fk' => true, 'unique_id' => true,
            'swap' => ['cidr' => ['UNIQUE KEY `cidr` (`cidr`)', 'uniq_subnet_tenant_cidr', 'tenant_id, cidr']]],
        'ip_addresses' => ['unique_id' => true,
            'keys' => ['idx_ip_t_subnet' => 'tenant_id, subnet_id', 'idx_ip_tenant_ip' => 'tenant_id, ip'],
            'fks' => ['fk_ip_subnet' => ['subnet_id', 'subnets', 'CASCADE', 'fk_ip_subnet_t']]],
        'ip_history' => [
            'keys' => ['idx_history_t_ip' => 'tenant_id, ip_id', 'idx_history_tenant_created' => 'tenant_id, created_at'],
            'fks' => ['fk_history_ip' => ['ip_id', 'ip_addresses', 'CASCADE', 'fk_history_ip_t']]],
        'tags' => ['tenant_fk' => true, 'unique_id' => true,
            'swap' => ['name' => ['UNIQUE KEY `name` (`name`)', 'uniq_tag_tenant_name', 'tenant_id, name']]],
        'ip_tags' => [
            'keys' => ['idx_iptag_t_ip' => 'tenant_id, ip_id', 'idx_iptag_t_tag' => 'tenant_id, tag_id'],
            'fks' => [
                'fk_iptag_ip' => ['ip_id', 'ip_addresses', 'CASCADE', 'fk_iptag_ip_t'],
                'fk_iptag_tag' => ['tag_id', 'tags', 'CASCADE', 'fk_iptag_tag_t'],
            ]],
        'ip_group_members' => [
            'keys' => ['idx_igm_t_group' => 'tenant_id, group_id', 'idx_igm_t_ip' => 'tenant_id, ip_id'],
            'fks' => [
                'fk_igm_group' => ['group_id', 'ip_groups', 'CASCADE', 'fk_igm_group_t'],
                'fk_igm_ip' => ['ip_id', 'ip_addresses', 'CASCADE', 'fk_igm_ip_t'],
            ]],
        'custom_ports' => ['tenant_fk' => true,
            'swap' => ['port' => ['UNIQUE KEY `port` (`port`)', 'uniq_port_tenant_port', 'tenant_id, port']]],
        'ping_targets' => [
            'keys' => ['idx_pingtarget_t_ip' => 'tenant_id, ip_id'],
            'fks' => ['fk_pingtarget_ip' => ['ip_id', 'ip_addresses', 'CASCADE', 'fk_pingtarget_ip_t']]],
        'ping_history' => [
            'keys' => ['idx_pinghist_t_ip' => 'tenant_id, ip_id'],
            'fks' => ['fk_pinghist_ip' => ['ip_id', 'ip_addresses', 'CASCADE', 'fk_pinghist_ip_t']]],
        'scan_jobs' => ['tenant_fk' => true, 'unique_id' => true,
            'keys' => ['idx_scan_tenant_status' => 'tenant_id, status']],
        'scan_assignments' => ['unique_id' => true,
            'keys' => ['idx_assignment_t_job' => 'tenant_id, job_id'],
            'fks' => ['fk_assignment_job' => ['job_id', 'scan_jobs', 'CASCADE', 'fk_assignment_job_t']]],
        'scan_observations' => [
            'keys' => ['idx_observation_t_assignment' => 'tenant_id, assignment_id', 'idx_observation_t_job' => 'tenant_id, job_id'],
            'fks' => [
                'fk_observation_assignment' => ['assignment_id', 'scan_assignments', 'CASCADE', 'fk_observation_assignment_t'],
                'fk_observation_job' => ['job_id', 'scan_jobs', 'CASCADE', 'fk_observation_job_t'],
            ]],
        'scanner_nodes' => ['tenant_fk' => true, 'unique_id' => true,
            'swap' => ['uniq_scanner_name' => ['UNIQUE KEY `uniq_scanner_name` (`name`)', 'uniq_scanner_tenant_name', 'tenant_id, name']]],
        'scanner_deploys' => [
            'keys' => ['idx_deploy_t_node' => 'tenant_id, node_id'],
            'fks' => ['fk_deploy_node' => ['node_id', 'scanner_nodes', 'CASCADE', 'fk_deploy_node_t']]],
        'scanner_perspectives' => ['after' => null,
            'keys' => ['idx_perspective_t_subnet' => 'tenant_id, subnet_id'],
            'fks' => ['fk_perspective_subnet' => ['subnet_id', 'subnets', 'CASCADE', 'fk_perspective_subnet_t']]],
        'scanner_ip_perspectives' => ['after' => null, 'tenant_fk' => true,
            'swap' => ['PRIMARY' => ['PRIMARY KEY (`node_id`, `ip`)', 'PRIMARY', 'tenant_id, node_id, ip']],
            'keys' => ['idx_ip_perspective_node' => 'node_id']],
        'exposure_rules' => ['tenant_fk' => true,
            'keys' => ['idx_rule_t_subnet' => 'tenant_id, subnet_id'],
            'fks' => ['fk_rule_subnet' => ['subnet_id', 'subnets', 'CASCADE', 'fk_rule_subnet_t']]],
        'exposure_findings' => ['tenant_fk' => true,
            'swap' => ['uniq_finding' => ['UNIQUE KEY `uniq_finding` (`ip`, `proto`, `port`, `kind`)', 'uniq_finding_tenant', 'tenant_id, ip, proto, port, kind']],
            'keys' => ['idx_finding_tenant_state' => 'tenant_id, state, severity']],
        'exposure_ports' => ['after' => null, 'tenant_fk' => true,
            'swap' => ['PRIMARY' => ['PRIMARY KEY (`ip`, `proto`, `port`)', 'PRIMARY', 'tenant_id, ip, proto, port']]],
        'exposure_hosts' => ['after' => null, 'tenant_fk' => true,
            'swap' => ['PRIMARY' => ['PRIMARY KEY (`ip`)', 'PRIMARY', 'tenant_id, ip']]],
        'virtualizor_servers' => ['tenant_fk' => true, 'unique_id' => true],
        'virtualizor_vps' => [
            'keys' => ['idx_virt_vps_t_server' => 'tenant_id, server_id'],
            'fks' => ['fk_virt_vps_server' => ['server_id', 'virtualizor_servers', 'CASCADE', 'fk_virt_vps_server_t']]],
        'notifications' => ['tenant_fk' => true,
            'keys' => ['idx_notif_tenant_group' => 'tenant_id, group_key', 'idx_notif_tenant_occ' => 'tenant_id, occurrence_id, last_event_at']],
        'notification_groups' => ['after' => 'occurrence_id', 'tenant_fk' => true,
            'keys' => ['idx_ngroups_tenant_last' => 'tenant_id, last_at, head_id', 'idx_ngroups_tenant_unread' => 'tenant_id, unread, unread_rank']],
        'audit_log' => ['nullable' => true, 'tenant_fk' => true,
            'keys' => ['idx_audit_tenant_created' => 'tenant_id, created_at']],
        'domains' => ['tenant_fk' => true,
            'keys' => ['idx_domain_tenant' => 'tenant_id']],
    ];

    /** @param callable(string): void $say */
    public static function up(callable $say): void
    {
        $default = self::defaultTenant($say);
        $fillNullable = Migrator::storedVersion() < 2;

        foreach (self::TABLES as $table => $def) {
            self::upTable($table, $def, $default, $fillNullable, $say);
        }

        if (!self::columnExists('users', 'is_super_admin')) {
            Database::exec('ALTER TABLE users ADD COLUMN is_super_admin TINYINT(1) NOT NULL DEFAULT 0 AFTER role');
            $n = Database::run("UPDATE users SET is_super_admin = 1 WHERE role = 'admin'")->changes;
            $say("  added users.is_super_admin ({$n} admin(s) marked super-admin)");
        }

        if ($default !== null) {
            self::moveSettingsUp($default, $say);
        }
    }

    /** Throws, listing them, while a tenant other than the default owns rows: version 2 cannot be reversed then. */
    public static function assertReversible(callable $say): void
    {
        $default = Tenant::defaultIdOrNull();
        $foreign = self::foreignRows($default);
        if ($foreign) {
            $say('  rows owned by a tenant other than the default (id ' . ($default ?? 'none') . '):');
            foreach ($foreign as $table => $n) {
                $say("    {$table}: {$n}");
            }
            throw new RuntimeException('Refusing to reverse schema version 2: other tenants own rows. Move or delete them first.');
        }
    }

    /**
     * Reverses up(). Refuses while any tenant other than the default owns a row.
     *
     * @param callable(string): void $say
     */
    public static function down(callable $say): void
    {
        if (!Database::tableExists('tenants')) {
            $say('  no tenants table: already at schema version 1');
            return;
        }
        $default = Tenant::defaultIdOrNull();
        self::assertReversible($say);

        $tables = array_reverse(self::TABLES, true);
        foreach ($tables as $table => $def) {
            $drop = [];
            foreach ($def['fks'] ?? [] as $old => $fk) {
                if (self::fkExists($table, $fk[3])) {
                    $drop[] = "DROP FOREIGN KEY `{$fk[3]}`";
                }
            }
            if (!empty($def['tenant_fk']) && self::fkExists($table, "fk_{$table}_tenant")) {
                $drop[] = "DROP FOREIGN KEY `fk_{$table}_tenant`";
            }
            if ($drop) {
                Database::exec("ALTER TABLE `{$table}` " . implode(', ', $drop));
            }
        }
        foreach ($tables as $table => $def) {
            self::downTable($table, $def, $say);
        }

        if (self::columnExists('users', 'is_super_admin')) {
            Database::exec('ALTER TABLE users DROP COLUMN is_super_admin');
            $say('  dropped users.is_super_admin');
        }

        if (Database::tableExists('tenant_settings')) {
            if ($default !== null) {
                Database::transaction(static function () use ($default, $say): void {
                    $n = Database::run(
                        'INSERT INTO settings (`key`, value) SELECT `key`, value FROM tenant_settings WHERE tenant_id = ?
                         ON DUPLICATE KEY UPDATE value = VALUES(value)',
                        [$default]
                    )->changes;
                    Database::run('DELETE FROM tenant_settings WHERE tenant_id = ?', [$default]);
                    $say("  moved the default tenant's settings back into settings ({$n} row changes)");
                });
            }
            Database::exec('DROP TABLE tenant_settings');
        }
        Database::exec('DROP TABLE tenants');
        $say('  dropped tenant_settings and tenants');
    }

    /** @return array<string, int> rows per table owned by a tenant other than $default */
    public static function foreignRows(?int $default): array
    {
        $out = [];
        foreach (array_merge(array_keys(self::TABLES), ['tenant_settings']) as $table) {
            if (!Database::tableExists($table) || !self::columnExists($table, 'tenant_id')) {
                continue;
            }
            $n = (int) Database::scalar(
                "SELECT COUNT(*) FROM `{$table}` WHERE tenant_id IS NOT NULL AND tenant_id <> ?",
                [$default ?? 0]
            );
            if ($n > 0) {
                $out[$table] = $n;
            }
        }
        return $out;
    }

    /**
     * The default tenant, created when the install has rows in any tenant table and no tenant
     * yet. Named after branding_footer_text, else branding_site_name, else "Default". A fresh
     * install has no rows: /setup or bin/create-admin.php creates its tenant instead.
     */
    private static function defaultTenant(callable $say): ?int
    {
        $id = Tenant::defaultIdOrNull();
        if ($id !== null) {
            return $id;
        }
        if ((int) Database::scalar('SELECT COUNT(*) FROM tenants') > 0) {
            throw new RuntimeException('Tenants exist but none is the default (tenants.is_default = 1); mark one before migrating.');
        }
        $hasRows = false;
        foreach (array_keys(self::TABLES) as $table) {
            if (Database::tableExists($table) && Database::scalar("SELECT 1 FROM `{$table}` LIMIT 1") !== null) {
                $hasRows = true;
                break;
            }
        }
        if (!$hasRows) {
            return null;
        }
        $name = 'Default';
        foreach (['branding_footer_text', 'branding_site_name'] as $key) {
            $value = trim((string) Database::scalar('SELECT value FROM settings WHERE `key` = ?', [$key], ''));
            if ($value !== '') {
                $name = mb_substr($value, 0, 191);
                break;
            }
        }
        $id = Tenants::create($name, true, true);
        $say("  created the default tenant \"{$name}\" (id {$id}, slug " . Tenants::slugFor($name) . ')');
        return $id;
    }

    /** $fillNullable: still upgrading from version 1, so NULL in a nullable tenant_id is not yet a platform event. */
    private static function upTable(string $table, array $def, ?int $default, bool $fillNullable, callable $say): void
    {
        $nullable = !empty($def['nullable']);
        if (!self::columnExists($table, 'tenant_id')) {
            $after = array_key_exists('after', $def) ? $def['after'] : 'id';
            $position = $after === null ? 'FIRST' : "AFTER `{$after}`";
            Database::exec("ALTER TABLE `{$table}` ADD COLUMN tenant_id INT NULL {$position}");
        }
        $isNullable = self::columnNullable($table, 'tenant_id');
        if ($isNullable && $default !== null && (!$nullable || $fillNullable)) {
            Database::run("UPDATE `{$table}` SET tenant_id = ? WHERE tenant_id IS NULL", [$default]);
        }

        $clauses = [];
        if ($isNullable && !$nullable) {
            $clauses[] = 'MODIFY tenant_id INT NOT NULL';
        }
        foreach ($def['swap'] ?? [] as $old => [$oldDef, $new, $cols]) {
            if ($old === 'PRIMARY') {
                if (self::primaryColumns($table) !== self::cols($cols)) {
                    $clauses[] = 'DROP PRIMARY KEY';
                    $clauses[] = 'ADD PRIMARY KEY (' . self::quoteCols($cols) . ')';
                }
                continue;
            }
            if (self::indexExists($table, $old)) {
                $clauses[] = "DROP INDEX `{$old}`";
            }
            if (!self::indexExists($table, $new)) {
                $clauses[] = "ADD UNIQUE KEY `{$new}` (" . self::quoteCols($cols) . ')';
            }
        }
        if (!empty($def['unique_id']) && !self::indexExists($table, "uniq_{$table}_tenant_id")) {
            $clauses[] = "ADD UNIQUE KEY `uniq_{$table}_tenant_id` (`tenant_id`, `id`)";
        }
        foreach ($def['keys'] ?? [] as $name => $cols) {
            if (!self::indexExists($table, $name)) {
                $clauses[] = "ADD KEY `{$name}` (" . self::quoteCols($cols) . ')';
            }
        }
        foreach ($def['fks'] ?? [] as $old => [$col, $parent, $onDelete, $new]) {
            if (self::fkExists($table, $old)) {
                $clauses[] = "DROP FOREIGN KEY `{$old}`";
            }
            if (!self::fkExists($table, $new)) {
                $clauses[] = "ADD CONSTRAINT `{$new}` FOREIGN KEY (`tenant_id`, `{$col}`) REFERENCES `{$parent}` (`tenant_id`, `id`) ON DELETE {$onDelete} ON UPDATE CASCADE";
            }
        }
        if (!empty($def['tenant_fk']) && !self::fkExists($table, "fk_{$table}_tenant")) {
            $clauses[] = "ADD CONSTRAINT `fk_{$table}_tenant` FOREIGN KEY (`tenant_id`) REFERENCES `tenants` (`id`)";
        }
        if ($clauses) {
            $started = microtime(true);
            Database::exec("ALTER TABLE `{$table}` " . implode(', ', $clauses));
            $say(sprintf('  %s: tenant_id, keys and foreign keys (%.2fs)', $table, microtime(true) - $started));
        }
    }

    private static function downTable(string $table, array $def, callable $say): void
    {
        if (!self::columnExists($table, 'tenant_id')) {
            return;
        }
        $clauses = [];
        foreach ($def['keys'] ?? [] as $name => $_) {
            if (self::indexExists($table, $name)) {
                $clauses[] = "DROP INDEX `{$name}`";
            }
        }
        if (!empty($def['unique_id']) && self::indexExists($table, "uniq_{$table}_tenant_id")) {
            $clauses[] = "DROP INDEX `uniq_{$table}_tenant_id`";
        }
        foreach ($def['swap'] ?? [] as $old => [$oldDef, $new, $cols]) {
            if ($old === 'PRIMARY') {
                preg_match('/\((.*)\)/', $oldDef, $m);
                if (self::primaryColumns($table) !== self::cols(str_replace('`', '', $m[1]))) {
                    $clauses[] = 'DROP PRIMARY KEY';
                    $clauses[] = 'ADD ' . $oldDef;
                }
                continue;
            }
            if (self::indexExists($table, $new)) {
                $clauses[] = "DROP INDEX `{$new}`";
            }
            if (!self::indexExists($table, $old)) {
                $clauses[] = 'ADD ' . $oldDef;
            }
        }
        foreach ($def['fks'] ?? [] as $old => [$col, $parent, $onDelete]) {
            if (!self::fkExists($table, $old)) {
                $clauses[] = "ADD CONSTRAINT `{$old}` FOREIGN KEY (`{$col}`) REFERENCES `{$parent}` (`id`) ON DELETE {$onDelete}";
            }
        }
        $clauses[] = 'DROP COLUMN tenant_id';
        $started = microtime(true);
        Database::exec("ALTER TABLE `{$table}` " . implode(', ', $clauses));
        $say(sprintf('  %s: back to schema version 1 (%.2fs)', $table, microtime(true) - $started));
    }

    private static function moveSettingsUp(int $default, callable $say): void
    {
        $system = SystemSettings::keys();
        if (Migrator::storedVersion() >= 2) {
            $system = [...$system, ...SystemSettings::RETIRED];
        }
        $marks = implode(', ', array_fill(0, count($system), '?'));
        $moving = (int) Database::scalar("SELECT COUNT(*) FROM settings WHERE `key` NOT IN ({$marks})", $system);
        if ($moving === 0) {
            return;
        }
        Database::transaction(static function () use ($default, $system, $marks): void {
            Database::run(
                "INSERT INTO tenant_settings (tenant_id, `key`, value) SELECT ?, `key`, value FROM settings WHERE `key` NOT IN ({$marks})
                 ON DUPLICATE KEY UPDATE value = VALUES(value)",
                array_merge([$default], $system)
            );
            Database::run("DELETE FROM settings WHERE `key` NOT IN ({$marks})", $system);
        });
        $say("  moved {$moving} tenant setting(s) from settings to tenant_settings");
    }

    private static function cols(string $cols): array
    {
        return array_map('trim', explode(',', $cols));
    }

    private static function quoteCols(string $cols): string
    {
        return implode(', ', array_map(static fn (string $c) => "`{$c}`", self::cols($cols)));
    }

    private static function columnExists(string $table, string $column): bool
    {
        return Database::get(
            'SELECT 1 AS ok FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
            [$table, $column]
        ) !== null;
    }

    private static function columnNullable(string $table, string $column): bool
    {
        return Database::scalar(
            'SELECT IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
            [$table, $column]
        ) === 'YES';
    }

    private static function indexExists(string $table, string $index): bool
    {
        return Database::get(
            'SELECT 1 AS ok FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ? LIMIT 1',
            [$table, $index]
        ) !== null;
    }

    /** @return list<string> */
    private static function primaryColumns(string $table): array
    {
        return array_column(Database::all(
            "SELECT COLUMN_NAME AS c FROM INFORMATION_SCHEMA.STATISTICS
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = 'PRIMARY' ORDER BY SEQ_IN_INDEX",
            [$table]
        ), 'c');
    }

    private static function fkExists(string $table, string $name): bool
    {
        return Database::get(
            "SELECT 1 AS ok FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS
             WHERE CONSTRAINT_SCHEMA = DATABASE() AND TABLE_NAME = ? AND CONSTRAINT_NAME = ? AND CONSTRAINT_TYPE = 'FOREIGN KEY'",
            [$table, $name]
        ) !== null;
    }
}
