<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Support\Database;
use App\Support\Tenant;

/**
 * Columns on ip_addresses, the one-time move of existing links to server ids, and (schema
 * version 6) the end of .env-configured servers. Idempotent: safe on every migrate.php run.
 */
final class Migration
{
    /**
     * Marks a server that came from a .env slot before version 6 in its credentials column, so
     * --down 5 can give it back its slot. It is not a sealed value, so the server reads as
     * having no credentials until someone enters them.
     */
    public const ENV_SLOT_MARK = 'env-slot:';

    /** $tenant: the default tenant; null before one exists. */
    public static function apply(callable $say, ?int $tenant): void
    {
        $columns = [
            ['ip_addresses', 'virt_server_id', 'INT NULL'],
            ['ip_addresses', 'virt_orphaned_at', 'DATETIME NULL'],
            ['virtualizor_vps', 'cpu_percent', 'DECIMAL(7,2) NULL'],
            ['virtualizor_vps', 'ram_used_mb', 'INT NULL'],
            ['virtualizor_vps', 'disk_used_gb', 'DECIMAL(12,2) NULL'],
            ['virtualizor_vps', 'net_in', 'BIGINT NULL'],
            ['virtualizor_vps', 'net_out', 'BIGINT NULL'],
            ['virtualizor_vps', 'usage_at', 'DATETIME NULL'],
        ];
        foreach ($columns as [$table, $col, $def]) {
            $exists = Database::get(
                'SELECT 1 AS ok FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
                [$table, $col]
            );
            if (!$exists) {
                Database::exec("ALTER TABLE {$table} ADD COLUMN {$col} {$def}");
                $say("  added column {$table}.{$col}");
            }
        }
        $idx = Database::get(
            "SELECT 1 AS ok FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ip_addresses' AND INDEX_NAME = 'idx_ip_virt_server'"
        );
        if (!$idx) {
            Database::exec('ALTER TABLE ip_addresses ADD INDEX idx_ip_virt_server (virt_server_id)');
            $say('  added index ip_addresses.idx_ip_virt_server');
        }

        self::retireEnvSlots($say);

        if ($tenant === null) {
            return;
        }
        $tenants = array_map('intval', array_column(Database::all('SELECT id FROM tenants ORDER BY id'), 'id'));
        foreach ($tenants as $id) {
            Tenant::run($id, static function () use ($say, $id, $tenant, $tenants): void {
                if ($id !== $tenant && !Servers::rows()) {
                    return;
                }
                $assigned = Servers::backfillLinks();
                $unmatched = (int) Database::scalar(
                    "SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND virt_server_id IS NULL AND vmid IS NOT NULL AND vmid != ''",
                    [],
                    0
                );
                $who = count($tenants) > 1 ? "tenant {$id}: " : '';
                $say("  virtualizor: {$who}{$assigned} linked IP(s) assigned to a server id" . ($unmatched ? ", {$unmatched} link(s) match no configured server" : ''));
            });
        }
    }

    /**
     * Version 6: servers come from the database only. A row that still mirrors a .env slot keeps
     * its id, VPS records and IP links and becomes an ordinary server without credentials (its
     * slot kept in ENV_SLOT_MARK); env_slot and its unique key go, and `source` can only be 'ui'.
     */
    private static function retireEnvSlots(callable $say): void
    {
        if (self::columnExists('env_slot')) {
            $rows = Tenant::system(static function (): array {
                $rows = Database::all("SELECT id, name, env_slot FROM virtualizor_servers WHERE source <> 'ui' ORDER BY id");
                Database::run(
                    "UPDATE virtualizor_servers SET credentials = IF(env_slot IS NULL, NULL, CONCAT(?, env_slot)), source = 'ui' WHERE source <> 'ui'",
                    [self::ENV_SLOT_MARK]
                );
                return $rows;
            });
            $drop = self::indexExists('uniq_virt_env_slot') ? 'DROP INDEX uniq_virt_env_slot, ' : '';
            Database::exec("ALTER TABLE virtualizor_servers {$drop}DROP COLUMN env_slot");
            $say('  dropped column virtualizor_servers.env_slot');
            foreach ($rows as $r) {
                $say("  virtualizor: server '{$r['name']}' (id {$r['id']}) came from .env" . ($r['env_slot'] !== null ? " slot {$r['env_slot']}" : '')
                    . '; it keeps its VPS and IP links but has no API credentials until you edit it on the Virtualizor page (needs DEPLOY_SECRET_KEY)');
            }
        }
        if (!self::checkExists()) {
            Database::exec("ALTER TABLE virtualizor_servers ADD CONSTRAINT chk_virt_source CHECK (source = 'ui')");
            $say('  added check virtualizor_servers.chk_virt_source');
        }
    }

    /**
     * Reverses version 6: env_slot and its unique key come back and marked servers get their slot
     * again. Each step checks first, so a run interrupted half way resumes where it stopped.
     * False when there was nothing left to reverse.
     */
    public static function down(callable $say): bool
    {
        if (!Database::tableExists('virtualizor_servers')) {
            return false;
        }
        $check = self::checkExists();
        $column = self::columnExists('env_slot');
        $index = $column && self::indexExists('uniq_virt_env_slot');
        $marked = (int) Tenant::system(static fn () => Database::scalar(
            "SELECT COUNT(*) FROM virtualizor_servers WHERE credentials LIKE CONCAT(?, '%')",
            [self::ENV_SLOT_MARK]
        ));
        if (!$check && $column && $index && $marked === 0) {
            return false;
        }
        $say('→ Reversing schema version 6 (servers from the database only)...');
        if ($check) {
            Database::exec('ALTER TABLE virtualizor_servers DROP CONSTRAINT chk_virt_source');
        }
        if (!$column) {
            Database::exec('ALTER TABLE virtualizor_servers ADD COLUMN env_slot INT NULL AFTER source, ADD UNIQUE KEY uniq_virt_env_slot (env_slot)');
            $say('  added column virtualizor_servers.env_slot');
        } elseif (!$index) {
            Database::exec('ALTER TABLE virtualizor_servers ADD UNIQUE KEY uniq_virt_env_slot (env_slot)');
            $say('  added index virtualizor_servers.uniq_virt_env_slot');
        }
        $restored = Tenant::system(static fn (): int => Database::run(
            "UPDATE virtualizor_servers SET source = 'env', env_slot = CAST(SUBSTRING(credentials, ?) AS UNSIGNED), credentials = NULL
             WHERE credentials LIKE CONCAT(?, '%')",
            [strlen(self::ENV_SLOT_MARK) + 1, self::ENV_SLOT_MARK]
        )->changes);
        $say("  {$restored} server(s) back on their .env slot");
        return true;
    }

    private static function columnExists(string $column): bool
    {
        return (bool) Database::get(
            "SELECT 1 AS ok FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'virtualizor_servers' AND COLUMN_NAME = ?",
            [$column]
        );
    }

    private static function indexExists(string $index): bool
    {
        return (bool) Database::get(
            "SELECT 1 AS ok FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'virtualizor_servers' AND INDEX_NAME = ?",
            [$index]
        );
    }

    private static function checkExists(): bool
    {
        return (bool) Database::get(
            "SELECT 1 AS ok FROM INFORMATION_SCHEMA.CHECK_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = DATABASE() AND TABLE_NAME = 'virtualizor_servers' AND CONSTRAINT_NAME = 'chk_virt_source'"
        );
    }
}
