<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Support\Database;
use App\Support\Tenant;

/**
 * Columns on ip_addresses and the one-time move of existing links to server ids. Idempotent:
 * safe on every migrate.php run.
 */
final class Migration
{
    /** $tenant: the default tenant, which owns the .env servers without a VIRTUALIZOR_{n}_TENANT; null before one exists. */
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

        if ($tenant === null) {
            $say('  virtualizor: no tenant yet, .env servers are added once the first admin exists');
            return;
        }
        $tenants = array_map('intval', array_column(Database::all('SELECT id FROM tenants ORDER BY id'), 'id'));
        foreach ($tenants as $id) {
            Tenant::run($id, static function () use ($say, $id, $tenant, $tenants): void {
                Servers::syncEnv();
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
}
