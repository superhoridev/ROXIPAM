<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Support\Database;

/**
 * Columns on ip_addresses and the one-time move of existing links to server ids. Idempotent:
 * safe on every migrate.php run.
 */
final class Migration
{
    public static function apply(callable $say): void
    {
        $columns = [
            'virt_server_id'   => 'INT NULL',
            'virt_orphaned_at' => 'DATETIME NULL',
        ];
        foreach ($columns as $col => $def) {
            $exists = Database::get(
                "SELECT 1 AS ok FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ip_addresses' AND COLUMN_NAME = ?",
                [$col]
            );
            if (!$exists) {
                Database::exec("ALTER TABLE ip_addresses ADD COLUMN {$col} {$def}");
                $say("  added column ip_addresses.{$col}");
            }
        }
        $idx = Database::get(
            "SELECT 1 AS ok FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ip_addresses' AND INDEX_NAME = 'idx_ip_virt_server'"
        );
        if (!$idx) {
            Database::exec('ALTER TABLE ip_addresses ADD INDEX idx_ip_virt_server (virt_server_id)');
            $say('  added index ip_addresses.idx_ip_virt_server');
        }

        Servers::syncEnv();
        $assigned = Servers::backfillLinks();
        $unmatched = (int) Database::scalar(
            "SELECT COUNT(*) FROM ip_addresses WHERE virt_server_id IS NULL AND vmid IS NOT NULL AND vmid != ''",
            [],
            0
        );
        $say("  virtualizor: {$assigned} linked IP(s) assigned to a server id" . ($unmatched ? ", {$unmatched} link(s) match no configured server" : ''));
    }
}
