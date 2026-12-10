<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Support\Database;
use App\Support\Settings;
use App\Support\Tenant;

/**
 * Called from bin/worker.php's loop, outside any tenant. For each active tenant, starts a sync
 * when that tenant's interval has passed since its last run started (manual or scheduled), in a
 * forked child when pcntl is available so a slow hypervisor never stalls the scan queue. Overlap
 * is prevented twice: one child per tenant at a time here, and Sync's per-tenant MySQL named lock
 * across every process.
 */
final class Scheduler
{
    /** @var array<int, int> tenant id => pid of its running sync child */
    private static array $children = [];

    /** Whether the current tenant's sync is due. */
    public static function due(): bool
    {
        $interval = Sync::intervalMinutes();
        if ($interval === 0) {
            return false;
        }
        $last = Settings::get('virtualizor_sync_started_at');
        $lastTs = $last ? strtotime($last) : false;
        return $lastTs === false || (time() - $lastTs) >= $interval * 60;
    }

    public static function tick(bool $canFork): void
    {
        foreach (self::$children as $tenant => $pid) {
            $res = pcntl_waitpid($pid, $status, WNOHANG);
            if ($res !== 0) {
                unset(self::$children[$tenant]);
            }
        }
        foreach (Tenant::activeIds() as $tenant) {
            if (isset(self::$children[$tenant])) {
                continue;
            }
            try {
                Tenant::run($tenant, static fn () => self::tickTenant($tenant, $canFork));
            } catch (\Throwable $e) {
                echo "[Worker] Virtualizor scheduler error for tenant {$tenant}: " . get_class($e) . "\n";
                error_log("[Virtualizor] scheduler failed for tenant {$tenant}: " . $e->getMessage());
            }
        }
    }

    private static function tickTenant(int $tenant, bool $canFork): void
    {
        if (!self::due() || !Servers::rows() || !Sync::lockFree()) {
            return;
        }
        Settings::set('virtualizor_sync_started_at', gmdate('c'));

        if (!$canFork) {
            self::runOnce($tenant);
            return;
        }
        Database::disconnect();
        $pid = pcntl_fork();
        if ($pid === -1) {
            self::runOnce($tenant);
        } elseif ($pid === 0) {
            self::runOnce($tenant);
            exit(0);
        } else {
            self::$children[$tenant] = $pid;
            echo "[Worker] Virtualizor sync for tenant {$tenant} started in child pid {$pid}\n";
        }
    }

    private static function runOnce(int $tenant): void
    {
        try {
            $r = Sync::run('schedule');
            if (!empty($r['busy'])) {
                echo "[Worker] Virtualizor sync for tenant {$tenant} skipped: another sync is running\n";
                return;
            }
            $parts = array_map(static fn ($s) => "{$s['name']}={$s['status']}({$s['vps']} VPS)", $r['servers'] ?? []);
            echo "[Worker] Virtualizor sync for tenant {$tenant} done: " . implode(' ', $parts) . "\n";
        } catch (\Throwable $e) {
            echo "[Worker] Virtualizor sync error for tenant {$tenant}: " . get_class($e) . "\n";
            error_log("[Virtualizor] scheduled sync failed for tenant {$tenant}: " . $e->getMessage());
        }
    }
}
