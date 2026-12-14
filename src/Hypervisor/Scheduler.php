<?php

declare(strict_types=1);

namespace App\Hypervisor;

use App\Support\Database;
use App\Support\Tenant;

/**
 * Called from bin/worker.php's loop, outside any tenant. For each active tenant and each provider,
 * starts a sync when that tenant's interval has passed since the provider's last run started
 * (manual or scheduled), in a forked child when pcntl is available so a slow hypervisor never
 * stalls the scan queue. Overlap is prevented twice: one child per provider and tenant at a time
 * here, and each provider's per-tenant MySQL named lock across every process.
 */
final class Scheduler
{
    /** @var array<string, int> "provider:tenant" => pid of its running sync child */
    private static array $children = [];

    /** @return list<SyncProvider> */
    public static function providers(): array
    {
        return [new \App\Virtualizor\Provider(), new \App\Proxmox\Provider()];
    }

    /** @param list<SyncProvider>|null $providers */
    public static function tick(bool $canFork, ?array $providers = null): void
    {
        $providers ??= self::providers();
        foreach (self::$children as $slot => $pid) {
            $res = pcntl_waitpid($pid, $status, WNOHANG);
            if ($res !== 0) {
                unset(self::$children[$slot]);
            }
        }
        foreach ($providers as $provider) {
            foreach (Tenant::activeIds() as $tenant) {
                $slot = $provider->key() . ':' . $tenant;
                if (isset(self::$children[$slot])) {
                    continue;
                }
                try {
                    Tenant::run($tenant, static fn () => self::tickTenant($provider, $tenant, $slot, $canFork));
                } catch (\Throwable $e) {
                    echo "[Worker] {$provider->label()} scheduler error for tenant {$tenant}: " . get_class($e) . "\n";
                    error_log("[{$provider->label()}] scheduler failed for tenant {$tenant}: " . $e->getMessage());
                }
            }
        }
    }

    private static function tickTenant(SyncProvider $provider, int $tenant, string $slot, bool $canFork): void
    {
        if (!$provider->due() || !$provider->hasServers() || !$provider->lockFree()) {
            return;
        }
        $provider->markStarted();

        if (!$canFork) {
            self::runOnce($provider, $tenant);
            return;
        }
        Database::disconnect();
        $pid = pcntl_fork();
        if ($pid === -1) {
            self::runOnce($provider, $tenant);
        } elseif ($pid === 0) {
            self::runOnce($provider, $tenant);
            exit(0);
        } else {
            self::$children[$slot] = $pid;
            echo "[Worker] {$provider->label()} sync for tenant {$tenant} started in child pid {$pid}\n";
        }
    }

    private static function runOnce(SyncProvider $provider, int $tenant): void
    {
        try {
            $r = $provider->run('schedule');
            if (!empty($r['busy'])) {
                echo "[Worker] {$provider->label()} sync for tenant {$tenant} skipped: another sync is running\n";
                return;
            }
            echo "[Worker] {$provider->label()} sync for tenant {$tenant} done: " . $provider->describe($r) . "\n";
        } catch (\Throwable $e) {
            echo "[Worker] {$provider->label()} sync error for tenant {$tenant}: " . get_class($e) . "\n";
            error_log("[{$provider->label()}] scheduled sync failed for tenant {$tenant}: " . $e->getMessage());
        }
    }
}
