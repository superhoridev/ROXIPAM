<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Support\Database;
use App\Support\Settings;

/**
 * Called from bin/worker.php's loop. Starts a sync when the interval has passed since the last
 * run started (manual or scheduled), in a forked child when pcntl is available so a slow
 * hypervisor never stalls the scan queue. Overlap is prevented twice: one child at a time here,
 * and Sync's MySQL named lock across every process.
 */
final class Scheduler
{
    private static ?int $child = null;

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
        if (self::$child !== null) {
            $res = pcntl_waitpid(self::$child, $status, WNOHANG);
            if ($res === 0) {
                return;
            }
            self::$child = null;
        }
        if (!self::due() || !Servers::rows() || !Sync::lockFree()) {
            return;
        }
        Settings::set('virtualizor_sync_started_at', gmdate('c'));

        if (!$canFork) {
            self::runOnce();
            return;
        }
        Database::disconnect();
        $pid = pcntl_fork();
        if ($pid === -1) {
            self::runOnce();
        } elseif ($pid === 0) {
            self::runOnce();
            exit(0);
        } else {
            self::$child = $pid;
            echo "[Worker] Virtualizor sync started in child pid {$pid}\n";
        }
    }

    private static function runOnce(): void
    {
        try {
            $r = Sync::run('schedule');
            if (!empty($r['busy'])) {
                echo "[Worker] Virtualizor sync skipped: another sync is running\n";
                return;
            }
            $parts = array_map(static fn ($s) => "{$s['name']}={$s['status']}({$s['vps']} VPS)", $r['servers'] ?? []);
            echo '[Worker] Virtualizor sync done: ' . implode(' ', $parts) . "\n";
        } catch (\Throwable $e) {
            echo '[Worker] Virtualizor sync error: ' . get_class($e) . "\n";
            error_log('[Virtualizor] scheduled sync failed: ' . $e->getMessage());
        }
    }
}
