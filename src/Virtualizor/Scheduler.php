<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Hypervisor\Scheduler as HypervisorScheduler;
use App\Support\Settings;

/**
 * When the current tenant's Virtualizor sync is due. The worker loop itself lives in
 * App\Hypervisor\Scheduler, which ticks every provider (Virtualizor through Provider).
 */
final class Scheduler
{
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

    /** Ticks Virtualizor only; bin/worker.php ticks every provider through App\Hypervisor\Scheduler. */
    public static function tick(bool $canFork): void
    {
        HypervisorScheduler::tick($canFork, [new Provider()]);
    }
}
