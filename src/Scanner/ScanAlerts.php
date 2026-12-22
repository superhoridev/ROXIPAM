<?php

declare(strict_types=1);

namespace App\Scanner;

use App\Notify\DeliveryConfig;
use App\Support\Audit;
use App\Support\Database;

/**
 * One notification when a scan ends, by the tenant's `scan_alerts` choice (Settings > Notification
 * delivery): off (the default), failed scans only, or every scan. Called once a job has reached its
 * final status; repeated scans of one target share a group.
 */
final class ScanAlerts
{
    public static function finished(int $jobId): void
    {
        try {
            $mode = DeliveryConfig::load()['scan_alerts'];
            if ($mode !== 'all' && $mode !== 'failed') {
                return;
            }
            $job = Database::get('SELECT id, target, scan_type, status, progress_text, error_message FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$jobId]);
            if ($job === null) {
                return;
            }
            $target = (string) $job['target'];
            $url = "/scan?id={$jobId}";
            if ($job['status'] === 'failed') {
                $why = trim((string) $job['error_message']);
                Audit::notify('scan_failed', mb_strcut("Scan of {$target} failed", 0, 255), mb_strcut("Scan #{$jobId} ({$job['scan_type']}): " . ($why !== '' ? $why : 'no reason recorded'), 0, 1000), 'warning', $url, "scan:job:{$target}", $target);
            } elseif ($job['status'] === 'completed' && $mode === 'all') {
                Audit::notify('scan_completed', mb_strcut("Scan of {$target} completed", 0, 255), mb_strcut("Scan #{$jobId} ({$job['scan_type']}): " . $job['progress_text'], 0, 1000), 'success', $url, "scan:job:{$target}", $target);
            }
        } catch (\Throwable $e) {
            error_log('[Scan alerts] ' . $e->getMessage());
        }
    }
}
