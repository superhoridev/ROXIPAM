<?php

declare(strict_types=1);

namespace App\Scanner;

use App\Hypervisor\GuestAlerts;
use App\Support\Audit;
use App\Support\Database;

/**
 * Records one ping monitor probe for the current tenant and raises the notification its transition
 * calls for. An IP without a guest raises ping_failed / ping_recovered on every reachability change,
 * as it always has; an IP linked to a guest goes through GuestAlerts, which reads the guest's power
 * state now and keeps a stopped guest's IP out of the outage and flap counts.
 *
 * $target is a ping_targets row joined with its IP: ip_id, ip, hostname, vmid, guest_alert.
 */
final class PingRecorder
{
    public static function record(array $target, bool $reachable, ?int $latency): string
    {
        Database::run(
            'INSERT INTO ping_history (tenant_id, ip_id, latency, reachable) VALUES (@tenant, ?, ?, ?)',
            [$target['ip_id'], $reachable ? $latency : null, $reachable ? 1 : 0]
        );
        $prev = Database::get('SELECT reachable FROM ping_history WHERE tenant_id = @tenant AND ip_id = ? ORDER BY checked_at DESC, id DESC LIMIT 1 OFFSET 1', [$target['ip_id']]);
        $ip = (string) $target['ip'];
        $url = "/ip/detail?id={$target['ip_id']}";
        $down = static function (?array $guest) use ($target, $ip, $url): void {
            [$label, $power] = GuestAlerts::tag($guest);
            $name = $target['hostname'] ?: $ip;
            Audit::notify('ping_failed', "{$ip} unreachable", "{$name} failed ping" . GuestAlerts::suffix($guest), 'danger', $url, "ping:{$ip}", $ip, 'down', $label, $power);
        };
        $up = static function (?array $guest) use ($ip, $url, $latency): void {
            [$label, $power] = GuestAlerts::tag($guest);
            Audit::notify('ping_recovered', "{$ip} back online", "Latency: {$latency}ms" . GuestAlerts::suffix($guest), 'success', $url, "ping:{$ip}", $ip, 'up', $label, $power);
        };

        if (GuestAlerts::applies($target)) {
            $was = $prev === null || (int) $prev['reachable'] === 1;
            return GuestAlerts::evaluate((int) $target['ip_id'], $ip, $reachable, $was, $down, $up);
        }
        if ($reachable && $prev && (int) $prev['reachable'] === 0) {
            $up(null);
            return 'up';
        }
        if (!$reachable && (!$prev || (int) $prev['reachable'] === 1)) {
            $down(null);
            return 'down';
        }
        return 'none';
    }
}
