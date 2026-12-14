<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Hypervisor\GuestFeatures;

/**
 * Live figures and this month's usage series of one Virtualizor VPS, read on demand with two
 * Admin API calls (vs_status for the live state and usage, vps_stats for the series). Notes and
 * tags are ROXIPAM's own for Virtualizor: its Admin API can only change them through the full
 * edit-VPS call, which also rewrites disks, plans and network, so ROXIPAM never sends it.
 */
final class GuestDetail
{
    /** @return array<string, mixed> */
    public static function read(#[\SensitiveParameter] array $server, array $vps, string $timeframe): array
    {
        $out = self::blank($timeframe, 'live');
        $id = (string) $vps['vpsid'];
        if (!preg_match('/^[1-9][0-9]{0,9}$/', $id)) {
            return self::offline($vps, $timeframe, 'This VPS record has an invalid id; run a sync.');
        }
        $live = Client::liveStatus($server, $id);
        $out['calls']++;
        $e = $live['ok'] ? $live['entry'] : null;
        if ($e !== null) {
            $out['state'] = Parser::state([], $e);
            $out['cpu'] = $e['cpu_percent'] === null ? null : ['percent' => min(100000.0, $e['cpu_percent']), 'cores' => $vps['cores'] === null ? null : (int) $vps['cores']];
            $mb = static fn ($v) => $v === null || $v < 0 ? null : (float) $v * 1048576;
            $gb = static fn ($v) => $v === null || $v < 0 ? null : (float) $v * 1073741824;
            $out['ram'] = ['used' => $mb($e['ram_used_mb']), 'total' => $mb($e['ram_mb'] ?? $vps['ram_mb'])];
            $out['disk'] = ['used' => $gb($e['disk_used_gb']), 'total' => $gb($e['disk_gb'] ?? $vps['disk_gb'])];
            $out['net'] = ['in_rate' => null, 'out_rate' => null, 'in_sample' => $e['net_in'] !== null && $e['net_in'] >= 0 ? (float) $e['net_in'] : null,
                'out_sample' => $e['net_out'] !== null && $e['net_out'] >= 0 ? (float) $e['net_out'] : null, 'in_total' => null, 'out_total' => null];
            $out['bandwidth'] = ['used' => $gb($e['bandwidth_used_gb'] ?? $vps['bandwidth_used_gb']), 'limit' => $gb($e['bandwidth_limit_gb'] ?? $vps['bandwidth_limit_gb'])];
            $out['unavailable']['uptime'] = 'Virtualizor\'s Admin API does not report uptime.';
            if ($out['cpu'] === null) {
                $out['unavailable']['cpu'] = 'Virtualizor did not report CPU use for this VPS.';
            }
        } else {
            $out = self::fallback($out, $vps);
            $out['source'] = 'sync';
            $out['unavailable']['live'] = 'No live figures: ' . ($live['ok'] ? 'Virtualizor has no status entry for this VPS' : $live['error']);
        }

        $hist = Client::usageHistory($server, $id);
        $out['calls']++;
        if ($hist['ok']) {
            $points = [];
            foreach (array_slice($hist['rows'], -5000) as $r) {
                if (!is_array($r) || ($t = GuestFeatures::num($r['time'] ?? null, 4.1e9)) === null) {
                    continue;
                }
                $ram = GuestFeatures::num($r['ram'] ?? $r['used_ram'] ?? null);
                $points[] = [
                    (int) $t,
                    GuestFeatures::num($r['cpu'] ?? $r['used_cpu'] ?? null, 100000),
                    $ram === null ? null : $ram * 1048576,
                    $out['ram']['total'] ?? null,
                    GuestFeatures::num($r['net_in'] ?? null),
                    GuestFeatures::num($r['net_out'] ?? null),
                ];
            }
            usort($points, static fn ($a, $b) => $a[0] <=> $b[0]);
            $cut = ['hour' => 3600, 'day' => 86400, 'week' => 604800][$timeframe];
            $newest = $points ? $points[count($points) - 1][0] : 0;
            $points = array_values(array_filter($points, static fn ($p) => $p[0] >= $newest - $cut));
            $out['history'] = ['columns' => ['time', 'cpu_percent', 'mem_used', 'mem_total', 'net_in_sample', 'net_out_sample'], 'points' => GuestFeatures::thin($points)];
            if (!$points) {
                $out['history_reason'] = 'Virtualizor has no usage samples for this VPS this month.';
            }
        } else {
            $out['history_reason'] = 'No usage history: ' . $hist['error'];
        }
        return $out;
    }

    public static function offline(array $vps, string $timeframe, string $reason): array
    {
        $out = self::fallback(self::blank($timeframe, 'sync'), $vps);
        $out['unavailable']['live'] = $reason;
        $out['history_reason'] = $reason;
        return $out;
    }

    private static function blank(string $timeframe, string $source): array
    {
        return [
            'timeframe' => $timeframe, 'fetched_at' => gmdate('Y-m-d\TH:i:s\Z'), 'source' => $source, 'calls' => 0,
            'state' => null, 'uptime' => null, 'cpu' => null, 'ram' => null, 'disk' => null, 'net' => null, 'bandwidth' => null,
            'unavailable' => [], 'history' => null, 'history_reason' => null,
        ];
    }

    private static function fallback(array $out, array $vps): array
    {
        $mb = static fn ($v) => $v === null ? null : (float) $v * 1048576;
        $gb = static fn ($v) => $v === null ? null : (float) $v * 1073741824;
        $out['state'] = $vps['state'] ?? 'unknown';
        $out['cpu'] = $vps['cpu_percent'] === null ? null : ['percent' => (float) $vps['cpu_percent'], 'cores' => $vps['cores'] === null ? null : (int) $vps['cores']];
        $out['ram'] = ['used' => $mb($vps['ram_used_mb']), 'total' => $mb($vps['ram_mb'])];
        $out['disk'] = ['used' => $gb($vps['disk_used_gb']), 'total' => $gb($vps['disk_gb'])];
        $out['net'] = ['in_rate' => null, 'out_rate' => null, 'in_sample' => $vps['net_in'] === null ? null : (float) $vps['net_in'], 'out_sample' => $vps['net_out'] === null ? null : (float) $vps['net_out'], 'in_total' => null, 'out_total' => null];
        $out['bandwidth'] = ['used' => $gb($vps['bandwidth_used_gb']), 'limit' => $gb($vps['bandwidth_limit_gb'])];
        $out['synced_at'] = $vps['usage_at'] ?? $vps['last_synced_at'] ?? null;
        $out['unavailable']['uptime'] = 'Virtualizor\'s Admin API does not report uptime.';
        return $out;
    }
}
