<?php

namespace App\Scanner;


/**
 * Which nodes run a subnet's scheduled scan. The default (no nodes chosen, external off) is the
 * local worker alone, which stays today's single-node scan. Anything else becomes a multi-node job,
 * so the exposure analysis runs on schedule.
 */
final class AutoScan
{
    public const ONLINE_SECONDS = 600;

    /** subnets.auto_scan_mode: follow the tenant's schedule, a schedule of its own, or never. */
    public const MODES = ['inherit', 'custom', 'off'];
    /** Hours between the scans of a subnet's own schedule, by interval name. */
    public const INTERVALS = ['1h' => 1, '6h' => 6, '12h' => 12, '24h' => 24, '168h' => 168];
    public const TYPES = ['quick', 'standard', 'deep'];

    /**
     * The schedule a subnet is really scanned on: its own settings over the tenant's ($settings,
     * Settings::all()). A subnet's own schedule runs even while the tenant's automatic scans are off.
     *
     * @return array{mode: string, enabled: bool, interval: string, hours: int, time: string, type: string, type_inherited: bool}
     */
    public static function schedule(array $subnet, array $settings): array
    {
        $mode = in_array($subnet['auto_scan_mode'] ?? null, self::MODES, true) ? $subnet['auto_scan_mode'] : 'inherit';
        $time = $settings['auto_scan_time'] ?? '03:00';
        if ($mode === 'custom') {
            $interval = (string) $subnet['auto_scan_interval'];
            $time = $subnet['auto_scan_time'] ?? $time;
        } else {
            $interval = $settings['auto_scan_interval'] ?? 'disabled';
        }
        $hours = $interval === 'disabled' ? 0 : max(0, (int) str_replace('h', '', $interval));
        $on = $mode === 'custom' || ($mode === 'inherit' && ($settings['auto_scan_enabled'] ?? '') === 'true');
        return [
            'mode' => $mode,
            'enabled' => $on && $hours > 0,
            'interval' => $interval,
            'hours' => $hours,
            'time' => preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', (string) $time) ? $time : '03:00',
            'type' => $subnet['auto_scan_type'] ?? $settings['default_scan_type'] ?? 'quick',
            'type_inherited' => ($subnet['auto_scan_type'] ?? null) === null,
        ];
    }

    /**
     * Whether the worker should queue the subnet's scan now. Daily scans start in the UTC minute of
     * their time, at least 23 hours after the last scan; the others when their interval has passed.
     */
    public static function due(array $subnet, array $schedule, int $now): bool
    {
        if (!$schedule['enabled']) {
            return false;
        }
        if (empty($subnet['last_scan_at'])) {
            return true;
        }
        $age = $now - strtotime($subnet['last_scan_at'] . ' UTC');
        if ($schedule['interval'] === '24h') {
            return gmdate('H:i', $now) === $schedule['time'] && $age >= 23 * 3600;
        }
        return $age >= $schedule['hours'] * 3600;
    }

    /** When the subnet's next scheduled scan starts (never before $now), or null when it has none. */
    public static function next(array $subnet, array $schedule, int $now): ?int
    {
        if (!$schedule['enabled']) {
            return null;
        }
        if (empty($subnet['last_scan_at'])) {
            return $now;
        }
        $last = strtotime($subnet['last_scan_at'] . ' UTC');
        if ($schedule['interval'] !== '24h') {
            return max($now, $last + $schedule['hours'] * 3600);
        }
        $from = max(intdiv($now, 60) * 60, $last + 23 * 3600);
        $at = strtotime(gmdate('Y-m-d', $from) . " {$schedule['time']}:00 UTC");
        while ($at < $from) {
            $at += 86400;
        }
        return $at;
    }

    /** The effective schedule as the API shows it, with the next run in ISO 8601. */
    public static function describe(array $subnet, array $settings, int $now): array
    {
        $schedule = self::schedule($subnet, $settings);
        $next = self::next($subnet, $schedule, $now);
        return $schedule + ['next_at' => $next === null ? null : gmdate('c', $next)];
    }

    /** @return list<int> */
    public static function selectedIds(array $subnet): array
    {
        $ids = json_decode((string) ($subnet['auto_scan_nodes'] ?? ''), true);
        return is_array($ids) ? array_values(array_unique(array_map('intval', array_filter($ids, 'is_numeric')))) : [];
    }

    /**
     * @return array{nodes: ?list<int>, skipped: list<string>} nodes is null for the local single-node scan
     */
    public static function plan(array $subnet): array
    {
        $local = FanOut::localNodeId();
        $selected = self::selectedIds($subnet);
        if ($selected === [] && $local !== null) {
            $selected = [$local];
        }
        $includeExternal = (int) ($subnet['auto_scan_external'] ?? 0) === 1;
        if (!$includeExternal && $selected === [$local]) {
            return ['nodes' => null, 'skipped' => []];
        }

        $rows = [];
        foreach ($selected as $id) {
            $rows[$id] = ['explicit' => true, 'row' => Nodes::findUsable($id)];
        }
        if ($includeExternal) {
            foreach (Nodes::usable() as $row) {
                if ((int) $row['is_local'] === 1 || !(int) $row['enabled']) {
                    continue;
                }
                $rows[(int) $row['id']] ??= ['explicit' => false, 'row' => $row];
            }
        }
        $ips = null;
        $map = null;
        $nodes = [];
        $skipped = [];
        foreach ($rows as $id => ['explicit' => $explicit, 'row' => $node]) {
            if (!$node || $node['deleted_at'] !== null) {
                $skipped[] = "node #{$id} no longer exists or is no longer shared";
                continue;
            }
            $isLocal = (int) $node['is_local'] === 1;
            if (!$explicit) {
                $ips ??= Scanner::resolveTarget((string) $subnet['cidr'])['ips'];
                $map ??= new PerspectiveMap(array_values(array_filter(array_column($rows, 'row'))), $subnet);
                if (($map->summary($id, array_map('strval', $ips))['counts']['external'] ?? 0) === 0) {
                    continue;
                }
            }
            if (!(int) $node['enabled'] || (!$isLocal && empty($node['token_hash']))) {
                $skipped[] = "node '{$node['name']}' is disabled or revoked";
                continue;
            }
            if (!$isLocal && (empty($node['last_heartbeat_at']) || strtotime($node['last_heartbeat_at'] . ' UTC') < time() - self::ONLINE_SECONDS)) {
                $skipped[] = "node '{$node['name']}' is offline";
                continue;
            }
            $ips ??= Scanner::resolveTarget((string) $subnet['cidr'])['ips'];
            if (!FanOut::allowsIps($node, $ips)) {
                $skipped[] = "node '{$node['name']}' is not allowed to scan {$subnet['cidr']}";
                continue;
            }
            $nodes[] = $id;
        }
        if ($nodes === [] || $nodes === [$local]) {
            return ['nodes' => null, 'skipped' => $skipped];
        }
        return ['nodes' => $nodes, 'skipped' => $skipped];
    }
}
