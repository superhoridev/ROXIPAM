<?php

namespace App\Scanner;

use App\Support\Database;

/**
 * Which nodes run a subnet's scheduled scan. The default (no nodes chosen, external off) is the
 * local worker alone, which stays today's single-node scan. Anything else becomes a multi-node job,
 * so the exposure analysis runs on schedule.
 */
final class AutoScan
{
    public const ONLINE_SECONDS = 600;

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
            $rows[$id] = ['explicit' => true, 'row' => Database::get('SELECT * FROM scanner_nodes WHERE id = ? AND tenant_id = @tenant', [$id])];
        }
        if ($includeExternal) {
            foreach (Database::all('SELECT * FROM scanner_nodes WHERE tenant_id = @tenant AND is_local = 0 AND deleted_at IS NULL AND enabled = 1 ORDER BY name') as $row) {
                $rows[(int) $row['id']] ??= ['explicit' => false, 'row' => $row];
            }
        }
        $ips = null;
        $map = null;
        $nodes = [];
        $skipped = [];
        foreach ($rows as $id => ['explicit' => $explicit, 'row' => $node]) {
            if (!$node || $node['deleted_at'] !== null) {
                $skipped[] = "node #{$id} no longer exists";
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
