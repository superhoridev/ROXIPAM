<?php

namespace App\Scanner;

use App\Support\Database;
use App\Support\Sql;
use App\Support\Tenant;
use RuntimeException;

/**
 * Which scanner nodes a tenant may scan with: its own, and nodes another tenant has shared
 * (scanner_nodes.is_shared, set by a super-admin). Only the owner manages a node; every other
 * tenant may pick it for scans and perspectives, and its work for them lands in their tenant.
 */
final class Nodes
{
    public const NOT_SHARED = 'Node no longer shared';
    public const NO_SCANNER = 'No scanner available: ask an administrator to share a node';

    /** @return list<array> scanner_nodes rows the current tenant may use, not deleted: the local node first, own before shared */
    public static function usable(): array
    {
        return Database::all(
            'SELECT n.* FROM scanner_nodes n WHERE (n.tenant_id = @tenant OR n.is_shared = 1) AND n.deleted_at IS NULL
             ORDER BY n.is_local DESC, n.tenant_id = @tenant DESC, n.name, n.id'
        );
    }

    /** A node the current tenant may use (own or shared, not deleted), or null. */
    public static function findUsable(int $id): ?array
    {
        return Database::get('SELECT n.* FROM scanner_nodes n WHERE n.id = ? AND (n.tenant_id = @tenant OR n.is_shared = 1) AND n.deleted_at IS NULL', [$id]);
    }

    /** The local node the current tenant may use: its own, else a shared one. */
    public static function usableLocal(): ?array
    {
        return Database::get(
            'SELECT n.* FROM scanner_nodes n WHERE n.is_local = 1 AND (n.tenant_id = @tenant OR n.is_shared = 1) AND n.deleted_at IS NULL
             ORDER BY n.tenant_id = @tenant DESC, n.id LIMIT 1'
        );
    }

    public static function isForeign(array $node): bool
    {
        $current = Tenant::idOrNull();
        return $current !== null && isset($node['tenant_id']) && (int) $node['tenant_id'] !== $current;
    }

    /**
     * Rows of the nodes behind the current tenant's own assignments, by id, whoever owns them now
     * and whether or not they are still shared or still exist. The ids must come from rows the
     * current tenant owns (its scan_assignments, scan_observations or subnets.auto_scan_nodes):
     * the read itself is cross-tenant. Callers show owner facts (name, kind) and feed the
     * perspective derivation; they never return a foreign node's other columns.
     *
     * @param list<int> $ids
     * @return array<int, array>
     */
    public static function byIds(array $ids): array
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $ids), static fn (int $id): bool => $id > 0)));
        if ($ids === []) {
            return [];
        }
        $rows = Tenant::system(static fn () => Database::all(
            'SELECT * FROM scanner_nodes WHERE id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')',
            $ids
        ));
        $out = [];
        foreach ($rows as $row) {
            $out[(int) $row['id']] = $row;
        }
        return $out;
    }

    /**
     * The current tenant's assignments of one job, each with the node's name, kind and is_local,
     * ordered like the job pages show them (the local node first, then by name).
     *
     * @return list<array>
     */
    public static function assignmentsOf(int $jobId, string $columns = 'a.*'): array
    {
        $columns = Sql::columns($columns);
        $rows = Database::all("SELECT {$columns}, a.node_id AS node_id FROM scan_assignments a WHERE a.tenant_id = @tenant AND a.job_id = ? ORDER BY a.id", [$jobId]);
        $nodes = self::byIds(array_column($rows, 'node_id'));
        foreach ($rows as &$r) {
            $n = $nodes[(int) $r['node_id']] ?? null;
            $r['name'] = $n['name'] ?? '#' . $r['node_id'];
            $r['kind'] = $n['kind'] ?? 'internal';
            $r['is_local'] = $n['is_local'] ?? 0;
        }
        unset($r);
        return $rows;
    }

    /** @param list<array> $rows rows with name and is_local */
    public static function sortForDisplay(array $rows): array
    {
        usort($rows, static fn (array $x, array $y): int => [(int) $y['is_local'], (string) $x['name']] <=> [(int) $x['is_local'], (string) $y['name']]);
        return $rows;
    }

    /** Running assignments of other tenants on a node, for the per-node max_foreign_running cap. */
    public static function foreignRunning(int $nodeId, int $ownerId): int
    {
        return (int) Tenant::system(static fn () => Database::scalar(
            "SELECT COUNT(*) FROM scan_assignments WHERE node_id = ? AND tenant_id <> ? AND status = 'running'",
            [$nodeId, $ownerId],
            0
        ));
    }

    /** @return array<int, string> tenant id => name */
    public static function tenantNames(): array
    {
        $out = [];
        foreach (Tenant::system(static fn () => Database::all('SELECT id, name FROM tenants')) as $t) {
            $out[(int) $t['id']] = (string) $t['name'];
        }
        return $out;
    }

    /**
     * Super-admin operation: share a node with every tenant, or stop sharing it. Unsharing fails
     * other tenants' pending and running work on the node with "Node no longer shared" (their
     * multi-node jobs then reconcile with the nodes left; classic scans of the local node fail when
     * the tenant has no local node of its own), and removes their perspective overrides and
     * auto-scan picks of it. History stays. Runs no transaction of its own: callers wrap it.
     *
     * @return array{node: array, changed: bool, counts: array<string, array<string, int>>}
     */
    public static function setShared(int $nodeId, bool $shared, string $reason = self::NOT_SHARED): array
    {
        return Tenant::system(static function () use ($nodeId, $shared, $reason): array {
            $node = Database::get('SELECT id, tenant_id, name, is_local, is_shared, deleted_at FROM scanner_nodes WHERE id = ? FOR UPDATE', [$nodeId]);
            if ($node === null || $node['deleted_at'] !== null) {
                throw new RuntimeException("no scanner node #{$nodeId}");
            }
            $counts = [];
            $changed = (int) $node['is_shared'] !== ($shared ? 1 : 0);
            if ($changed) {
                $counts['updated']['scanner_nodes'] = Database::run('UPDATE scanner_nodes SET is_shared = ? WHERE id = ?', [$shared ? 1 : 0, $nodeId])->changes;
            }
            if (!$shared) {
                $counts = array_merge_recursive($counts, self::withdraw($node, $reason));
                $changed = $changed || array_sum(array_map('array_sum', $counts)) > 0;
            }
            $node['is_shared'] = $shared ? 1 : 0;
            return ['node' => $node, 'changed' => $changed, 'counts' => $counts];
        });
    }

    /** @return array<string, array<string, int>> */
    private static function withdraw(array $node, string $reason): array
    {
        return Tenant::system(static function () use ($node, $reason): array {
            $nodeId = (int) $node['id'];
            $owner = (int) $node['tenant_id'];
            $counts = [];
            $add = static function (string $kind, string $table, int $n) use (&$counts): void {
                if ($n > 0) {
                    $counts[$kind][$table] = ($counts[$kind][$table] ?? 0) + $n;
                }
            };

            $active = Database::all(
                "SELECT id, tenant_id FROM scan_assignments WHERE node_id = ? AND tenant_id <> ? AND status IN ('pending','running') ORDER BY id",
                [$nodeId, $owner]
            );
            foreach ($active as $a) {
                $done = Tenant::run((int) $a['tenant_id'], static fn (): bool => FanOut::finishAssignment((int) $a['id'], 'failed', $reason));
                $add('failed', 'scan_assignments', $done ? 1 : 0);
            }

            if ((int) $node['is_local'] === 1) {
                $classic = Database::all(
                    "SELECT id, tenant_id FROM scan_jobs WHERE multi_node = 0 AND status IN ('pending','running') AND tenant_id <> ? ORDER BY id",
                    [$owner]
                );
                $hasLocal = [];
                foreach ($classic as $j) {
                    $tid = (int) $j['tenant_id'];
                    $hasLocal[$tid] ??= Tenant::run($tid, static fn (): bool => self::usableLocal() !== null);
                    if ($hasLocal[$tid]) {
                        continue;
                    }
                    $add('failed', 'scan_jobs', Tenant::run($tid, static fn (): int => Database::run(
                        "UPDATE scan_jobs SET status = 'failed', completed_at = UTC_TIMESTAMP(), progress = 100, error_message = ?, progress_text = ?
                         WHERE id = ? AND tenant_id = @tenant AND status IN ('pending','running')",
                        [$reason, substr("Scan failed: {$reason}", 0, 255), $j['id']]
                    )->changes));
                }
            }

            $add('deleted', 'scanner_perspectives', Database::run('DELETE FROM scanner_perspectives WHERE node_id = ? AND tenant_id <> ?', [$nodeId, $owner])->changes);
            $add('deleted', 'scanner_ip_perspectives', Database::run('DELETE FROM scanner_ip_perspectives WHERE node_id = ? AND tenant_id <> ?', [$nodeId, $owner])->changes);
            foreach (Database::all('SELECT id, auto_scan_nodes FROM subnets WHERE tenant_id <> ? AND auto_scan_nodes IS NOT NULL', [$owner]) as $s) {
                $ids = json_decode((string) $s['auto_scan_nodes'], true);
                if (!is_array($ids) || !in_array($nodeId, array_map('intval', $ids), true)) {
                    continue;
                }
                $kept = array_values(array_filter($ids, static fn ($id): bool => (int) $id !== $nodeId));
                $add('updated', 'subnets', Database::run('UPDATE subnets SET auto_scan_nodes = ? WHERE id = ?', [$kept ? json_encode($kept) : null, $s['id']])->changes);
            }
            return $counts;
        });
    }
}
