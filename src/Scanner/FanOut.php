<?php

namespace App\Scanner;

use App\Support\Audit;
use App\Support\Database;
use App\Support\IpUtils;
use App\Support\Settings;
use App\Support\SystemSettings;
use App\Support\Tenant;
use InvalidArgumentException;

final class FanOut
{
    public const ACTIVE = ['pending', 'running'];
    public const TERMINAL = ['completed', 'failed', 'timeout', 'cancelled'];
    public const OUTPUT_CAP = 1_000_000;

    /** The local node the current tenant scans with: its own, else one shared with it. */
    public static function localNode(): ?array
    {
        return Nodes::usableLocal();
    }

    public static function localNodeId(): ?int
    {
        $node = Nodes::usableLocal();
        return $node === null ? null : (int) $node['id'];
    }

    public static function allowedSubnets(array $node): array
    {
        $decoded = json_decode((string) ($node['allowed_subnets'] ?? ''), true);
        return is_array($decoded) ? array_values(array_filter($decoded, 'is_string')) : [];
    }

    public static function allowsIp(array $allowed, string $ip): bool
    {
        if ($allowed === []) {
            return true;
        }
        foreach ($allowed as $cidr) {
            if (str_contains($cidr, '/') ? IpUtils::ipInSubnet($ip, $cidr) : $cidr === $ip) {
                return true;
            }
        }
        return false;
    }

    public static function allowsIps(array $node, array $ips): bool
    {
        $allowed = self::allowedSubnets($node);
        if ($allowed === []) {
            return true;
        }
        foreach ($ips as $ip) {
            if (!self::allowsIp($allowed, $ip)) {
                return false;
            }
        }
        return true;
    }

    public static function needsPrivilege(?array $customParams): bool
    {
        if ($customParams === null) {
            return false;
        }
        return Scanner::argsNeedPrivilege(ScanProfile::buildArgs($customParams, '/dev/null', []));
    }

    public static function createJob(string $target, string $type, ?string $paramsJson, array $nodeIds, ?int $userId): array
    {
        $nodeIds = array_values(array_unique(array_map('intval', $nodeIds)));
        if ($nodeIds === []) {
            throw new InvalidArgumentException('Select at least one scanner node');
        }
        $policyError = IpUtils::sizeProblem($target) ?? Scanner::targetPolicyError($target);
        if ($policyError !== null) {
            throw new InvalidArgumentException($policyError);
        }
        $resolved = Scanner::resolveTarget($target);
        if ($resolved['ips'] === []) {
            throw new InvalidArgumentException('Target has no IPs to scan');
        }
        $params = $paramsJson !== null ? ScanProfile::normalize((array) json_decode($paramsJson, true)) : null;

        $nodes = [];
        foreach ($nodeIds as $id) {
            $node = Nodes::findUsable($id);
            if (!$node) {
                throw new InvalidArgumentException("Scanner node #{$id} does not exist");
            }
            if (!(int) $node['enabled'] || (!(int) $node['is_local'] && empty($node['token_hash']))) {
                throw new InvalidArgumentException("Scanner node '{$node['name']}' is disabled or revoked");
            }
            if (!self::allowsIps($node, $resolved['ips'])) {
                throw new InvalidArgumentException("Target {$target} is outside the allowlist of scanner node '{$node['name']}'");
            }
            if (!(int) $node['is_local'] && self::needsPrivilege($params)) {
                $caps = json_decode((string) ($node['capabilities'] ?? ''), true);
                if (is_array($caps) && empty($caps['privileged'])) {
                    throw new InvalidArgumentException("Scanner node '{$node['name']}' cannot run privileged nmap scans (SYN/ACK/FIN, -O, ICMP discovery)");
                }
            }
            $nodes[] = $node;
        }

        $mode = Consensus::normalizeMode(Settings::get('scanner_consensus'));
        return Database::transaction(function () use ($target, $type, $paramsJson, $userId, $mode, $nodes, $resolved) {
            $jobId = Database::run(
                'INSERT INTO scan_jobs (tenant_id, target, scan_type, created_by, scan_params, multi_node, consensus) VALUES (@tenant, ?, ?, ?, ?, 1, ?)',
                [$target, $type, $userId, $paramsJson, $mode]
            )->lastInsertRowid;
            foreach ($nodes as $node) {
                Database::run(
                    'INSERT INTO scan_assignments (tenant_id, job_id, node_id, ips_total, progress_text) VALUES (@tenant, ?, ?, ?, ?)',
                    [$jobId, $node['id'], count($resolved['ips']), 'Waiting for node']
                );
            }
            return Database::get('SELECT * FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$jobId]);
        });
    }

    /**
     * The next assignment for an agent node, claimed: its owner's work and, while the node is
     * shared, any tenant's, first in first out, with at most max_foreign_running assignments of
     * other tenants running at once. Everything after the pick runs in the assignment's tenant.
     *
     * @return array{assignment: array, job: array, ips: list<string>, tenant_id: int}|null
     */
    public static function claimFor(array $node): ?array
    {
        $owner = (int) $node['tenant_id'];
        // At the cap, other tenants' pending work is left out of the query itself, so it can never
        // crowd the owner's newer assignments out of the batch.
        $capped = (int) ($node['is_shared'] ?? 0) === 1 && Nodes::foreignRunning((int) $node['id'], $owner) >= self::maxForeignRunning();
        $candidates = Tenant::system(static fn () => Database::all(
            "SELECT a.* FROM scan_assignments a
             JOIN scanner_nodes n ON n.id = a.node_id
             JOIN scan_jobs j ON j.id = a.job_id AND j.tenant_id = a.tenant_id
             WHERE a.node_id = ? AND (a.tenant_id = n.tenant_id OR n.is_shared = 1)
               AND a.status IN ('pending','running') AND j.status IN ('pending','running')"
            . ($capped ? " AND (a.tenant_id = n.tenant_id OR a.status = 'running')" : '') . "
             ORDER BY (a.status = 'running') DESC, a.id ASC LIMIT 20",
            [$node['id']]
        ));
        foreach ($candidates as $a) {
            $tenant = (int) $a['tenant_id'];
            $claimed = Tenant::run($tenant, static fn (): ?array => self::claimOne($node, $a));
            if ($claimed !== null) {
                return $claimed + ['tenant_id' => $tenant];
            }
        }
        return null;
    }

    /** The per-node cap on other tenants' running assignments (system setting max_foreign_running). */
    public static function maxForeignRunning(): int
    {
        return max(0, (int) SystemSettings::get('max_foreign_running'));
    }

    /** Runs in the assignment's tenant. */
    private static function claimOne(array $node, array $a): ?array
    {
        $job = Database::get('SELECT * FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$a['job_id']]);
        if (!$job) {
            return null;
        }
        $resolved = Scanner::resolveTarget($job['target']);
        if (!self::allowsIps($node, $resolved['ips'])) {
            self::finishAssignment((int) $a['id'], 'failed', 'Target is outside this node\'s allowlist');
            return null;
        }
        if ($a['status'] === 'pending') {
            $claimed = Database::run(
                "UPDATE scan_assignments SET status = 'running', started_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP(), progress_text = 'Claimed' WHERE id = ? AND tenant_id = @tenant AND status = 'pending'",
                [$a['id']]
            );
            if ($claimed->changes !== 1) {
                return null;
            }
        } else {
            Database::run("UPDATE scan_assignments SET progress = 0, ips_done = 0, updated_at = UTC_TIMESTAMP(), progress_text = 'Re-claimed after node restart' WHERE id = ? AND tenant_id = @tenant", [$a['id']]);
        }
        self::refreshJob((int) $a['job_id']);
        $a = Database::get('SELECT * FROM scan_assignments WHERE id = ? AND tenant_id = @tenant', [$a['id']]);
        return ['assignment' => $a, 'job' => $job, 'ips' => $resolved['ips']];
    }

    /**
     * The oldest pending assignment on a local node, claimed: the node owner's, and other tenants'
     * while the node is shared (within max_foreign_running). Includes tenant_id.
     */
    public static function claimLocal(): ?array
    {
        $capped = [];
        foreach (Tenant::system(static fn () => Database::all('SELECT id, tenant_id FROM scanner_nodes WHERE is_local = 1 AND is_shared = 1')) as $n) {
            if (Nodes::foreignRunning((int) $n['id'], (int) $n['tenant_id']) >= self::maxForeignRunning()) {
                $capped[] = (int) $n['id'];
            }
        }
        $candidates = Tenant::system(static fn () => Database::all(
            "SELECT a.* FROM scan_assignments a
             JOIN scanner_nodes n ON n.id = a.node_id
             JOIN scan_jobs j ON j.id = a.job_id AND j.tenant_id = a.tenant_id
             WHERE n.is_local = 1 AND (a.tenant_id = n.tenant_id OR n.is_shared = 1)
               AND a.status = 'pending' AND j.status IN ('pending','running')"
            . ($capped ? ' AND (a.tenant_id = n.tenant_id OR a.node_id NOT IN (' . implode(',', array_fill(0, count($capped), '?')) . '))' : '') . '
             ORDER BY a.id ASC LIMIT 20',
            $capped
        ));
        foreach ($candidates as $a) {
            $claimed = Tenant::run((int) $a['tenant_id'], static function () use ($a): bool {
                $claimed = Database::run(
                    "UPDATE scan_assignments SET status = 'running', started_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP(), progress_text = 'Claimed by local worker' WHERE id = ? AND tenant_id = @tenant AND status = 'pending'",
                    [$a['id']]
                );
                if ($claimed->changes !== 1) {
                    return false;
                }
                self::refreshJob((int) $a['job_id']);
                return true;
            });
            if ($claimed) {
                return $a;
            }
        }
        return null;
    }

    public static function runLocalAssignment(int $assignmentId): void
    {
        $a = Database::get('SELECT * FROM scan_assignments WHERE id = ? AND tenant_id = @tenant', [$assignmentId]);
        if (!$a || $a['status'] !== 'running') {
            return;
        }
        $jobId = (int) $a['job_id'];
        try {
            $job = Database::get('SELECT * FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$jobId]);
            $resolved = Scanner::resolveTarget($job['target']);
            if ($resolved['ips'] === []) {
                throw new \RuntimeException('Target has no IPs to scan');
            }
            $chunkSize = (int) env('SCAN_CHUNK_SIZE', 16);
            $aborted = false;
            Scanner::observeTargets($jobId, $resolved['ips'], $job['scan_type'], Scanner::customParams($job), Scanner::localContext(), $chunkSize,
                function (array $chunk, array $observations, int $done, int $total) use ($a, &$aborted): bool {
                    $status = Database::scalar('SELECT status FROM scan_assignments WHERE id = ? AND tenant_id = @tenant', [$a['id']]);
                    if ($status !== 'running') {
                        $aborted = true;
                        return false;
                    }
                    self::storeObservations($a, $observations);
                    self::recordProgress($a, $done, $total, "Scanned {$done}/{$total} IPs (last: " . end($chunk) . ')');
                    return true;
                }
            );
            if (!$aborted) {
                self::finishAssignment($assignmentId, 'completed', null, Scanner::takeNmapOutput($jobId));
            }
        } catch (\Throwable $e) {
            echo "[FanOut] local assignment #{$assignmentId} failed: {$e->getMessage()}\n";
            self::finishAssignment($assignmentId, 'failed', $e->getMessage(), Scanner::takeNmapOutput($jobId));
        }
    }

    public static function recordProgress(array $a, int $done, int $total, string $text): void
    {
        $pct = $total > 0 ? (int) floor(($done / $total) * 100) : 0;
        Database::run(
            "UPDATE scan_assignments SET progress = ?, ips_done = ?, ips_total = ?, progress_text = ?, updated_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant AND status = 'running'",
            [min(100, max(0, $pct)), max(0, $done), max(0, $total), substr($text, 0, 255), $a['id']]
        );
        self::refreshJob((int) $a['job_id']);
    }

    /** Host details as stored: the known shape only, or NULL when there are none. */
    public static function hostJson(mixed $host): ?string
    {
        $host = ServiceDetails::normalizeHost(is_array($host) ? $host : json_decode((string) json_encode($host), true));
        return $host === [] ? null : json_encode($host, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    }

    public static function storeObservations(array $a, array $observations): void
    {
        if ($observations === []) {
            return;
        }
        Database::transaction(function () use ($a, $observations) {
            foreach ($observations as $o) {
                $ports = array_values($o['ports'] ?? []);
                $fitted = ServiceDetails::fitPorts($ports);
                $confidence = (array) ($o['confidence'] ?? []);
                if (count($fitted) < count($ports)) {
                    $confidence['ports_complete'] = false;
                }
                Database::run(
                    'INSERT INTO scan_observations (tenant_id, job_id, assignment_id, node_id, ip, status, hostname, ports, latency, os, reason, confidence, host_details, observed_at)
                     VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())
                     ON DUPLICATE KEY UPDATE status = VALUES(status), hostname = VALUES(hostname), ports = VALUES(ports), latency = VALUES(latency),
                        os = VALUES(os), reason = VALUES(reason), confidence = VALUES(confidence), host_details = VALUES(host_details), observed_at = VALUES(observed_at)',
                    [
                        $a['job_id'], $a['id'], $a['node_id'], $o['ip'], $o['status'], substr((string) ($o['hostname'] ?? ''), 0, 255),
                        json_encode($fitted, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), $o['latency'] ?? null,
                        substr((string) ($o['os'] ?? 'unknown'), 0, 64), substr((string) ($o['reason'] ?? ''), 0, 191),
                        json_encode($confidence === [] ? new \stdClass() : $confidence, JSON_UNESCAPED_SLASHES),
                        self::hostJson($o['host'] ?? null),
                    ]
                );
            }
        });
    }

    public static function finishAssignment(int $assignmentId, string $status, ?string $error = null, ?string $nmapOutput = null): bool
    {
        $res = Database::run(
            "UPDATE scan_assignments SET status = ?, error = ?, completed_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP(),
                progress = IF(? = 'completed', 100, progress), progress_text = ?,
                nmap_output = COALESCE(?, nmap_output)
             WHERE id = ? AND tenant_id = @tenant AND status IN ('pending','running')",
            [
                $status, $error, $status, substr($status === 'completed' ? 'Completed' : ucfirst($status) . ($error ? ": {$error}" : ''), 0, 255),
                $nmapOutput !== null && $nmapOutput !== '' ? substr($nmapOutput, 0, self::OUTPUT_CAP) : null,
                $assignmentId,
            ]
        );
        $jobId = Database::scalar('SELECT job_id FROM scan_assignments WHERE id = ? AND tenant_id = @tenant', [$assignmentId]);
        if ($jobId !== null) {
            self::refreshJob((int) $jobId);
        }
        return $res->changes === 1;
    }

    /** Cancels every tenant's active assignments on a node: the owner's and, for a shared node, other tenants'. */
    public static function cancelForNode(int $nodeId, string $reason): void
    {
        $active = Tenant::system(static fn () => Database::all("SELECT id, tenant_id FROM scan_assignments WHERE node_id = ? AND status IN ('pending','running')", [$nodeId]));
        foreach ($active as $a) {
            Tenant::run((int) $a['tenant_id'], static fn () => self::finishAssignment((int) $a['id'], 'cancelled', $reason));
        }
    }

    public static function refreshJob(int $jobId): void
    {
        $rows = Nodes::assignmentsOf($jobId, 'a.status, a.progress');
        if ($rows === []) {
            return;
        }
        $sum = 0;
        $done = 0;
        $started = false;
        $parts = [];
        foreach ($rows as $r) {
            $terminal = in_array($r['status'], self::TERMINAL, true);
            $sum += $terminal ? 100 : (int) $r['progress'];
            $done += $terminal ? 1 : 0;
            $started = $started || $r['status'] !== 'pending';
            $parts[] = $r['name'] . ' ' . ($r['status'] === 'running' ? (int) $r['progress'] . '%' : $r['status']);
        }
        $pct = min(99, (int) floor($sum / count($rows)));
        $text = substr("[{$done}/" . count($rows) . ' nodes done] ' . implode(', ', $parts), 0, 255);
        if ($started) {
            Database::run(
                "UPDATE scan_jobs SET status = 'running', started_at = COALESCE(started_at, UTC_TIMESTAMP()), progress = ?, progress_text = ? WHERE id = ? AND tenant_id = @tenant AND status IN ('pending','running')",
                [$pct, $text, $jobId]
            );
        } else {
            Database::run("UPDATE scan_jobs SET progress_text = ? WHERE id = ? AND tenant_id = @tenant AND status = 'pending'", [$text, $jobId]);
        }
    }

    public static function timeoutStale(int $timeoutMin): void
    {
        $stale = Tenant::system(static fn () => Database::all(
            "SELECT a.id, a.tenant_id, a.status, n.name FROM scan_assignments a JOIN scanner_nodes n ON n.id = a.node_id
             WHERE (a.status = 'pending' AND a.created_at < UTC_TIMESTAMP() - INTERVAL ? MINUTE)
                OR (a.status = 'running' AND a.updated_at < UTC_TIMESTAMP() - INTERVAL ? MINUTE)",
            [$timeoutMin, $timeoutMin]
        ));
        foreach ($stale as $a) {
            $why = $a['status'] === 'pending'
                ? "Node '{$a['name']}' did not claim the assignment within {$timeoutMin} minutes"
                : "Node '{$a['name']}' sent no progress for {$timeoutMin} minutes";
            echo "[FanOut] Timing out assignment #{$a['id']}: {$why}\n";
            Tenant::run((int) $a['tenant_id'], static fn () => self::finishAssignment((int) $a['id'], 'timeout', $why));
        }
    }

    public static function failLocalRunning(string $reason): void
    {
        $running = Tenant::system(static fn () => Database::all(
            "SELECT a.id, a.tenant_id FROM scan_assignments a JOIN scanner_nodes n ON n.id = a.node_id
             WHERE n.is_local = 1 AND a.status = 'running'"
        ));
        foreach ($running as $a) {
            Tenant::run((int) $a['tenant_id'], static fn () => self::finishAssignment((int) $a['id'], 'failed', $reason));
        }
    }

    public static function finalizeReady(): void
    {
        $ready = Tenant::system(static fn () => Database::all(
            "SELECT j.id, j.tenant_id FROM scan_jobs j
             WHERE j.multi_node = 1 AND j.status IN ('pending','running')
               AND EXISTS (SELECT 1 FROM scan_assignments a WHERE a.job_id = j.id)
               AND NOT EXISTS (SELECT 1 FROM scan_assignments a WHERE a.job_id = j.id AND a.status IN ('pending','running'))"
        ));
        foreach ($ready as $row) {
            Tenant::run((int) $row['tenant_id'], static function () use ($row): void {
                $claimed = Database::run("UPDATE scan_jobs SET status = 'reconciling', progress = 99, progress_text = 'Reconciling node results' WHERE id = ? AND tenant_id = @tenant AND status IN ('pending','running')", [$row['id']]);
                if ($claimed->changes !== 1) {
                    return;
                }
                try {
                    self::reconcile((int) $row['id']);
                } catch (\Throwable $e) {
                    echo "[FanOut] reconcile of scan #{$row['id']} failed: {$e->getMessage()}\n";
                    Database::run(
                        "UPDATE scan_jobs SET status = 'failed', completed_at = UTC_TIMESTAMP(), progress = 100, error_message = ? WHERE id = ? AND tenant_id = @tenant",
                        ['Reconciliation failed: ' . $e->getMessage(), $row['id']]
                    );
                }
                ScanAlerts::finished((int) $row['id']);
            });
        }
    }

    public static function observationsByIp(int $jobId, ?array $assignmentIds = null): array
    {
        $rows = Database::all('SELECT * FROM scan_observations WHERE tenant_id = @tenant AND job_id = ? ORDER BY id', [$jobId]);
        $byIp = [];
        foreach ($rows as $r) {
            if ($assignmentIds !== null && !in_array((int) $r['assignment_id'], $assignmentIds, true)) {
                continue;
            }
            $byIp[$r['ip']][(int) $r['node_id']] = [
                'status' => $r['status'],
                'hostname' => $r['hostname'],
                'ports' => json_decode((string) $r['ports'], true) ?: [],
                'latency' => $r['latency'] !== null ? (int) $r['latency'] : null,
                'os' => $r['os'],
                'reason' => $r['reason'],
                'confidence' => json_decode((string) $r['confidence'], true) ?: [],
                'host' => json_decode((string) ($r['host_details'] ?? ''), true) ?: [],
                'observed_at' => $r['observed_at'],
            ];
        }
        return $byIp;
    }

    public static function reconcile(int $jobId): void
    {
        $job = Database::get('SELECT * FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$jobId]);
        $mode = Consensus::normalizeMode($job['consensus'] ?? null);
        $assignments = array_map(static fn (array $a): array => $a + ['node_name' => $a['name']], Nodes::assignmentsOf($jobId));
        $completedIds = [];
        $failures = [];
        $nmapOut = [];
        $nodesSummary = [];
        foreach ($assignments as $a) {
            $nodesSummary[] = ['node_id' => (int) $a['node_id'], 'name' => $a['node_name'], 'status' => $a['status'], 'error' => $a['error']];
            if ($a['status'] === 'completed') {
                $completedIds[] = (int) $a['id'];
            } else {
                $failures[] = "{$a['node_name']}: {$a['status']}" . ($a['error'] ? " ({$a['error']})" : '');
            }
            if (!empty($a['nmap_output'])) {
                $nmapOut[] = "### node {$a['node_name']}\n" . $a['nmap_output'];
            }
        }
        $now = gmdate('Y-m-d H:i:s');
        if ($completedIds === []) {
            Database::run(
                "UPDATE scan_jobs SET status = 'failed', completed_at = ?, progress = 100, progress_text = 'No scanner node completed', error_message = ? WHERE id = ? AND tenant_id = @tenant",
                [$now, substr(implode('; ', $failures), 0, 60000), $jobId]
            );
            return;
        }

        $localId = self::localNodeId();
        $resolved = Scanner::resolveTarget($job['target']);
        $byIp = self::observationsByIp($jobId, $completedIds);

        $order = array_flip($resolved['ips']);
        uksort($byIp, static fn ($x, $y) => ($order[$x] ?? PHP_INT_MAX) <=> ($order[$y] ?? PHP_INT_MAX));

        $customParams = Scanner::customParams($job);
        $nodeRows = Nodes::byIds(array_map(static fn (array $a): int => (int) $a['node_id'], $assignments));
        $preScan = [];
        $hosts = [];
        $resetIps = [];
        $disagreements = 0;
        foreach ($byIp as $ip => $byNode) {
            $rec = Database::get('SELECT id, ip, status, os, os_source, open_ports FROM ip_addresses WHERE tenant_id = @tenant AND ip = ?', [$ip]);
            if ($rec) {
                $preScan[$rec['ip']] = $rec;
            }
            $decision = Consensus::decide($byNode, $mode, $localId);
            $listed = false;
            foreach ($byNode as $obs) {
                $listed = $listed || $obs['status'] === 'up' || !empty($obs['confidence']['listed']);
            }
            if ($decision['up'] === 0) {
                $resetIps[] = $ip;
            }
            if ($listed) {
                $views = [];
                foreach ($byNode as $nodeId => $obs) {
                    $views[$nodeId] = ServiceTracker::observationView($job['scan_type'], $customParams, $nodeRows[$nodeId] ?? [], $obs);
                }
                $hosts[] = Consensus::buildHost($ip, $byNode, $decision, $localId)
                    + ['views' => $views, 'thorough' => in_array($job['scan_type'], ['standard', 'deep'], true)];
            }
            if (Consensus::disagrees($byNode)) {
                $disagreements++;
            }
        }

        Scanner::persistResults($jobId, $resetIps, $hosts, $preScan, $resolved['subnet'], $resolved['isCustomPool'], $now);

        $summary = Scanner::buildResultSummary($resolved['ips'], $resolved['name'], $jobId, implode("\n\n", $nmapOut));
        $summary['consensus'] = $mode;
        $summary['nodes'] = $nodesSummary;
        $summary['disagreements'] = $disagreements;
        try {
            $summary['exposure'] = Exposure::analyze($job, $assignments, $byIp, $resolved['subnet'], $now);
        } catch (\Throwable $e) {
            echo "[FanOut] exposure analysis of scan #{$jobId} failed: {$e->getMessage()}\n";
            $summary['exposure'] = ['evaluated' => false, 'error' => $e->getMessage()];
        }

        $text = "[{$resolved['name']}] Multi-node scan complete: " . count($completedIds) . '/' . count($assignments)
            . " nodes, {$disagreements} disagreements, consensus {$mode}.";
        Database::run(
            "UPDATE scan_jobs SET status = 'completed', completed_at = ?, progress = 100, progress_text = ?, result_summary = ?, error_message = ? WHERE id = ? AND tenant_id = @tenant",
            [$now, substr($text, 0, 255), json_encode($summary), $failures ? implode('; ', $failures) : null, $jobId]
        );
        if ($resolved['subnet'] && !empty($resolved['subnet']['id'])) {
            Database::run('UPDATE subnets SET last_scan_at = ? WHERE id = ? AND tenant_id = @tenant', [$now, $resolved['subnet']['id']]);
            if (!empty($summary['exposure']['evaluated'])) {
                Database::run('UPDATE subnets SET last_external_scan_at = ? WHERE id = ? AND tenant_id = @tenant', [$now, $resolved['subnet']['id']]);
            }
        }
        $exposure = $summary['exposure'];
        Audit::log(null, 'system', 'scan.reconcile', $job['target'], [
            'jobId' => $jobId, 'consensus' => $mode, 'nodes' => $nodesSummary,
            'ips' => count($byIp), 'disagreements' => $disagreements,
            'exposure' => array_intersect_key($exposure, array_flip(['evaluated', 'reason', 'external_nodes', 'internal_nodes', 'opened', 'resolved', 'notified', 'indeterminate', 'error'])),
        ]);
    }

    public static function comparison(int $jobId): array
    {
        $job = Database::get('SELECT id, target, scan_type, status, consensus, multi_node FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$jobId]);
        $assignments = Nodes::sortForDisplay(Nodes::assignmentsOf(
            $jobId,
            'a.id, a.node_id, a.status, a.progress, a.progress_text, a.error, a.started_at, a.completed_at, a.ips_done, a.ips_total'
        ));
        $mode = Consensus::normalizeMode($job['consensus'] ?? null);
        $finished = !in_array($job['status'], ['pending', 'running', 'reconciling'], true);
        $resolved = Scanner::resolveTarget($job['target']);
        $stored = json_decode((string) Database::scalar('SELECT result_summary FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$jobId]), true);
        $perspectives = $stored['exposure']['perspectives'] ?? null;
        if (!is_array($perspectives)) {
            $nodeRows = array_values(Nodes::byIds(array_column($assignments, 'node_id')));
            $map = new PerspectiveMap($nodeRows, $resolved['subnet']);
            $perspectives = [];
            foreach ($nodeRows as $row) {
                $perspectives[(int) $row['id']] = $map->summary((int) $row['id'], array_map('strval', $resolved['ips']));
            }
        }
        foreach ($assignments as &$a) {
            $p = $perspectives[$a['node_id']] ?? $perspectives[(string) $a['node_id']] ?? null;
            $a['perspective'] = $p['perspective'] ?? $a['kind'];
            $a['perspective_source'] = $p['source'] ?? 'kind';
            $a['perspective_why'] = $p['why'] ?? '';
        }
        unset($a);
        $completedNodes = [];
        foreach ($assignments as $a) {
            if ($a['status'] === 'completed') {
                $completedNodes[(int) $a['node_id']] = true;
            }
        }
        $localId = self::localNodeId();
        $byIp = self::observationsByIp($jobId);
        $order = array_flip($resolved['ips']);
        uksort($byIp, static fn ($x, $y) => ($order[$x] ?? PHP_INT_MAX) <=> ($order[$y] ?? PHP_INT_MAX));

        $rows = [];
        $quiet = 0;
        $disagreements = 0;
        foreach ($byIp as $ip => $byNode) {
            $voting = $finished ? array_intersect_key($byNode, $completedNodes) : $byNode;
            $decision = $voting ? Consensus::decide($voting, $mode, $localId) : null;
            $disagree = Consensus::disagrees($byNode);
            $interesting = $disagree;
            foreach ($byNode as $obs) {
                $interesting = $interesting || $obs['status'] === 'up' || !empty($obs['ports']);
            }
            if (!$interesting) {
                $quiet++;
                continue;
            }
            $disagreements += $disagree ? 1 : 0;
            $cells = [];
            foreach ($byNode as $nodeId => $obs) {
                $cells[(string) $nodeId] = $obs;
            }
            $rows[] = [
                'ip' => $ip,
                'cells' => $cells,
                'disagree' => $disagree,
                'reconciled' => $decision ? $decision + ['ports' => Consensus::mergePorts($voting)] : null,
            ];
        }

        return [
            'job' => $job,
            'consensus' => $mode,
            'provisional' => !$finished,
            'nodes' => $assignments,
            'rows' => $rows,
            'quiet' => $quiet,
            'disagreements' => $disagreements,
        ];
    }
}
