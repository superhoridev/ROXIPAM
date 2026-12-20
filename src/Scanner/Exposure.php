<?php

namespace App\Scanner;

use App\Support\Audit;
use App\Support\Database;

/**
 * Inside-vs-outside exposure analysis, run when a multi-node scan reconciles. Each node's view of
 * the target subnet is internal or external (see Perspective); for every TCP port the scan covered,
 * the findings follow from who saw it open:
 *
 *  - exposed_sensitive: a policy-sensitive port open from at least one external node;
 *  - new_external: any other port open from outside that was not open from outside at the
 *    previous external check of that IP that covered the port;
 *  - internal_only: open from inside, not open from any external node (healthy, informational).
 *
 * One row per (ip, port, kind). Rows stay open while the condition holds and resolve when a later
 * scan covering the port shows it closed or filtered from every external node. Notifications fire
 * only on the transition to open, never on a repeat scan.
 */
final class Exposure
{
    public const KINDS = ['exposed_sensitive', 'new_external', 'internal_only'];
    public const EXTERNAL_KINDS = ['exposed_sensitive', 'new_external'];
    public const STATES = ['open', 'accepted', 'resolved'];
    public const SEVERITIES = ['alert', 'warn', 'info'];
    private const NOTIFY_SEVERITY = ['alert' => 'danger', 'warn' => 'warning'];

    /**
     * @param array $job scan_jobs row
     * @param list<array> $assignments scan_assignments rows joined with the node's name
     * @param array<string, array<int, array>> $byIp observations of completed nodes, ip => node id => obs
     */
    public static function analyze(array $job, array $assignments, array $byIp, ?array $subnet, string $now): array
    {
        $nodeIds = array_values(array_unique(array_map(static fn (array $a): int => (int) $a['node_id'], $assignments)));
        $nodes = Nodes::byIds($nodeIds);
        $live = [];
        foreach (Nodes::usable() as $row) {
            if ((int) $row['enabled']) {
                $live[(int) $row['id']] = $row;
            }
        }
        $map = new PerspectiveMap(array_values($nodes + $live), $subnet);
        $status = [];
        foreach ($assignments as $a) {
            $status[(int) $a['node_id']] = $a['status'];
        }
        $completed = array_keys(array_filter($status, static fn (string $s): bool => $s === 'completed'));
        $ips = array_map('strval', array_keys($byIp));
        $perspectives = [];
        $ext = [];
        $int = [];
        foreach ($nodeIds as $id) {
            $p = $map->summary($id, $ips);
            $perspectives[(string) $id] = array_intersect_key($p, array_flip(['perspective', 'source', 'rule', 'why', 'scope', 'counts', 'total', 'derived', 'derived_why']))
                + ['name' => $nodes[$id]['name'] ?? "#{$id}"];
            if (in_array($id, $completed, true)) {
                if (($p['counts']['external'] ?? 0) > 0 || $p['perspective'] === 'external') {
                    $ext[] = $id;
                }
                if (($p['counts']['internal'] ?? 0) > 0 || $p['perspective'] === 'internal') {
                    $int[] = $id;
                }
            }
        }
        $summary = ['perspectives' => $perspectives, 'per_ip' => $map->perIp(), 'evaluated' => false, 'external_nodes' => count($ext), 'internal_nodes' => count($int)];
        if ($ext === []) {
            $summary['reason'] = 'No node that completed this scan is outside any of its addresses, so nothing is known about reachability from outside';
            return $summary;
        }

        $params = Scanner::customParams($job);
        $coverage = ScanProfile::coveredTcpPorts((string) $job['scan_type'], $params);
        if ($coverage === []) {
            $summary['reason'] = 'This scan technique cannot tell open ports from closed or filtered ones, so it says nothing about exposure';
            return $summary;
        }
        $ctx = [
            'job' => $job,
            'now' => $now,
            'subnet' => $subnet,
            'subnet_id' => $subnet && !empty($subnet['id']) ? (int) $subnet['id'] : null,
            'nodes' => $nodes,
            'map' => $map,
            'live' => $live,
            'completed' => $completed,
            'persp' => [],
            'status' => $status,
            'ext' => [],
            'int' => [],
            'live_ext' => [],
            'rules' => ExposurePolicy::rules(),
            'names' => ExposurePolicy::customPortNames(),
            'version_detection' => $job['scan_type'] !== 'custom' || !empty($params['service_detection']),
            'legacy_coverage' => $job['scan_type'] === 'deep' ? ScanProfile::parseRanges(Scanner::plannedPorts('deep-legacy')) : null,
            'counts' => ['opened' => 0, 'resolved' => 0, 'notified' => 0, 'internal_only' => 0, 'indeterminate' => 0, 'ips' => 0],
        ];

        Database::transaction(static function () use ($byIp, $coverage, &$ctx) {
            foreach ($byIp as $ip => $byNode) {
                self::analyzeIp((string) $ip, $byNode, $coverage, $ctx);
            }
        });

        $summary['evaluated'] = true;
        $summary['coverage'] = $coverage === null ? null : ScanProfile::rangesToString($coverage);
        $summary += $ctx['counts'];
        return $summary;
    }

    private static function analyzeIp(string $ip, array $byNode, ?array $coverage, array &$ctx): void
    {
        $ctx['persp'] = $ctx['map']->forIp($ip);
        $ctx['ext'] = [];
        $ctx['int'] = [];
        foreach ($ctx['completed'] as $id) {
            $p = $ctx['persp'][$id]['perspective'] ?? 'unknown';
            if ($p === 'external') {
                $ctx['ext'][$id] = true;
            } elseif ($p === 'internal') {
                $ctx['int'][$id] = true;
            }
        }
        $ctx['live_ext'] = [];
        foreach (array_keys($ctx['live']) as $id) {
            if (($ctx['persp'][$id]['perspective'] ?? '') === 'external') {
                $ctx['live_ext'][$id] = true;
            }
        }
        if (array_intersect_key($byNode, $ctx['ext']) === []) {
            return;
        }
        $ctx['counts']['ips']++;
        $now = $ctx['now'];
        $jobId = (int) $ctx['job']['id'];

        $open = [];
        foreach ($byNode as $nodeId => $obs) {
            foreach ($obs['ports'] ?? [] as $p) {
                if (($p['proto'] ?? 'tcp') === 'tcp' && (int) ($p['port'] ?? 0) > 0) {
                    $open[(int) $p['port']][$nodeId] = $p;
                }
            }
        }
        $existing = [];
        foreach (Database::all("SELECT * FROM exposure_findings WHERE tenant_id = @tenant AND ip = ? AND proto = 'tcp'", [$ip]) as $row) {
            $existing[(int) $row['port']][$row['kind']] = $row;
        }
        $states = [];
        foreach (Database::all("SELECT port, ext_open, ext_nodes, checked_at FROM exposure_ports WHERE tenant_id = @tenant AND ip = ? AND proto = 'tcp'", [$ip]) as $row) {
            $states[(int) $row['port']] = $row;
        }
        $host = Database::get('SELECT * FROM exposure_hosts WHERE tenant_id = @tenant AND ip = ?', [$ip]);
        $prevCovered = $host ? ScanProfile::parseRanges((string) $host['covered']) : [];

        $observedExt = array_filter(array_intersect_key($byNode, $ctx['ext']), [self::class, 'portScanned']);
        $candidates = array_keys($open);
        foreach ($existing as $port => $kinds) {
            foreach ($kinds as $row) {
                if ($row['state'] !== 'resolved') {
                    $candidates[] = $port;
                }
            }
        }
        foreach ($states as $port => $row) {
            if ((int) $row['ext_open']) {
                $candidates[] = $port;
            }
        }
        $candidates = array_values(array_unique($candidates));
        sort($candidates);

        foreach ($candidates as $port) {
            $covered = isset($open[$port]) || ($coverage !== null && ScanProfile::rangesContain($coverage, $port));
            if (!$covered) {
                continue;
            }
            $seen = $open[$port] ?? [];
            $extOpen = array_intersect_key($seen, $ctx['ext']);
            $intOpen = array_intersect_key($seen, $ctx['int']);
            $rows = $existing[$port] ?? [];
            $match = ExposurePolicy::match($ctx['rules'], $ip, $ctx['subnet_id'], $port, $ctx['names']);
            $prev = $states[$port] ?? null;
            $prevExt = $prev !== null && (int) $prev['ext_open'] === 1;
            $coveredBefore = $prev !== null || ScanProfile::rangesContain($prevCovered, $port);
            $sawExt = array_filter($observedExt, static fn (array $obs): bool => self::checked($obs, $port, $ctx));
            $unrefuted = [];
            foreach (json_decode((string) ($prev['ext_nodes'] ?? ''), true) ?: [] as $nodeId) {
                if (!isset($sawExt[$nodeId]) && isset($ctx['live_ext'][$nodeId])) {
                    $unrefuted[] = (int) $nodeId;
                }
            }
            $extNodes = array_values(array_unique(array_merge(array_keys($extOpen), $unrefuted)));
            sort($extNodes);
            if ($extOpen === [] && ($unrefuted !== [] || $sawExt === [])) {
                Database::run("UPDATE exposure_ports SET ext_nodes = ? WHERE tenant_id = @tenant AND ip = ? AND proto = 'tcp' AND port = ?", [$extNodes === [] ? null : json_encode($extNodes), $ip, $port]);
                $ctx['counts']['indeterminate']++;
                continue;
            }
            $evidence = self::evidence($ip, $port, $byNode, $match, $prev, $ctx);

            if ($extOpen !== []) {
                $want = null;
                if ($match['status'] === 'sensitive') {
                    $want = ['exposed_sensitive', $match['severity']];
                } elseif ($match['status'] === 'none') {
                    $active = isset($rows['new_external']) && $rows['new_external']['state'] !== 'resolved';
                    if ($active || (!$prevExt && $coveredBefore)) {
                        $want = ['new_external', 'warn'];
                    }
                }
                foreach (self::EXTERNAL_KINDS as $kind) {
                    if (isset($rows[$kind]) && ($want === null || $want[0] !== $kind)) {
                        self::resolve($rows[$kind], $now, $jobId, $evidence, $ctx);
                    }
                }
                if (isset($rows['internal_only'])) {
                    self::resolve($rows['internal_only'], $now, $jobId, $evidence, $ctx);
                }
                if ($want !== null) {
                    self::upsert($ip, $port, $want[0], $want[1], $extOpen, $rows[$want[0]] ?? null, $evidence, $match, $ctx);
                }
            } else {
                foreach (self::EXTERNAL_KINDS as $kind) {
                    if (isset($rows[$kind])) {
                        self::resolve($rows[$kind], $now, $jobId, $evidence, $ctx);
                    }
                }
                if ($intOpen !== []) {
                    self::upsert($ip, $port, 'internal_only', 'info', $intOpen, $rows['internal_only'] ?? null, $evidence, $match, $ctx);
                    $ctx['counts']['internal_only']++;
                } elseif (isset($rows['internal_only']) && array_filter(array_intersect_key($byNode, $ctx['int']), static fn (array $obs): bool => self::checked($obs, $port, $ctx)) !== []) {
                    self::resolve($rows['internal_only'], $now, $jobId, $evidence, $ctx);
                }
            }

            Database::run(
                "INSERT INTO exposure_ports (tenant_id, ip, proto, port, ext_open, ext_nodes, checked_at, job_id) VALUES (@tenant, ?, 'tcp', ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE ext_open = VALUES(ext_open), ext_nodes = VALUES(ext_nodes), checked_at = VALUES(checked_at), job_id = VALUES(job_id)",
                [$ip, $port, $extOpen !== [] ? 1 : 0, $extNodes === [] ? null : json_encode($extNodes), $now, $jobId]
            );
        }

        $added = [];
        foreach ($observedExt as $obs) {
            if (($obs['confidence']['ports_complete'] ?? true) !== false) {
                $added = array_merge($added, self::legacy($obs, $ctx) ? $ctx['legacy_coverage'] : ($coverage ?? []));
            }
        }
        if ($added === []) {
            return;
        }
        $covered = ScanProfile::mergeRanges(array_merge($prevCovered, $added));
        Database::run(
            'INSERT INTO exposure_hosts (tenant_id, ip, covered, last_external_at, last_job_id) VALUES (@tenant, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE covered = VALUES(covered), last_external_at = VALUES(last_external_at), last_job_id = VALUES(last_job_id)',
            [$ip, ScanProfile::rangesToString($covered), $now, $jobId]
        );
    }

    /**
     * Whether this observation checked the port: nmap port-scanned the host and either listed the
     * port open, or its list is complete and its scan covered the port. An observation whose ports
     * were cut to fit (ports_complete false) proves nothing about the ports it left out, and one from
     * an agent older than Scanner::COVERAGE_VERSION covered only the Deep ports of its time.
     */
    private static function checked(array $obs, int $port, array $ctx): bool
    {
        foreach ($obs['ports'] ?? [] as $p) {
            if (($p['proto'] ?? 'tcp') === 'tcp' && (int) ($p['port'] ?? 0) === $port) {
                return true;
            }
        }
        if (($obs['confidence']['ports_complete'] ?? true) === false) {
            return false;
        }
        return !self::legacy($obs, $ctx) || ScanProfile::rangesContain($ctx['legacy_coverage'], $port);
    }

    private static function legacy(array $obs, array $ctx): bool
    {
        return $ctx['legacy_coverage'] !== null && (int) ($obs['confidence']['coverage_v'] ?? 0) < Scanner::COVERAGE_VERSION;
    }

    /**
     * Whether nmap port-scanned the host from this node: it answered nmap's host discovery, or
     * discovery was skipped (-Pn). A host only found by the TCP/ping/Atlas follow-up layers, or not
     * found at all, had no ports checked, so its empty port list proves nothing. Agents older than
     * this check do not send port_scanned, so their nmap status is read from nmap_up and the reason.
     */
    private static function portScanned(array $obs): bool
    {
        if (isset($obs['confidence']['port_scanned'])) {
            return (bool) $obs['confidence']['port_scanned'];
        }
        return !empty($obs['confidence']['nmap_up']) || ($obs['reason'] ?? '') === 'user-set';
    }

    private static function evidence(string $ip, int $port, array $byNode, array $match, ?array $prev, array $ctx): array
    {
        $nodes = [];
        foreach ($ctx['status'] as $nodeId => $status) {
            $p = $ctx['persp'][$nodeId] ?? ['perspective' => 'unknown', 'source' => 'kind', 'why' => ''];
            $cell = [
                'node_id' => $nodeId,
                'name' => $ctx['nodes'][$nodeId]['name'] ?? "#{$nodeId}",
                'perspective' => $p['perspective'],
                'source' => $p['source'],
                'rule' => $p['rule'] ?? null,
                'why' => $p['why'],
            ];
            $obs = $status === 'completed' ? ($byNode[$nodeId] ?? null) : null;
            if ($obs === null) {
                $cell['state'] = $status === 'completed' ? 'no_result' : $status;
                $nodes[] = $cell;
                continue;
            }
            $cell['host'] = $obs['status'] === 'up' ? 'up' : 'down';
            $entry = null;
            foreach ($obs['ports'] ?? [] as $pp) {
                if (($pp['proto'] ?? 'tcp') === 'tcp' && (int) ($pp['port'] ?? 0) === $port) {
                    $entry = $pp;
                    break;
                }
            }
            if ($entry === null) {
                $cell['state'] = 'not_open';
            } else {
                $cell['state'] = 'open';
                $cell['confidence'] = Consensus::handshakeOnly($entry) ? 'handshake' : 'service';
                foreach (['service', 'product', 'version', 'extrainfo', 'banner'] as $f) {
                    $v = trim((string) ($entry[$f] ?? ''));
                    if ($v !== '') {
                        $cell[$f] = mb_substr($v, 0, 255);
                    }
                }
            }
            $nodes[] = $cell;
        }
        return [
            'job_id' => (int) $ctx['job']['id'],
            'checked_at' => $ctx['now'],
            'target' => $ctx['job']['target'],
            'scan_type' => $ctx['job']['scan_type'],
            'version_detection' => $ctx['version_detection'],
            'policy' => $match,
            'previous_external' => $prev === null ? null : ['open' => (int) $prev['ext_open'] === 1, 'checked_at' => $prev['checked_at']],
            'nodes' => $nodes,
        ];
    }

    /** @param array<int, array> $openOn node id => port entry, the nodes whose view makes this finding true */
    private static function upsert(string $ip, int $port, string $kind, string $severity, array $openOn, ?array $row, array $evidence, array $match, array &$ctx): void
    {
        $now = $ctx['now'];
        $jobId = (int) $ctx['job']['id'];
        $handshake = true;
        $service = '';
        $banner = '';
        $fps = [];
        foreach ($openOn as $p) {
            $isHandshake = Consensus::handshakeOnly($p);
            $handshake = $handshake && $isHandshake;
            $desc = trim(implode(' ', array_filter([(string) ($p['service'] ?? ''), (string) ($p['product'] ?? ''), (string) ($p['version'] ?? ''), (string) ($p['extrainfo'] ?? '')], static fn (string $v): bool => $v !== '')));
            if (!$isHandshake && ($service === '' || strlen($desc) > strlen($service))) {
                $service = $desc;
            }
            if ($banner === '' && trim((string) ($p['banner'] ?? '')) !== '') {
                $banner = trim((string) $p['banner']);
            }
            if (!$isHandshake) {
                $fps[] = implode('|', [$p['service'] ?? '', $p['product'] ?? '', $p['version'] ?? '', trim((string) ($p['banner'] ?? ''))]);
            }
        }
        if ($service === '') {
            $first = reset($openOn);
            $service = (string) ($first['service'] ?? '');
        }
        $fps = array_values(array_unique($fps));
        sort($fps);
        $fpsJson = json_encode($fps, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $confidence = $handshake ? 'handshake' : 'service';
        $label = $match['label'] !== '' ? $match['label'] : ($service !== '' && $service !== 'unknown' ? explode(' ', $service)[0] : '');
        $evidenceJson = json_encode($evidence, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $fields = [
            'severity' => $severity, 'confidence' => $confidence, 'label' => mb_substr($label, 0, 128),
            'service' => mb_substr($service, 0, 255), 'banner' => mb_substr($banner, 0, 512), 'service_fps' => $fpsJson,
            'evidence' => $evidenceJson, 'last_seen' => $now, 'last_job_id' => $jobId, 'subnet_id' => $ctx['subnet_id'],
        ];

        $notify = null;
        if ($row === null) {
            $id = Database::run(
                'INSERT INTO exposure_findings (tenant_id, ip, proto, port, kind, subnet_id, state, severity, confidence, label, service, banner, service_fps, evidence, first_seen, last_seen, opened_at, last_job_id)
                 VALUES (@tenant, ?, \'tcp\', ?, ?, ?, \'open\', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$ip, $port, $kind, $ctx['subnet_id'], $severity, $confidence, $fields['label'], $fields['service'], $fields['banner'], $fpsJson, $evidenceJson, $now, $now, $now, $jobId]
            )->lastInsertRowid;
            $row = ['id' => $id, 'state' => 'open', 'first_seen' => $now];
            $ctx['counts']['opened']++;
            $notify = 'opened';
        } else {
            $state = $row['state'];
            $accepted = json_decode((string) ($row['accepted_fps'] ?? ''), true) ?: [];
            $sigChanged = $ctx['version_detection'] && $row['accepted_at'] !== null && array_diff($fps, $accepted) !== [];
            $sets = $fields;
            $void = $sigChanged ? ['accepted_by' => null, 'accepted_at' => null, 'accept_reason' => null, 'accepted_fps' => null] : [];
            if ($state === 'resolved') {
                $stillAccepted = $row['accepted_at'] !== null && !$sigChanged;
                $sets += ['state' => $stillAccepted ? 'accepted' : 'open', 'opened_at' => $now, 'resolved_at' => null, 'acked_by' => null, 'acked_at' => null, 'ack_note' => null] + $void;
                $ctx['counts']['opened']++;
                $notify = $stillAccepted ? null : ($sigChanged ? 'changed' : 'reopened');
            } elseif ($state === 'accepted' && $sigChanged) {
                $sets += ['state' => 'open', 'opened_at' => $now] + $void;
                $notify = 'changed';
            }
            $assign = implode(', ', array_map(static fn (string $k): string => "{$k} = ?", array_keys($sets)));
            Database::run("UPDATE exposure_findings SET {$assign} WHERE id = ? AND tenant_id = @tenant", [...array_values($sets), $row['id']]);
        }

        if ($notify !== null && $kind !== 'internal_only') {
            self::notify((int) $row['id'], $ip, $port, $kind, $severity, $confidence, $fields, $openOn, $evidence, $notify, $ctx);
            Database::run('UPDATE exposure_findings SET notified_at = ? WHERE id = ? AND tenant_id = @tenant', [$now, $row['id']]);
            $ctx['counts']['notified']++;
        }
    }

    private static function resolve(array $row, string $now, int $jobId, array $evidence, array &$ctx): void
    {
        if ($row['state'] === 'resolved') {
            return;
        }
        Database::run(
            "UPDATE exposure_findings SET state = 'resolved', resolved_at = ?, last_job_id = ?, evidence = ? WHERE id = ? AND tenant_id = @tenant",
            [$now, $jobId, json_encode($evidence, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), $row['id']]
        );
        $ctx['counts']['resolved']++;
    }

    private static function notify(int $id, string $ip, int $port, string $kind, string $severity, string $confidence, array $fields, array $openOn, array $evidence, string $why, array $ctx): void
    {
        $names = [];
        foreach (array_keys($openOn) as $nodeId) {
            $names[] = $ctx['nodes'][$nodeId]['name'] ?? "#{$nodeId}";
        }
        $what = "{$port}/tcp" . ($fields['label'] !== '' ? " ({$fields['label']})" : '');
        $conf = $confidence === 'handshake'
            ? 'TCP handshake completed but no banner or identifiable service (the service itself, a proxy or a tarpit).'
            : 'Service: ' . ($fields['service'] !== '' ? $fields['service'] : 'identified') . '.';
        if ($kind === 'exposed_sensitive') {
            $title = "{$what} on {$ip} is reachable from outside";
        } else {
            $prev = $evidence['previous_external']['checked_at'] ?? null;
            $title = "New externally reachable port {$what} on {$ip}";
            $conf = ($prev ? "Not open from outside at the previous external check ({$prev} UTC). " : '') . $conf;
        }
        if ($why === 'changed') {
            $title = "Service changed on accepted exposure: {$title}";
        }
        Audit::notify(
            'exposure',
            mb_substr($title, 0, 255),
            'Open from external node' . (count($names) === 1 ? '' : 's') . ': ' . implode(', ', $names) . '. ' . $conf,
            self::NOTIFY_SEVERITY[$severity] ?? 'warning',
            "/exposure?finding={$id}",
            "exposure:{$ip}:{$port}",
            $ip
        );
    }
}
