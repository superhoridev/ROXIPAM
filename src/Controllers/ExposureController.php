<?php

namespace App\Controllers;

use App\Scanner\AutoScan;
use App\Scanner\Exposure;
use App\Scanner\ExposurePolicy;
use App\Scanner\FanOut;
use App\Scanner\Nodes;
use App\Scanner\Perspective;
use App\Scanner\PerspectiveMap;
use App\Scanner\Scanner;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scoped;

final class ExposureController
{
    public const BULK_MAX = 500;

    private const SELECT = 'SELECT f.*, s.name AS subnet_name, s.cidr AS subnet_cidr, ua.username AS acked_by_name, uc.username AS accepted_by_name,
            (SELECT i.id FROM ip_addresses i WHERE i.ip = f.ip AND i.tenant_id = f.tenant_id ORDER BY i.id LIMIT 1) AS ip_id
        FROM exposure_findings f
        LEFT JOIN subnets s ON s.id = f.subnet_id AND s.tenant_id = f.tenant_id
        LEFT JOIN users ua ON ua.id = f.acked_by AND ua.tenant_id = f.tenant_id
        LEFT JOIN users uc ON uc.id = f.accepted_by AND uc.tenant_id = f.tenant_id
        WHERE f.tenant_id = @tenant';

    public static function counts(): array
    {
        $rows = Database::all("SELECT state, severity, COUNT(*) AS n FROM exposure_findings WHERE tenant_id = @tenant AND state <> 'resolved' GROUP BY state, severity");
        $out = ['alert' => 0, 'warn' => 0, 'internal_only' => 0, 'accepted' => 0, 'handshake' => 0];
        foreach ($rows as $r) {
            if ($r['state'] === 'accepted') {
                $out['accepted'] += (int) $r['n'];
            } elseif ($r['severity'] === 'info') {
                $out['internal_only'] += (int) $r['n'];
            } elseif (isset($out[$r['severity']])) {
                $out[$r['severity']] += (int) $r['n'];
            }
        }
        $out['handshake'] = (int) Database::scalar("SELECT COUNT(*) FROM exposure_findings WHERE tenant_id = @tenant AND state = 'open' AND severity <> 'info' AND confidence = 'handshake'", [], 0);
        $out['last_external_check'] = Database::scalar('SELECT MAX(last_external_scan_at) FROM subnets WHERE tenant_id = @tenant');
        return $out;
    }

    private static function present(array $f): array
    {
        $f['id'] = (int) $f['id'];
        $f['port'] = (int) $f['port'];
        $f['evidence'] = json_decode((string) $f['evidence'], true) ?: null;
        $f['group_key'] = "exposure:{$f['ip']}:{$f['port']}";
        unset($f['service_fps'], $f['accepted_fps']);
        return $f;
    }

    public function index(): void
    {
        Acl::require('exposure', 'read');
        $where = [];
        $params = [];
        $state = (string) Http::query('state', 'active');
        if ($state === 'active') {
            $where[] = "f.state <> 'resolved'";
        } elseif (in_array($state, Exposure::STATES, true)) {
            $where[] = 'f.state = ?';
            $params[] = $state;
        }
        $severity = (string) Http::query('severity', '');
        if (in_array($severity, Exposure::SEVERITIES, true)) {
            $where[] = 'f.severity = ?';
            $params[] = $severity;
        }
        $kind = (string) Http::query('kind', '');
        if (in_array($kind, Exposure::KINDS, true)) {
            $where[] = 'f.kind = ?';
            $params[] = $kind;
        }
        if (($subnet = (int) Http::query('subnet_id', 0)) > 0) {
            $where[] = 'f.subnet_id = ?';
            $params[] = $subnet;
        }
        if (($ip = (string) Http::query('ip', '')) !== '') {
            $where[] = 'f.ip = ?';
            $params[] = $ip;
        }
        $rows = Database::all(
            self::SELECT . ($where ? ' AND ' . implode(' AND ', $where) : '') . "
             ORDER BY FIELD(f.state, 'open', 'accepted', 'resolved'), FIELD(f.severity, 'alert', 'warn', 'info'), f.last_seen DESC, INET_ATON(f.ip), f.port
             LIMIT 1000",
            $params
        );
        Http::json([
            'findings' => array_map([self::class, 'present'], $rows),
            'counts' => self::counts(),
            'can_write' => Acl::can('exposure', 'write'),
        ]);
    }

    public function show(string $id): void
    {
        Acl::require('exposure', 'read');
        $f = Database::get(self::SELECT . ' AND f.id = ?', [$id]);
        if (!$f) {
            Http::error('Finding not found', 404);
        }
        Http::json(self::present($f));
    }

    private static function finding(string $id): array
    {
        return Scoped::findOr404('exposure_findings', $id, 'Finding');
    }

    private static function text(string $key, int $max): ?string
    {
        $v = trim((string) Http::input($key, ''));
        return $v === '' ? null : mb_substr($v, 0, $max);
    }

    private static function fingerprints(array $f): array
    {
        return json_decode((string) ($f['service_fps'] ?? ''), true) ?: [];
    }

    private static function acknowledgeFinding(array $f, ?string $note, bool $bulk = false): void
    {
        Database::run('UPDATE exposure_findings SET acked_by = ?, acked_at = UTC_TIMESTAMP(), ack_note = ? WHERE id = ? AND tenant_id = @tenant', [Auth::id(), $note, $f['id']]);
        Audit::log(Auth::id(), Auth::username(), 'exposure.acknowledge', "{$f['ip']}:{$f['port']}", ['finding' => (int) $f['id'], 'kind' => $f['kind'], 'note' => $note, 'service' => $f['service'], 'service_fps' => self::fingerprints($f)] + ($bulk ? ['bulk' => true] : []));
    }

    private static function acceptFinding(array $f, ?string $reason, bool $bulk = false): void
    {
        Database::run(
            "UPDATE exposure_findings SET state = 'accepted', accepted_by = ?, accepted_at = UTC_TIMESTAMP(), accept_reason = ?, accepted_fps = service_fps WHERE id = ? AND tenant_id = @tenant",
            [Auth::id(), $reason, $f['id']]
        );
        Audit::log(Auth::id(), Auth::username(), 'exposure.accept', "{$f['ip']}:{$f['port']}", ['finding' => (int) $f['id'], 'kind' => $f['kind'], 'reason' => $reason, 'service' => $f['service'], 'service_fps' => self::fingerprints($f)] + ($bulk ? ['bulk' => true] : []));
    }

    public function acknowledge(string $id): void
    {
        Acl::require('exposure', 'write');
        self::acknowledgeFinding(self::finding($id), self::text('note', 500));
        Http::json(['ok' => true]);
    }

    public function accept(string $id): void
    {
        Acl::require('exposure', 'write');
        $f = self::finding($id);
        if ($f['state'] !== 'open') {
            Http::error('Only open findings can be accepted', 409);
        }
        self::acceptFinding($f, self::text('reason', 500));
        Http::json(['ok' => true]);
    }

    private static function bulkSkipReason(array $f, string $action): ?string
    {
        if ($f['kind'] === 'internal_only') {
            return 'internal_only';
        }
        if ($f['state'] === 'resolved') {
            return 'resolved';
        }
        if ($f['state'] === 'accepted') {
            return 'already_accepted';
        }
        if ($action === 'acknowledge' && $f['acked_at'] !== null) {
            return 'already_acknowledged';
        }
        return null;
    }

    public function bulk(): void
    {
        Acl::require('exposure', 'write');
        $action = (string) Http::input('action', '');
        if (!in_array($action, ['acknowledge', 'accept'], true)) {
            Http::error('action must be acknowledge or accept', 400);
        }
        $raw = Http::input('ids');
        if (!is_array($raw) || $raw === [] || !array_is_list($raw)) {
            Http::error('ids must be a non-empty list of finding ids', 400);
        }
        if (count($raw) > self::BULK_MAX) {
            Http::error('At most ' . self::BULK_MAX . ' findings per request', 400);
        }
        $ids = [];
        foreach ($raw as $v) {
            if (!(is_int($v) || (is_string($v) && ctype_digit($v))) || (int) $v < 1) {
                Http::error('ids must be finding ids', 400);
            }
            $ids[(int) $v] = true;
        }
        $ids = array_keys($ids);
        sort($ids);
        $text = self::text('note', 500);

        [$updated, $skipped] = Database::transaction(static function () use ($ids, $action, $text): array {
            $marks = implode(',', array_fill(0, count($ids), '?'));
            $byId = [];
            foreach (Database::all("SELECT * FROM exposure_findings WHERE tenant_id = @tenant AND id IN ({$marks}) ORDER BY id FOR UPDATE", $ids) as $f) {
                $byId[(int) $f['id']] = $f;
            }
            $updated = [];
            $skipped = [];
            foreach ($ids as $id) {
                $f = $byId[$id] ?? null;
                $why = $f === null ? 'not_found' : self::bulkSkipReason($f, $action);
                if ($why !== null) {
                    $skipped[] = ['id' => $id, 'reason' => $why];
                    continue;
                }
                if ($action === 'accept') {
                    self::acceptFinding($f, $text, true);
                } else {
                    self::acknowledgeFinding($f, $text, true);
                }
                $updated[] = $id;
            }
            return [$updated, $skipped];
        });

        $reasons = [];
        foreach ($skipped as $s) {
            $reasons[$s['reason']] = ($reasons[$s['reason']] ?? 0) + 1;
        }
        Http::json([
            'ok' => true,
            'action' => $action,
            'updated' => count($updated),
            'skipped' => count($skipped),
            'skipped_reasons' => (object) $reasons,
            'updated_ids' => $updated,
            'skipped_findings' => $skipped,
        ]);
    }

    public function reopen(string $id): void
    {
        Acl::require('exposure', 'write');
        $f = self::finding($id);
        if ($f['state'] !== 'accepted') {
            Http::error('Only accepted findings can be reopened', 409);
        }
        Database::run(
            "UPDATE exposure_findings SET state = 'open', accepted_by = NULL, accepted_at = NULL, accept_reason = NULL, accepted_fps = NULL WHERE id = ? AND tenant_id = @tenant",
            [$f['id']]
        );
        Audit::log(Auth::id(), Auth::username(), 'exposure.reopen', "{$f['ip']}:{$f['port']}", ['finding' => (int) $f['id']]);
        Http::json(['ok' => true]);
    }

    public function policy(): void
    {
        Acl::require('exposure', 'read');
        $names = ExposurePolicy::customPortNames();
        $rules = Database::all(
            'SELECT r.*, s.name AS subnet_name, s.cidr AS subnet_cidr FROM exposure_rules r
             LEFT JOIN subnets s ON s.id = r.subnet_id AND s.tenant_id = r.tenant_id
             WHERE r.tenant_id = @tenant
             ORDER BY FIELD(r.scope, \'ip\', \'subnet\', \'global\'), r.port_from, r.id'
        );
        foreach ($rules as &$r) {
            $r['id'] = (int) $r['id'];
            $r['port_from'] = (int) $r['port_from'];
            $r['port_to'] = (int) $r['port_to'];
            $r['custom_name'] = ExposurePolicy::nameFor((int) $r['port_from'], $names);
        }
        unset($r);
        Http::json(['rules' => $rules, 'can_write' => Acl::can('exposure', 'write')]);
    }

    private static function ruleInput(): array
    {
        $scope = (string) Http::input('scope', 'global');
        if (!in_array($scope, ExposurePolicy::SCOPES, true)) {
            Http::error('scope must be global, subnet or ip', 400);
        }
        $action = (string) Http::input('action', 'sensitive');
        if (!in_array($action, ExposurePolicy::ACTIONS, true)) {
            Http::error('action must be sensitive or allow', 400);
        }
        $severity = (string) Http::input('severity', 'alert');
        if (!in_array($severity, ExposurePolicy::SEVERITIES, true)) {
            Http::error('severity must be alert or warn', 400);
        }
        $ports = trim((string) Http::input('ports', ''));
        if (!preg_match('/^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/', $ports, $m)) {
            Http::error('ports must be a port or a range like 4081-4085', 400);
        }
        $from = (int) $m[1];
        $to = isset($m[2]) ? (int) $m[2] : $from;
        if ($from < 1 || $to > 65535 || $from > $to) {
            Http::error('ports must be within 1-65535', 400);
        }
        $subnetId = null;
        $ip = null;
        if ($scope === 'subnet') {
            $subnetId = (int) Http::input('subnet_id', 0);
            if (!Scoped::exists('subnets', $subnetId)) {
                Http::error('Pick an existing subnet', 400);
            }
        } elseif ($scope === 'ip') {
            $ip = trim((string) Http::input('ip', ''));
            if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                Http::error('ip must be an IPv4 address', 400);
            }
        }
        return [
            'scope' => $scope, 'subnet_id' => $subnetId, 'ip' => $ip, 'port_from' => $from, 'port_to' => $to,
            'action' => $action, 'severity' => $severity,
            'label' => mb_substr(trim((string) Http::input('label', '')), 0, 128),
            'note' => mb_substr(trim((string) Http::input('note', '')), 0, 255),
        ];
    }

    public function storeRule(): void
    {
        Acl::require('exposure', 'write');
        $r = self::ruleInput();
        $id = Database::run(
            'INSERT INTO exposure_rules (tenant_id, scope, subnet_id, ip, port_from, port_to, action, severity, label, note, created_by) VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$r['scope'], $r['subnet_id'], $r['ip'], $r['port_from'], $r['port_to'], $r['action'], $r['severity'], $r['label'], $r['note'], Auth::id()]
        )->lastInsertRowid;
        Audit::log(Auth::id(), Auth::username(), 'exposure.rule.create', (string) $id, $r);
        Http::json(['ok' => true, 'id' => (int) $id], 201);
    }

    public function updateRule(string $id): void
    {
        Acl::require('exposure', 'write');
        Scoped::findOr404('exposure_rules', $id, 'Rule', 'id');
        $r = self::ruleInput();
        Database::run(
            'UPDATE exposure_rules SET scope = ?, subnet_id = ?, ip = ?, port_from = ?, port_to = ?, action = ?, severity = ?, label = ?, note = ? WHERE id = ? AND tenant_id = @tenant',
            [$r['scope'], $r['subnet_id'], $r['ip'], $r['port_from'], $r['port_to'], $r['action'], $r['severity'], $r['label'], $r['note'], $id]
        );
        Audit::log(Auth::id(), Auth::username(), 'exposure.rule.update', $id, $r);
        Http::json(['ok' => true]);
    }

    public function destroyRule(string $id): void
    {
        Acl::require('exposure', 'write');
        $rule = Scoped::findOr404('exposure_rules', $id, 'Rule');
        Database::run('DELETE FROM exposure_rules WHERE id = ? AND tenant_id = @tenant', [$id]);
        Audit::log(Auth::id(), Auth::username(), 'exposure.rule.delete', $id, $rule);
        Http::json(['ok' => true]);
    }

    /** Per-subnet scanning view: every node's perspective on the subnet, overrides, and the auto-scan node set. */
    public function scanning(string $subnetId): void
    {
        Acl::require('subnets', 'read');
        $subnet = Scoped::findOr404('subnets', $subnetId, 'Subnet');
        $nodes = Nodes::usable();
        $owners = Nodes::tenantNames();
        $overrides = Perspective::overrides((int) $subnet['id']);
        $selected = AutoScan::selectedIds($subnet);
        $local = FanOut::localNodeId();
        $map = new PerspectiveMap($nodes, $subnet);
        $ips = array_map('strval', Scanner::resolveTarget((string) $subnet['cidr'])['ips']);
        $out = [];
        foreach ($nodes as $n) {
            $p = $map->summary((int) $n['id'], $ips);
            $out[] = [
                'id' => (int) $n['id'],
                'name' => $n['name'],
                'kind' => $n['kind'],
                'is_local' => (bool) (int) $n['is_local'],
                'enabled' => (bool) (int) $n['enabled'] && ((int) $n['is_local'] || !empty($n['token_hash'])),
                'online' => !empty($n['last_heartbeat_at']) && strtotime($n['last_heartbeat_at'] . ' UTC') >= time() - AutoScan::ONLINE_SECONDS,
                'override' => $overrides[(int) $n['id']] ?? null,
                'selected' => $selected === [] ? (int) $n['id'] === $local : in_array((int) $n['id'], $selected, true),
                'network' => Nodes::isForeign($n) ? null : json_decode((string) $n['network'], true),
                'shared_by' => Nodes::isForeign($n) ? ($owners[(int) $n['tenant_id']] ?? null) : null,
            ] + $p;
        }
        $plan = AutoScan::plan($subnet);
        Http::json([
            'subnet' => [
                'id' => (int) $subnet['id'], 'name' => $subnet['name'], 'cidr' => $subnet['cidr'],
                'last_scan_at' => $subnet['last_scan_at'], 'last_external_scan_at' => $subnet['last_external_scan_at'],
                'auto_scan_external' => (bool) (int) $subnet['auto_scan_external'],
                'auto_scan' => AutoScan::describe($subnet, \App\Support\Settings::all(), time()),
            ] + array_intersect_key($subnet, array_flip(['auto_scan_mode', 'auto_scan_interval', 'auto_scan_time', 'auto_scan_type'])),
            'nodes' => $out,
            'per_ip' => $map->perIp(),
            'ip_count' => count($ips),
            'plan' => $plan,
            'can_write' => Acl::can('subnets', 'write'),
            'can_schedule' => Acl::can('subnets', 'write') && Acl::can('scans', 'execute'),
            'can_override' => Acl::can('exposure', 'write'),
        ]);
    }

    public function updateAutoScan(string $subnetId): void
    {
        Acl::require('subnets', 'write');
        $subnet = Scoped::findOr404('subnets', $subnetId, 'Subnet');
        $ids = Http::input('nodes', []);
        if (!is_array($ids)) {
            Http::error('nodes must be a list of scanner node ids', 400);
        }
        $ids = array_values(array_unique(array_map('intval', $ids)));
        foreach ($ids as $nid) {
            if (!Nodes::findUsable($nid)) {
                Http::error("Scanner node #{$nid} does not exist", 400);
            }
        }
        $local = FanOut::localNodeId();
        $stored = $ids === [] || $ids === [$local] ? null : json_encode($ids);
        $external = (bool) Http::input('include_external', false) ? 1 : 0;
        Database::run('UPDATE subnets SET auto_scan_nodes = ?, auto_scan_external = ? WHERE id = ? AND tenant_id = @tenant', [$stored, $external, $subnet['id']]);
        Audit::log(Auth::id(), Auth::username(), 'subnet.auto_scan_nodes', $subnet['cidr'], ['nodes' => $ids, 'include_external' => (bool) $external]);
        Http::json(['ok' => true]);
    }

    /** The subnet's own automatic scan schedule and scan type over the tenant's. */
    public function updateSchedule(string $subnetId): void
    {
        Acl::require('subnets', 'write');
        Acl::require('scans', 'execute');
        $subnet = Scoped::findOr404('subnets', $subnetId, 'Subnet');
        $mode = Http::input('mode');
        if (!in_array($mode, AutoScan::MODES, true)) {
            Http::error('mode must be one of: ' . implode(', ', AutoScan::MODES), 422);
        }
        $interval = null;
        $time = null;
        if ($mode === 'custom') {
            $interval = Http::input('interval');
            if (!is_string($interval) || !isset(AutoScan::INTERVALS[$interval])) {
                Http::error('interval must be one of: ' . implode(', ', array_keys(AutoScan::INTERVALS)), 422);
            }
            $time = Http::input('time');
            if ($interval !== '24h' || $time === '') {
                $time = null;
            }
            if ($time !== null && (!is_string($time) || !preg_match('/^([01]\d|2[0-3]):[0-5]\d$/D', $time))) {
                Http::error('time must be a UTC time like 03:00', 422);
            }
        }
        $type = Http::input('type');
        $type = $type === '' ? null : $type;
        if ($type !== null && !in_array($type, AutoScan::TYPES, true)) {
            Http::error('type must be one of: ' . implode(', ', AutoScan::TYPES) . ', or empty for the default', 422);
        }
        Database::run(
            'UPDATE subnets SET auto_scan_mode = ?, auto_scan_interval = ?, auto_scan_time = ?, auto_scan_type = ? WHERE id = ? AND tenant_id = @tenant',
            [$mode, $interval, $time, $type, $subnet['id']]
        );
        Audit::log(Auth::id(), Auth::username(), 'subnet.auto_scan_schedule', $subnet['cidr'], ['mode' => $mode, 'interval' => $interval, 'time' => $time, 'type' => $type]);
        Http::json(['ok' => true, 'auto_scan' => AutoScan::describe(Scoped::find('subnets', $subnet['id']), \App\Support\Settings::all(), time())]);
    }

    public function setPerspective(string $subnetId): void
    {
        Acl::require('exposure', 'write');
        $subnet = Scoped::find('subnets', $subnetId);
        $nodeId = (int) Http::input('node_id', 0);
        $node = Nodes::findUsable($nodeId);
        if (!$subnet || !$node) {
            Http::error('Subnet or scanner node not found', 404);
        }
        $value = (string) Http::input('perspective', '');
        if ($value === '') {
            Database::run('DELETE FROM scanner_perspectives WHERE tenant_id = @tenant AND node_id = ? AND subnet_id = ?', [$nodeId, $subnet['id']]);
        } elseif (in_array($value, Perspective::VALUES, true)) {
            Database::run(
                'INSERT INTO scanner_perspectives (tenant_id, node_id, subnet_id, perspective, updated_by, updated_at) VALUES (@tenant, ?, ?, ?, ?, UTC_TIMESTAMP())
                 ON DUPLICATE KEY UPDATE perspective = VALUES(perspective), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)',
                [$nodeId, $subnet['id'], $value, Auth::id()]
            );
        } else {
            Http::error('perspective must be internal, external or empty (derive)', 400);
        }
        Audit::log(Auth::id(), Auth::username(), 'exposure.perspective', "{$node['name']} @ {$subnet['cidr']}", ['perspective' => $value ?: 'derived']);
        Http::json(['ok' => true]);
    }

    /** Every node's perspective on one IP: derived, the subnet and IP overrides, and the result. */
    public function ipPerspective(): void
    {
        Acl::require('exposure', 'read');
        $ip = $this->validIp((string) Http::query('ip', ''));
        $subnet = Scanner::resolveTarget($ip)['subnet'];
        $nodes = Nodes::usable();
        $subnetOverrides = $subnet ? Perspective::overrides((int) $subnet['id']) : [];
        $ipOverrides = Perspective::ipOverrides($ip)[$ip] ?? [];
        $out = [];
        foreach ($nodes as $n) {
            $id = (int) $n['id'];
            $out[] = [
                'id' => $id,
                'name' => $n['name'],
                'kind' => $n['kind'],
                'is_local' => (bool) (int) $n['is_local'],
                'enabled' => (bool) (int) $n['enabled'],
                'ip_override' => $ipOverrides[$id] ?? null,
                'subnet_override' => $subnetOverrides[$id] ?? null,
            ] + Perspective::resolve($n, $subnet, $subnetOverrides[$id] ?? null, $ip, $ipOverrides[$id] ?? null);
        }
        Http::json([
            'ip' => $ip,
            'subnet' => $subnet ? ['id' => (int) $subnet['id'], 'name' => $subnet['name'], 'cidr' => $subnet['cidr'], 'per_ip' => !Perspective::hasCidr($subnet)] : null,
            'nodes' => $out,
            'can_override' => Acl::can('exposure', 'write'),
        ]);
    }

    public function setIpPerspective(): void
    {
        Acl::require('exposure', 'write');
        $ip = $this->validIp((string) Http::input('ip', ''));
        $nodeId = (int) Http::input('node_id', 0);
        $node = Nodes::findUsable($nodeId);
        if (!$node) {
            Http::error('Scanner node not found', 404);
        }
        $value = (string) Http::input('perspective', '');
        if ($value === '') {
            Database::run('DELETE FROM scanner_ip_perspectives WHERE tenant_id = @tenant AND node_id = ? AND ip = ?', [$nodeId, $ip]);
        } elseif (in_array($value, Perspective::VALUES, true)) {
            Database::run(
                'INSERT INTO scanner_ip_perspectives (tenant_id, node_id, ip, perspective, updated_by, updated_at) VALUES (@tenant, ?, ?, ?, ?, UTC_TIMESTAMP())
                 ON DUPLICATE KEY UPDATE perspective = VALUES(perspective), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)',
                [$nodeId, $ip, $value, Auth::id()]
            );
        } else {
            Http::error('perspective must be internal, external or empty (no IP override)', 400);
        }
        Audit::log(Auth::id(), Auth::username(), 'exposure.perspective', "{$node['name']} @ {$ip}", ['perspective' => $value ?: 'no IP override']);
        Http::json(['ok' => true]);
    }

    private function validIp(string $ip): string
    {
        $ip = trim($ip);
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            Http::error('ip must be an IPv4 address', 400);
        }
        return $ip;
    }

    public function coverage(): void
    {
        Acl::require('exposure', 'read');
        $names = [];
        foreach (Nodes::usable() as $n) {
            $names[(int) $n['id']] = $n['name'];
        }
        $local = FanOut::localNodeId();
        $settings = \App\Support\Settings::all();
        $out = [];
        foreach (Database::all('SELECT * FROM subnets WHERE tenant_id = @tenant ORDER BY name') as $s) {
            $ids = AutoScan::selectedIds($s);
            $out[] = [
                'id' => (int) $s['id'], 'name' => $s['name'], 'cidr' => $s['cidr'],
                'last_scan_at' => $s['last_scan_at'], 'last_external_scan_at' => $s['last_external_scan_at'],
                'auto_scan_nodes' => array_values(array_map(static fn (int $id): string => $names[$id] ?? "#{$id}", $ids === [] && $local !== null ? [$local] : $ids)),
                'auto_scan_external' => (bool) (int) $s['auto_scan_external'],
                'auto_scan' => AutoScan::describe($s, $settings, time()),
                'open' => (int) Database::scalar("SELECT COUNT(*) FROM exposure_findings WHERE tenant_id = @tenant AND subnet_id = ? AND state = 'open' AND severity <> 'info'", [$s['id']], 0),
            ];
        }
        Http::json([
            'subnets' => $out,
            'auto_scan' => [
                'enabled' => \App\Support\Settings::get('auto_scan_enabled') === 'true',
                'interval' => \App\Support\Settings::get('auto_scan_interval', 'disabled'),
            ],
        ]);
    }
}
