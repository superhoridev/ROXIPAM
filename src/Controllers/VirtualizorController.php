<?php

namespace App\Controllers;

use App\Hypervisor\ActionLimit;
use App\Hypervisor\Egress;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scoped;
use App\Support\Settings;
use App\Virtualizor\Client;
use App\Virtualizor\Servers;
use App\Virtualizor\Sync;

final class VirtualizorController
{
    private static function username(): ?string
    {
        return Auth::username();
    }

    public function sync(): void
    {
        Acl::require('virtualizor', 'execute');
        @set_time_limit(600);
        ignore_user_abort(true);
        $result = Sync::run('manual', Auth::id(), self::username());
        if (!empty($result['busy'])) {
            Http::error($result['error'], 409);
        }
        if (empty($result['servers'])) {
            Http::error($result['error'] ?? 'Sync failed', 400);
        }
        $t = $result['totals'];
        $parts = [];
        foreach ($result['servers'] as $s) {
            $parts[] = "{$s['name']}: " . ($s['status'] === 'failed' ? 'failed' : "{$s['vps']} VPS" . ($s['status'] === 'partial' ? ' (incomplete)' : ''));
        }
        $msg = 'Virtualizor sync: ' . implode(', ', $parts) . ". Added {$t['added']}, linked {$t['linked']}, relinked {$t['relinked']}";
        if ($t['orphaned']) {
            $msg .= ", orphaned {$t['orphaned']}";
        }
        if ($t['freed']) {
            $msg .= ", freed {$t['freed']}";
        }
        if ($t['skipped']) {
            $msg .= ", skipped {$t['skipped']} (no matching subnet)";
        }
        Http::json([
            'message' => $msg . '.',
            'success' => $result['success'],
            'servers' => $result['servers'],
            'totals'  => $t,
            'added'   => $t['added'],
            'updated' => $t['updated'] + $t['linked'] + $t['relinked'],
            'skipped' => $t['skipped'],
        ], $result['success'] ? 200 : 502);
    }

    public function status(): void
    {
        Acl::require('virtualizor', 'read');
        Http::json(['lastSync' => Settings::get('virtualizor_last_sync')]);
    }

    private static function serverOut(array $row, array $counts, array $stored): array
    {
        $problem = Servers::credentialProblem($row);
        $id = (int) $row['id'];
        return [
            'id'                => $id,
            'name'              => $row['name'],
            'host'              => $row['host'],
            'ip'                => $row['host'],
            'source'            => $row['source'],
            'has_credentials'   => Servers::hasCredentials($row),
            'panel_url'         => Client::baseUrl((string) $row['host']),
            'linked_ips'        => (int) ($counts[$id]['linked'] ?? 0),
            'orphaned_ips'      => (int) ($counts[$id]['orphaned'] ?? 0),
            'vps_count'         => !isset($stored[$id]) && $row['last_sync_status'] === null ? null : (int) ($stored[$id] ?? 0),
            'last_sync_at'      => $row['last_sync_at'],
            'last_sync_status'  => $row['last_sync_status'],
            'last_sync_error'   => $row['last_sync_error'],
            'last_sync_summary' => $row['last_sync_summary'] ? json_decode((string) $row['last_sync_summary'], true) : null,
            'last_success_at'   => $row['last_success_at'],
            'failing_since'     => $row['failing_since'],
            'credential_problem' => $problem,
        ];
    }

    public function servers(): void
    {
        Acl::require('virtualizor', 'read');
        $counts = [];
        foreach (Database::all(
            "SELECT virt_server_id AS sid, SUM(virt_orphaned_at IS NULL) AS linked, SUM(virt_orphaned_at IS NOT NULL) AS orphaned
             FROM ip_addresses WHERE tenant_id = @tenant AND virt_server_id IS NOT NULL AND vmid IS NOT NULL AND vmid != '' GROUP BY virt_server_id"
        ) as $r) {
            $counts[(int) $r['sid']] = $r;
        }
        $stored = [];
        foreach (Database::all(
            "SELECT v.server_id AS sid, COUNT(*) AS total FROM virtualizor_vps v
             JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id AND s.provider = 'virtualizor'
             WHERE v.tenant_id = @tenant AND v.removed_at IS NULL GROUP BY v.server_id"
        ) as $r) {
            $stored[(int) $r['sid']] = (int) $r['total'];
        }
        $servers = array_map(static fn ($r) => self::serverOut($r, $counts, $stored), Servers::rows());
        $problem = Servers::manageProblem();
        Http::json([
            'servers'  => $servers,
            'lastSync' => Settings::get('virtualizor_last_sync'),
            'running'  => !Sync::lockFree(),
            'settings' => ['interval' => Sync::intervalMinutes(), 'stale_policy' => Sync::policy()],
            'manage'   => ['can_write' => Acl::can('virtualizor', 'write'), 'can_execute' => Acl::can('virtualizor', 'execute'), 'enabled' => $problem === null, 'reason' => $problem],
            'unmatched_links' => (int) Database::scalar(
                "SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND virt_server_id IS NULL AND vmid IS NOT NULL AND vmid != ''", [], 0
            ),
            'vps_totals' => Database::get(
                "SELECT COUNT(*) AS total, COALESCE(SUM(state IN ('suspended','network-suspended','bandwidth-suspended')), 0) AS suspended,
                        COALESCE(SUM(state = 'running'), 0) AS running, COALESCE(SUM(state = 'stopped'), 0) AS stopped,
                        COALESCE(SUM(state = 'unknown'), 0) AS unknown
                 FROM virtualizor_vps v WHERE v.tenant_id = @tenant AND v.removed_at IS NULL
                   AND EXISTS (SELECT 1 FROM virtualizor_servers s WHERE s.id = v.server_id AND s.tenant_id = v.tenant_id AND s.provider = 'virtualizor')"
            ),
        ]);
    }

    /** @return array{0:string,1:string,2:?string,3:?string} name, host, key, pass (key/pass null when left blank) */
    private static function serverInput(): array
    {
        $name = trim((string) Http::input('name', ''));
        $hostIn = (string) Http::input('host', '');
        $host = Servers::normalizeHost($hostIn);
        $key = trim((string) Http::input('key', ''));
        $pass = (string) Http::input('pass', '');
        if ($name === '' || mb_strlen($name) > 64 || preg_match('/[\x00-\x1F\x7F]/u', $name)) {
            Http::error('Name is required (up to 64 characters, no control characters)', 422);
        }
        if ($host === null) {
            Http::error('Host must be a hostname or IP address (the panel is reached on port 4085)', 422);
        }
        $egress = Egress::hostProblem($host, Client::PORT);
        if ($egress !== null) {
            Http::error(Egress::refusal($egress), 422);
        }
        foreach (['API key' => $key, 'API password' => $pass] as $label => $v) {
            if ($v !== '' && (strlen($v) > 128 || !preg_match('/^[\x21-\x7E]+$/', $v))) {
                Http::error("The {$label} is up to 128 printable characters without spaces (copy it from Virtualizor -> Configuration -> API Credentials)", 422);
            }
        }
        return [$name, $host, $key === '' ? null : $key, $pass === '' ? null : $pass];
    }

    private static function requireManage(): void
    {
        Acl::require('virtualizor', 'write');
        $problem = Servers::manageProblem();
        if ($problem !== null) {
            Http::error('Managing Virtualizor servers is disabled: ' . $problem, 409);
        }
    }

    public function createServer(): void
    {
        self::requireManage();
        [$name, $host, $key, $pass] = self::serverInput();
        if ($key === null || $pass === null) {
            Http::error('API key and API password are required', 422);
        }
        if (Servers::nameTaken($name)) {
            Http::error('A server with that name already exists', 409);
        }
        if (Servers::hostTaken($host)) {
            Http::error('That host is already configured', 409);
        }
        $id = Servers::create($name, $host, $key, $pass, Auth::id());
        Audit::log(Auth::id(), self::username(), 'virtualizor.server.create', $name, ['id' => $id, 'host' => $host]);
        Http::json(['id' => $id, 'message' => "Server {$name} added"], 201);
    }

    private static function serverRow(string $id): array
    {
        $row = Servers::row((int) $id);
        if (!$row) {
            Http::error('Server not found', 404);
        }
        return $row;
    }

    public function updateServer(string $id): void
    {
        self::requireManage();
        $row = self::serverRow($id);
        [$name, $host, $key, $pass] = self::serverInput();
        if (($key === null) !== ($pass === null)) {
            Http::error('Enter both the API key and the API password, or leave both blank to keep the saved ones', 422);
        }
        if (Servers::nameTaken($name, (int) $row['id'])) {
            Http::error('A server with that name already exists', 409);
        }
        if (Servers::hostTaken($host, (int) $row['id'])) {
            Http::error('That host is already configured', 409);
        }
        try {
            Servers::update($row, $name, $host, $key, $pass);
        } catch (\InvalidArgumentException $e) {
            Http::error($e->getMessage(), 422);
        }
        Audit::log(Auth::id(), self::username(), 'virtualizor.server.update', $name, [
            'id' => (int) $row['id'], 'host' => $host, 'renamed' => $name !== $row['name'], 'host_changed' => $host !== $row['host'], 'credentials_changed' => $key !== null,
        ]);
        Http::json(['ok' => true]);
    }

    public function deleteServer(string $id): void
    {
        Acl::require('virtualizor', 'write');
        $row = self::serverRow($id);
        Servers::remove((int) $row['id']);
        Audit::log(Auth::id(), self::username(), 'virtualizor.server.delete', $row['name'], ['id' => (int) $row['id'], 'host' => $row['host']]);
        Http::json(['ok' => true]);
    }

    /** Tests values from the add/edit form before saving (needs write and execute); blank key/pass on an edit use the saved ones (same host only). */
    public function testDraft(): void
    {
        Acl::require('virtualizor', 'write');
        Acl::require('virtualizor', 'execute');
        [$name, $host, $key, $pass] = self::serverInput();
        if (($limited = ActionLimit::test()) !== null) {
            Http::error($limited, 429);
        }
        $existingId = (int) Http::input('id', 0);
        if (($key === null || $pass === null) && $existingId > 0) {
            $row = Servers::row($existingId);
            if (!$row || $row['host'] !== $host) {
                Http::error('Enter the API key and password to test a different host', 422);
            }
            $creds = Servers::open($existingId, $host, $row['credentials'] ?? null);
            if ($creds === null) {
                Http::error(Servers::hasCredentials($row) ? 'The stored credentials cannot be decrypted; enter them again' : 'No API credentials are stored for this server; enter them', 422);
            }
            $key ??= $creds['key'];
            $pass ??= $creds['pass'];
        }
        if ($key === null || $pass === null) {
            Http::error('API key and API password are required', 422);
        }
        $r = Client::test(['name' => $name, 'host' => $host, 'key' => $key, 'pass' => $pass]);
        Audit::log(Auth::id(), self::username(), 'virtualizor.server.test', $name, ['host' => $host, 'ok' => $r['ok'], 'vps_count' => $r['vps_count'] ?? null]);
        Http::json($r);
    }

    public function test(string $id): void
    {
        Acl::require('virtualizor', 'execute');
        $srv = Servers::runtime((int) $id);
        if (!$srv) {
            Http::error('Server not found', 404);
        }
        if (($limited = ActionLimit::test()) !== null) {
            Http::error($limited, 429);
        }
        $r = isset($srv['credential_problem']) ? ['ok' => false, 'error' => $srv['credential_problem']] : Client::test($srv);
        Audit::log(Auth::id(), self::username(), 'virtualizor.server.test', $srv['name'], ['id' => (int) $srv['id'], 'ok' => $r['ok'], 'vps_count' => $r['vps_count'] ?? null]);
        Http::json($r);
    }

    public function saveSettings(): void
    {
        Acl::require('virtualizor', 'write');
        $interval = Http::input('interval');
        $policy = Http::input('stale_policy');
        $changes = [];
        if ($interval !== null) {
            if (!is_numeric($interval) || (int) $interval < 0 || (int) $interval > 1440) {
                Http::error('Interval must be 0 (off) to 1440 minutes', 422);
            }
            Settings::set('virtualizor_sync_interval', (string) (int) $interval);
            $changes['interval'] = (int) $interval;
        }
        if ($policy !== null) {
            if (!in_array($policy, Sync::POLICIES, true)) {
                Http::error('Stale policy must be one of: ' . implode(', ', Sync::POLICIES), 422);
            }
            Settings::set('virtualizor_stale_policy', (string) $policy);
            $changes['stale_policy'] = $policy;
        }
        Audit::log(Auth::id(), self::username(), 'virtualizor.settings', 'virtualizor', $changes);
        Http::json(['ok' => true, 'settings' => ['interval' => Sync::intervalMinutes(), 'stale_policy' => Sync::policy()]]);
    }

    private static function vpsOut(array $r): array
    {
        unset($r['node'], $r['tags'], $r['pool'], $r['ip_source'], $r['ip_override']);
        foreach (['ipv4', 'ipv6'] as $k) {
            $r[$k] = $r[$k] ? (json_decode((string) $r[$k], true) ?: []) : [];
        }
        foreach (['ram_mb', 'cores', 'cpu_units', 'server_id', 'linked_ips', 'orphaned_ips', 'ram_used_mb', 'net_in', 'net_out'] as $k) {
            if (array_key_exists($k, $r) && $r[$k] !== null) {
                $r[$k] = (int) $r[$k];
            }
        }
        foreach (['disk_gb', 'bandwidth_limit_gb', 'bandwidth_used_gb', 'cpu_percent', 'disk_used_gb'] as $k) {
            if (isset($r[$k])) {
                $r[$k] = (float) $r[$k];
            }
        }
        if (isset($r['host'])) {
            $r['link'] = Client::manageUrl((string) $r['host'], (string) $r['vpsid']);
            unset($r['host']);
        }
        return $r;
    }

    private static function vpsRows(?int $serverId): array
    {
        $where = $serverId ? 'AND v.server_id = ?' : '';
        $rows = Database::all(
            "SELECT v.*, s.name AS server_name, s.host,
                    (SELECT COUNT(*) FROM ip_addresses ia WHERE ia.virt_server_id = v.server_id AND ia.tenant_id = v.tenant_id AND ia.vmid = v.vpsid AND ia.virt_orphaned_at IS NULL) AS linked_ips,
                    (SELECT COUNT(*) FROM ip_addresses ia WHERE ia.virt_server_id = v.server_id AND ia.tenant_id = v.tenant_id AND ia.vmid = v.vpsid AND ia.virt_orphaned_at IS NOT NULL) AS orphaned_ips
             FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id AND s.provider = 'virtualizor'
             WHERE v.tenant_id = @tenant {$where}
             ORDER BY s.name, v.removed_at IS NOT NULL, CAST(v.vpsid AS UNSIGNED), v.vpsid",
            $serverId ? [$serverId] : []
        );
        return array_map([self::class, 'vpsOut'], $rows);
    }

    private static function orphans(?int $serverId): array
    {
        $where = $serverId ? 'AND ia.virt_server_id = ?' : '';
        $rows = Database::all(
            "SELECT ia.id, ia.ip, ia.status, ia.vmid, ia.vname, ia.vserver, ia.virt_server_id, ia.virt_orphaned_at, s.name AS server_name
             FROM ip_addresses ia LEFT JOIN virtualizor_servers s ON s.id = ia.virt_server_id AND s.tenant_id = ia.tenant_id
             WHERE ia.tenant_id = @tenant AND ia.virt_orphaned_at IS NOT NULL AND (s.id IS NULL OR s.provider = 'virtualizor') {$where}
             ORDER BY s.name, ia.vmid, ia.ip",
            $serverId ? [$serverId] : []
        );
        $groups = [];
        foreach ($rows as $r) {
            $k = ($r['virt_server_id'] ?? '0') . ':' . $r['vmid'];
            $groups[$k] ??= [
                'server_id' => $r['virt_server_id'] === null ? null : (int) $r['virt_server_id'],
                'server_name' => $r['server_name'] ?? $r['vserver'],
                'vmid' => $r['vmid'], 'vname' => $r['vname'], 'ips' => [],
            ];
            $groups[$k]['ips'][] = ['id' => (int) $r['id'], 'ip' => $r['ip'], 'status' => $r['status'], 'orphaned_at' => $r['virt_orphaned_at']];
        }
        foreach ($groups as &$g) {
            $vps = $g['server_id'] ? Database::get('SELECT * FROM virtualizor_vps WHERE tenant_id = @tenant AND server_id = ? AND vpsid = ?', [$g['server_id'], $g['vmid']]) : null;
            $g['vps'] = $vps ? self::vpsOut($vps) : null;
        }
        return array_values($groups);
    }

    public function vpsList(): void
    {
        Acl::require('virtualizor', 'read');
        $sid = (int) Http::query('server', 0) ?: null;
        if ($sid !== null) {
            Scoped::findOr404('virtualizor_servers', $sid, 'Server', 'id');
        }
        Http::json(['vps' => self::vpsRows($sid), 'orphans' => self::orphans($sid)]);
    }

    public function vps(string $id): void
    {
        Acl::require('virtualizor', 'read');
        Scoped::findOr404('virtualizor_servers', (int) $id, 'Server', 'id');
        Http::json(['ok' => true, 'vps' => self::vpsRows((int) $id), 'orphans' => self::orphans((int) $id)]);
    }

    public function synced(): void
    {
        Acl::require('virtualizor', 'read');
        Http::json(['ips' => Database::all(
            "SELECT ia.id, ia.ip, ia.hostname, ia.vname, ia.vmid, ia.vserver, ia.os, ia.status, ia.virt_server_id, ia.virt_orphaned_at,
                    s.name AS subnet_name, v.state AS vps_state
             FROM ip_addresses ia LEFT JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
             LEFT JOIN virtualizor_vps v ON v.server_id = ia.virt_server_id AND v.vpsid = ia.vmid AND v.tenant_id = ia.tenant_id
             LEFT JOIN virtualizor_servers vs ON vs.id = ia.virt_server_id AND vs.tenant_id = ia.tenant_id
             WHERE ia.tenant_id = @tenant AND ia.vmid IS NOT NULL AND ia.vmid != '' AND (vs.id IS NULL OR vs.provider = 'virtualizor')
             ORDER BY ia.vserver, ia.vname, ia.ip"
        )]);
    }

    public function forIp(string $ipId): void
    {
        Acl::require('virtualizor', 'read');
        $ip = Scoped::findOr404('ip_addresses', (int) $ipId, 'IP', 'id, vmid, vname, vserver, virt_server_id, virt_orphaned_at');
        $server = $ip['virt_server_id'] ? Scoped::find('virtualizor_servers', $ip['virt_server_id'], 'id, name, source, provider') : null;
        if ($server && $server['provider'] !== 'virtualizor') {
            Http::json(['linked' => false, 'vmid' => null, 'vname' => null, 'server' => null, 'server_label' => null, 'orphaned_at' => null, 'vps' => null, 'can_write' => Acl::can('virtualizor', 'write')]);
        }
        $vps = null;
        if ($server && ($ip['vmid'] ?? '') !== '') {
            $row = Database::get(
                'SELECT v.*, s.host FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id
                 WHERE v.tenant_id = @tenant AND v.server_id = ? AND v.vpsid = ?',
                [$server['id'], $ip['vmid']]
            );
            $vps = $row ? self::vpsOut($row) : null;
        }
        Http::json([
            'linked'      => ($ip['vmid'] ?? '') !== '',
            'vmid'        => $ip['vmid'],
            'vname'       => $ip['vname'],
            'server'      => $server ? ['id' => (int) $server['id'], 'name' => $server['name'], 'source' => $server['source']] : null,
            'server_label' => $ip['vserver'],
            'orphaned_at' => $ip['virt_orphaned_at'],
            'vps'         => $vps,
            'can_write'   => Acl::can('virtualizor', 'write'),
        ]);
    }

    public function resolveOrphan(string $ipId): void
    {
        Acl::require('virtualizor', 'write');
        $action = (string) Http::input('action', '');
        if (!in_array($action, ['free', 'unlink'], true)) {
            Http::error('action must be free or unlink', 422);
        }
        Scoped::findOr404('ip_addresses', (int) $ipId, 'IP', 'id');
        $r = Sync::resolveOrphan((int) $ipId, $action, (string) (self::username() ?? 'user'));
        if (!$r['ok']) {
            Http::error($r['error'], 409);
        }
        Audit::log(Auth::id(), self::username(), 'virtualizor.orphan.' . $action, 'ip:' . $r['ip'], ['from' => $r['from'], 'status' => $r['status']]);
        Http::json($r);
    }

    public function sso(string $ipId): void
    {
        Acl::require('virtualizor', 'execute');
        $ip = Scoped::findOr404('ip_addresses', (int) $ipId, 'IP', 'id, ip, vmid, virt_server_id, virt_orphaned_at');
        $vmid = (string) ($ip['vmid'] ?? '');
        if ($vmid === '') {
            Http::error('This IP is not linked to a Virtualizor VPS', 400);
        }
        $server = $ip['virt_server_id'] ? Servers::runtime((int) $ip['virt_server_id']) : null;
        if ($server === null) {
            Http::error('No configured Virtualizor server matches this IP; run a sync or add the server', 400);
        }
        if (($limited = ActionLimit::action()) !== null) {
            Http::error($limited, 429);
        }
        $manage = Client::manageUrl((string) $server['host'], $vmid);
        $url = isset($server['credential_problem']) ? null : Client::sso($server);
        Audit::log(Auth::id(), self::username(), 'virtualizor.sso', 'ip:' . $ipId, ['sso' => $url !== null, 'server' => $server['name']]);
        Http::json(['url' => $url ?? $manage, 'sso' => $url !== null]);
    }
}
