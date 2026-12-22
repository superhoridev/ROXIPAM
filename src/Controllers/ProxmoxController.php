<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Console\ProxmoxConsole;
use App\Hypervisor\ActionLimit;
use App\Hypervisor\Egress;
use App\Hypervisor\GuestFeatures;
use App\Hypervisor\Orphans;
use App\Proxmox\AddressCache;
use App\Proxmox\Client;
use App\Proxmox\Discovery;
use App\Proxmox\GuestDetail;
use App\Proxmox\Servers;
use App\Proxmox\Sync;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IgnoredAddresses;
use App\Support\IpUtils;
use App\Support\Scoped;
use App\Support\Settings;
use App\Support\Tenant;
use App\Virtualizor\Sync as VirtualizorSync;

final class ProxmoxController
{
    private const POWER = GuestFeatures::POWER;

    private static function username(): ?string
    {
        return Auth::username();
    }

    // ---- servers ---------------------------------------------------------------------------------

    private static function serverOut(array $row, array $counts, array $stored): array
    {
        $id = (int) $row['id'];
        $g = $stored[$id] ?? null;
        $port = $row['api_port'] === null ? null : (int) $row['api_port'];
        return [
            'id'                 => $id,
            'name'               => $row['name'],
            'host'               => $row['host'],
            'port'               => $port ?? Client::DEFAULT_PORT,
            'address'            => (str_contains((string) $row['host'], ':') ? '[' . $row['host'] . ']' : $row['host']) . ($port !== null ? ':' . $port : ''),
            'token_id'           => $row['token_name'],
            'verify_tls'         => $row['verify_tls'] === null || (bool) (int) $row['verify_tls'],
            'panel_url'          => GuestFeatures::outLink((string) $row['host'], $port ?? Client::DEFAULT_PORT, Client::baseUrl((string) $row['host'], $port)),
            'linked_ips'         => (int) ($counts[$id]['linked'] ?? 0),
            'orphaned_ips'       => (int) ($counts[$id]['orphaned'] ?? 0),
            'guest_count'        => $g === null && $row['last_sync_status'] === null ? null : (int) ($g['total'] ?? 0),
            'stored'             => ['qemu' => (int) ($g['qemu'] ?? 0), 'lxc' => (int) ($g['lxc'] ?? 0), 'ipv4' => (int) ($g['ipv4'] ?? 0), 'ipv6' => (int) ($g['ipv6'] ?? 0)],
            'last_sync_at'       => $row['last_sync_at'],
            'last_sync_status'   => $row['last_sync_status'],
            'last_sync_error'    => $row['last_sync_error'],
            'last_sync_summary'  => $row['last_sync_summary'] ? json_decode((string) $row['last_sync_summary'], true) : null,
            'last_success_at'    => $row['last_success_at'],
            'failing_since'      => $row['failing_since'],
            'power_enabled'      => GuestFeatures::switches($row)['power'],
            'console_enabled'    => GuestFeatures::switches($row)['console'],
            'credential_problem' => Servers::open($id, (string) $row['host'], $row['credentials'] ?? null) === null
                ? 'the stored API token cannot be decrypted (DEPLOY_SECRET_KEY missing or changed)' : null,
        ];
    }

    public function servers(): void
    {
        Acl::require('proxmox', 'read');
        $counts = [];
        foreach (Database::all(
            "SELECT ia.virt_server_id AS sid, SUM(ia.virt_orphaned_at IS NULL) AS linked, SUM(ia.virt_orphaned_at IS NOT NULL) AS orphaned
             FROM ip_addresses ia JOIN virtualizor_servers s ON s.id = ia.virt_server_id AND s.tenant_id = ia.tenant_id AND s.provider = 'proxmox'
             WHERE ia.tenant_id = @tenant AND ia.vmid IS NOT NULL AND ia.vmid != '' GROUP BY ia.virt_server_id"
        ) as $r) {
            $counts[(int) $r['sid']] = $r;
        }
        $stored = [];
        foreach (Database::all(
            "SELECT v.server_id AS sid, COUNT(*) AS total, COALESCE(SUM(v.virt = 'qemu'), 0) AS qemu, COALESCE(SUM(v.virt = 'lxc'), 0) AS lxc,
                    COALESCE(SUM(JSON_LENGTH(v.ipv4)), 0) AS ipv4, COALESCE(SUM(JSON_LENGTH(v.ipv6)), 0) AS ipv6
             FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id AND s.provider = 'proxmox'
             WHERE v.tenant_id = @tenant AND v.removed_at IS NULL GROUP BY v.server_id"
        ) as $r) {
            $stored[(int) $r['sid']] = $r;
        }
        $problem = Servers::manageProblem();
        Http::json([
            'servers'  => array_map(static fn ($r) => self::serverOut($r, $counts, $stored), Servers::rows()),
            'lastSync' => Settings::get('proxmox_last_sync'),
            'running'  => !Sync::lockFree(),
            'settings' => ['interval' => VirtualizorSync::intervalMinutes(), 'stale_policy' => VirtualizorSync::policy(), 'ip_stale_hours' => AddressCache::staleHours()],
            'manage'   => ['can_write' => Acl::can('proxmox', 'write'), 'can_execute' => Acl::can('proxmox', 'execute'), 'enabled' => $problem === null, 'reason' => $problem],
            'guest_totals' => Database::get(
                "SELECT COUNT(*) AS total, COALESCE(SUM(v.state = 'running'), 0) AS running, COALESCE(SUM(v.state = 'stopped'), 0) AS stopped,
                        COALESCE(SUM(v.state = 'suspended'), 0) AS suspended, COALESCE(SUM(v.state = 'unknown'), 0) AS unknown,
                        COALESCE(SUM(v.virt = 'qemu'), 0) AS qemu, COALESCE(SUM(v.virt = 'lxc'), 0) AS lxc
                 FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id AND s.provider = 'proxmox'
                 WHERE v.tenant_id = @tenant AND v.removed_at IS NULL"
            ),
        ]);
    }

    /** @return array{0: string, 1: string, 2: ?int, 3: bool, 4: string, 5: ?string} name, host, port, verify, token id, secret (null when blank) */
    private static function serverInput(): array
    {
        $name = trim((string) Http::input('name', ''));
        $parsed = Servers::parseHost((string) Http::input('host', ''));
        $tokenId = trim((string) Http::input('token_id', ''));
        $secret = trim((string) Http::input('secret', ''));
        $verify = Http::input('verify_tls', true);
        $verify = !in_array($verify, [false, 0, '0', 'false', 'off', ''], true);
        if ($name === '' || mb_strlen($name) > 64 || preg_match('/[\x00-\x1F\x7F]/u', $name)) {
            Http::error('Name is required (up to 64 characters, no control characters)', 422);
        }
        if ($parsed === null) {
            Http::error('Host must be a hostname or IP address, optionally with :port (the API listens on 8006 by default)', 422);
        }
        $egress = Egress::hostProblem($parsed[0], $parsed[1] ?? Client::DEFAULT_PORT);
        if ($egress !== null) {
            Http::error(Egress::refusal($egress), 422);
        }
        if (!Client::validTokenId($tokenId)) {
            Http::error('Token ID must look like user@realm!tokenid, e.g. roxipam@pve!sync (Datacenter -> Permissions -> API Tokens)', 422);
        }
        if ($secret !== '' && !Client::validSecret($secret)) {
            Http::error('The token secret is the UUID Proxmox showed once when the token was created', 422);
        }
        return [$name, $parsed[0], $parsed[1], $verify, $tokenId, $secret === '' ? null : $secret];
    }

    private static function requireManage(): void
    {
        Acl::require('proxmox', 'write');
        $problem = Servers::manageProblem();
        if ($problem !== null) {
            Http::error('Adding Proxmox servers is disabled: ' . $problem . '.', 409);
        }
    }

    private static function serverOr404(string $id): array
    {
        $row = Servers::row((int) $id);
        if (!$row) {
            Http::error('Server not found', 404);
        }
        return $row;
    }

    public function createServer(): void
    {
        self::requireManage();
        [$name, $host, $port, $verify, $tokenId, $secret] = self::serverInput();
        if ($secret === null) {
            Http::error('The token secret is required', 422);
        }
        if (Servers::nameTaken($name)) {
            Http::error('A server with that name already exists', 409);
        }
        if (Servers::hostTaken($host)) {
            Http::error('That host is already configured', 409);
        }
        $id = Servers::create($name, $host, $port, $verify, $tokenId, $secret, Auth::id());
        Audit::log(Auth::id(), self::username(), 'proxmox.server.create', $name, ['id' => $id, 'host' => $host, 'port' => $port, 'token_id' => $tokenId, 'verify_tls' => $verify]);
        Http::json(['id' => $id, 'message' => "Server {$name} added"], 201);
    }

    public function updateServer(string $id): void
    {
        self::requireManage();
        $row = self::serverOr404($id);
        [$name, $host, $port, $verify, $tokenId, $secret] = self::serverInput();
        if (Servers::nameTaken($name, (int) $row['id'])) {
            Http::error('A server with that name already exists', 409);
        }
        if (Servers::hostTaken($host, (int) $row['id'])) {
            Http::error('That host is already configured', 409);
        }
        $switches = GuestFeatures::switchInput(Http::body(), $row);
        try {
            Servers::update($row, $name, $host, $port, $verify, $tokenId, $secret);
        } catch (\InvalidArgumentException $e) {
            Http::error($e->getMessage(), 422);
        }
        GuestFeatures::saveSwitches((int) $row['id'], $switches);
        Audit::log(Auth::id(), self::username(), 'proxmox.server.update', $name, [
            'id' => (int) $row['id'], 'host' => $host, 'port' => $port, 'verify_tls' => $verify, 'renamed' => $name !== $row['name'],
            'host_changed' => $host !== $row['host'], 'token_id' => $tokenId, 'secret_changed' => $secret !== null,
            'power_enabled' => $switches['power'], 'console_enabled' => $switches['console'],
        ]);
        Http::json(['ok' => true]);
    }

    public function deleteServer(string $id): void
    {
        Acl::require('proxmox', 'write');
        $row = self::serverOr404($id);
        Servers::remove((int) $row['id']);
        Audit::log(Auth::id(), self::username(), 'proxmox.server.delete', $row['name'], ['id' => (int) $row['id'], 'host' => $row['host']]);
        Http::json(['ok' => true]);
    }

    /** Tests the add/edit form's values before saving; a blank secret on an edit uses the saved one (same host and token only). */
    public function testDraft(): void
    {
        Acl::require('proxmox', 'write');
        Acl::require('proxmox', 'execute');
        [$name, $host, $port, $verify, $tokenId, $secret] = self::serverInput();
        if (($limited = ActionLimit::test()) !== null) {
            Http::error($limited, 429);
        }
        $existingId = (int) Http::input('id', 0);
        if ($secret === null && $existingId > 0) {
            $row = Servers::row($existingId);
            if (!$row || $row['host'] !== $host || (string) $row['token_name'] !== $tokenId) {
                Http::error('Enter the token secret to test a different host or token', 422);
            }
            $creds = Servers::open($existingId, $host, $row['credentials'] ?? null);
            if ($creds === null) {
                Http::error('The stored token cannot be decrypted; enter the secret again', 422);
            }
            $secret = $creds['secret'];
        }
        if ($secret === null) {
            Http::error('The token secret is required', 422);
        }
        $r = Client::test(['name' => $name, 'host' => $host, 'api_port' => $port, 'verify_tls' => $verify ? 1 : 0, 'token_id' => $tokenId, 'secret' => $secret]);
        Audit::log(Auth::id(), self::username(), 'proxmox.server.test', $name, ['host' => $host, 'ok' => $r['ok'], 'guests' => $r['guests'] ?? null]);
        Http::json($r);
    }

    public function test(string $id): void
    {
        Acl::require('proxmox', 'execute');
        $srv = Servers::runtime((int) $id);
        if (!$srv) {
            Http::error('Server not found', 404);
        }
        if (($limited = ActionLimit::test()) !== null) {
            Http::error($limited, 429);
        }
        $r = isset($srv['credential_problem']) ? ['ok' => false, 'error' => $srv['credential_problem']] : Client::test($srv);
        Audit::log(Auth::id(), self::username(), 'proxmox.server.test', $srv['name'], ['id' => (int) $srv['id'], 'ok' => $r['ok'], 'guests' => $r['guests'] ?? null]);
        Http::json($r);
    }

    // ---- sync ------------------------------------------------------------------------------------

    public function sync(): void
    {
        Acl::require('proxmox', 'execute');
        @set_time_limit(900);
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
            $denied = ($s['problem']['kind'] ?? null) === 'permission' ? "no permission ({$s['problem']['privilege']} missing)" : 'failed';
            $parts[] = "{$s['name']}: " . ($s['status'] === 'failed' ? $denied : "{$s['guests']} guests" . ($s['status'] === 'partial' ? ' (incomplete)' : ''));
        }
        $msg = 'Proxmox sync: ' . implode(', ', $parts) . ". Added {$t['added']}, linked {$t['linked']}, relinked {$t['relinked']}";
        foreach (['orphaned' => 'orphaned', 'freed' => 'freed', 'skipped' => 'not in any subnet', 'conflicts' => 'conflicts'] as $k => $label) {
            if ($t[$k]) {
                $msg .= ", {$label} {$t[$k]}";
            }
        }
        Http::json(['message' => $msg . '.', 'success' => $result['success'], 'servers' => $result['servers'], 'totals' => $t], $result['success'] ? 200 : 502);
    }

    public function saveSettings(): void
    {
        Acl::require('proxmox', 'write');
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
            if (!in_array($policy, VirtualizorSync::POLICIES, true)) {
                Http::error('Stale policy must be one of: ' . implode(', ', VirtualizorSync::POLICIES), 422);
            }
            Settings::set('virtualizor_stale_policy', (string) $policy);
            $changes['stale_policy'] = $policy;
        }
        $window = Http::input('ip_stale_hours');
        if ($window !== null) {
            $hours = filter_var($window, FILTER_VALIDATE_INT);
            if ($hours === false || $hours < 0 || $hours > AddressCache::MAX_HOURS) {
                Http::error('ip_stale_hours must be a whole number of hours from 0 (never stale) to ' . AddressCache::MAX_HOURS, 422);
            }
            Settings::set(AddressCache::SETTING, (string) $hours);
            $changes['ip_stale_hours'] = $hours;
        }
        Audit::log(Auth::id(), self::username(), 'proxmox.settings', 'proxmox', $changes);
        Http::json(['ok' => true, 'settings' => ['interval' => VirtualizorSync::intervalMinutes(), 'stale_policy' => VirtualizorSync::policy(), 'ip_stale_hours' => AddressCache::staleHours()]]);
    }

    // ---- guests ----------------------------------------------------------------------------------

    /** Each address with who holds it: `linked` (this guest), `other` (linked elsewhere), `ipam` (a record, not linked), `unowned` (no record, no subnet). */
    private static function ownership(array $rows): array
    {
        $ips = [];
        foreach ($rows as $r) {
            foreach ($r['ipv4'] as $ip) {
                $ips[$ip] = true;
            }
        }
        $records = [];
        foreach (array_chunk(array_keys($ips), 500) as $chunk) {
            $ph = implode(',', array_fill(0, count($chunk), '?'));
            foreach (Database::all("SELECT id, ip, status, vmid, virt_server_id, virt_orphaned_at FROM ip_addresses WHERE tenant_id = @tenant AND ip IN ({$ph})", $chunk) as $rec) {
                $records[$rec['ip']][] = $rec;
            }
        }
        $subnets = null;
        foreach ($rows as &$r) {
            $out = [];
            foreach ($r['ipv4'] as $ip) {
                $state = 'unowned';
                $ipId = null;
                foreach ($records[$ip] ?? [] as $rec) {
                    $ipId ??= (int) $rec['id'];
                    if ((int) $rec['virt_server_id'] === (int) $r['server_id'] && (string) $rec['vmid'] === (string) $r['vpsid'] && $rec['virt_orphaned_at'] === null) {
                        $state = 'linked';
                        $ipId = (int) $rec['id'];
                        break;
                    }
                    $state = ($rec['vmid'] ?? '') !== '' ? 'other' : ($rec['status'] === 'reserved' ? 'reserved' : 'ipam');
                }
                if ($state === 'unowned') {
                    $subnets ??= array_values(array_filter(
                        Database::all('SELECT cidr FROM subnets WHERE tenant_id = @tenant'),
                        static fn ($s) => !str_starts_with((string) $s['cidr'], 'custom:')
                    ));
                    foreach ($subnets as $s) {
                        if (IpUtils::ipInSubnet($ip, (string) $s['cidr'])) {
                            $state = 'subnet';
                            break;
                        }
                    }
                }
                $out[] = ['ip' => $ip, 'state' => $state, 'ip_id' => $ipId];
            }
            $r['addresses'] = $out;
            $r['unowned'] = count(array_filter($out, static fn ($a) => $a['state'] === 'unowned'));
        }
        unset($r);
        return $rows;
    }

    private static function guestOut(array $r): array
    {
        foreach (['ipv4', 'ipv6', 'ip_override'] as $k) {
            $r[$k] = $r[$k] !== null && $r[$k] !== '' ? (json_decode((string) $r[$k], true) ?: []) : ($k === 'ip_override' ? null : []);
        }
        // An operator override is what the operator typed, so it is never filtered and never stale.
        // Everything else is filtered again here on the way out, so an address excluded by an ignored
        // range disappears the moment the class is switched on, without waiting for a sync.
        $override = !empty($r['ip_override']);
        if (!$override) {
            $ignore = self::ignoreFilter();
            foreach (['ipv4', 'ipv6'] as $k) {
                if ($r[$k]) {
                    $r[$k] = array_values(array_filter($r[$k], static fn (string $ip): bool => !$ignore->matches($ip)));
                }
            }
        }
        $r['ip_read_at'] = $r['ip_read_at'] ?? null;
        // The exemption follows the override that exists now, not the source stored with the set: an
        // active override is always current, and once it is cleared the addresses it left behind age
        // like any other set.
        $stored = $r['ip_source'] ?? null;
        $cached = $override ? 'override' : ($stored === 'override' ? 'cached' : $stored);
        $r['ip_stale'] = AddressCache::isStale($r['ip_read_at'] === null ? null : (string) $r['ip_read_at'], $cached);
        $r['ip_age_seconds'] = AddressCache::ageSeconds($r['ip_read_at'] === null ? null : (string) $r['ip_read_at'], $cached);
        foreach (['id', 'ram_mb', 'cores', 'server_id', 'linked_ips', 'orphaned_ips', 'ram_used_mb', 'net_in', 'net_out'] as $k) {
            if (array_key_exists($k, $r) && $r[$k] !== null) {
                $r[$k] = (int) $r[$k];
            }
        }
        foreach (['disk_gb', 'cpu_percent', 'disk_used_gb'] as $k) {
            if (isset($r[$k])) {
                $r[$k] = (float) $r[$k];
            }
        }
        $r['tags'] = $r['tags'] ? explode(',', (string) $r['tags']) : [];
        if (isset($r['host'])) {
            $port = $r['api_port'] === null ? null : (int) $r['api_port'];
            $r['link'] = GuestFeatures::outLink((string) $r['host'], $port ?? Client::DEFAULT_PORT, Client::guestUrl((string) $r['host'], $port, (string) $r['virt'], (string) $r['vpsid']));
            unset($r['host'], $r['api_port']);
        }
        $r['has_notes'] = ($r['notes'] ?? '') !== '';
        unset($r['bandwidth_limit_gb'], $r['bandwidth_used_gb'], $r['owner_uid'], $r['owner_email'], $r['plan_id'], $r['plan_name'], $r['cpu_units'], $r['os_distro'],
            $r['notes'], $r['stats_cache'], $r['stats_at']);
        return $r;
    }

    private static ?IgnoredAddresses $ignoreFilter = null;
    private static ?int $ignoreFilterTenant = null;

    private static function ignoreFilter(): IgnoredAddresses
    {
        $tenant = Tenant::id();
        if (self::$ignoreFilter === null || self::$ignoreFilterTenant !== $tenant) {
            self::$ignoreFilter = IgnoredAddresses::fromSettings();
            self::$ignoreFilterTenant = $tenant;
        }
        return self::$ignoreFilter;
    }

    private static function guestRows(?int $serverId): array
    {
        $where = $serverId ? 'AND v.server_id = ?' : '';
        $rows = Database::all(
            "SELECT v.*, s.name AS server_name, s.host, s.api_port,
                    (SELECT COUNT(*) FROM ip_addresses ia WHERE ia.virt_server_id = v.server_id AND ia.tenant_id = v.tenant_id AND ia.vmid = v.vpsid AND ia.virt_orphaned_at IS NULL) AS linked_ips,
                    (SELECT COUNT(*) FROM ip_addresses ia WHERE ia.virt_server_id = v.server_id AND ia.tenant_id = v.tenant_id AND ia.vmid = v.vpsid AND ia.virt_orphaned_at IS NOT NULL) AS orphaned_ips
             FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id AND s.provider = 'proxmox'
             WHERE v.tenant_id = @tenant {$where}
             ORDER BY s.name, v.removed_at IS NOT NULL, CAST(v.vpsid AS UNSIGNED), v.vpsid",
            $serverId ? [$serverId] : []
        );
        return self::ownership(array_map([self::class, 'guestOut'], $rows));
    }

    private static function orphans(?int $serverId): array
    {
        $where = $serverId ? 'AND ia.virt_server_id = ?' : '';
        $rows = Database::all(
            "SELECT ia.id, ia.ip, ia.status, ia.vmid, ia.vname, ia.vserver, ia.virt_server_id, ia.virt_orphaned_at, s.name AS server_name
             FROM ip_addresses ia JOIN virtualizor_servers s ON s.id = ia.virt_server_id AND s.tenant_id = ia.tenant_id AND s.provider = 'proxmox'
             WHERE ia.tenant_id = @tenant AND ia.virt_orphaned_at IS NOT NULL {$where}
             ORDER BY s.name, CAST(ia.vmid AS UNSIGNED), ia.ip",
            $serverId ? [$serverId] : []
        );
        $groups = [];
        foreach ($rows as $r) {
            $k = $r['virt_server_id'] . ':' . $r['vmid'];
            $groups[$k] ??= ['server_id' => (int) $r['virt_server_id'], 'server_name' => $r['server_name'], 'vmid' => $r['vmid'], 'vname' => $r['vname'], 'ips' => []];
            $groups[$k]['ips'][] = ['id' => (int) $r['id'], 'ip' => $r['ip'], 'status' => $r['status'], 'orphaned_at' => $r['virt_orphaned_at']];
        }
        foreach ($groups as &$g) {
            $guest = Database::get('SELECT * FROM virtualizor_vps WHERE tenant_id = @tenant AND server_id = ? AND vpsid = ?', [$g['server_id'], $g['vmid']]);
            $g['guest'] = $guest ? self::guestOut($guest) : null;
        }
        unset($g);
        return array_values($groups);
    }

    public function guests(): void
    {
        Acl::require('proxmox', 'read');
        $sid = (int) Http::query('server', 0) ?: null;
        if ($sid !== null && !Servers::row($sid)) {
            Http::error('Server not found', 404);
        }
        Http::json(['guests' => self::guestRows($sid), 'orphans' => self::orphans($sid)]);
    }

    /** A guest of this tenant's Proxmox servers by its record id, with its server's runtime row. */
    private static function guestOr404(string $id): array
    {
        $g = Database::get(
            "SELECT v.* FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id AND s.provider = 'proxmox'
             WHERE v.id = ? AND v.tenant_id = @tenant",
            [(int) $id]
        );
        if (!$g) {
            Http::error('Guest not found', 404);
        }
        $srv = Servers::runtime((int) $g['server_id']);
        if (!$srv) {
            Http::error('Guest not found', 404);
        }
        return [$g, $srv];
    }

    /** PUT {ips: [...]} sets the guest's addresses by hand (an empty list means "no addresses"); {ips: null} returns to discovery. */
    public function setIps(string $id): void
    {
        Acl::require('proxmox', 'write');
        [$g] = self::guestOr404($id);
        $body = Http::body();
        if (!array_key_exists('ips', $body)) {
            Http::error('ips is required: a list of addresses, or null to use discovery again', 422);
        }
        $override = null;
        if ($body['ips'] !== null) {
            $parsed = Discovery::override($body['ips']);
            if (is_string($parsed)) {
                Http::error($parsed, 422);
            }
            $override = json_encode(array_merge($parsed['ipv4'], $parsed['ipv6']), JSON_UNESCAPED_SLASHES);
        }
        Database::run('UPDATE virtualizor_vps SET ip_override = ?, ip_complete = 0 WHERE id = ? AND tenant_id = @tenant', [$override, $g['id']]);
        Audit::log(Auth::id(), self::username(), 'proxmox.guest.ips', "guest:{$g['vpsid']}", ['server_id' => (int) $g['server_id'], 'ips' => $override === null ? null : json_decode($override, true)]);
        Http::json(['ok' => true, 'ip_override' => $override === null ? null : json_decode($override, true), 'message' => $override === null ? 'Discovery is used again from the next sync' : 'Override saved; the next sync links these addresses']);
    }

    public function power(string $id): void
    {
        Acl::require('proxmox', 'execute');
        [$g, $srv] = self::guestOr404($id);
        $action = (string) Http::input('action', '');
        if (!in_array($action, self::POWER, true)) {
            Http::error('action must be one of: ' . implode(', ', self::POWER), 422);
        }
        if (($off = GuestFeatures::switchProblem($srv, 'power')) !== null) {
            Http::error($off, 403);
        }
        if ($g['removed_at'] !== null) {
            Http::error('This guest is no longer reported by Proxmox', 409);
        }
        if (isset($srv['credential_problem'])) {
            Http::error($srv['credential_problem'], 409);
        }
        $base = Client::guestPath((string) $g['node'], (string) $g['virt'], (string) $g['vpsid']);
        if ($base === null) {
            Http::error('This guest record has an invalid node, type or VM ID; run a sync', 409);
        }
        if (($limited = ActionLimit::action('proxmox', (int) $g['server_id'], (string) $g['vpsid'])) !== null) {
            Http::error($limited, 429);
        }
        $r = Client::request($srv, 'POST', "{$base}/status/{$action}");
        Audit::log(Auth::id(), self::username(), 'proxmox.guest.' . $action, "guest:{$g['vpsid']}", [
            'server' => $srv['name'], 'node' => $g['node'], 'type' => $g['virt'], 'ok' => $r['ok'], 'error' => $r['ok'] ? null : $r['error'],
        ]);
        if (!$r['ok']) {
            Http::json(['ok' => false, 'error' => $r['error'], 'privilege' => $r['privilege'] ?? null], ($r['kind'] ?? '') === 'permission' ? 403 : 502);
        }
        $state = null;
        $st = Client::request($srv, 'GET', "{$base}/status/current", [], false, 5);
        if ($st['ok'] && is_array($st['data']) && in_array($st['data']['status'] ?? '', ['running', 'stopped'], true)) {
            $state = (string) $st['data']['status'];
            Database::run('UPDATE virtualizor_vps SET state = ? WHERE id = ? AND tenant_id = @tenant', [$state, $g['id']]);
        }
        GuestFeatures::invalidate((int) $g['id']);
        Http::json(['ok' => true, 'task' => is_string($r['data']) ? $r['data'] : null, 'state' => $state,
            'message' => ucfirst($action) . " sent to {$g['virt']} {$g['vpsid']}" . ($g['vps_name'] ? " ({$g['vps_name']})" : '') . '; Proxmox runs it as a task']);
    }

    /** What the Console button says when it opens the guest's page instead of a console. */
    public const CONSOLE_FALLBACK = 'Opening the guest\'s page in Proxmox: its console needs the console relay or a Proxmox login in this browser.';

    /**
     * The console button. With the console relay running (bin/console-relay.php behind nginx) a
     * VM's console opens on the panel's own console page (`/console/proxmox/{id}`), which reaches
     * the guest through the relay with the ROXIPAM session alone; the relay mints the ticket per
     * connection and keeps the token, the ticket and the console password on the server.
     *
     * Otherwise (no relay, a container, a guest the relay cannot reach) the button opens the
     * guest's page in the Proxmox web UI, where the user signs in and opens the console, and says
     * why in one line (CONSOLE_FALLBACK). Proxmox's own console viewer is never opened directly: it
     * authenticates with the browser's Proxmox session cookie and answers "401 No ticket" without.
     * On that path a fresh vncproxy/termproxy ticket is still minted on every click to check the
     * token may open a console; the reason comes back when it may not, and the ticket is dropped.
     * Refused while the server's console switch is off; the link is only handed out when its host
     * passes the egress policy.
     */
    public function console(string $id): void
    {
        Acl::require('proxmox', 'execute');
        [$g, $srv] = self::guestOr404($id);
        if (($off = GuestFeatures::switchProblem($srv, 'console')) !== null) {
            Http::error($off, 403);
        }
        $port = $srv['api_port'] === null ? null : (int) $srv['api_port'];
        if (($egress = Egress::hostProblem((string) $srv['host'], $port ?? Client::DEFAULT_PORT)) !== null) {
            Http::error(Egress::refusal($egress), 409);
        }
        $page = Client::guestUrl((string) $srv['host'], $port, (string) $g['virt'], (string) $g['vpsid']);
        $base = Client::guestPath((string) $g['node'], (string) $g['virt'], (string) $g['vpsid']);
        if ($base === null) {
            Http::error('This guest record has an invalid node, type or VM ID; run a sync', 409);
        }
        if (($limited = ActionLimit::action()) !== null) {
            Http::error($limited, 429);
        }
        $reason = null;
        $relay = null;
        if (isset($srv['credential_problem'])) {
            $reason = $srv['credential_problem'];
        } elseif ($g['removed_at'] !== null) {
            $reason = 'the guest is no longer reported by Proxmox';
        } else {
            if ($g['virt'] !== 'qemu') {
                $relay = 'container consoles are not relayed';
            } elseif (ProxmoxConsole::listen() === null) {
                $relay = 'the console relay is turned off on this ROXIPAM server';
            } elseif (!ProxmoxConsole::relayUp()) {
                $relay = 'the console relay is not running on this ROXIPAM server';
            } else {
                Audit::log(Auth::id(), self::username(), 'proxmox.guest.console', "guest:{$g['vpsid']}", ['server' => $srv['name'], 'console' => true, 'opened' => 'relay']);
                Http::json(['url' => '/console/proxmox/' . (int) $g['id'], 'console' => true, 'relay' => true]);
            }
            $r = Client::request($srv, 'POST', "{$base}/" . ($g['virt'] === 'lxc' ? 'termproxy' : 'vncproxy'), [], false, 10);
            if (!$r['ok'] || !is_array($r['data']) || empty($r['data']['ticket'])) {
                $reason = $r['ok'] ? 'Proxmox returned no console ticket' : $r['error'];
            }
        }
        Audit::log(Auth::id(), self::username(), 'proxmox.guest.console', "guest:{$g['vpsid']}", [
            'server' => $srv['name'], 'console' => false, 'opened' => 'proxmox-ui', 'ticket_ok' => $reason === null, 'relay' => $relay,
        ]);
        Http::json(['url' => $page, 'console' => false, 'relay' => false, 'message' => self::CONSOLE_FALLBACK, 'reason' => implode('; ', array_filter([$relay, $reason])) ?: null]);
    }

    /**
     * GET /console/proxmox/{id}: the console page (noVNC, connected to the relay on this origin).
     * Signed-out users go to the login page; a refusal (role, switch, guest, relay) is a page that
     * says why and links the guest in Proxmox, never an error page. Its CSP lets it load only
     * this origin's scripts and open websockets only to this origin.
     */
    public function consolePage(string $id): void
    {
        if (!Auth::check() || Auth::viaApiKey()) {
            header('Location: /login');
            exit;
        }
        $gate = ProxmoxConsole::check((int) $id);
        $g = $gate['guest'] ?? null;
        $srv = $gate['server'] ?? null;
        $error = $gate['ok'] ? null : $gate['error'];
        if ($error === null && ProxmoxConsole::listen() === null) {
            $error = 'The console relay is turned off on this ROXIPAM server. Open the guest in Proxmox instead.';
        }
        $fallback = null;
        if ($g !== null && $srv !== null) {
            $port = $srv['api_port'] === null ? null : (int) $srv['api_port'];
            $fallback = GuestFeatures::outLink((string) $srv['host'], $port ?? Client::DEFAULT_PORT, Client::guestUrl((string) $srv['host'], $port, (string) $g['virt'], (string) $g['vpsid']));
        }
        $host = preg_replace('/[^A-Za-z0-9.:\[\]\-]/', '', (string) ($_SERVER['HTTP_HOST'] ?? '')) ?: 'localhost';
        header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' wss://{$host} ws://{$host}; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
        header('Cache-Control: no-store');
        $name = $g !== null ? (string) ($g['vps_name'] ?: ($g['hostname'] ?: $g['vpsid'])) : 'Guest';
        echo render('app/console', ['c' => [
            'title' => 'Console: ' . $name,
            'guest' => $name,
            'vmid' => $g !== null ? (string) $g['vpsid'] : '?',
            'server' => $srv !== null ? (string) $srv['name'] : '?',
            'ws' => $error === null ? ProxmoxConsole::PATH . (int) $id : '',
            'fallback' => $fallback,
            'error' => $error,
        ]]);
        exit;
    }

    /**
     * Any /console-relay/ request that reaches PHP: nginx has no location for the relay (the
     * installer writes it; a hand-made site may lack it). Answered plainly, never with a 500, and
     * without the header the relay sets, so the console page can tell the two apart.
     */
    public function relayMissing(): void
    {
        Http::json(['error' => 'The console relay is not reachable here: this server\'s nginx has no location for /console-relay/ (see Help, Proxmox VE, Console).'], 503);
    }

    // ---- guest detail: stats, notes, tags ------------------------------------------------------

    /**
     * Live figures, history, notes and tags of one guest. Served from the stats cache for
     * GuestFeatures::cacheSeconds(); otherwise at most three Proxmox requests, one reader per guest
     * at a time, counted against the reader's hv-stats-user limit.
     */
    public function detail(string $id): void
    {
        Acl::require('proxmox', 'read');
        [$g, $srv] = self::guestOr404($id);
        $tf = GuestFeatures::timeframe(Http::query('timeframe', 'hour'));
        $data = GuestFeatures::cached($g, $tf) ?? GuestFeatures::withGuestLock((int) $g['id'], static function (bool $held) use ($g, $srv, $tf): array {
            $fresh = Database::get('SELECT stats_cache, stats_at FROM virtualizor_vps WHERE id = ? AND tenant_id = @tenant', [$g['id']]);
            if ($fresh && ($hit = GuestFeatures::cached($fresh, $tf)) !== null) {
                return $hit;
            }
            if (!$held) {
                return GuestDetail::offline($g, $tf, GuestFeatures::BUSY) + ['cached' => false, 'age' => 0];
            }
            if (isset($srv['credential_problem'])) {
                return GuestDetail::offline($g, $tf, $srv['credential_problem']) + ['cached' => false, 'age' => 0];
            }
            if ($g['removed_at'] !== null) {
                return GuestDetail::offline($g, $tf, 'The guest is no longer reported by Proxmox; these are the last synced figures.') + ['cached' => false, 'age' => 0];
            }
            if (($limited = ActionLimit::stats()) !== null) {
                Http::error($limited, 429);
            }
            $d = GuestDetail::read($srv, $g, $tf);
            if (is_string($d['notes'])) {
                Database::run('UPDATE virtualizor_vps SET notes = ? WHERE id = ? AND tenant_id = @tenant', [$d['notes'], $g['id']]);
            }
            GuestFeatures::store((int) $g['id'], $d);
            return $d + ['cached' => false, 'age' => 0];
        });
        Http::json(self::detailOut($g, $srv, $data));
    }

    private static function detailOut(array $g, array $srv, array $data): array
    {
        $switches = GuestFeatures::switches($srv);
        $canExec = Acl::can('proxmox', 'execute');
        $canWrite = Acl::can('proxmox', 'write');
        $live = $g['removed_at'] === null && !isset($srv['credential_problem']);
        $configOk = ($data['config_reason'] ?? null) === null;
        unset($data['digest']);
        $row = self::ownership([self::guestOut($g + ['server_name' => $srv['name'], 'host' => $srv['host'], 'api_port' => $srv['api_port']])])[0];
        return [
            'guest' => [
                'id' => (int) $g['id'], 'vmid' => (string) $g['vpsid'], 'name' => $g['vps_name'] ?: $g['hostname'], 'type' => $g['virt'],
                'node' => $g['node'], 'pool' => $g['pool'], 'server' => ['id' => (int) $srv['id'], 'name' => $srv['name']],
                'removed_at' => $g['removed_at'], 'last_synced_at' => $g['last_synced_at'],
                'addresses' => $row['addresses'], 'ipv6' => $row['ipv6'], 'ip_source' => $g['ip_source'],
                'ip_read_at' => $row['ip_read_at'] ?? null, 'ip_stale' => $row['ip_stale'] ?? false, 'ip_age_seconds' => $row['ip_age_seconds'] ?? null,
                'link' => $row['link'] ?? null,
            ],
            'stats' => $data,
            'controls' => [
                'power' => ['enabled' => $switches['power'], 'allowed' => $canExec && $switches['power'] && $live,
                    'reason' => !$switches['power'] ? GuestFeatures::switchProblem($srv, 'power') : (!$canExec ? 'Your role cannot run power actions.' : (!$live ? 'This guest cannot be reached now.' : null))],
                'console' => ['enabled' => $switches['console'], 'allowed' => $canExec && $switches['console'] && $live,
                    'reason' => !$switches['console'] ? GuestFeatures::switchProblem($srv, 'console') : (!$canExec ? 'Your role cannot open consoles.' : (!$live ? 'This guest cannot be reached now.' : null))],
                'notes' => ['where' => 'proxmox', 'editable' => $canWrite && $live && $configOk && empty($data['notes_truncated']),
                    'reason' => !$canWrite ? 'Your role cannot edit notes.' : (!$configOk ? $data['config_reason'] : (empty($data['notes_truncated']) ? null : 'The description is longer than 8 KiB, so it can only be edited in Proxmox; saving the excerpt would delete the rest.'))],
                'tags' => ['where' => 'proxmox', 'editable' => $canWrite && $live && $configOk, 'reason' => !$canWrite ? 'Your role cannot edit tags.' : ($configOk ? null : $data['config_reason'])],
                'max_note_bytes' => GuestFeatures::NOTES_MAX_BYTES, 'max_tags' => GuestFeatures::TAGS_MAX,
            ],
        ];
    }

    /** PUT {notes}: the guest's Proxmox description. Proxmox is changed first; ROXIPAM's copy only after it accepted. */
    public function setNotes(string $id): void
    {
        Acl::require('proxmox', 'write');
        [$g, $srv] = self::guestOr404($id);
        [$note, $err] = GuestFeatures::notes(Http::body()['notes'] ?? null);
        if ($err !== null) {
            Http::error('Notes refused: ' . $err, 422);
        }
        $r = self::writeConfig($g, $srv, $note === '' ? ['delete' => 'description'] : ['description' => $note], 'notes', ['bytes' => strlen($note)]);
        Database::run('UPDATE virtualizor_vps SET notes = ? WHERE id = ? AND tenant_id = @tenant', [$note, $g['id']]);
        Http::json(['ok' => true, 'notes' => $note, 'message' => 'Notes saved to Proxmox'] + $r);
    }

    /** PUT {tags: [...]}: the guest's Proxmox tags. */
    public function setTags(string $id): void
    {
        Acl::require('proxmox', 'write');
        [$g, $srv] = self::guestOr404($id);
        [$tags, $err] = GuestFeatures::tags(Http::body()['tags'] ?? null);
        if ($err !== null) {
            Http::error('Tags refused: ' . $err, 422);
        }
        $joined = implode(',', $tags);
        if (strlen($joined) > 255) {
            Http::error('Tags refused: together they are longer than 255 characters', 422);
        }
        self::writeConfig($g, $srv, $tags === [] ? ['delete' => 'tags'] : ['tags' => implode(';', $tags)], 'tags', ['tags' => $tags]);
        Database::run('UPDATE virtualizor_vps SET tags = ? WHERE id = ? AND tenant_id = @tenant', [$joined === '' ? null : $joined, $g['id']]);
        Http::json(['ok' => true, 'tags' => $tags, 'message' => 'Tags saved to Proxmox']);
    }

    /**
     * Reads the config digest, then sends one config change ($form holds description, tags or a
     * delete of one of them, nothing else: Client::allowedCall refuses any other key). Audits the
     * attempt either way; on failure answers with the error and leaves the stored values alone.
     */
    private static function writeConfig(array $g, array $srv, array $form, string $what, array $detail): array
    {
        if ($g['removed_at'] !== null) {
            Http::error('This guest is no longer reported by Proxmox', 409);
        }
        if (isset($srv['credential_problem'])) {
            Http::error($srv['credential_problem'], 409);
        }
        $base = Client::guestPath((string) $g['node'], (string) $g['virt'], (string) $g['vpsid']);
        if ($base === null) {
            Http::error('This guest record has an invalid node, type or VM ID; run a sync', 409);
        }
        if (($limited = ActionLimit::action()) !== null) {
            Http::error($limited, 429);
        }
        $cfg = Client::request($srv, 'GET', "{$base}/config", [], false, 10);
        $r = $cfg;
        if ($cfg['ok']) {
            $digest = is_array($cfg['data']) && is_string($cfg['data']['digest'] ?? null) && preg_match('/^[0-9a-f]{40,64}$/', $cfg['data']['digest']) ? $cfg['data']['digest'] : null;
            $r = Client::request($srv, 'PUT', "{$base}/config", $form + ($digest === null ? [] : ['digest' => $digest]), false, 10);
        }
        Audit::log(Auth::id(), self::username(), 'proxmox.guest.' . $what, "guest:{$g['vpsid']}", $detail + [
            'server' => $srv['name'], 'node' => $g['node'], 'type' => $g['virt'], 'ok' => $r['ok'], 'error' => $r['ok'] ? null : $r['error'],
        ]);
        if (!$r['ok']) {
            Http::json(['ok' => false, 'error' => $r['error'], 'privilege' => $r['privilege'] ?? null], ($r['kind'] ?? '') === 'permission' ? 403 : 502);
        }
        GuestFeatures::invalidate((int) $g['id']);
        return [];
    }

    // ---- IPs -------------------------------------------------------------------------------------

    public function forIp(string $ipId): void
    {
        Acl::require('proxmox', 'read');
        $ip = Scoped::findOr404('ip_addresses', (int) $ipId, 'IP', 'id, vmid, vname, vserver, virt_server_id, virt_orphaned_at');
        $server = $ip['virt_server_id'] ? Servers::row((int) $ip['virt_server_id']) : null;
        if (!$server || ($ip['vmid'] ?? '') === '') {
            Http::json(['linked' => false]);
        }
        $row = Database::get(
            'SELECT v.*, s.host, s.api_port FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id
             WHERE v.tenant_id = @tenant AND v.server_id = ? AND v.vpsid = ?',
            [$server['id'], $ip['vmid']]
        );
        Http::json([
            'linked'      => true,
            'vmid'        => $ip['vmid'],
            'vname'       => $ip['vname'],
            'server'      => ['id' => (int) $server['id'], 'name' => $server['name']],
            'orphaned_at' => $ip['virt_orphaned_at'],
            'guest'       => $row ? self::guestOut($row) : null,
            'can_write'   => Acl::can('proxmox', 'write'),
            'can_execute' => Acl::can('proxmox', 'execute'),
        ]);
    }

    public function resolveOrphan(string $ipId): void
    {
        Acl::require('proxmox', 'write');
        $action = (string) Http::input('action', '');
        if (!in_array($action, ['free', 'unlink'], true)) {
            Http::error('action must be free or unlink', 422);
        }
        Scoped::findOr404('ip_addresses', (int) $ipId, 'IP', 'id');
        $r = Orphans::resolve((int) $ipId, $action, (string) (self::username() ?? 'user'), 'Proxmox', 'proxmox');
        if (!$r['ok']) {
            Http::json(array_intersect_key($r, array_flip(['error', 'code', 'free_check'])), ($r['code'] ?? null) === 'rate_limited' ? 429 : 409);
        }
        Audit::log(Auth::id(), self::username(), 'proxmox.orphan.' . $action, 'ip:' . $r['ip'], ['from' => $r['from'], 'status' => $r['status']]);
        Http::json($r);
    }
}
