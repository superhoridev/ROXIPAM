<?php

declare(strict_types=1);

namespace App\Proxmox;

use App\Hypervisor\Backoff;
use App\Hypervisor\Orphans;
use App\Hypervisor\Transport;
use App\Scanner\OsCatalog;
use App\Support\Audit;
use App\Support\Database;
use App\Support\IgnoredAddresses;
use App\Support\IpUtils;
use App\Support\Settings;
use App\Support\Tenant;
use App\Virtualizor\Sync as VirtualizorSync;

/**
 * One sync run over every Proxmox VE server of the current tenant, with the same rules as the
 * Virtualizor sync:
 *  1. read every server completely (Inventory); a server is ok, partial or failed;
 *  2. upsert guest records (virtualizor_vps), apply operator IP overrides, and link every IPv4 a
 *     guest holds to its ip_addresses row (adding rows inside known subnets; an IP no subnet or
 *     pool owns is counted `unowned` and listed). A link never changes an existing IP's status,
 *     which is reachability; allocation and power state are read from the link (GuestState);
 *  3. only for servers that came back ok: mark guests that disappeared removed and reconcile links
 *     to guests/IPs no longer reported under the shared stale policy (virtualizor_stale_policy).
 *     A guest whose addresses could not be discovered this run keeps its links.
 * A failed or partial server never loses a guest or a link, and neither does a server whose guest
 * list came back empty: an empty list is checked against the token's permissions (Inventory), a
 * token without VM.Audit fails the server with the privilege and the fix named, an empty list
 * whose permissions cannot be checked while guests are stored is incomplete, and even a confirmed
 * empty cluster keeps its stored guests and links behind the guard. vps_count is the number of
 * stored guests, not of the guests one run saw. Reserved IPs are never changed. An IP
 * linked to a Virtualizor VPS is not taken over (counted as a conflict). The interval and stale
 * policy are the tenant's hypervisor settings shared with Virtualizor; the lock and the
 * started/last-run markers are Proxmox's own.
 */
final class Sync
{
    public const LOCK = 'roxipam_proxmox_sync';
    private const ACTOR = 'proxmox-sync';

    public static function lockName(): string
    {
        return self::LOCK . ':' . Tenant::id();
    }

    public static function lockFree(): bool
    {
        return (int) Database::scalar('SELECT IS_FREE_LOCK(?)', [self::lockName()], 0) === 1;
    }

    public static function due(): bool
    {
        $interval = VirtualizorSync::intervalMinutes();
        if ($interval === 0) {
            return false;
        }
        $last = Settings::get('proxmox_sync_started_at');
        $lastTs = $last ? strtotime($last) : false;
        return $lastTs === false || (time() - $lastTs) >= $interval * 60;
    }

    public static function run(string $trigger, ?int $userId = null, ?string $username = null): array
    {
        $lock = self::lockName();
        if ((int) Database::scalar('SELECT GET_LOCK(?, 0)', [$lock], 0) !== 1) {
            return ['success' => false, 'busy' => true, 'error' => 'A Proxmox sync is already running'];
        }
        try {
            $result = self::runLocked($trigger);
        } finally {
            try {
                Database::scalar('SELECT RELEASE_LOCK(?)', [$lock]);
            } catch (\Throwable) {
            }
        }
        if ($trigger === 'manual') {
            Audit::log($userId, $username, 'proxmox.sync', 'proxmox', [
                'servers' => array_map(static fn ($s) => ['name' => $s['name'], 'status' => $s['status']], $result['servers'] ?? []),
                'totals'  => $result['totals'] ?? null,
            ]);
        }
        return $result;
    }

    private static function runLocked(string $trigger): array
    {
        Settings::set('proxmox_sync_started_at', gmdate('c'));
        $all = Servers::runtimeAll();
        if (!$all) {
            return ['success' => false, 'error' => 'No Proxmox servers configured', 'servers' => []];
        }
        $servers = Backoff::filter($all, $trigger);
        if (!$servers) {
            return ['success' => false, 'error' => 'Every Proxmox server is failing and backing off; the next scheduled attempt waits longer (a manual sync tries now)', 'servers' => []];
        }
        $policy = VirtualizorSync::policy();
        $ignore = IgnoredAddresses::fromSettings();

        $fetched = [];
        foreach ($servers as $srv) {
            $sid = (int) $srv['id'];
            try {
                $f = isset($srv['credential_problem'])
                    ? ['status' => 'failed', 'error' => $srv['credential_problem'], 'guests' => [], 'nodes' => [], 'warnings' => [], 'requests' => 0, 'templates' => 0, 'empty' => null, 'empty_error' => null, 'problem' => null]
                    : Transport::withBudget(Transport::syncBudget(), static fn () => Inventory::fetch($srv, $ignore));
            } catch (\Throwable $e) {
                error_log("[Proxmox] fetch of server {$sid} failed: " . $e->getMessage());
                $f = ['status' => 'failed', 'error' => 'unexpected error reading the server (' . get_class($e) . ')', 'guests' => [], 'nodes' => [], 'warnings' => [], 'requests' => 0, 'templates' => 0, 'empty' => null, 'empty_error' => null, 'problem' => null];
            }
            if ($f['status'] === 'ok' && !$f['guests'] && ($f['empty'] ?? null) === 'unchecked' && ($stored = self::storedGuests($sid)) > 0) {
                $f['status'] = 'partial';
                $f['error'] = "Proxmox returned an empty guest list and the token's permissions could not be checked, so an empty cluster cannot be told from hidden guests. Nothing was reconciled; the {$stored} stored guest(s) are kept.";
            }
            $fetched[$sid] = self::applyOverrides($sid, $f);
        }

        $stats = [];
        foreach ($servers as $srv) {
            $sid = (int) $srv['id'];
            $f = $fetched[$sid];
            $sources = array_fill_keys(Discovery::SOURCES, 0);
            foreach ($f['guests'] as $g) {
                $sources[$g['ip_known'] || $g['error'] === null ? $g['ip_source'] : 'none']++;
            }
            $stats[$sid] = [
                'id' => $sid, 'name' => $srv['name'], 'status' => $f['status'], 'error' => $f['error'],
                'guests' => count($f['guests']), 'qemu' => count(array_filter($f['guests'], static fn ($g) => $g['virt'] === 'qemu')),
                'lxc' => count(array_filter($f['guests'], static fn ($g) => $g['virt'] === 'lxc')), 'templates' => $f['templates'],
                'nodes' => $f['nodes'], 'requests' => $f['requests'], 'warnings' => $f['warnings'],
                'ip_sources' => array_filter($sources), 'unread' => count(array_filter($f['guests'], static fn ($g) => $g['error'] !== null && !$g['ip_known'])),
                'ipv4' => 0, 'ipv6' => 0, 'added' => 0, 'linked' => 0, 'relinked' => 0, 'updated' => 0, 'skipped' => 0, 'unowned' => [],
                'reserved' => 0, 'conflicts' => 0, 'orphaned' => 0, 'freed' => 0, 'left' => 0, 'kept' => 0, 'vps_removed' => 0, 'guard' => null,
                'empty' => $f['empty'] ?? null, 'problem' => $f['problem'] ?? null,
            ];
        }

        Database::transaction(static function () use ($servers, $fetched, $policy, $ignore, &$stats) {
            $claims = [];
            $sameRanges = IgnoredAddresses::fromSettings()->toJson() === $ignore->toJson();
            foreach ($servers as $srv) {
                $sid = (int) $srv['id'];
                $f = $fetched[$sid];
                if ($f['status'] === 'failed') {
                    continue;
                }
                foreach ($f['guests'] as $g) {
                    self::upsertGuest($sid, $g, $g['ip_complete'] && $sameRanges);
                    $stats[$sid]['ipv6'] += count($g['ipv6']);
                    foreach ($g['ipv4'] as $ip) {
                        $stats[$sid]['ipv4']++;
                        if (isset($claims[$ip])) {
                            $stats[$sid]['conflicts']++;
                            continue;
                        }
                        $claims[$ip] = ['server' => $srv, 'guest' => $g];
                    }
                }
            }

            self::applyClaims($claims, $stats);

            foreach ($servers as $srv) {
                $sid = (int) $srv['id'];
                if ($fetched[$sid]['status'] === 'ok') {
                    self::reconcile($srv, $fetched[$sid]['guests'], $claims, $policy, $stats[$sid], $ignore);
                }
            }
        });

        foreach ($servers as $srv) {
            self::recordServerState($srv, $stats[(int) $srv['id']]);
        }

        $totals = ['orphaned' => 0, 'freed' => 0, 'left' => 0, 'added' => 0, 'linked' => 0, 'relinked' => 0, 'updated' => 0, 'skipped' => 0, 'conflicts' => 0, 'guests' => 0];
        foreach ($stats as $s) {
            foreach ($totals as $k => $_) {
                $totals[$k] += $s[$k];
            }
        }
        $changed = $totals['orphaned'] + $totals['freed'];
        if ($changed > 0) {
            $parts = [];
            foreach ($stats as $s) {
                $n = $s['orphaned'] + $s['freed'];
                if ($n > 0) {
                    $parts[] = "{$s['name']}: {$n}";
                }
            }
            $verb = $policy === 'free' ? 'unlinked and freed' : 'flagged orphaned';
            Audit::notify(
                'proxmox',
                "Proxmox: {$changed} stale IP link" . ($changed === 1 ? '' : 's') . " {$verb}",
                implode(', ', $parts) . '. These IPs were linked to guests Proxmox no longer reports.'
                    . ($policy === 'orphan' ? ' Review them on the Proxmox page.' : ''),
                'warning',
                '/proxmox?filter=orphaned',
                'proxmox:orphans'
            );
        }

        $ok = array_filter($stats, static fn ($s) => $s['status'] !== 'failed');
        $result = [
            'success' => (bool) $ok,
            'trigger' => $trigger,
            'policy'  => $policy,
            'servers' => array_values($stats),
            'totals'  => $totals,
            'finished_at' => gmdate('c'),
        ];
        if (!$ok) {
            $result['error'] = 'Every Proxmox server failed to sync';
        }
        Settings::set('proxmox_last_sync', gmdate('c'));
        Settings::set('proxmox_last_result', (string) json_encode($result, JSON_UNESCAPED_SLASHES));
        return $result;
    }

    /**
     * Operator overrides replace discovered addresses. A guest whose config could not be read but
     * has an override counts as read, so it alone never makes the server incomplete.
     */
    private static function applyOverrides(int $sid, array $f): array
    {
        if ($f['status'] === 'failed' || !$f['guests']) {
            return $f;
        }
        $overrides = [];
        foreach (Database::all('SELECT vpsid, ip_override FROM virtualizor_vps WHERE tenant_id = @tenant AND server_id = ? AND ip_override IS NOT NULL', [$sid]) as $r) {
            $list = json_decode((string) $r['ip_override'], true);
            if (is_array($list)) {
                $overrides[(string) $r['vpsid']] = Discovery::split(array_map('strval', $list));
            }
        }
        $unread = 0;
        foreach ($f['guests'] as $vmid => &$g) {
            if (isset($overrides[(string) $vmid])) {
                $g['ipv4'] = $overrides[(string) $vmid]['ipv4'];
                $g['ipv6'] = $overrides[(string) $vmid]['ipv6'];
                $g['ip_source'] = 'override';
                $g['ip_known'] = true;
                $g['ip_complete'] = true;
            } elseif ($g['error'] !== null) {
                $unread++;
            }
        }
        unset($g);
        if ($f['status'] === 'partial' && $unread === 0 && !str_contains((string) $f['error'], 'PROXMOX_MAX_GUESTS')) {
            $f['status'] = 'ok';
            $f['error'] = null;
        }
        return $f;
    }

    /**
     * $complete says the addresses read now are all the guest has; it is stored with them, for
     * HeldAddresses. A guest that is off cannot change its addresses, so when nothing answers for it
     * the stored set stays as complete as it was; one that is on and does not answer is unknown.
     */
    private static function upsertGuest(int $serverId, array $g, bool $complete): void
    {
        // Two different successes: the config read fine (name, OS and MAC may be updated) and a
        // source answered with addresses, possibly an empty list (the set replaces the cache and the
        // read is stamped). 'none' means nothing answered, so the cached set and its timestamp stay
        // as they are (AddressCache) while the rest of the row still follows the config.
        $readMeta = (bool) ($g['config_ok'] ?? false) || $g['ip_source'] === 'override';
        $readAddr = $g['ip_source'] !== 'none';
        $keepComplete = !$readAddr && in_array($g['state'], ['stopped', 'suspended'], true);
        $usage = $g['cpu_percent'] !== null || $g['ram_used_mb'] !== null;
        Database::run(
            'INSERT INTO virtualizor_vps
                (tenant_id, server_id, vpsid, vps_name, hostname, state, suspend_reason, virt, os_name, ram_mb, cores, disk_gb, mac,
                 ipv4, ipv6, cpu_percent, ram_used_mb, disk_used_gb, net_in, net_out, usage_at, node, tags, pool, ip_source, ip_read_at, ip_complete,
                 first_seen_at, last_synced_at, removed_at)
             VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, IF(?, UTC_TIMESTAMP(), NULL), ?, UTC_TIMESTAMP(), UTC_TIMESTAMP(), NULL)
             ON DUPLICATE KEY UPDATE vps_name = VALUES(vps_name), hostname = IF(?, VALUES(hostname), hostname), state = VALUES(state),
                suspend_reason = VALUES(suspend_reason), virt = VALUES(virt), os_name = IF(?, VALUES(os_name), os_name),
                ram_mb = VALUES(ram_mb), cores = VALUES(cores), disk_gb = VALUES(disk_gb), mac = IF(?, VALUES(mac), mac),
                ipv4 = IF(?, VALUES(ipv4), ipv4), ipv6 = IF(?, VALUES(ipv6), ipv6), ip_source = IF(?, VALUES(ip_source), ip_source),
                ip_read_at = IF(?, VALUES(ip_read_at), ip_read_at), ip_complete = IF(?, ip_complete, VALUES(ip_complete)),
                cpu_percent = VALUES(cpu_percent), ram_used_mb = VALUES(ram_used_mb), disk_used_gb = VALUES(disk_used_gb),
                net_in = VALUES(net_in), net_out = VALUES(net_out), usage_at = VALUES(usage_at),
                node = VALUES(node), tags = VALUES(tags), pool = VALUES(pool), last_synced_at = UTC_TIMESTAMP(), removed_at = NULL',
            [
                $serverId, $g['vpsid'], $g['vps_name'], $g['hostname'], $g['state'], $g['suspend_reason'], $g['virt'], $g['os_name'],
                $g['ram_mb'], $g['cores'], $g['disk_gb'], $g['mac'],
                json_encode($g['ipv4'], JSON_UNESCAPED_SLASHES), json_encode($g['ipv6'], JSON_UNESCAPED_SLASHES),
                $g['cpu_percent'], $g['ram_used_mb'], $g['disk_used_gb'], $g['net_in'], $g['net_out'], $usage ? gmdate('Y-m-d H:i:s') : null,
                $g['node'], $g['tags'], $g['pool'], $g['ip_source'], $readAddr ? 1 : 0, $complete ? 1 : 0,
                $readMeta ? 1 : 0, $readMeta ? 1 : 0, $readMeta ? 1 : 0,
                $readAddr ? 1 : 0, $readAddr ? 1 : 0, $readAddr ? 1 : 0, $readAddr ? 1 : 0, $keepComplete ? 1 : 0,
            ]
        );
    }

    /** ip_addresses.os for a guest: the distro of an LXC, linux/windows from a QEMU ostype; null when unknown. */
    public static function detectOs(array $g): ?string
    {
        $raw = strtolower((string) ($g['os_name'] ?? ''));
        if ($raw === '') {
            return null;
        }
        if (str_starts_with($raw, 'win') || $raw === 'wxp' || $raw === 'w2k') {
            return 'windows';
        }
        if (in_array($raw, ['l24', 'l26'], true)) {
            return 'linux';
        }
        return OsCatalog::detect($raw) ?? ($g['virt'] === 'lxc' ? 'linux' : null);
    }

    private static function applyClaims(array $claims, array &$stats): void
    {
        if (!$claims) {
            return;
        }
        $rowsByIp = [];
        foreach (array_chunk(array_keys($claims), 500) as $chunk) {
            $ph = implode(',', array_fill(0, count($chunk), '?'));
            foreach (Database::all(
                "SELECT id, ip, subnet_id, status, os, os_source, hostname, vmid, vname, vserver, virtualizor_link, virt_server_id, virt_orphaned_at
                 FROM ip_addresses WHERE tenant_id = @tenant AND ip IN ({$ph})",
                $chunk
            ) as $r) {
                $rowsByIp[$r['ip']][] = $r;
            }
        }
        $virtualizor = array_flip(array_map('intval', array_column(
            Database::all("SELECT id FROM virtualizor_servers WHERE tenant_id = @tenant AND provider = 'virtualizor'"),
            'id'
        )));
        $subnets = null;

        foreach ($claims as $ip => $claim) {
            $srv = $claim['server'];
            $g = $claim['guest'];
            $sid = (int) $srv['id'];
            $vmid = (string) $g['vpsid'];
            $vname = (string) ($g['vps_name'] ?? '');
            $vserver = (string) $srv['name'];
            $link = Client::guestUrl((string) $srv['host'], $srv['api_port'] === null ? null : (int) $srv['api_port'], (string) $g['virt'], $vmid);
            $os = self::detectOs($g);
            $guestHostname = (string) ($g['hostname'] ?? '');
            $ip = (string) $ip;

            if (!isset($rowsByIp[$ip])) {
                $subnets ??= array_values(array_filter(
                    Database::all('SELECT id, cidr FROM subnets WHERE tenant_id = @tenant ORDER BY id'),
                    static fn ($s) => IpUtils::isValidCidr((string) $s['cidr'])
                ));
                $subnetId = null;
                foreach ($subnets as $s) {
                    if (IpUtils::ipInSubnet($ip, (string) $s['cidr'])) {
                        $subnetId = (int) $s['id'];
                        break;
                    }
                }
                if ($subnetId === null) {
                    $stats[$sid]['skipped']++;
                    if (count($stats[$sid]['unowned']) < 50) {
                        $stats[$sid]['unowned'][] = ['ip' => $ip, 'vmid' => $vmid, 'name' => $vname];
                    }
                    continue;
                }
                $newId = Database::run(
                    "INSERT INTO ip_addresses (tenant_id, subnet_id, ip, status, hostname, os, os_source, scan_reason, virtualizor_link, vmid, vname, vserver, virt_server_id)
                     VALUES (@tenant, ?, ?, 'in_use', ?, ?, ?, 'proxmox-sync', ?, ?, ?, ?, ?)",
                    [$subnetId, $ip, $guestHostname, $os ?? 'unknown', $os === null ? null : 'proxmox', $link, $vmid, $vname, $vserver, $sid]
                )->lastInsertRowid;
                Audit::logIpChange($newId, null, 'in_use', null, $os ?? 'unknown', self::ACTOR, 'Proxmox: added, linked to ' . Orphans::describe($vmid, $vname, $vserver, 'guest'));
                $stats[$sid]['added']++;
                continue;
            }

            foreach ($rowsByIp[$ip] as $row) {
                if ($row['status'] === 'reserved') {
                    $stats[$sid]['reserved']++;
                    continue;
                }
                $wasLinked = ($row['vmid'] ?? '') !== '' && $row['vmid'] !== null;
                $wasOrphan = $row['virt_orphaned_at'] !== null;
                if ($wasLinked && !$wasOrphan && isset($virtualizor[(int) ($row['virt_server_id'] ?? 0)])) {
                    $stats[$sid]['conflicts']++;
                    continue;
                }
                [$rowOs, $rowOsSource] = OsCatalog::fromHypervisor((string) $row['os'], $row['os_source'] ?? null, $os, 'proxmox') ?? [(string) $row['os'], $row['os_source'] ?? null];
                $hostname = trim((string) ($row['hostname'] ?? '')) === '' ? $guestHostname : (string) $row['hostname'];
                $moved = $wasLinked && ((string) $row['vmid'] !== $vmid || (int) ($row['virt_server_id'] ?? 0) !== $sid);
                $changed = $row['os'] !== $rowOs || ($row['os_source'] ?? null) !== $rowOsSource || $row['virtualizor_link'] !== $link
                    || (string) $row['vmid'] !== $vmid || $row['vname'] !== $vname || $row['vserver'] !== $vserver
                    || (int) ($row['virt_server_id'] ?? 0) !== $sid || $wasOrphan || (string) ($row['hostname'] ?? '') !== $hostname;
                if (!$changed) {
                    continue;
                }
                Database::run(
                    'UPDATE ip_addresses SET os = ?, os_source = ?, virtualizor_link = ?, vmid = ?, vname = ?, vserver = ?,
                        virt_server_id = ?, virt_orphaned_at = NULL, hostname = ? WHERE id = ? AND tenant_id = @tenant',
                    [$rowOs, $rowOsSource, $link, $vmid, $vname, $vserver, $sid, $hostname, $row['id']]
                );
                $target = Orphans::describe($vmid, $vname, $vserver, 'guest');
                if ($moved) {
                    $detail = 'Proxmox: moved from ' . Orphans::describe($row['vmid'], $row['vname'], $row['vserver'], 'guest') . ' to ' . $target;
                    $stats[$sid]['relinked']++;
                } elseif (!$wasLinked) {
                    $detail = 'Proxmox: linked to ' . $target;
                    $stats[$sid]['linked']++;
                } elseif ($wasOrphan) {
                    $detail = 'Proxmox: ' . $target . ' reports this IP again; orphan flag cleared';
                    $stats[$sid]['relinked']++;
                } else {
                    $stats[$sid]['updated']++;
                    $detail = $row['os'] !== $rowOs ? 'Proxmox: OS reported by ' . $target : null;
                }
                if ($detail !== null) {
                    Audit::logIpChange((int) $row['id'], $row['status'], $row['status'], $row['os'], $rowOs, self::ACTOR, $detail);
                }
            }
        }
    }

    private static function reconcile(array $srv, array $guests, array $claims, string $policy, array &$stat, IgnoredAddresses $ignore): void
    {
        $sid = (int) $srv['id'];
        $rows = Database::all(
            "SELECT id, ip, status, os, vmid, vname, vserver, virt_orphaned_at FROM ip_addresses
             WHERE tenant_id = @tenant AND virt_server_id = ? AND vmid IS NOT NULL AND vmid != '' AND status != 'reserved'",
            [$sid]
        );
        $stale = [];
        foreach ($rows as $r) {
            if (isset($claims[$r['ip']])) {
                continue;
            }
            $g = $guests[(string) $r['vmid']] ?? null;
            if ($g !== null && $g['ip_source'] !== 'override' && $ignore->matches((string) $r['ip'])) {
                // The guest still exists and the address is hidden by the filter rather than gone.
                // A removed guest and an operator override stay authoritative.
                $stat['kept']++;
                continue;
            }
            if ($g !== null && !$g['ip_complete']) {
                $stat['kept']++;
                continue;
            }
            $stale[] = $r;
        }

        if (!$guests) {
            $stored = self::storedGuests($sid);
            if ($stale || $stored > 0) {
                $why = ($stat['empty'] ?? null) === 'confirmed'
                    ? 'although the token may see guests (it holds VM.Audit), so the cluster, or the part of it the token may see, is empty'
                    : 'and the token\'s permissions could not be checked';
                $stat['guard'] = "Proxmox returned an empty guest list {$why}. Nothing was reconciled: {$stored} stored guest(s) and "
                    . count($stale) . ' linked IP(s) are kept, because a sync never removes everything on one empty read.';
            }
            return;
        }

        foreach (Database::all('SELECT vpsid FROM virtualizor_vps WHERE tenant_id = @tenant AND server_id = ? AND removed_at IS NULL', [$sid]) as $r) {
            if (!isset($guests[(string) $r['vpsid']])) {
                Database::run('UPDATE virtualizor_vps SET removed_at = UTC_TIMESTAMP() WHERE tenant_id = @tenant AND server_id = ? AND vpsid = ?', [$sid, $r['vpsid']]);
                $stat['vps_removed']++;
            }
        }

        if (!$stale || $policy === 'leave') {
            $stat['left'] = $policy === 'leave' ? count($stale) : 0;
            return;
        }

        $changed = [];
        foreach ($stale as $r) {
            $what = Orphans::describe($r['vmid'], $r['vname'], $srv['name'], 'guest');
            $why = isset($guests[(string) $r['vmid']]) ? "{$what} no longer has this IP" : "{$what} no longer exists";
            if ($policy === 'orphan') {
                if ($r['virt_orphaned_at'] !== null) {
                    continue;
                }
                Database::run('UPDATE ip_addresses SET virt_orphaned_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant AND status != \'reserved\'', [$r['id']]);
                Audit::logIpChange((int) $r['id'], $r['status'], $r['status'], $r['os'], $r['os'], self::ACTOR, "Proxmox: {$why}; flagged orphaned for review");
                $stat['orphaned']++;
            } else {
                Database::run(
                    "UPDATE ip_addresses SET status = 'free', vmid = NULL, vname = NULL, vserver = NULL, virtualizor_link = NULL,
                        virt_server_id = NULL, virt_orphaned_at = NULL WHERE id = ? AND tenant_id = @tenant AND status != 'reserved'",
                    [$r['id']]
                );
                Audit::logIpChange((int) $r['id'], $r['status'], 'free', $r['os'], $r['os'], self::ACTOR, "Proxmox: {$why}; unlinked and freed");
                $stat['freed']++;
            }
            $changed[] = ['ip' => $r['ip'], 'vmid' => $r['vmid'], 'reason' => $why];
        }
        if ($changed) {
            Audit::log(null, self::ACTOR, 'proxmox.reconcile', 'proxmox:' . $srv['name'], [
                'server' => $srv['name'], 'policy' => $policy, 'count' => count($changed), 'ips' => array_slice($changed, 0, 200),
            ]);
        }
    }

    private static function storedGuests(int $sid): int
    {
        return (int) Database::scalar('SELECT COUNT(*) FROM virtualizor_vps WHERE tenant_id = @tenant AND server_id = ? AND removed_at IS NULL', [$sid], 0);
    }

    private static function recordServerState(array $srv, array $stat): void
    {
        $row = Database::get("SELECT failing_since FROM virtualizor_servers WHERE id = ? AND tenant_id = @tenant AND provider = 'proxmox'", [$srv['id']]);
        if (!$row) {
            return;
        }
        $failing = $stat['status'] !== 'ok';
        $wasFailing = $row['failing_since'] !== null;
        $summary = array_diff_key($stat, array_flip(['id', 'name', 'status', 'error']));
        Database::run(
            'UPDATE virtualizor_servers SET last_sync_at = UTC_TIMESTAMP(), last_sync_status = ?, last_sync_error = ?, last_sync_summary = ?,
                vps_count = ?,
                last_success_at = IF(? = \'ok\', UTC_TIMESTAMP(), last_success_at),
                failing_since = IF(?, COALESCE(failing_since, UTC_TIMESTAMP()), NULL)
             WHERE id = ? AND tenant_id = @tenant',
            [
                $stat['status'], $stat['error'] === null ? null : mb_substr((string) $stat['error'], 0, 255), json_encode($summary, JSON_UNESCAPED_SLASHES),
                self::storedGuests((int) $srv['id']), $stat['status'], $failing ? 1 : 0, $srv['id'],
            ]
        );
        if ($failing && !$wasFailing) {
            $partial = $stat['status'] === 'partial';
            $denied = ($stat['problem']['kind'] ?? null) === 'permission';
            Audit::notify(
                'proxmox',
                "Proxmox: {$srv['name']} sync " . ($denied ? 'not permitted' : ($partial ? 'incomplete' : 'failing')),
                $denied ? $stat['error'] . ' ' . $stat['problem']['fix'] : (($partial ? 'The guest list came back incomplete, so stale links are not being reconciled: ' : 'Sync cannot reach or read this server: ')
                    . ($stat['error'] ?? 'unknown error')),
                $partial ? 'warning' : 'danger',
                '/proxmox',
                "proxmox:{$srv['name']}",
                (string) $srv['name'],
                'down'
            );
        } elseif (!$failing && $wasFailing) {
            Audit::notify('proxmox', "Proxmox: {$srv['name']} sync recovered", "{$srv['name']} answered with a complete guest list again ({$stat['guests']} guests).", 'success', '/proxmox', "proxmox:{$srv['name']}", (string) $srv['name'], 'up');
        }
    }
}
