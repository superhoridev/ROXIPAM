<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Support\Audit;
use App\Support\Database;
use App\Support\IpUtils;
use App\Support\Settings;
use App\Support\Tenant;

/**
 * One sync run over every server of the current tenant:
 *  1. fetch every server completely (paged); a server is ok, partial or failed;
 *  2. upsert VPS records and link every reported IPv4 to its VPS (relinking IPs that moved);
 *  3. for servers that came back ok, reconcile links to VPS/IPs the server no longer reports
 *     under the stale policy. Partial or failed servers are never reconciled.
 * Reserved IPs are never changed by either step: not their status, link, hostname or flags.
 * A MySQL named lock per tenant keeps runs (scheduled or manual, any process) from overlapping.
 */
final class Sync
{
    public const LOCK = 'roxipam_virtualizor_sync';
    public const POLICIES = ['orphan', 'free', 'leave'];
    private const ACTOR = 'virtualizor-sync';

    public static function policy(): string
    {
        $p = (string) Settings::get('virtualizor_stale_policy', 'orphan');
        return in_array($p, self::POLICIES, true) ? $p : 'orphan';
    }

    public static function intervalMinutes(): int
    {
        return max(0, min(1440, (int) Settings::get('virtualizor_sync_interval', '15')));
    }

    /** The current tenant's sync lock. */
    public static function lockName(): string
    {
        return self::LOCK . ':' . Tenant::id();
    }

    public static function lockFree(): bool
    {
        return (int) Database::scalar('SELECT IS_FREE_LOCK(?)', [self::lockName()], 0) === 1;
    }

    public static function run(string $trigger, ?int $userId = null, ?string $username = null): array
    {
        $lock = self::lockName();
        if ((int) Database::scalar('SELECT GET_LOCK(?, 0)', [$lock], 0) !== 1) {
            return ['success' => false, 'busy' => true, 'error' => 'A Virtualizor sync is already running'];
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
            Audit::log($userId, $username, 'virtualizor.sync', 'virtualizor', [
                'servers' => array_map(static fn ($s) => ['name' => $s['name'], 'status' => $s['status']], $result['servers'] ?? []),
                'totals'  => $result['totals'] ?? null,
            ]);
        }
        return $result;
    }

    private static function runLocked(string $trigger): array
    {
        Settings::set('virtualizor_sync_started_at', gmdate('c'));
        $servers = Servers::runtimeAll();
        if (!$servers) {
            return ['success' => false, 'error' => 'No Virtualizor servers configured', 'servers' => []];
        }
        Servers::backfillLinks();
        $policy = self::policy();

        $fetched = [];
        foreach ($servers as $srv) {
            $fetched[(int) $srv['id']] = isset($srv['credential_problem'])
                ? ['status' => 'failed', 'error' => $srv['credential_problem'], 'vps' => [], 'pages' => 0, 'power' => ['status' => 'skipped', 'error' => null, 'known' => 0, 'unknown' => 0, 'requests' => 0]]
                : Client::fetchAll($srv);
        }

        $stats = [];
        foreach ($servers as $srv) {
            $f = $fetched[(int) $srv['id']];
            $stats[(int) $srv['id']] = [
                'id' => (int) $srv['id'], 'name' => $srv['name'], 'status' => $f['status'], 'error' => $f['error'],
                'pages' => $f['pages'], 'vps' => count($f['vps']), 'ipv4' => 0, 'ipv6' => 0,
                'added' => 0, 'linked' => 0, 'relinked' => 0, 'updated' => 0, 'skipped' => 0, 'reserved' => 0, 'conflicts' => 0,
                'orphaned' => 0, 'freed' => 0, 'left' => 0, 'vps_removed' => 0, 'guard' => null,
                'power' => $f['power']['status'], 'power_error' => $f['power']['error'], 'power_unknown' => $f['power']['unknown'],
            ];
        }

        $affected = [];
        Database::transaction(static function () use ($servers, $fetched, $policy, &$stats, &$affected) {
            $claims = [];
            foreach ($servers as $srv) {
                $sid = (int) $srv['id'];
                $f = $fetched[$sid];
                if ($f['status'] === 'failed') {
                    continue;
                }
                foreach ($f['vps'] as $vps) {
                    self::upsertVps($sid, $vps);
                    $stats[$sid]['ipv6'] += count($vps['ipv6']);
                    foreach ($vps['ipv4'] as $ip) {
                        $stats[$sid]['ipv4']++;
                        if (isset($claims[$ip])) {
                            $stats[$sid]['conflicts']++;
                            continue;
                        }
                        $claims[$ip] = ['server' => $srv, 'vps' => $vps];
                    }
                }
            }

            self::applyClaims($claims, $stats);

            foreach ($servers as $srv) {
                $sid = (int) $srv['id'];
                if ($fetched[$sid]['status'] !== 'ok') {
                    continue;
                }
                $affected[$sid] = self::reconcile($srv, $fetched[$sid]['vps'], $claims, $policy, $stats[$sid]);
            }
        });

        foreach ($servers as $srv) {
            self::recordServerState($srv, $stats[(int) $srv['id']]);
        }

        $totals = ['orphaned' => 0, 'freed' => 0, 'left' => 0, 'added' => 0, 'linked' => 0, 'relinked' => 0, 'updated' => 0, 'skipped' => 0, 'vps' => 0];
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
                'virtualizor',
                "Virtualizor: {$changed} stale IP link" . ($changed === 1 ? '' : 's') . " {$verb}",
                implode(', ', $parts) . '. These IPs were linked to VPS the hypervisor no longer reports.'
                    . ($policy === 'orphan' ? ' Review them on the Virtualizor page.' : ''),
                'warning',
                '/virtualizor?filter=orphaned',
                'virtualizor:orphans'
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
            $result['error'] = 'Every Virtualizor server failed to sync';
        }
        Settings::set('virtualizor_last_sync', gmdate('c'));
        Settings::set('virtualizor_last_result', (string) json_encode($result, JSON_UNESCAPED_SLASHES));
        return $result;
    }

    private static function upsertVps(int $serverId, array $v): void
    {
        $u = $v['usage'];
        Database::run(
            'INSERT INTO virtualizor_vps
                (tenant_id, server_id, vpsid, vps_name, hostname, state, suspend_reason, virt, os_name, os_distro, plan_id, plan_name,
                 ram_mb, cores, cpu_units, disk_gb, bandwidth_limit_gb, bandwidth_used_gb, owner_uid, owner_email, mac,
                 ipv4, ipv6, cpu_percent, ram_used_mb, disk_used_gb, net_in, net_out, usage_at, first_seen_at, last_synced_at, removed_at)
             VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(), UTC_TIMESTAMP(), NULL)
             ON DUPLICATE KEY UPDATE vps_name = VALUES(vps_name), hostname = VALUES(hostname), state = VALUES(state),
                suspend_reason = VALUES(suspend_reason), virt = VALUES(virt), os_name = VALUES(os_name), os_distro = VALUES(os_distro),
                plan_id = VALUES(plan_id), plan_name = VALUES(plan_name), ram_mb = VALUES(ram_mb), cores = VALUES(cores),
                cpu_units = VALUES(cpu_units), disk_gb = VALUES(disk_gb), bandwidth_limit_gb = VALUES(bandwidth_limit_gb),
                bandwidth_used_gb = COALESCE(VALUES(bandwidth_used_gb), bandwidth_used_gb), owner_uid = VALUES(owner_uid), owner_email = VALUES(owner_email),
                mac = VALUES(mac), ipv4 = VALUES(ipv4), ipv6 = VALUES(ipv6),
                cpu_percent = IF(VALUES(usage_at) IS NULL, cpu_percent, VALUES(cpu_percent)),
                ram_used_mb = IF(VALUES(usage_at) IS NULL, ram_used_mb, VALUES(ram_used_mb)),
                disk_used_gb = IF(VALUES(usage_at) IS NULL, disk_used_gb, VALUES(disk_used_gb)),
                net_in = IF(VALUES(usage_at) IS NULL, net_in, VALUES(net_in)),
                net_out = IF(VALUES(usage_at) IS NULL, net_out, VALUES(net_out)),
                usage_at = COALESCE(VALUES(usage_at), usage_at),
                last_synced_at = UTC_TIMESTAMP(), removed_at = NULL',
            [
                $serverId, $v['vpsid'], $v['vps_name'], $v['hostname'], $v['state'], $v['suspend_reason'], $v['virt'],
                $v['os_name'], $v['os_distro'], $v['plan_id'], $v['plan_name'], $v['ram_mb'], $v['cores'], $v['cpu_units'],
                $v['disk_gb'], $v['bandwidth_limit_gb'], $v['bandwidth_used_gb'], $v['owner_uid'], $v['owner_email'], $v['mac'],
                json_encode($v['ipv4'], JSON_UNESCAPED_SLASHES), json_encode($v['ipv6'], JSON_UNESCAPED_SLASHES),
                $u['cpu_percent'] ?? null, $u['ram_used_mb'] ?? null, $u['disk_used_gb'] ?? null, $u['net_in'] ?? null, $u['net_out'] ?? null,
                $u === null ? null : gmdate('Y-m-d H:i:s'),
            ]
        );
    }

    private static function describe(?string $vmid, ?string $vname, ?string $server): string
    {
        $s = 'VPS ' . ($vmid ?? '?');
        if ($vname !== null && $vname !== '') {
            $s .= " ({$vname})";
        }
        return $s . ' on ' . (($server ?? '') !== '' ? $server : 'an unknown server');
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
                "SELECT id, ip, subnet_id, status, os, hostname, vmid, vname, vserver, virtualizor_link, virt_server_id, virt_orphaned_at
                 FROM ip_addresses WHERE tenant_id = @tenant AND ip IN ({$ph})",
                $chunk
            ) as $r) {
                $rowsByIp[$r['ip']][] = $r;
            }
        }
        $subnets = null;

        foreach ($claims as $ip => $claim) {
            $srv = $claim['server'];
            $vps = $claim['vps'];
            $sid = (int) $srv['id'];
            $vmid = (string) $vps['vpsid'];
            $vname = (string) $vps['label'];
            $vserver = (string) $srv['name'];
            $link = Client::manageUrl((string) $srv['host'], $vmid);
            $os = Parser::detectOs((string) ($vps['os_distro'] ?? $vps['os_name'] ?? ''));
            $vpsHostname = (string) ($vps['hostname'] ?? '');
            $ip = (string) $ip;

            if (!isset($rowsByIp[$ip])) {
                $subnets ??= array_values(array_filter(
                    Database::all('SELECT id, cidr FROM subnets WHERE tenant_id = @tenant ORDER BY id'),
                    static fn ($s) => !str_starts_with((string) $s['cidr'], 'custom:')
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
                    continue;
                }
                $newId = Database::run(
                    "INSERT INTO ip_addresses (tenant_id, subnet_id, ip, status, hostname, os, scan_reason, virtualizor_link, vmid, vname, vserver, virt_server_id)
                     VALUES (@tenant, ?, ?, 'in_use', ?, ?, 'virtualizor-sync', ?, ?, ?, ?, ?)",
                    [$subnetId, $ip, $vpsHostname, $os, $link, $vmid, $vname, $vserver, $sid]
                )->lastInsertRowid;
                Audit::logIpChange($newId, null, 'in_use', null, $os, self::ACTOR, 'Virtualizor: added, linked to ' . self::describe($vmid, $vname, $vserver));
                $stats[$sid]['added']++;
                continue;
            }

            foreach ($rowsByIp[$ip] as $row) {
                if ($row['status'] === 'reserved') {
                    $stats[$sid]['reserved']++;
                    continue;
                }
                $newStatus = 'in_use';
                $hostname = trim((string) ($row['hostname'] ?? '')) === '' ? $vpsHostname : (string) $row['hostname'];
                $wasLinked = ($row['vmid'] ?? '') !== '' && $row['vmid'] !== null;
                $moved = $wasLinked && ((string) $row['vmid'] !== $vmid || (int) ($row['virt_server_id'] ?? 0) !== $sid);
                $wasOrphan = $row['virt_orphaned_at'] !== null;
                $changed = $row['status'] !== $newStatus || $row['os'] !== $os || $row['virtualizor_link'] !== $link
                    || (string) $row['vmid'] !== $vmid || $row['vname'] !== $vname || $row['vserver'] !== $vserver
                    || (int) ($row['virt_server_id'] ?? 0) !== $sid || $wasOrphan || (string) ($row['hostname'] ?? '') !== $hostname;
                if (!$changed) {
                    continue;
                }
                Database::run(
                    'UPDATE ip_addresses SET status = ?, os = ?, virtualizor_link = ?, vmid = ?, vname = ?, vserver = ?,
                        virt_server_id = ?, virt_orphaned_at = NULL, hostname = ? WHERE id = ? AND tenant_id = @tenant',
                    [$newStatus, $os, $link, $vmid, $vname, $vserver, $sid, $hostname, $row['id']]
                );
                $target = self::describe($vmid, $vname, $vserver);
                if ($moved) {
                    $detail = 'Virtualizor: moved from ' . self::describe($row['vmid'], $row['vname'], $row['vserver']) . ' to ' . $target;
                    $stats[$sid]['relinked']++;
                } elseif (!$wasLinked) {
                    $detail = 'Virtualizor: linked to ' . $target;
                    $stats[$sid]['linked']++;
                } elseif ($wasOrphan) {
                    $detail = 'Virtualizor: ' . $target . ' reports this IP again; orphan flag cleared';
                    $stats[$sid]['relinked']++;
                } else {
                    $stats[$sid]['updated']++;
                    $detail = null;
                }
                if ($detail !== null || $row['status'] !== $newStatus) {
                    Audit::logIpChange((int) $row['id'], $row['status'], $newStatus, $row['os'], $os, self::ACTOR, $detail ?? ('Virtualizor: ' . $target . ' is live'));
                }
            }
        }
    }

    /** @return list<array> the IPs changed */
    private static function reconcile(array $srv, array $vpsList, array $claims, string $policy, array &$stat): array
    {
        $sid = (int) $srv['id'];
        $rows = Database::all(
            "SELECT id, ip, status, os, vmid, vname, vserver, virt_orphaned_at FROM ip_addresses
             WHERE tenant_id = @tenant AND virt_server_id = ? AND vmid IS NOT NULL AND vmid != '' AND status != 'reserved'",
            [$sid]
        );
        $stale = array_values(array_filter($rows, static fn ($r) => !isset($claims[$r['ip']])));

        if (!$vpsList) {
            if ($stale) {
                $stat['guard'] = 'the server reported no VPS at all; reconciliation skipped as a safety guard';
            }
            return [];
        }

        $removed = Database::all('SELECT vpsid FROM virtualizor_vps WHERE tenant_id = @tenant AND server_id = ? AND removed_at IS NULL', [$sid]);
        foreach ($removed as $r) {
            if (!isset($vpsList[(string) $r['vpsid']])) {
                Database::run('UPDATE virtualizor_vps SET removed_at = UTC_TIMESTAMP() WHERE tenant_id = @tenant AND server_id = ? AND vpsid = ?', [$sid, $r['vpsid']]);
                $stat['vps_removed']++;
            }
        }

        if (!$stale || $policy === 'leave') {
            $stat['left'] = $policy === 'leave' ? count($stale) : 0;
            return [];
        }

        $changed = [];
        foreach ($stale as $r) {
            $what = self::describe($r['vmid'], $r['vname'], $srv['name']);
            $why = isset($vpsList[(string) $r['vmid']]) ? "{$what} no longer has this IP" : "{$what} no longer exists";
            if ($policy === 'orphan') {
                if ($r['virt_orphaned_at'] !== null) {
                    continue;
                }
                Database::run('UPDATE ip_addresses SET virt_orphaned_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant AND status != \'reserved\'', [$r['id']]);
                Audit::logIpChange((int) $r['id'], $r['status'], $r['status'], $r['os'], $r['os'], self::ACTOR, "Virtualizor: {$why}; flagged orphaned for review");
                $stat['orphaned']++;
            } else {
                Database::run(
                    "UPDATE ip_addresses SET status = 'free', vmid = NULL, vname = NULL, vserver = NULL, virtualizor_link = NULL,
                        virt_server_id = NULL, virt_orphaned_at = NULL WHERE id = ? AND tenant_id = @tenant AND status != 'reserved'",
                    [$r['id']]
                );
                Audit::logIpChange((int) $r['id'], $r['status'], 'free', $r['os'], $r['os'], self::ACTOR, "Virtualizor: {$why}; unlinked and freed");
                $stat['freed']++;
            }
            $changed[] = ['ip' => $r['ip'], 'vmid' => $r['vmid'], 'reason' => $why];
        }
        if ($changed) {
            Audit::log(null, self::ACTOR, 'virtualizor.reconcile', 'virtualizor:' . $srv['name'], [
                'server' => $srv['name'], 'policy' => $policy, 'count' => count($changed), 'ips' => array_slice($changed, 0, 200),
            ]);
        }
        return $changed;
    }

    private static function recordServerState(array $srv, array $stat): void
    {
        $row = Database::get('SELECT failing_since FROM virtualizor_servers WHERE id = ? AND tenant_id = @tenant', [$srv['id']]);
        if (!$row) {
            return;
        }
        $failing = $stat['status'] !== 'ok';
        $wasFailing = $row['failing_since'] !== null;
        $summary = array_intersect_key($stat, array_flip(['pages', 'vps', 'ipv4', 'ipv6', 'added', 'linked', 'relinked', 'updated', 'skipped', 'reserved', 'conflicts', 'orphaned', 'freed', 'left', 'vps_removed', 'guard', 'power', 'power_error', 'power_unknown']));
        Database::run(
            'UPDATE virtualizor_servers SET last_sync_at = UTC_TIMESTAMP(), last_sync_status = ?, last_sync_error = ?, last_sync_summary = ?,
                vps_count = IF(? = \'failed\', vps_count, ?),
                last_success_at = IF(? = \'ok\', UTC_TIMESTAMP(), last_success_at),
                failing_since = IF(?, COALESCE(failing_since, UTC_TIMESTAMP()), NULL)
             WHERE id = ? AND tenant_id = @tenant',
            [
                $stat['status'], $stat['error'] === null ? null : mb_substr((string) $stat['error'], 0, 255), json_encode($summary),
                $stat['status'], $stat['vps'], $stat['status'], $failing ? 1 : 0, $srv['id'],
            ]
        );
        if ($failing && !$wasFailing) {
            $partial = $stat['status'] === 'partial';
            Audit::notify(
                'virtualizor',
                "Virtualizor: {$srv['name']} sync " . ($partial ? 'incomplete' : 'failing'),
                ($partial ? 'The VPS list came back incomplete, so stale links are not being reconciled: ' : 'Sync cannot reach or read this server: ')
                    . ($stat['error'] ?? 'unknown error'),
                $partial ? 'warning' : 'danger',
                '/virtualizor',
                "virtualizor:{$srv['name']}",
                (string) $srv['name'],
                'down'
            );
        } elseif (!$failing && $wasFailing) {
            Audit::notify('virtualizor', "Virtualizor: {$srv['name']} sync recovered", "{$srv['name']} answered with a complete VPS list again ({$stat['vps']} VPS).", 'success', '/virtualizor', "virtualizor:{$srv['name']}", (string) $srv['name'], 'up');
        }
    }

    /** Review action for an orphaned IP: `free` releases it, `unlink` keeps its status and drops the link. */
    public static function resolveOrphan(int $ipId, string $action, string $actor): array
    {
        $row = Database::get('SELECT id, ip, status, os, vmid, vname, vserver, virt_server_id, virt_orphaned_at FROM ip_addresses WHERE id = ? AND tenant_id = @tenant', [$ipId]);
        if (!$row) {
            return ['ok' => false, 'error' => 'IP not found'];
        }
        if ($row['virt_orphaned_at'] === null) {
            return ['ok' => false, 'error' => 'This IP is not flagged orphaned'];
        }
        if ($row['status'] === 'reserved') {
            return ['ok' => false, 'error' => 'Reserved IPs are never changed by the Virtualizor integration'];
        }
        $newStatus = $action === 'free' ? 'free' : $row['status'];
        $changed = Database::run(
            "UPDATE ip_addresses SET status = ?, vmid = NULL, vname = NULL, vserver = NULL, virtualizor_link = NULL,
                virt_server_id = NULL, virt_orphaned_at = NULL
             WHERE id = ? AND tenant_id = @tenant AND virt_orphaned_at = ? AND status = ? AND status != 'reserved' AND vmid <=> ? AND virt_server_id <=> ?",
            [$newStatus, $ipId, $row['virt_orphaned_at'], $row['status'], $row['vmid'], $row['virt_server_id']]
        )->changes;
        if ($changed !== 1) {
            return ['ok' => false, 'error' => 'This IP changed while you were reviewing it (a sync may have relinked it); reload and check again'];
        }
        $what = self::describe($row['vmid'], $row['vname'], $row['vserver']);
        Audit::logIpChange($ipId, $row['status'], $newStatus, $row['os'], $row['os'], $actor, "Virtualizor: orphan reviewed, unlinked from {$what}" . ($action === 'free' ? ' and freed' : ''));
        return ['ok' => true, 'ip' => $row['ip'], 'status' => $newStatus, 'from' => $what];
    }
}
