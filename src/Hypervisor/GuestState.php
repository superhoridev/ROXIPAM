<?php

declare(strict_types=1);

namespace App\Hypervisor;

use App\Support\Database;
use App\Virtualizor\Sync as VirtualizorSync;

/**
 * Allocation and guest power state of an IP, read from the hypervisor sync at the moment they are
 * asked for, never stored on the IP: a sync that changes a guest's state changes every view and the
 * next alert decision without a rescan, and the IP's reachability (`status`) is never touched.
 *
 * Allocation: `free` (no guest link), `allocated` (linked to a guest on a server), `orphaned` (the
 * sync flagged the link because the guest or the address is gone). Power is provider neutral:
 * `running`, `stopped` or `unknown`. Virtualizor's and Proxmox's `running` is running; `stopped` and
 * `suspended` (a suspended Virtualizor VPS is shut down, a suspended Proxmox guest is hibernated)
 * are stopped; anything else (locked, rescue, network or bandwidth suspended, unknown) is unknown.
 * The stored state is only believed while it is fresh: a removed or orphaned guest, a server whose
 * last sync failed or was incomplete (a token or permission failure included), or a guest not seen
 * by a sync within the freshness window all read `unknown`, and unknown never suppresses an alert.
 */
final class GuestState
{
    public const RUNNING = 'running';
    public const STOPPED = 'stopped';
    public const UNKNOWN = 'unknown';

    /** Freshness window when the scheduled sync is off (manual syncs only). */
    public const MANUAL_FRESH_MINUTES = 30;

    /** LEFT JOINs from `ia` (ip_addresses, anchored to @tenant by the statement) to its guest record and server, both anchored to the current tenant too. */
    public const JOINS = ' LEFT JOIN virtualizor_vps gv ON gv.tenant_id = @tenant AND gv.tenant_id = ia.tenant_id AND gv.server_id = ia.virt_server_id AND gv.vpsid = ia.vmid'
        . ' LEFT JOIN virtualizor_servers gs ON gs.tenant_id = @tenant AND gs.tenant_id = ia.tenant_id AND gs.id = ia.virt_server_id';

    /** The columns decorate() reads, selected alongside the IP's own vmid, vname, vserver and virt_orphaned_at. */
    public const COLUMNS = 'gv.state AS g_state, gv.vps_name AS g_name, gv.removed_at AS g_removed_at, gv.last_synced_at AS g_synced_at,'
        . ' TIMESTAMPDIFF(MINUTE, gv.last_synced_at, UTC_TIMESTAMP()) AS g_age_minutes,'
        . ' gs.id AS g_server_id, gs.name AS g_server, gs.provider AS g_provider, gs.failing_since AS g_server_failing';

    public static function normalize(?string $raw): string
    {
        return match ($raw) {
            'running' => self::RUNNING,
            'stopped', 'suspended' => self::STOPPED,
            default => self::UNKNOWN,
        };
    }

    /** Minutes a guest's synced state stays trusted: two sync intervals plus five minutes, or 30 when syncs are manual. */
    public static function freshMinutes(): int
    {
        $interval = VirtualizorSync::intervalMinutes();
        return $interval > 0 ? $interval * 2 + 5 : self::MANUAL_FRESH_MINUTES;
    }

    /**
     * Adds `allocation`, `power` and `guest` to a row selected with JOINS and COLUMNS, and drops
     * the helper columns. `guest` is null for an unallocated IP, else name, vmid, server, provider,
     * the raw hypervisor state, when it was synced, and why power is unknown when it is.
     */
    public static function decorate(array $row, ?int $freshMinutes = null): array
    {
        $vmid = $row['vmid'] ?? null;
        $linked = $vmid !== null && $vmid !== '';
        $out = array_diff_key($row, array_flip(['g_state', 'g_name', 'g_removed_at', 'g_synced_at', 'g_age_minutes', 'g_server_id', 'g_server', 'g_provider', 'g_server_failing']));
        if (!$linked) {
            return $out + ['allocation' => 'free', 'power' => null, 'guest' => null];
        }
        $orphaned = ($row['virt_orphaned_at'] ?? null) !== null;
        $power = self::UNKNOWN;
        $why = null;
        if ($orphaned) {
            $why = 'orphaned';
        } elseif ($row['g_server_id'] === null) {
            $why = 'no-server';
        } elseif ($row['g_state'] === null) {
            $why = 'no-record';
        } elseif ($row['g_removed_at'] !== null) {
            $why = 'removed';
        } elseif ($row['g_server_failing'] !== null) {
            $why = 'sync-failing';
        } elseif ($row['g_age_minutes'] === null || (int) $row['g_age_minutes'] > ($freshMinutes ?? self::freshMinutes())) {
            $why = 'stale';
        } else {
            $power = self::normalize((string) $row['g_state']);
            $why = $power === self::UNKNOWN ? 'state' : null;
        }
        $name = (string) ($row['g_name'] ?? '') !== '' ? (string) $row['g_name'] : (string) ($row['vname'] ?? '');
        $server = (string) ($row['g_server'] ?? '') !== '' ? (string) $row['g_server'] : (string) ($row['vserver'] ?? '');
        return $out + [
            'allocation' => $orphaned ? 'orphaned' : 'allocated',
            'power' => $power,
            'guest' => [
                'name' => $name !== '' ? $name : null,
                'vmid' => (string) $vmid,
                'server' => $server !== '' ? $server : null,
                'provider' => $row['g_provider'] ?? null,
                'state' => $row['g_state'] ?? null,
                'synced_at' => $row['g_synced_at'] ?? null,
                'unknown_reason' => $why,
            ],
        ];
    }

    /** Allocation and power of one IP of the current tenant, read now; null when the IP does not exist. */
    public static function forIp(int $ipId): ?array
    {
        $row = Database::get(
            'SELECT ia.id, ia.ip, ia.vmid, ia.vname, ia.vserver, ia.virt_server_id, ia.virt_orphaned_at, ia.guest_alert, ' . self::COLUMNS
            . ' FROM ip_addresses ia' . self::JOINS . ' WHERE ia.id = ? AND ia.tenant_id = @tenant',
            [$ipId]
        );
        return $row ? self::decorate($row) : null;
    }

    /** "guest web-01 (#101) on Polar": the words an alert uses for the guest. */
    public static function label(array $guest): string
    {
        $s = 'guest ' . ($guest['name'] ?? ('#' . $guest['vmid']));
        if (($guest['name'] ?? null) !== null) {
            $s .= ' (#' . $guest['vmid'] . ')';
        }
        return $s . (($guest['server'] ?? null) !== null ? ' on ' . $guest['server'] : '');
    }
}
