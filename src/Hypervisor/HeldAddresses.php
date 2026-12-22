<?php

declare(strict_types=1);

namespace App\Hypervisor;

use App\Support\Database;
use App\Support\IgnoredAddresses;

/**
 * Which addresses hypervisor guests hold according to the last syncs, whether or not the IP row
 * carries a guest link: a sync never links a reserved address, so a reserved address in use by a
 * (possibly stopped) guest looks unallocated on its own row. Nothing here asks a hypervisor.
 */
final class HeldAddresses
{
    /** A server that has not synced successfully for this long cannot vouch for an address. */
    public const STALE_HOURS = 24;

    /**
     * The given IPv4 addresses that a guest of the current tenant lists, with the guest as text.
     *
     * @param list<string> $ips
     * @return array<string, string> ip => "guest web-01 (#101) on Polar"
     */
    public static function listed(array $ips): array
    {
        $want = array_fill_keys($ips, true);
        $out = [];
        foreach (Database::all(
            'SELECT v.vpsid, v.vps_name, v.ipv4, v.ip_override, s.name AS server
             FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id
             WHERE v.tenant_id = @tenant AND v.removed_at IS NULL'
        ) as $v) {
            foreach (['ipv4', 'ip_override'] as $column) {
                $list = json_decode((string) $v[$column], true);
                foreach (is_array($list) ? $list : [] as $ip) {
                    if (is_string($ip) && isset($want[$ip])) {
                        $out[$ip] ??= GuestState::label(['name' => (string) $v['vps_name'] !== '' ? $v['vps_name'] : null, 'vmid' => $v['vpsid'], 'server' => $v['server']]);
                    }
                }
            }
        }
        return $out;
    }

    /**
     * The tenant's ignored ranges changed: what the last syncs left out is unknown until each guest is
     * read again.
     */
    public static function forgetComplete(): void
    {
        Database::run('UPDATE virtualizor_vps SET ip_complete = 0 WHERE tenant_id = @tenant');
    }

    /**
     * Why each address must not be freed without a person: a guest lists it, or the syncs cannot tell.
     * Addresses missing from the answer are known not to be held.
     *
     * @param list<string> $ips
     * @return array<string, string> ip => reason
     */
    public static function reasons(array $ips): array
    {
        if (!$ips) {
            return [];
        }
        $out = array_map(static fn (string $guest): string => "{$guest} uses it", self::listed($ips));
        $unknown = null;
        $proxmox = false;
        foreach (Database::all(
            'SELECT name, provider, (failing_since IS NOT NULL OR last_success_at IS NULL OR last_success_at < UTC_TIMESTAMP() - INTERVAL ' . self::STALE_HOURS . ' HOUR) AS unsure
             FROM virtualizor_servers WHERE tenant_id = @tenant ORDER BY id'
        ) as $s) {
            $proxmox = $proxmox || $s['provider'] === 'proxmox';
            if ((int) $s['unsure'] === 1) {
                $unknown ??= "{$s['name']} has no successful sync in the last " . self::STALE_HOURS . ' hours, so a guest may use it';
            }
        }
        if ($proxmox && $unknown === null) {
            $guest = Database::get(
                "SELECT v.vpsid, v.vps_name, s.name AS server
                 FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id
                 WHERE v.tenant_id = @tenant AND s.provider = 'proxmox' AND v.removed_at IS NULL AND v.ip_complete = 0 AND v.ip_override IS NULL
                 ORDER BY v.server_id, v.id LIMIT 1"
            );
            if ($guest !== null) {
                $unknown = 'not every address of ' . GuestState::label(['name' => (string) $guest['vps_name'] !== '' ? $guest['vps_name'] : null, 'vmid' => $guest['vpsid'], 'server' => $guest['server']])
                    . ' is known (no answer from its guest agent, or no address in its configuration), so it may use it';
            }
        }
        $ignored = $proxmox ? IgnoredAddresses::fromSettings() : null;
        foreach ($ips as $ip) {
            if (isset($out[$ip])) {
                continue;
            }
            if ($unknown !== null) {
                $out[$ip] = $unknown;
            } elseif ($ignored !== null && $ignored->matches($ip)) {
                $out[$ip] = 'it is in an ignored address range, where Proxmox guests are not tracked, so a guest may use it';
            }
        }
        return $out;
    }
}
