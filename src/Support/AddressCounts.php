<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Address counts for the subnet list, subnet detail and dashboard. An address linked to a
 * hypervisor guest that is not in use is offline, not free: the guest still holds it. Every
 * shape adds up: in_use + reserved + offline + free = total.
 */
final class AddressCounts
{
    /**
     * Counts of one subnet of the current tenant. Keys match the subnet API.
     *
     * @return array{total_ips: int, used_ips: int, reserved_ips: int, offline_ips: int, free_ips: int}
     */
    public static function forSubnet(array $subnet): array
    {
        $row = Database::get(
            "SELECT COUNT(*) AS total_rows,
                    COALESCE(SUM(status = 'in_use'), 0) AS used_ips,
                    COALESCE(SUM(status = 'reserved'), 0) AS reserved_ips,
                    COALESCE(SUM(status = 'free' AND vmid IS NOT NULL AND vmid <> ''), 0) AS offline_ips
             FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ?",
            [(int) $subnet['id']]
        );
        return self::shape($subnet, $row);
    }

    /**
     * Counts of every subnet of the current tenant, keyed by subnet id.
     *
     * @param list<array> $subnets rows with id and cidr
     * @return array<int, array{total_ips: int, used_ips: int, reserved_ips: int, offline_ips: int, free_ips: int}>
     */
    public static function forSubnets(array $subnets): array
    {
        $rows = [];
        foreach (Database::all(
            "SELECT subnet_id,
                    COUNT(*) AS total_rows,
                    COALESCE(SUM(status = 'in_use'), 0) AS used_ips,
                    COALESCE(SUM(status = 'reserved'), 0) AS reserved_ips,
                    COALESCE(SUM(status = 'free' AND vmid IS NOT NULL AND vmid <> ''), 0) AS offline_ips
             FROM ip_addresses WHERE tenant_id = @tenant GROUP BY subnet_id"
        ) as $row) {
            $rows[(int) $row['subnet_id']] = $row;
        }
        $out = [];
        foreach ($subnets as $subnet) {
            $out[(int) $subnet['id']] = self::shape($subnet, $rows[(int) $subnet['id']] ?? null);
        }
        return $out;
    }

    /**
     * @param array{total_rows?: int|string, used_ips?: int|string, reserved_ips?: int|string, offline_ips?: int|string}|null $row
     * @return array{total_ips: int, used_ips: int, reserved_ips: int, offline_ips: int, free_ips: int}
     */
    private static function shape(array $subnet, ?array $row): array
    {
        $custom = str_starts_with((string) ($subnet['cidr'] ?? ''), 'custom:');
        $total = $custom
            ? (int) ($row['total_rows'] ?? 0)
            : IpUtils::getHostCount((string) $subnet['cidr']);
        $used = (int) ($row['used_ips'] ?? 0);
        $reserved = (int) ($row['reserved_ips'] ?? 0);
        $offline = (int) ($row['offline_ips'] ?? 0);
        return [
            'total_ips' => $total,
            'used_ips' => $used,
            'reserved_ips' => $reserved,
            'offline_ips' => $offline,
            'free_ips' => max(0, $total - $used - $reserved - $offline),
        ];
    }
}
