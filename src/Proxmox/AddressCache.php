<?php

declare(strict_types=1);

namespace App\Proxmox;

use App\Support\Settings;

/**
 * The guest address cache: a guest keeps the last address set Proxmox actually reported, with the
 * time of that read (`ip_read_at`) and the source (`ip_source`). A sync that cannot read a guest
 * (agent absent, stopped, slow, refused, an unreadable config) leaves the stored set and its
 * timestamp alone; a read that answers — even with an explicit empty list — replaces the set and
 * stamps the time. An operator override is always current and never goes stale.
 *
 * The staleness window is the tenant's `proxmox_ip_stale_hours` (0 = never stale, default 24).
 */
final class AddressCache
{
    public const SETTING = 'proxmox_ip_stale_hours';
    public const DEFAULT_HOURS = 24;
    public const MAX_HOURS = 8760;

    public static function staleHours(): int
    {
        $value = Settings::get(self::SETTING, (string) self::DEFAULT_HOURS);
        $hours = filter_var($value, FILTER_VALIDATE_INT);
        if ($hours === false || $hours < 0) {
            return self::DEFAULT_HOURS;
        }
        return min($hours, self::MAX_HOURS);
    }

    /** Whether a set is older than the window; false for an override, a never-read guest and a window of 0. */
    public static function isStale(?string $readAt, ?string $source): bool
    {
        $hours = self::staleHours();
        if ($hours === 0 || $source === null || $source === 'override' || $readAt === null || $readAt === '') {
            return false;
        }
        $time = strtotime($readAt . ' UTC');
        if ($time === false) {
            return false;
        }
        return (time() - $time) > $hours * 3600;
    }

    /** Seconds since the set was read, or null when the guest was never read or the set is an override. */
    public static function ageSeconds(?string $readAt, ?string $source): ?int
    {
        if ($source === null || $source === 'override' || $source === 'none' || $readAt === null || $readAt === '') {
            return null;
        }
        $time = strtotime($readAt . ' UTC');
        return $time === false ? null : max(0, time() - $time);
    }
}
