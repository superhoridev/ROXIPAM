<?php

declare(strict_types=1);

namespace App\Hypervisor;

/**
 * Scheduled syncs back off from a failing server, so a wrong password, a revoked token or a dead
 * host is not retried every interval for days (which can trip a hypervisor's own login lockout).
 * While a server keeps failing, the next scheduled attempt waits as long again as the server had
 * been failing at its last attempt (so the gaps roughly double), at most MAX_SECONDS. A manual
 * sync always tries every server, and the first success ends the backoff.
 */
final class Backoff
{
    public const MAX_SECONDS = 21600;

    /** Whether a scheduled sync should contact this server row now. */
    public static function due(array $row, ?int $now = null): bool
    {
        if (($row['failing_since'] ?? null) === null || ($row['last_sync_at'] ?? null) === null) {
            return true;
        }
        $since = strtotime($row['failing_since'] . ' UTC');
        $last = strtotime($row['last_sync_at'] . ' UTC');
        if ($since === false || $last === false) {
            return true;
        }
        $wait = min(self::MAX_SECONDS, max(0, $last - $since));
        return ($now ?? time()) - $last >= $wait;
    }

    /** @param list<array> $rows @return list<array> the rows a sync with this trigger should contact */
    public static function filter(array $rows, string $trigger): array
    {
        return $trigger === 'schedule' ? array_values(array_filter($rows, static fn ($r) => self::due($r))) : $rows;
    }
}
