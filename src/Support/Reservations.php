<?php

declare(strict_types=1);

namespace App\Support;

use App\Hypervisor\FreeGuard;
use App\Hypervisor\HeldAddresses;

/**
 * End dates on reserved addresses. `reserved_until` is the last day (UTC) of the reservation; the
 * worker calls tick() for each active tenant, which reminds before the end and, once the day has
 * passed, alerts or sets the address free, as the tenant chose.
 *
 * An address a hypervisor guest holds, running or stopped, is never freed here: not when its row
 * is linked to one, not when a guest merely lists it, and not when the last syncs cannot tell. It
 * stays reserved and a person is told once.
 *
 * `reservation_notice` is what was already said about the current end date (NULL, reminded, expired
 * or kept). It moves by compare-and-set, so each step is announced once; a new end date clears it.
 */
final class Reservations
{
    public const DEFAULTS = [
        'reservation_default_days' => '0',
        'reservation_reminders' => 'true',
        'reservation_reminder_days' => '3',
        'reservation_expiry_action' => 'alert',
        'reservation_notify_expired' => 'true',
    ];
    public const ACTIONS = ['alert', 'free'];
    public const MAX_DAYS = 3650;
    public const MAX_REMINDER_DAYS = 90;
    /** Addresses named in one notification; the rest are counted. */
    private const NAMED = 20;
    private const BATCH = 1000;

    public static function setting(string $key): string
    {
        return Settings::get($key, self::DEFAULTS[$key]) ?? self::DEFAULTS[$key];
    }

    /** Why a settings value is refused, or null when it is fine (or not one of these settings). */
    public static function settingProblem(string $key, mixed $value): ?string
    {
        $int = static fn (int $min, int $max): ?string => is_scalar($value) && !is_bool($value) && ($n = filter_var($value, FILTER_VALIDATE_INT)) !== false && $n >= $min && $n <= $max
            ? null : "{$key} must be a whole number of days from {$min} to {$max}";
        return match ($key) {
            'reservation_default_days' => $int(0, self::MAX_DAYS),
            'reservation_reminder_days' => $int(1, self::MAX_REMINDER_DAYS),
            'reservation_reminders', 'reservation_notify_expired' => is_bool($value) || in_array($value, ['true', 'false'], true) ? null : "{$key} must be true or false",
            'reservation_expiry_action' => in_array($value, self::ACTIONS, true) ? null : "{$key} must be one of: " . implode(', ', self::ACTIONS),
            default => null,
        };
    }

    /** The end date a new reservation gets when none is given: the tenant default, or null for none. */
    public static function defaultUntil(): ?string
    {
        $days = (int) self::setting('reservation_default_days');
        return $days > 0 ? gmdate('Y-m-d', time() + min($days, self::MAX_DAYS) * 86400) : null;
    }

    /**
     * The end date of an address being saved as reserved, from the request body: the given date (null
     * or empty for none), or without one the current date, or the tenant default for a new
     * reservation. Answers 422 for anything that is not a date from today to ten years ahead; an
     * unchanged date is accepted even when it has passed, so an expired reservation can be edited.
     */
    public static function untilFromBody(array $body, ?array $current): ?string
    {
        $stored = ($current['status'] ?? null) === 'reserved' ? ($current['reserved_until'] ?? null) : null;
        if (!array_key_exists('reserved_until', $body)) {
            return ($current['status'] ?? null) === 'reserved' ? $stored : self::defaultUntil();
        }
        $value = $body['reserved_until'];
        if ($value === null || $value === '') {
            return null;
        }
        if (!is_string($value) || !preg_match('/^(\d{4})-(\d{2})-(\d{2})$/D', $value, $m) || !checkdate((int) $m[2], (int) $m[3], (int) $m[1])) {
            Http::error('reserved_until must be a date (YYYY-MM-DD), or empty for no end date', 422);
        }
        if ($value !== $stored && ($value < gmdate('Y-m-d') || $value > gmdate('Y-m-d', time() + self::MAX_DAYS * 86400))) {
            Http::error('reserved_until must be from today to ' . self::MAX_DAYS . ' days ahead (UTC)', 422);
        }
        return $value;
    }

    /** Refuses an end date (422) on an address that is not being saved as reserved. */
    public static function refuseWithoutReserved(array $body): void
    {
        if (($body['reserved_until'] ?? null) !== null && $body['reserved_until'] !== '') {
            Http::error('reserved_until only applies to a reserved address', 422);
        }
    }

    /**
     * One pass for the current tenant: every due address is looked at, in batches, until BATCH of
     * them changed (the next pass goes on; one that changed is not due again).
     */
    public static function tick(): void
    {
        $remind = self::setting('reservation_reminders') === 'true';
        $days = max(1, min(self::MAX_REMINDER_DAYS, (int) self::setting('reservation_reminder_days')));
        $today = gmdate('Y-m-d');
        $free = self::setting('reservation_expiry_action') === 'free';
        $notify = self::setting('reservation_notify_expired') === 'true';
        $done = ['reminder' => [], 'expired' => [], 'freed' => [], 'kept' => []];
        $after = 0;
        do {
            $rows = Database::all(
                "SELECT ia.id, ia.ip, ia.hostname, ia.subnet_id, ia.vmid, ia.reserved_until, ia.reservation_notice, s.name AS subnet
                 FROM ip_addresses ia JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
                 WHERE ia.tenant_id = @tenant AND ia.id > ? AND ia.status = 'reserved' AND ia.reserved_until <= ?
                   AND (ia.reservation_notice IS NULL OR (ia.reserved_until < ? AND (? = 1 OR ia.reservation_notice = 'reminded')))
                 ORDER BY ia.id LIMIT " . self::BATCH,
                [$after, gmdate('Y-m-d', time() + ($remind ? $days : 0) * 86400), $today, $free ? 1 : 0]
            );
            $over = array_filter($rows, static fn (array $r): bool => $r['reserved_until'] < $today);
            $held = $free ? HeldAddresses::reasons(array_values(array_unique(array_column($over, 'ip')))) : [];
            foreach ($rows as $r) {
                $after = (int) $r['id'];
                if ($r['reserved_until'] >= $today) {
                    if ($remind && self::claim($r, 'reminded')) {
                        $done['reminder'][] = $r;
                    }
                } elseif (!$free) {
                    if (self::claim($r, 'expired')) {
                        $done['expired'][] = $r;
                    }
                } elseif (($why = (string) $r['vmid'] !== '' ? 'it is linked to a hypervisor guest' : ($held[$r['ip']] ?? null)) === null) {
                    if (self::free($r)) {
                        $done['freed'][] = $r;
                    }
                } elseif ($r['reservation_notice'] !== 'kept' && self::claim($r, 'kept')) {
                    $done['kept'][] = $r + ['why' => $why];
                }
            }
        } while (count($rows) === self::BATCH && array_sum(array_map('count', $done)) < self::BATCH);
        foreach ($done as $what => $list) {
            if ($notify || !in_array($what, ['expired', 'freed'], true)) {
                self::announce($list, $what);
            }
        }
    }

    /** Moves the notice on, only while the row still says what was read; false when it changed. */
    private static function claim(array $r, string $notice): bool
    {
        return Database::run(
            "UPDATE ip_addresses SET reservation_notice = ? WHERE id = ? AND tenant_id = @tenant AND status = 'reserved' AND reserved_until = ? AND reservation_notice <=> ?",
            [$notice, $r['id'], $r['reserved_until'], $r['reservation_notice']]
        )->changes === 1;
    }

    /**
     * Frees one expired, unheld address through FreeGuard, on the row as it is under a lock, and takes
     * back the access an approved address request gave a client group.
     */
    private static function free(array $r): bool
    {
        return Database::transaction(static function () use ($r): bool {
            $row = Database::get('SELECT * FROM ip_addresses WHERE id = ? AND tenant_id = @tenant FOR UPDATE', [$r['id']]);
            if ($row === null || $row['status'] !== 'reserved' || $row['reserved_until'] !== $r['reserved_until'] || (string) $row['vmid'] !== '') {
                return false;
            }
            $decision = FreeGuard::decide([$row], null, 'system')[(int) $row['id']];
            if ($decision['outcome'] !== FreeGuard::FREE || !FreeGuard::apply($row, $decision, 'system', "Reservation ended {$r['reserved_until']}")) {
                return false;
            }
            $revoked = IpRequests::revokeAccess($row);
            Audit::log(null, 'system', 'ip.reservation_expired', (string) $row['ip'], ['reserved_until' => $r['reserved_until'], 'action' => 'freed', 'client_access_removed' => $revoked]);
            return true;
        });
    }

    /** One notification per subnet. @param array<array<string, mixed>> $rows */
    private static function announce(array $rows, string $what): void
    {
        $bySubnet = [];
        foreach ($rows as $r) {
            $bySubnet[(int) $r['subnet_id']][] = $r;
        }
        foreach ($bySubnet as $subnetId => $list) {
            $n = count($list);
            $one = $n === 1;
            $who = $one ? "Reservation of {$list[0]['ip']}" : "{$n} reservations in {$list[0]['subnet']}";
            [$title, $message, $severity] = match ($what) {
                'reminder' => ["{$who} " . ($one ? 'ends' : 'end') . ' soon', 'Extend the end date or free the address before it passes.', 'warning'],
                'expired' => ["{$who} " . ($one ? 'has' : 'have') . ' ended', 'Still reserved: extend the end date or set the address free.', 'warning'],
                'freed' => ["{$who} ended, " . ($one ? 'address' : 'addresses') . ' freed', 'The end date passed and no guest uses the address, so it was set free.', 'info'],
                'kept' => ["{$who} ended, " . ($one ? 'address' : 'addresses') . ' kept', 'Not freed, because a hypervisor guest uses the address or may use it. It stays reserved until that changes or you free it yourself.', 'warning'],
            };
            $lines = array_map(
                static fn (array $r): string => "{$r['ip']}" . ((string) $r['hostname'] !== '' ? " ({$r['hostname']})" : '') . ", reserved until {$r['reserved_until']}" . (isset($r['why']) ? ": {$r['why']}" : ''),
                array_slice($list, 0, self::NAMED)
            );
            if ($n > self::NAMED) {
                $lines[] = 'and ' . ($n - self::NAMED) . ' more';
            }
            Audit::notify(
                'reservation',
                $title,
                "{$message}\n" . implode("\n", $lines),
                $severity,
                "/subnets/detail?id={$subnetId}" . match ($what) {
                    'reminder' => '&status=reserved',
                    'expired', 'kept' => '&status=expired',
                    default => '',
                },
                "reservation:subnet:{$subnetId}",
                $one ? (string) $list[0]['ip'] : null
            );
        }
    }
}
