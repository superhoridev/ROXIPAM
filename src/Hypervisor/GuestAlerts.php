<?php

declare(strict_types=1);

namespace App\Hypervisor;

use App\Support\Audit;
use App\Support\Database;
use App\Support\Settings;

/**
 * Decides what a reachability change of an IP linked to a hypervisor guest means, with the guest's
 * power state read at decision time (GuestState::forIp), so a state that changed between the probe
 * and the notification is never used stale:
 *
 *   stopped guest, IP unreachable  "expected offline": no outage and no flap counting. With the
 *                                  tenant's `guest_stopped_alerts` = notify, one info notification
 *                                  per transition into this condition, never one per probe.
 *   stopped guest, IP answers      one warning per transition into this condition, naming the
 *                                  guest: the address may already be in use elsewhere.
 *   running guest                  the producer's normal outage / recovery, with the guest named.
 *   leaving expected offline       when the guest is no longer known to be stopped (running, unknown,
 *                                  removed or unlinked) and the IP still does not answer, the outage
 *                                  that was held back is raised then, once, without waiting for a new
 *                                  reachability edge. When the IP answers instead, no producer raises
 *                                  a recovery for that never-raised outage (the `quiet` marker
 *                                  swallows the next up edge, whichever producer sees it first).
 *   unknown power, or no guest     otherwise exactly the producer's normal behaviour: unknown never
 *                                  suppresses.
 *
 * The last condition raised is kept on the IP (`guest_alert` = "<condition>:<server id>:<vmid>"),
 * claimed with a compare-and-set, so the ping monitor and the scanner raise a transition once
 * between them, and a different guest taking the address over counts as a new transition.
 */
final class GuestAlerts
{
    public const SETTING = 'guest_stopped_alerts';
    public const MODES = ['suppress', 'notify'];
    public const DEFAULT_MODE = 'suppress';

    public const EXPECTED = 'expected';
    public const ANOMALY = 'anomaly';
    /** The address came back after being expected offline: the next recovery any producer sees is swallowed, its outage was never raised. */
    public const QUIET = 'quiet';

    public static function mode(): string
    {
        $mode = (string) Settings::get(self::SETTING, self::DEFAULT_MODE);
        return in_array($mode, self::MODES, true) ? $mode : self::DEFAULT_MODE;
    }

    /** True when an IP row needs the guest-aware decision: it is linked to a guest, or a guest condition is still held on it. */
    public static function applies(array $ipRow): bool
    {
        return (($ipRow['vmid'] ?? null) !== null && $ipRow['vmid'] !== '') || ($ipRow['guest_alert'] ?? null) !== null;
    }

    /**
     * $down and $up are the producer's normal notifications, called with the IP's GuestState
     * (allocation, power, guest) so they can name the guest; either may be null when the producer
     * has no such notification. Returns what happened, for logs and tests: expected, expected-notified,
     * anomaly, held (a condition already raised), down, up, cleared, or none.
     */
    public static function evaluate(int $ipId, string $ip, bool $reachable, bool $wasReachable, ?callable $down, ?callable $up): string
    {
        $state = GuestState::forIp($ipId);
        if ($state === null) {
            return 'none';
        }
        $prev = $state['guest_alert'] ?? null;
        $prevCondition = $prev === null ? null : explode(':', (string) $prev, 2)[0];
        $guest = $state['guest'];
        $identity = $guest === null ? null : ($state['virt_server_id'] ?? '') . ':' . $guest['vmid'];

        if ($state['power'] === GuestState::STOPPED) {
            $condition = $reachable ? self::ANOMALY : self::EXPECTED;
            $value = "{$condition}:{$identity}";
            if ($prev === $value) {
                return 'held';
            }
            if (!self::claim($ipId, $prev, $value)) {
                return 'held';
            }
            $label = GuestState::label($guest);
            $url = "/ip/detail?id={$ipId}";
            if ($condition === self::ANOMALY) {
                Audit::notify(
                    'guest_anomaly',
                    "{$ip} answers while its guest is stopped",
                    ucfirst($label) . " is stopped on the hypervisor, yet {$ip} answers: the address may already be in use elsewhere, or the guest's state is out of date.",
                    'warning', $url, "guest:{$ip}", $ip, self::ANOMALY, $label, GuestState::STOPPED
                );
                return 'anomaly';
            }
            if (self::mode() === 'notify') {
                Audit::notify(
                    'guest_stopped',
                    "{$ip} expected offline: its guest is stopped",
                    ucfirst($label) . " is stopped, so {$ip} not answering is expected. No outage is raised while the guest stays stopped.",
                    'info', $url, "guest:{$ip}", $ip, self::EXPECTED, $label, GuestState::STOPPED
                );
                return 'expected-notified';
            }
            return 'expected';
        }

        if ($prevCondition === self::EXPECTED) {
            if ($reachable) {
                $quiet = self::QUIET . ':' . explode(':', (string) $prev, 2)[1];
                return self::claim($ipId, $prev, $quiet) ? 'cleared' : 'held';
            }
            if (!self::claim($ipId, $prev, null)) {
                return 'held';
            }
            if ($down !== null) {
                $down($state);
                return 'down';
            }
            return 'cleared';
        }
        if ($prevCondition === self::QUIET) {
            if ($reachable && !$wasReachable) {
                return self::claim($ipId, $prev, null) ? 'cleared' : 'held';
            }
            if (!$reachable && $wasReachable) {
                self::claim($ipId, $prev, null);
            }
        } elseif ($prevCondition !== null) {
            self::claim($ipId, $prev, null);
        }

        if ($reachable && !$wasReachable && $up !== null) {
            $up($state);
            return 'up';
        }
        if (!$reachable && $wasReachable && $down !== null) {
            $down($state);
            return 'down';
        }
        return 'none';
    }

    /** ", guest web-01 (#101) on Polar is running" for a running or unknown guest, '' when the IP has none. */
    public static function suffix(?array $state): string
    {
        if ($state === null || $state['guest'] === null) {
            return '';
        }
        return '; ' . GuestState::label($state['guest']) . ' is ' . ($state['power'] === GuestState::UNKNOWN ? 'in an unknown power state' : $state['power']);
    }

    /** [guest label, power] for Audit::notify, or [null, null] when the IP has no guest. */
    public static function tag(?array $state): array
    {
        if ($state === null || $state['guest'] === null) {
            return [null, null];
        }
        return [GuestState::label($state['guest']), $state['power']];
    }

    /**
     * After a person's "set free" was turned into "offline" because the guest is stopped (FreeGuard):
     * holds the expected-offline condition for the guest without raising anything, exactly as if a
     * probe had just found the address down, so a later start of the guest swallows the recovery and
     * a guest that stays unreachable after starting raises its outage once. Only when the stored power
     * reads stopped (the rule evaluate() applies): an unknown state never suppresses.
     */
    public static function holdExpected(int $ipId): bool
    {
        $state = GuestState::forIp($ipId);
        if ($state === null || $state['power'] !== GuestState::STOPPED) {
            return false;
        }
        $prev = $state['guest_alert'] ?? null;
        $value = self::EXPECTED . ':' . ($state['virt_server_id'] ?? '') . ':' . $state['guest']['vmid'];
        return $prev === $value || self::claim($ipId, $prev, $value);
    }

    private static function claim(int $ipId, ?string $from, ?string $to): bool
    {
        return Database::run(
            'UPDATE ip_addresses SET guest_alert = ? WHERE id = ? AND tenant_id = @tenant AND guest_alert <=> ?',
            [$to, $ipId, $from]
        )->changes === 1;
    }
}
