<?php

declare(strict_types=1);

namespace App\Hypervisor;

use App\Support\Auth;
use App\Support\Database;
use App\Support\Tenant;
use App\Support\Throttle;

/**
 * Rate limits for the requests a user makes the panel send to a hypervisor, in the auth_throttle
 * buckets (Throttle::LIMITS):
 *  - hv-action-user: 20 power/console actions per user per minute, then a minute's pause;
 *  - hv-action-guest: one power action per guest per 10 seconds, so a double click or a retry
 *    loop sends the action once;
 *  - hv-test-user: 20 connection tests (Test button) per user per 5 minutes, so the add/edit form
 *    cannot be used to sweep a network;
 *  - hv-stats-user: 30 guest detail reads that reach the hypervisor per user per minute (answers
 *    served from the stats cache do not count), so the detail panel cannot be turned into a
 *    request amplifier against the hypervisor.
 *  - hv-check-user: 30 "is this address still in use" checks per user per minute (one per edit or
 *    bulk update that has to ask a hypervisor before setting addresses free, FreeGuard).
 * Note and tag writes count as actions (hv-action-user).
 * A refused request sends nothing and records nothing. Checking and recording happen under a
 * named lock, so concurrent requests cannot both slip under a limit.
 */
final class ActionLimit
{
    /** Takes one action for the signed-in user (and the guest, when given); returns why it is refused, or null. */
    public static function action(?string $provider = null, ?int $serverId = null, ?string $vmid = null): ?string
    {
        $user = (string) (Auth::id() ?? 0);
        $guest = $provider === null ? null : Tenant::id() . ':' . $provider . ':' . $serverId . ':' . $vmid;
        $buckets = $guest === null ? [['hv-action-user', $user]] : [['hv-action-guest', $guest], ['hv-action-user', $user]];
        return self::admit($buckets, static function (string $kind, int $wait): string {
            return $kind === 'hv-action-guest'
                ? "An action was sent to this guest moments ago; check its state and try again in {$wait} s."
                : "Too many hypervisor actions in the last minute; try again in {$wait} s.";
        });
    }

    public static function stats(): ?string
    {
        return self::admit([['hv-stats-user', (string) (Auth::id() ?? 0)]], static fn (string $kind, int $wait) => "Too many live reads from the hypervisor in the last minute; the figures shown are cached. Try again in {$wait} s.");
    }

    public static function check(): ?string
    {
        return self::admit([['hv-check-user', (string) (Auth::id() ?? 0)]], static fn (string $kind, int $wait) => "Too many checks against the hypervisors in the last minute; nothing was changed. Try again in {$wait} s.");
    }

    public static function test(): ?string
    {
        return self::admit([['hv-test-user', (string) (Auth::id() ?? 0)]], static fn (string $kind, int $wait) => 'Too many connection tests; try again in ' . Throttle::minutes($wait) . ' min.');
    }

    /**
     * Checks every bucket and, when none is locked, records one use in each, as one step: a MySQL
     * named lock per bucket (taken in the order given, so two requests never wait on each other
     * crosswise) makes concurrent requests for the same guest or user queue here, so the second
     * one sees the first one's use. A lock that cannot be had within 5 s refuses the request.
     *
     * @param list<array{0: string, 1: string}> $buckets
     */
    private static function admit(array $buckets, callable $message): ?string
    {
        $held = [];
        try {
            foreach ($buckets as [$kind, $value]) {
                $name = 'roxipam:' . substr(hash('sha256', $kind . ':' . $value), 0, 40);
                if ((int) Database::scalar('SELECT GET_LOCK(?, 5)', [$name], 0) !== 1) {
                    return 'Another request for this is still being processed; try again in a moment.';
                }
                $held[] = $name;
            }
            foreach ($buckets as [$kind, $value]) {
                $wait = Throttle::lockedFor($kind, $value);
                if ($wait > 0) {
                    return $message($kind, $wait);
                }
            }
            foreach ($buckets as [$kind, $value]) {
                Throttle::fail($kind, $value);
            }
            return null;
        } finally {
            foreach (array_reverse($held) as $name) {
                try {
                    Database::scalar('SELECT RELEASE_LOCK(?)', [$name]);
                } catch (\Throwable) {
                }
            }
        }
    }
}
