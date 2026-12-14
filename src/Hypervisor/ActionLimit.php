<?php

declare(strict_types=1);

namespace App\Hypervisor;

use App\Support\Auth;
use App\Support\Tenant;
use App\Support\Throttle;

/**
 * Rate limits for the requests a user makes the panel send to a hypervisor, in the auth_throttle
 * buckets (Throttle::LIMITS):
 *  - hv-action-user: 20 power/console actions per user per minute, then a minute's pause;
 *  - hv-action-guest: one power action per guest per 10 seconds, so a double click or a retry
 *    loop sends the action once;
 *  - hv-test-user: 20 connection tests (Test button) per user per 5 minutes, so the add/edit form
 *    cannot be used to sweep a network.
 * A refused request sends nothing and records nothing.
 */
final class ActionLimit
{
    /** Takes one action for the signed-in user (and the guest, when given); returns why it is refused, or null. */
    public static function action(?string $provider = null, ?int $serverId = null, ?string $vmid = null): ?string
    {
        $user = (string) (Auth::id() ?? 0);
        $guest = $provider === null ? null : Tenant::id() . ':' . $provider . ':' . $serverId . ':' . $vmid;
        $wait = Throttle::lockedFor('hv-action-user', $user);
        if ($wait > 0) {
            return "Too many hypervisor actions in the last minute; try again in {$wait} s.";
        }
        if ($guest !== null) {
            $wait = Throttle::lockedFor('hv-action-guest', $guest);
            if ($wait > 0) {
                return "An action was sent to this guest moments ago; check its state and try again in {$wait} s.";
            }
            Throttle::fail('hv-action-guest', $guest);
        }
        Throttle::fail('hv-action-user', $user);
        return null;
    }

    public static function test(): ?string
    {
        $user = (string) (Auth::id() ?? 0);
        $wait = Throttle::lockedFor('hv-test-user', $user);
        if ($wait > 0) {
            return 'Too many connection tests; try again in ' . Throttle::minutes($wait) . ' min.';
        }
        Throttle::fail('hv-test-user', $user);
        return null;
    }
}
