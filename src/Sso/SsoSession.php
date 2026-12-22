<?php

declare(strict_types=1);

namespace App\Sso;

use App\Support\Auth;
use App\Support\Database;
use App\Support\Reauth;
use App\Support\Tenant;

/**
 * What a session signed in through a provider carries on top of a password session
 * ($_SESSION['sso']: link id and time of the last sign-in or confirmation there). It ends as soon as
 * the link is removed or the provider is switched off, and the sign-in policy covers it when the
 * provider asks for a second step (SignInPolicy::state).
 */
final class SsoSession
{
    /**
     * The provider the current session was signed in through, as its settings are now: null when it no
     * longer counts (unlinked, switched off or deleted). A session without one asks for nothing.
     *
     * @return array{require_2fa: bool}|null
     */
    public static function provider(int $userId, int $tenantId): ?array
    {
        if (!isset($_SESSION['sso'])) {
            return ['require_2fa' => false];
        }
        $row = Tenant::run($tenantId, static fn (): ?array => Database::get(
            'SELECT p.require_2fa FROM user_identities i JOIN oidc_providers p ON p.id = i.provider_id AND p.tenant_id = i.tenant_id
             WHERE i.id = ? AND i.user_id = ? AND i.tenant_id = @tenant AND p.enabled = 1',
            [(int) ($_SESSION['sso']['link'] ?? 0), $userId]
        ));
        return $row === null ? null : ['require_2fa' => (int) $row['require_2fa'] === 1];
    }

    /**
     * Whether this user confirms sensitive changes at their provider instead of with a password: the
     * account has none, or only single sign-on is allowed and the account is linked. Browser
     * sessions only.
     */
    public static function confirmsHere(int $userId, int $tenantId, string $passwordHash): bool
    {
        if (Auth::viaApiKey()) {
            return false;
        }
        return !Accounts::hasPassword($passwordHash) || (!Auth::isSuperAdmin()
            && Tenant::run($tenantId, static fn (): bool => !Providers::passwordLogin() && Accounts::hasEnabledLink($userId)));
    }

    /** The user proved themselves at a linked provider in this session within the last GRANT_TTL seconds. */
    public static function confirmed(): bool
    {
        $at = (int) ($_SESSION['sso']['at'] ?? 0);
        return $at > 0 && $at + Reauth::GRANT_TTL >= time();
    }
}
