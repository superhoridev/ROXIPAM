<?php

declare(strict_types=1);

namespace App\Sso;

use App\Support\Auth;
use App\Support\Database;
use App\Support\EmailTwoFactor;
use App\Support\Reauth;
use App\Support\Tenant;
use App\Support\TwoFactor;

/**
 * What a session signed in through a provider carries on top of a password session
 * ($_SESSION['sso']: link id, time, whether a second factor must still be set up). It ends as soon
 * as the link is removed or the provider is switched off, and while a required second factor is
 * missing it opens nothing but the Security page.
 */
final class SsoSession
{
    /** Paths a session that must still set up a second factor may use. */
    private const ENROL_PATHS = '#^/(security|verify-email|login|offline|sw\.js|manifest\.webmanifest|logo\.png|favicon\.ico|apple-touch-icon[a-z-]*\.png|pwa/.*|auth/oidc/.*|api/auth/.*)$#';

    /** Whether the user has a second factor the code step can ask for. */
    public static function hasCodeFactor(int $userId, int $tenantId): bool
    {
        return TwoFactor::totpEnabled($userId, $tenantId) || EmailTwoFactor::active($userId, $tenantId);
    }

    /** False when the current session was signed in through a link that no longer counts. */
    public static function stillLinked(int $userId, int $tenantId): bool
    {
        if (!isset($_SESSION['sso'])) {
            return true;
        }
        return Tenant::run($tenantId, static fn (): bool => Database::scalar(
            'SELECT 1 FROM user_identities i JOIN oidc_providers p ON p.id = i.provider_id AND p.tenant_id = i.tenant_id
             WHERE i.id = ? AND i.user_id = ? AND i.tenant_id = @tenant AND p.enabled = 1',
            [(int) ($_SESSION['sso']['link'] ?? 0), $userId]
        ) !== null);
    }

    /** Whether $path must wait until the user has set up a second factor. */
    public static function mustEnrol(int $userId, int $tenantId, string $path): bool
    {
        if (empty($_SESSION['sso']['enrol'])) {
            return false;
        }
        if (self::hasCodeFactor($userId, $tenantId)) {
            unset($_SESSION['sso']['enrol']);
            return false;
        }
        return preg_match(self::ENROL_PATHS, $path) !== 1;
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
