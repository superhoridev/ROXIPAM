<?php

declare(strict_types=1);

namespace App\Sso;

use App\Support\Audit;
use App\Support\Auth;
use App\Support\Branding;
use App\Support\Database;
use App\Support\Http;
use App\Support\Login;
use App\Support\Tenant;
use App\Support\Throttle;

/**
 * The browser flow: authorization code with PKCE, state and nonce.
 *
 * begin() keeps one entry per attempt in the session ($_SESSION['sso_flow'][state]): the provider,
 * nonce, PKCE verifier, redirect address, purpose and expiry. finish() takes the entry out before
 * anything else, so a callback works once, in the browser that started it, for the provider and
 * tenant it was started for. The purposes: 'login'; 'link' (add the identity to the signed-in
 * account, started from the Security page with the password); 'confirm' (a user without a password
 * proves themselves before a sensitive change).
 *
 * Providers belong to the host tenant, so single sign-on exists only on a domain mapped to it, or
 * on APP_URL's host for the default tenant: never under a Host header nobody configured.
 */
final class SignIn
{
    public const FLOW_TTL = 600;
    private const MAX_FLOWS = 5;

    /** The tenant whose providers this host offers, or null when single sign-on is not available here. */
    public static function hostTenant(): ?int
    {
        $tenant = Tenant::hostId();
        if ($tenant === null || preg_match('/^[a-z0-9.-]+(?::\d{1,5})?$/', self::host()) !== 1) {
            return null;
        }
        return Tenant::hostMapped() || Branding::currentDomain() === self::appDomain() ? $tenant : null;
    }

    private static function host(): string
    {
        return strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
    }

    private static function appDomain(): string
    {
        return Branding::normalizeDomain((string) parse_url((string) env('APP_URL', ''), PHP_URL_HOST));
    }

    /** What the sign-in page offers here. @return array{providers: list<array{slug: string, type: string, label: string}>, password: bool} */
    public static function options(): array
    {
        $tenant = self::hostTenant();
        if ($tenant === null || Tenant::isSuspended($tenant)) {
            return ['providers' => [], 'password' => true];
        }
        return Tenant::run($tenant, static fn (): array => [
            'providers' => array_map(static fn (array $p): array => ['slug' => $p['slug'], 'type' => $p['type'], 'label' => $p['label']], Providers::enabled()),
            'password' => Providers::passwordLogin(),
        ]);
    }

    public static function redirectUri(string $slug): string
    {
        $https = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
            || strtolower((string) ($_SERVER['REQUEST_SCHEME'] ?? '')) === 'https'
            || (Http::fromTrustedProxy() && strtolower((string) Http::header('X-Forwarded-Proto')) === 'https')
            || str_starts_with(strtolower((string) env('APP_URL', '')), 'https://');
        return ($https ? 'https://' : 'http://') . self::host() . self::callbackPath($slug);
    }

    public static function callbackPath(string $slug): string
    {
        return "/auth/oidc/{$slug}/callback";
    }

    /** The callback addresses to register at the provider: one per domain of the current tenant. @return list<string> */
    public static function redirectUris(string $slug): array
    {
        $app = (string) env('APP_URL', '');
        $scheme = str_starts_with(strtolower($app), 'http://') ? 'http://' : 'https://';
        $out = [];
        foreach (Database::all('SELECT domain FROM domains WHERE tenant_id = ? ORDER BY is_primary DESC, domain', [Tenant::id()]) as $row) {
            $out[] = $scheme . $row['domain'] . self::callbackPath($slug);
        }
        $appDomain = self::appDomain();
        if ($appDomain !== '' && Tenant::defaultIdOrNull() === Tenant::id()
            && Tenant::system(static fn () => Database::scalar('SELECT 1 FROM domains WHERE domain = ?', [$appDomain])) === null) {
            $port = parse_url($app, PHP_URL_PORT);
            $out[] = $scheme . strtolower((string) parse_url($app, PHP_URL_HOST)) . ($port ? ':' . $port : '') . self::callbackPath($slug);
        }
        return $out;
    }

    /** The enabled provider $slug of this host's active tenant. */
    private static function provider(string $slug): array
    {
        $tenant = self::hostTenant();
        if ($tenant !== null && Tenant::isSuspended($tenant)) {
            throw new SsoError('suspended');
        }
        return ($tenant === null ? null : Tenant::run($tenant, static fn () => Providers::enabledBySlug($slug)))
            ?? throw new SsoError('unavailable', 'No enabled provider with that name on this host');
    }

    /** Starts a flow and returns the provider address to send the browser to. */
    public static function begin(string $slug, string $purpose, string $next = '/', ?int $userId = null): string
    {
        $provider = self::provider($slug);
        $net = Throttle::address(Http::ip());
        if (Throttle::blocked([['sso-ip', $net], ['sso-start-ip', $net]]) > 0) {
            throw new SsoError('locked');
        }
        Throttle::fail('sso-start-ip', $net);
        [$state, $nonce, $verifier] = [Client::b64u(random_bytes(32)), Client::b64u(random_bytes(32)), Client::b64u(random_bytes(48))];
        $redirect = self::redirectUri($slug);
        try {
            $url = (new Client($provider))->authorizationUrl($redirect, $state, $nonce, $verifier, $purpose === 'confirm');
        } catch (SsoError $e) {
            self::auditFailure($provider, $e, $purpose, $userId);
            throw $e;
        }
        $flows = array_filter(is_array($_SESSION['sso_flow'] ?? null) ? $_SESSION['sso_flow'] : [], static fn (array $f): bool => $f['expires'] >= time());
        $_SESSION['sso_flow'] = array_slice($flows, -(self::MAX_FLOWS - 1), null, true) + [$state => [
            'provider' => $provider['id'], 'tenant' => $provider['tenant_id'], 'nonce' => $nonce, 'verifier' => $verifier, 'redirect' => $redirect,
            'purpose' => $purpose, 'next' => Login::safeNext($next), 'user' => $userId, 'expires' => time() + self::FLOW_TTL,
        ]];
        return $url;
    }

    /**
     * Handles the provider's answer. Returns the purpose and, for a sign-in, whether it is 'done' or
     * 'pending' its second factor, and where to go next.
     *
     * @param array<string, mixed> $query
     * @return array{purpose: string, status: string, next: string}
     */
    public static function finish(string $slug, array $query): array
    {
        $state = is_string($query['state'] ?? null) ? $query['state'] : '';
        $flow = is_array($_SESSION['sso_flow'][$state] ?? null) ? $_SESSION['sso_flow'][$state] : null;
        unset($_SESSION['sso_flow'][$state]);
        $purpose = (string) ($flow['purpose'] ?? 'login');
        $provider = null;
        try {
            $provider = self::provider($slug);
            $net = Throttle::address(Http::ip());
            if (Throttle::blocked([['sso-ip', $net]]) > 0) {
                throw new SsoError('locked');
            }
            if ($flow === null || $flow['expires'] < time() || $flow['provider'] !== $provider['id'] || $flow['tenant'] !== $provider['tenant_id'] || $flow['redirect'] !== self::redirectUri($slug)) {
                throw new SsoError('state', 'The answer does not match a sign-in started in this browser');
            }
            if ($purpose !== 'login' && ($flow['user'] === null || Auth::id() !== $flow['user'] || Auth::homeTenantId() !== $provider['tenant_id'])) {
                throw new SsoError('state', 'The answer belongs to another signed-in user');
            }
            if ($provider['type'] !== 'github' && isset($query['iss']) && (!is_string($query['iss']) || rtrim($query['iss'], '/') !== $provider['issuer'])) {
                throw new SsoError('token_issuer', 'The answer names another issuer');
            }
            if (isset($query['error'])) {
                $code = is_string($query['error']) && preg_match('/^[a-z0-9_]{1,64}$/i', $query['error']) ? $query['error'] : 'error';
                throw new SsoError($code === 'access_denied' ? 'cancelled' : 'provider', "The provider answered {$code}");
            }
            $code = $query['code'] ?? null;
            if (!is_string($code) || $code === '' || strlen($code) > 4096) {
                throw new SsoError('provider', 'The provider sent no code');
            }
            $identity = (new Client($provider))->identity($code, $flow['redirect'], $flow['nonce'], $flow['verifier']);
            return Tenant::run($provider['tenant_id'], static fn (): array => match ($purpose) {
                'link' => self::finishLink($provider, $identity, (int) $flow['user']),
                'confirm' => self::finishConfirm($provider, $identity, (int) $flow['user']),
                default => self::finishLogin($provider, $identity, $flow['next']),
            });
        } catch (SsoError $e) {
            self::failed($provider, $e, $purpose, $flow['user'] ?? null);
            throw $e;
        }
    }

    /** @return array{purpose: string, status: string, next: string} */
    private static function finishLogin(array $provider, Identity $identity, string $next): array
    {
        $r = Accounts::resolve($provider, $identity);
        $user = $r['user'];
        $refused = Auth::gate($user, 'sso');
        if ($refused !== null) {
            throw new SsoError($refused === 'suspended' ? 'suspended' : 'unavailable');
        }
        [$uid, $tid] = [(int) $user['id'], (int) $user['tenant_id']];
        $needSecond = $provider['require_2fa'] || $r['how'] === 'new_link' || (int) $user['is_super_admin'] === 1;
        $hasFactor = SsoSession::hasCodeFactor($uid, $tid);
        $sso = ['link' => $r['link'], 'enrol' => $provider['require_2fa'] && !$hasFactor];
        if ($r['how'] === 'new_link') {
            if ($hasFactor) {
                $sso['adopt'] = ['provider' => $provider['id'], 'issuer' => $identity->issuer, 'subject' => $identity->subject, 'email' => $identity->email, 'verified' => $identity->emailVerified, 'name' => $identity->name];
            } else {
                $sso['link'] = Accounts::adoptFor($provider, $identity, $uid);
            }
        }
        return ['purpose' => 'login', 'status' => Login::afterSso($user, $next, $needSecond, 'sso:' . $provider['slug'], $sso), 'next' => $next];
    }

    /**
     * After the second factor of a sign-in: stores the link that waited for it. Returns what the
     * session keeps, or null when the link may no longer be made (audited).
     *
     * @param array<string, mixed> $sso
     * @return array{link: int, enrol: bool}|null
     */
    public static function adoptPending(array $sso, int $userId, int $tenantId): ?array
    {
        $a = $sso['adopt'] ?? null;
        unset($sso['adopt']);
        if ($a === null) {
            return $sso;
        }
        return Tenant::run($tenantId, static function () use ($a, $sso, $userId): ?array {
            $provider = Providers::find($a['provider']);
            try {
                if ($provider === null || !$provider['enabled'] || $provider['issuer'] !== $a['issuer']) {
                    throw new SsoError('unavailable', 'The provider was changed or switched off before the second factor');
                }
                return ['link' => Accounts::adoptFor($provider, new Identity($a['issuer'], $a['subject'], $a['email'], $a['verified'], $a['name']), $userId)] + $sso;
            } catch (SsoError $e) {
                self::auditFailure($provider, $e, 'login', $userId);
                return null;
            }
        });
    }

    /** @return array{purpose: string, status: string, next: string} */
    private static function finishLink(array $provider, Identity $identity, int $userId): array
    {
        $user = Database::get('SELECT * FROM users WHERE id = ? AND tenant_id = @tenant', [$userId]) ?? throw new SsoError('state');
        Accounts::link($provider, $identity, $user);
        return ['purpose' => 'link', 'status' => 'done', 'next' => '/security#sso'];
    }

    /** @return array{purpose: string, status: string, next: string} */
    private static function finishConfirm(array $provider, Identity $identity, int $userId): array
    {
        if (!Accounts::owns($provider, $identity, $userId)) {
            throw new SsoError('not_linked', 'Confirmed with a sign-in that is not linked to the account');
        }
        $link = Accounts::linksFor($userId)[$provider['id']];
        $_SESSION['sso'] = ['link' => (int) $link['id'], 'enrol' => !empty($_SESSION['sso']['enrol']), 'at' => time()];
        return ['purpose' => 'confirm', 'status' => 'done', 'next' => '/security#sso'];
    }

    /**
     * Audits a failure and counts it. A callback without a matching state costs the server nothing
     * and any web page can cause one, so it never locks the visitor out; it is audited only until
     * its own soft limit, so it cannot flood the log either. Only answers that fail verification
     * count towards the lock: a provider outage or an office full of people without an account must
     * not lock an address.
     */
    private static function failed(?array $provider, SsoError $e, string $purpose, ?int $userId): void
    {
        $net = Throttle::address(Http::ip());
        if (in_array($e->reason, ['state', 'unavailable', 'suspended', 'locked'], true)) {
            if (Throttle::signalling('sso-state-ip', $net)) {
                return;
            }
            Throttle::fail('sso-state-ip', $net);
        } elseif ((str_starts_with($e->reason, 'token_') || $e->reason === 'code_refused') && Throttle::fail('sso-ip', $net)) {
            self::auditFailure($provider, new SsoError('locked', 'Too many failed single sign-ons from this address'), $purpose, $userId);
        }
        self::auditFailure($provider, $e, $purpose, $userId);
    }

    private static function auditFailure(?array $provider, SsoError $e, string $purpose, ?int $userId): void
    {
        $tenant = $provider['tenant_id'] ?? Tenant::hostId();
        if ($tenant === null) {
            return;
        }
        $name = $userId !== null ? Auth::username() : null;
        Tenant::run($tenant, static fn () => Audit::log($userId, $name, 'auth.sso_failed', (string) ($provider['slug'] ?? ''), [
            'reason' => $e->reason, 'detail' => $e->getMessage(), 'purpose' => $purpose, 'ip' => Http::ip(), 'host' => Branding::currentDomain(),
        ]));
    }
}
