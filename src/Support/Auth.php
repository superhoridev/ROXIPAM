<?php

namespace App\Support;

use App\Sso\Providers;
use App\Sso\SsoSession;

/**
 * Who the request is and which tenant it acts in.
 *
 * Web requests start in the host tenant (Tenant::boot: the tenant the request's domain points at,
 * else the default tenant). A session reloads its user row on every request, so role changes,
 * demotions and suspensions apply at once. A super-admin acts in the tenant they switched to
 * (acting_tenant_id in the session), else the host tenant, and acts as admin there. Anyone else
 * acts in their own tenant, and only on a host that resolves to it. An X-Api-Key request acts as the
 * key's user in the key's tenant and is refused on another tenant's domain; a super-admin's key acts
 * in the tenant an X-Tenant header names, else the mapped host's tenant, else its own.
 *
 * A session ends on the server, whatever its cookie says, SESSION_LIFETIME seconds after its sign-in
 * and as soon as its user's password changes (by them, an admin or the CLI): the session keeps the
 * sign-in time and a fingerprint of the password hash it signed in with, both checked on every
 * request. Session ids are only ever minted by PHP (strict mode), never taken from a cookie. Every
 * session is also registered (Sessions), so its user or an admin can end it at once, and held to
 * the sign-in policy of its user's tenant (SignInPolicy): a session that owes a second step reaches
 * only what it takes to set one up (enforceSignInPolicy()).
 */
final class Auth
{
    /**
     * A bcrypt hash (cost 10, like every stored password) of a value nobody signs in with: an unknown
     * username is checked against it, so it takes as long to refuse as a known one.
     */
    private const DUMMY_HASH = '$2y$10$GPkp5m8LseBZXoQaZw3HduIGl2uLhIKPwTxxzsr3W6GP3yvOkMy0G';

    /** @var array{id: int, tenant_id: int, username: string, role: string, group_id: ?int, is_super_admin: bool}|null the X-Api-Key identity of this request */
    private static ?array $apiUser = null;

    private static ?int $apiKeyId = null;

    /** @var array{id: int, tenant_id: int, username: string, role: string, group_id: ?int, is_super_admin: bool}|null the session user, reloaded this request */
    private static ?array $sessionUser = null;

    /** @var array{status: string, required: bool, deadline: ?int} what the sign-in policy asks of this session (SignInPolicy::state) */
    private static array $policyState = ['status' => 'ok', 'required' => false, 'deadline' => null];

    /** What a session that must set up its second step first may reach: signing in and out, and setting one up. */
    private const SETUP_ROUTES = [
        '/two-factor-setup', '/login', '/login/2fa', '/login/2fa/resend', '/verify-email',
        '/logo.png', '/favicon.ico', '/manifest.webmanifest', '/sw.js', '/offline', '/apple-touch-icon.png', '/apple-touch-icon-precomposed.png',
        '/api/branding', '/api/auth/login', '/api/auth/logout', '/api/auth/me', '/api/auth/2fa', '/api/auth/2fa/resend',
        '/api/auth/totp/setup', '/api/auth/totp/enable', '/api/auth/email', '/api/auth/email/verify', '/api/auth/email-2fa/enable',
        '/api/auth/passkey/options', '/api/auth/passkey/login', '/api/auth/passkeys', '/api/auth/passkeys/options',
    ];

    public static function boot(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }
        $lifetime = (int) env('SESSION_LIFETIME', 86400);
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.use_trans_sid', '0');
        session_name((string) env('SESSION_COOKIE', 'roxy_ipam_sid'));
        session_set_cookie_params([
            'lifetime' => $lifetime,
            'path'     => '/',
            'httponly' => true,
            'samesite' => 'Lax',
            'secure'   => str_starts_with((string) env('APP_URL', ''), 'https://'),
        ]);
        session_start();
    }

    /**
     * Starts a session for $user (a users row) with a fresh session id, which closes session
     * fixation. A super-admin starts in the host tenant; anyone else in their own. $method is how
     * they signed in ('password', 'password+totp', 'passkey', 'sso:google', ...): a passkey or a
     * method with a second step counts as two-factor. $forced: see SignInPolicy::state().
     */
    public static function login(array $user, string $method = 'password', bool $forced = false): void
    {
        if (session_status() === PHP_SESSION_ACTIVE && !headers_sent()) {
            session_regenerate_id(true);
        }
        $_SESSION['userId']   = (int) $user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['role']     = $user['role'];
        $_SESSION['group_id'] = $user['group_id'] !== null ? (int) $user['group_id'] : null;
        $_SESSION['auth_at'] = time();
        $_SESSION['auth_fp'] = self::fingerprint((string) ($user['password_hash'] ?? ''));
        $_SESSION['two_factor'] = $method === 'passkey' || str_contains($method, '+');
        unset($_SESSION['acting_tenant_id']);
        Sessions::start((int) $user['id'], (int) $user['tenant_id'], $method);
        self::$sessionUser = self::identity($user);
        self::$policyState = SignInPolicy::state($user, $_SESSION['two_factor'], null, $forced);
        $acting = self::$sessionUser['is_super_admin'] ? (Tenant::hostId() ?? self::$sessionUser['tenant_id']) : self::$sessionUser['tenant_id'];
        Tenant::set($acting);
    }

    /**
     * The signed-in user just changed their own password to $newHash: this session gets a new id and
     * carries on under the new password, while every other session of theirs ends at its next request.
     */
    public static function passwordChanged(string $newHash): void
    {
        if (session_status() === PHP_SESSION_ACTIVE && !headers_sent()) {
            session_regenerate_id(true);
        }
        $_SESSION['auth_fp'] = self::fingerprint($newHash);
    }

    /** This session just set up a second step: it counts as two-factor from now on. */
    public static function secondStepProven(): void
    {
        $_SESSION['two_factor'] = true;
    }

    /** @return array{status: string, required: bool, deadline: ?int} what the sign-in policy asks of this session */
    public static function policyState(): array
    {
        return self::$policyState;
    }

    /**
     * Refuses $route (as the router will match it) while this session still owes a second step: 403
     * with two_factor_setup_required on the API, the setup page otherwise. An API request with a key acts
     * as the key's user, whatever session cookie comes with it (an invalid key is refused here).
     */
    public static function enforceSignInPolicy(string $route): void
    {
        if (self::$policyState['status'] !== 'setup' || in_array($route, self::SETUP_ROUTES, true) || preg_match('#^/pwa/[a-z0-9-]+\.png$#', $route) === 1) {
            return;
        }
        if (str_starts_with($route, '/api/') && self::tryApiKey()) {
            return;
        }
        if (str_starts_with($route, '/api/')) {
            Http::json(['error' => 'Your organisation requires two-factor sign-in: set up a second step first', 'two_factor_setup_required' => true, 'setup_url' => '/two-factor-setup'], 403);
        }
        $next = ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET' ? Login::safeNext((string) ($_SERVER['REQUEST_URI'] ?? '/')) : '/';
        header('Cache-Control: no-store');
        header('Location: /two-factor-setup' . ($next !== '/' ? '?next=' . rawurlencode($next) : ''), true, 303);
        exit;
    }

    /** For a long answer (a live stream): whether the session or API key behind it still holds. */
    public static function stillValid(): bool
    {
        if (self::$apiUser !== null) {
            return Tenant::system(static fn () => Database::scalar('SELECT 1 FROM api_keys WHERE id = ? AND revoked_at IS NULL', [self::$apiKeyId])) !== null;
        }
        $user = Tenant::system(static fn () => Database::get('SELECT id, tenant_id, sessions_revoked_at FROM users WHERE id = ?', [(int) ($_SESSION['userId'] ?? 0)]));
        return $user !== null && Sessions::alive($user) && SsoSession::provider((int) $user['id'], (int) $user['tenant_id']) !== null;
    }

    /** What a session remembers of the password it signed in with: enough to notice a change, nothing to attack. */
    private static function fingerprint(string $passwordHash): string
    {
        return hash_hmac('sha256', $passwordHash, 'roxipam-session-credential');
    }

    /** Server-side session lifetime in seconds (SESSION_LIFETIME, default 24 h); a tenant may set a shorter one (SignInPolicy). */
    public static function sessionLifetime(): int
    {
        return max(60, (int) env('SESSION_LIFETIME', 86400));
    }

    public static function logout(): void
    {
        Sessions::endCurrent();
        $_SESSION = [];
        self::$sessionUser = null;
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
        }
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    /**
     * Checks a username and password for a login at the current host. Returns [user row, null] on
     * success, else [null, reason]:
     *   'invalid'    wrong username or password, or (D6) a non-super-admin whose tenant is not the
     *                host tenant; both get the same generic answer, so the reply never shows that
     *                the account exists elsewhere. The wrong-domain case is audited as a platform
     *                event and as a failed login in the user's own tenant.
     *   'suspended'  the right password, but the user's tenant is suspended.
     * The caller records the rate-limit failure.
     *
     * @return array{0: ?array, 1: ?string}
     */
    public static function attempt(string $username, string $password, string $via): array
    {
        $user = Tenant::system(static fn () => Database::get('SELECT * FROM users WHERE username = ?', [$username]));
        $hash = (string) ($user['password_hash'] ?? '');
        if (password_get_info($hash)['algo'] === null) {
            $hash = self::DUMMY_HASH;
            $user = null;
        }
        if (!password_verify($password, $hash) || !$user) {
            Audit::log(null, $username, 'auth.login_failed', $username, 'Invalid credentials');
            return [null, 'invalid'];
        }
        $refused = self::gate($user, $via);
        return $refused === null ? [$user, null] : [null, $refused];
    }

    /**
     * Whether $user (a users row whose credential was just proven: a password, a passkey, or the
     * second factor of a pending sign-in) may sign in at the current host: null when yes, else
     * 'invalid' (a non-super-admin at another tenant's domain, audited like attempt(), or using a
     * password or passkey where only single sign-on is allowed) or 'suspended'.
     */
    public static function gate(array $user, string $via): ?string
    {
        $username = (string) $user['username'];
        $super = (int) ($user['is_super_admin'] ?? 0) === 1;
        $host = Tenant::hostId();
        if (!$super && $host !== null && (int) $user['tenant_id'] !== $host) {
            $details = ['host' => Branding::currentDomain(), 'via' => $via, 'ip' => Http::ip()];
            Tenant::system(static fn () => Audit::log(null, $username, 'auth.login_wrong_domain', $username, $details));
            Tenant::run((int) $user['tenant_id'], static fn () => Audit::log(null, $username, 'auth.login_failed', $username, 'Wrong domain: ' . $details['host']));
            return 'invalid';
        }
        if (!$super && Tenant::isSuspended((int) $user['tenant_id'])) {
            return 'suspended';
        }
        if (!$super && $via !== 'sso' && !Tenant::run((int) $user['tenant_id'], Providers::passwordLogin(...))) {
            $details = ['host' => Branding::currentDomain(), 'via' => $via, 'ip' => Http::ip()];
            Tenant::run((int) $user['tenant_id'], static fn () => Audit::log(null, $username, 'auth.login_sso_only', $username, $details));
            return 'invalid';
        }
        return null;
    }

    /**
     * Web requests (public/index.php): enter the host tenant, then reload the session user and enter
     * the tenant they act in. A session whose user is gone, or (for a non-super-admin) whose tenant is
     * not the host tenant, is ended. A suspended tenant's users get 403 on the API and are logged out
     * on pages.
     */
    public static function enterRequestTenant(string $path): void
    {
        $host = Tenant::boot(Branding::currentDomain());
        if (empty($_SESSION['userId'])) {
            return;
        }
        $row = Tenant::system(static fn () => Database::get(
            'SELECT id, tenant_id, username, role, group_id, is_super_admin, password_hash, created_at, sessions_revoked_at FROM users WHERE id = ?',
            [(int) $_SESSION['userId']]
        ));
        if ($row === null) {
            $_SESSION = [];
            return;
        }
        $policy = SignInPolicy::of((int) $row['tenant_id']);
        $fingerprint = self::fingerprint((string) $row['password_hash']);
        // Sessions signed in before these checks existed start counting now.
        $_SESSION['auth_at'] ??= time();
        $_SESSION['auth_fp'] ??= $fingerprint;
        if (!is_string($_SESSION['auth_fp']) || !hash_equals($_SESSION['auth_fp'], $fingerprint)
            || (int) $_SESSION['auth_at'] + SignInPolicy::sessionLifetime($policy) <= time()
            || !Sessions::alive($row)) {
            $_SESSION = [];
            return;
        }
        $user = self::identity($row);
        if (!$user['is_super_admin'] && $host !== null && $user['tenant_id'] !== $host) {
            $_SESSION = [];
            return;
        }
        $provider = SsoSession::provider($user['id'], $user['tenant_id']);
        if ($provider === null) {
            Sessions::endCurrent();
            $_SESSION = [];
            return;
        }
        self::$policyState = SignInPolicy::state($row, ($_SESSION['two_factor'] ?? false) === true, $policy, $provider['require_2fa']);
        if (self::$policyState['status'] === 'verify') {
            Sessions::endCurrent();
            $_SESSION = ['second_step_notice' => true];
            return;
        }
        self::$sessionUser = $user;
        $_SESSION['username'] = $user['username'];
        $_SESSION['role'] = $user['role'];
        $_SESSION['group_id'] = $user['group_id'];

        if ($user['is_super_admin']) {
            $acting = isset($_SESSION['acting_tenant_id']) ? Tenant::find((int) $_SESSION['acting_tenant_id']) : null;
            if ($acting === null) {
                unset($_SESSION['acting_tenant_id']);
            }
            Tenant::set($acting['id'] ?? $host ?? $user['tenant_id']);
            return;
        }
        unset($_SESSION['acting_tenant_id']);
        Tenant::set($user['tenant_id']);
        if (Tenant::isSuspended($user['tenant_id']) && $path !== '/api/auth/logout') {
            if (str_starts_with($path, '/api/')) {
                Http::error('This organisation is suspended', 403);
            }
            self::$sessionUser = null;
            $_SESSION = [];
        }
    }

    /** A super-admin's session switches the tenant it acts in (POST /api/tenants/switch). */
    public static function switchTenant(int $tenantId): void
    {
        $_SESSION['acting_tenant_id'] = $tenantId;
        Tenant::set($tenantId);
    }

    public static function check(): bool
    {
        return self::$apiUser !== null || !empty($_SESSION['userId']);
    }

    /** True when this request is authenticated by X-Api-Key rather than a session. */
    public static function viaApiKey(): bool
    {
        return self::$apiUser !== null;
    }

    public static function user(): ?array
    {
        if (!self::check()) {
            return null;
        }
        return [
            'id'       => self::id(),
            'username' => self::username(),
            'role'     => self::role(),
            'group_id' => self::groupId(),
        ];
    }

    public static function id(): ?int
    {
        return self::$apiUser['id'] ?? $_SESSION['userId'] ?? null;
    }

    public static function username(): ?string
    {
        return self::$apiUser['username'] ?? $_SESSION['username'] ?? null;
    }

    /** The role in the acting tenant. A super-admin acts as admin in every tenant. */
    public static function role(): ?string
    {
        if (self::isSuperAdmin()) {
            return 'admin';
        }
        return self::$apiUser['role'] ?? $_SESSION['role'] ?? null;
    }

    public static function groupId(): ?int
    {
        if (self::isSuperAdmin()) {
            return null;
        }
        if (self::$apiUser !== null) {
            return self::$apiUser['group_id'];
        }
        return $_SESSION['group_id'] ?? null;
    }

    /** Whether the current user is a super-admin (users.is_super_admin, as reloaded this request). */
    public static function isSuperAdmin(): bool
    {
        return (self::$apiUser ?? self::$sessionUser)['is_super_admin'] ?? false;
    }

    /** The tenant the current user belongs to (not the one a super-admin acts in). */
    public static function homeTenantId(): ?int
    {
        return (self::$apiUser ?? self::$sessionUser)['tenant_id'] ?? null;
    }

    /** @param array<string, mixed> $row */
    private static function identity(array $row): array
    {
        return [
            'id'             => (int) $row['id'],
            'tenant_id'      => (int) $row['tenant_id'],
            'username'       => (string) $row['username'],
            'role'           => (string) $row['role'],
            'group_id'       => $row['group_id'] !== null ? (int) $row['group_id'] : null,
            'is_super_admin' => (int) ($row['is_super_admin'] ?? 0) === 1,
        ];
    }

    /**
     * An X-Api-Key request acts as the key's user. The identity is held for this request only and
     * never written into the session, so a key used next to a browser cookie cannot change that
     * session. A key used at another tenant's domain gets 403; unmapped hosts are accepted.
     */
    public static function tryApiKey(): bool
    {
        if (self::$apiUser !== null) {
            return true;
        }
        $apiKey = Http::header('X-Api-Key');
        if (!$apiKey) {
            return false;
        }
        $hash = hash('sha256', $apiKey);
        $key = Tenant::system(static fn () => Database::get(
            'SELECT ak.id, ak.user_id, ak.tenant_id, u.username, u.role, u.group_id, u.is_super_admin
             FROM api_keys ak JOIN users u ON u.id = ak.user_id AND u.tenant_id = ak.tenant_id
             WHERE ak.key_hash = ? AND ak.revoked_at IS NULL',
            [$hash]
        ));
        if (!$key) {
            Http::error('Invalid API key', 401);
        }
        $user = self::identity(['id' => $key['user_id']] + $key);
        $keyTenant = $user['tenant_id'];
        $named = trim((string) Http::header('X-Tenant'));
        $namedTenant = $named !== '' ? Tenant::findBySlug($named) : null;

        if ($user['is_super_admin']) {
            if ($named !== '' && $namedTenant === null) {
                Http::error('Unknown tenant in X-Tenant', 404);
            }
            $acting = $namedTenant['id'] ?? (Tenant::hostMapped() ? Tenant::hostId() : null) ?? $keyTenant;
        } else {
            $other = (Tenant::hostMapped() && Tenant::hostId() !== $keyTenant)
                || ($named !== '' && ($namedTenant['id'] ?? null) !== $keyTenant);
            if ($other) {
                Http::error('API key belongs to another organisation', 403);
            }
            if (Tenant::isSuspended($keyTenant)) {
                Http::error('This organisation is suspended', 403);
            }
            $acting = $keyTenant;
        }

        Tenant::run($keyTenant, static fn () => Database::run('UPDATE api_keys SET last_used = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$key['id']]));
        self::$apiUser = $user;
        self::$apiKeyId = (int) $key['id'];
        Tenant::set((int) $acting);
        return true;
    }

    public static function requireAuth(): void
    {
        if (self::tryApiKey()) {
            return;
        }

        $isXhr = Http::header('X-Requested-With') === 'XMLHttpRequest';
        $path = (string) parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
        $isExport = ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET'
            && (str_contains($path, '/export') || $path === '/api/nginx-config');
        if (!$isXhr && !$isExport) {
            Http::error('Direct API access is not allowed', 403);
        }

        if (!self::check()) {
            Http::error('Not authenticated', 401);
        }
    }

    public static function requireAdmin(): void
    {
        self::requireAuth();
        if (self::role() !== 'admin') {
            Http::error('Admin access required', 403);
        }
    }

    /** Platform endpoints: tenants, domains, install-wide settings. */
    public static function requireSuperAdmin(): void
    {
        self::requireAuth();
        if (!self::isSuperAdmin()) {
            Http::error('Super-admin access required', 403);
        }
    }

    public static function requireRole(string ...$roles): void
    {
        self::requireAuth();
        if (!in_array(self::role(), $roles, true)) {
            Http::error('Requires role: ' . implode(' or ', $roles), 403);
        }
    }

    public static function requireRead(): void
    {
        self::requireRole('admin', 'operator', 'viewer');
    }
}
