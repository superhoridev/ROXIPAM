<?php

namespace App\Support;

final class Auth
{
    /** @var array{id: int, username: string, role: string, group_id: ?int}|null the X-Api-Key identity of this request */
    private static ?array $apiUser = null;

    public static function boot(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }
        $lifetime = (int) env('SESSION_LIFETIME', 86400);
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

    public static function login(array $user): void
    {
        $_SESSION['userId']   = (int) $user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['role']     = $user['role'];
        $_SESSION['group_id'] = $user['group_id'] !== null ? (int) $user['group_id'] : null;
    }

    public static function logout(): void
    {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
        }
        session_destroy();
    }

    public static function check(): bool
    {
        return self::$apiUser !== null || !empty($_SESSION['userId']);
    }

    public static function user(): ?array
    {
        if (self::$apiUser !== null) {
            return self::$apiUser;
        }
        if (!self::check()) {
            return null;
        }
        return [
            'id'       => $_SESSION['userId'],
            'username' => $_SESSION['username'] ?? null,
            'role'     => $_SESSION['role'] ?? null,
            'group_id' => $_SESSION['group_id'] ?? null,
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

    public static function role(): ?string
    {
        return self::$apiUser['role'] ?? $_SESSION['role'] ?? null;
    }

    public static function groupId(): ?int
    {
        if (self::$apiUser !== null) {
            return self::$apiUser['group_id'];
        }
        return $_SESSION['group_id'] ?? null;
    }

    /**
     * Whether the current user is flagged super-admin (users.is_super_admin). Phase 2 only uses it to
     * guard install-wide settings; switching tenants arrives with phase 3.
     */
    public static function isSuperAdmin(): bool
    {
        $id = self::id();
        if ($id === null) {
            return false;
        }
        return (int) Database::scalar('SELECT is_super_admin FROM users WHERE id = ? AND tenant_id = @tenant', [$id], 0) === 1;
    }

    /**
     * Web requests: a logged-in session runs in its user's tenant. Anonymous requests stay in the
     * default tenant that Setup::web() entered. A session whose user no longer exists is ended.
     */
    public static function enterSessionTenant(): void
    {
        if (empty($_SESSION['userId'])) {
            return;
        }
        $tenantId = Tenant::system(static fn () => Database::scalar('SELECT tenant_id FROM users WHERE id = ?', [(int) $_SESSION['userId']]));
        if ($tenantId === null) {
            $_SESSION = [];
            return;
        }
        Tenant::set((int) $tenantId);
    }

    /**
     * An X-Api-Key request acts as the key's user in the key's tenant. The identity is held for
     * this request only and never written into the session, so a key used next to a browser
     * cookie cannot change that session.
     */
    private static function tryApiKey(): bool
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
            'SELECT ak.id, ak.user_id, ak.tenant_id, u.username, u.role, u.group_id
             FROM api_keys ak JOIN users u ON u.id = ak.user_id AND u.tenant_id = ak.tenant_id
             WHERE ak.key_hash = ?',
            [$hash]
        ));
        if (!$key) {
            Http::error('Invalid API key', 401);
        }
        Tenant::set((int) $key['tenant_id']);
        self::$apiUser = [
            'id'       => (int) $key['user_id'],
            'username' => $key['username'],
            'role'     => $key['role'],
            'group_id' => $key['group_id'] !== null ? (int) $key['group_id'] : null,
        ];
        Database::run('UPDATE api_keys SET last_used = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$key['id']]);
        return true;
    }

    public static function requireAuth(): void
    {
        if (self::tryApiKey()) {
            return;
        }

        $isXhr = Http::header('X-Requested-With') === 'XMLHttpRequest';
        $uri = $_SERVER['REQUEST_URI'] ?? '';
        $isExport = str_contains($uri, '/export') || str_contains($uri, '/nginx-config');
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
