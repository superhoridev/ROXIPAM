<?php

namespace App\Support;

final class Auth
{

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
        return !empty($_SESSION['userId']);
    }

    public static function user(): ?array
    {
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
        return $_SESSION['userId'] ?? null;
    }

    public static function role(): ?string
    {
        return $_SESSION['role'] ?? null;
    }

    public static function groupId(): ?int
    {
        return $_SESSION['group_id'] ?? null;
    }

    private static function tryApiKey(): bool
    {
        $apiKey = Http::header('X-Api-Key');
        if (!$apiKey) {
            return false;
        }
        $hash = hash('sha256', $apiKey);
        $key = Database::get(
            'SELECT ak.*, u.username, u.role, u.group_id
             FROM api_keys ak JOIN users u ON u.id = ak.user_id
             WHERE ak.key_hash = ?',
            [$hash]
        );
        if (!$key) {
            Http::error('Invalid API key', 401);
        }
        $_SESSION['userId']   = (int) $key['user_id'];
        $_SESSION['username'] = $key['username'];
        $_SESSION['role']     = $key['role'];
        $_SESSION['group_id'] = $key['group_id'] !== null ? (int) $key['group_id'] : null;
        Database::run('UPDATE api_keys SET last_used = UTC_TIMESTAMP() WHERE id = ?', [$key['id']]);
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
