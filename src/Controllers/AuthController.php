<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\RateLimiter;
use App\Support\Scoped;
use App\Support\Tenant;

final class AuthController
{
    public function login(): void
    {
        $username = Http::input('username');
        $password = Http::input('password');
        if (!$username || !$password) {
            Http::error('Username and password required', 400);
        }

        $rate = RateLimiter::check($username);
        if (!$rate['allowed']) {
            Http::error("Account locked. Try again in {$rate['remaining_minutes']} minute(s).", 429);
        }

        $user = Tenant::system(static fn () => Database::get('SELECT * FROM users WHERE username = ?', [$username]));
        if (!$user || !password_verify($password, $user['password_hash'])) {
            RateLimiter::recordFailure($username);
            Audit::log(null, $username, 'auth.login_failed', $username, 'Invalid credentials');
            Http::error('Invalid credentials', 401);
        }

        RateLimiter::clear($username);
        Auth::login($user);
        Tenant::set((int) $user['tenant_id']);
        Database::run('UPDATE users SET last_login_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$user['id']]);
        Audit::log((int) $user['id'], $user['username'], 'auth.login', $user['username'], ['ip' => Http::ip()]);

        Http::json([
            'id'       => (int) $user['id'],
            'username' => $user['username'],
            'role'     => $user['role'],
            'group_id' => $user['group_id'] !== null ? (int) $user['group_id'] : null,
        ]);
    }

    public function logout(): void
    {
        $user = Auth::user();
        if ($user) {
            Audit::log($user['id'], $user['username'], 'auth.logout', $user['username']);
        }
        Auth::logout();
        Http::json(['ok' => true]);
    }

    public function changePassword(): void
    {
        Auth::requireAuth();
        $current = Http::input('currentPassword');
        $new = Http::input('newPassword');
        if (!$current || !$new) {
            Http::error('Current and new password required', 400);
        }
        if (strlen($new) < 8) {
            Http::error('New password must be at least 8 characters', 400);
        }

        $user = Scoped::find('users', (int) Auth::id());
        if (!$user || !password_verify($current, $user['password_hash'])) {
            Http::error('Invalid current password', 403);
        }

        $hash = password_hash($new, PASSWORD_BCRYPT);
        Database::run('UPDATE users SET password_hash = ? WHERE id = ? AND tenant_id = @tenant', [$hash, Auth::id()]);
        Audit::log(Auth::id(), Auth::username(), 'auth.password_change', Auth::username());
        Http::json(['ok' => true]);
    }

    public function resetPassword(string $userId): void
    {
        Auth::requireAdmin();
        $new = Http::input('newPassword');
        if (!$new || strlen($new) < 8) {
            Http::error('New password must be at least 8 characters', 400);
        }
        $target = Scoped::findOr404('users', $userId, 'User');
        $hash = password_hash($new, PASSWORD_BCRYPT);
        Database::run('UPDATE users SET password_hash = ? WHERE id = ? AND tenant_id = @tenant', [$hash, $userId]);
        Audit::log(Auth::id(), Auth::username(), 'auth.password_reset', $target['username'], ['admin' => Auth::username()]);
        Http::json(['ok' => true]);
    }

    public function me(): void
    {
        if (!Auth::check()) {
            Http::error('Not authenticated', 401);
        }
        $u = Auth::user();
        Http::json([
            'id'       => $u['id'],
            'username' => $u['username'],
            'role'     => $u['role'],
            'group_id' => $u['group_id'],
        ]);
    }
}
