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

        [$user, $refused] = Auth::attempt((string) $username, (string) $password, 'app');
        if ($user === null) {
            RateLimiter::recordFailure($username);
            if ($refused === 'suspended') {
                Http::error('This organisation is suspended', 403);
            }
            Http::error('Invalid credentials', 401);
        }

        RateLimiter::clear($username);
        Auth::login($user);
        Tenant::run((int) $user['tenant_id'], static fn () => Database::run('UPDATE users SET last_login_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$user['id']]));
        Audit::log((int) $user['id'], $user['username'], 'auth.login', $user['username'], ['ip' => Http::ip()]);

        Http::json([
            'id'       => (int) $user['id'],
            'username' => $user['username'],
            'role'     => Auth::role(),
            'group_id' => Auth::groupId(),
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
        UserController::guardSuperAdmin($target);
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
        $tenant = Tenant::find(Tenant::id());
        Http::json([
            'id'             => $u['id'],
            'username'       => $u['username'],
            'role'           => $u['role'],
            'group_id'       => $u['group_id'],
            'is_super_admin' => Auth::isSuperAdmin(),
            'tenant'         => $tenant !== null ? ['id' => $tenant['id'], 'slug' => $tenant['slug'], 'name' => $tenant['name']] : null,
            'home_tenant_id' => Auth::homeTenantId(),
        ]);
    }
}
