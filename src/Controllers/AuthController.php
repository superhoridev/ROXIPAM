<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Login;
use App\Support\Scoped;
use App\Support\Sessions;
use App\Support\Tenant;
use App\Support\Throttle;

final class AuthController
{
    /**
     * JSON sign-in for API clients (the /login page posts a native form instead, see
     * FrontendController::loginSubmit). With TOTP on, the answer is {two_factor_required: true}
     * and POST /api/auth/2fa completes it.
     */
    public function login(): void
    {
        $username = Http::input('username');
        $password = Http::input('password');
        if (!$username || !$password) {
            Http::error('Username and password required', 400);
        }

        $r = Login::password((string) $username, (string) $password, 'app');
        match ($r['status']) {
            'ok' => null,
            'locked' => Http::error('Too many attempts. Try again in ' . Throttle::minutes((int) $r['retry']) . ' minute(s).', 429),
            'suspended' => Http::error('This organisation is suspended', 403),
            default => Http::error('Invalid credentials', 401),
        };
        $step = Login::afterPassword($r['user'], 'app');
        if ($step === 'passkey') {
            Http::json(['error' => Login::PASSKEY_NEEDED, 'passkey_required' => true], 403);
        }
        if ($step === 'pending') {
            $p = Login::pending();
            $method = (string) ($p['method'] ?? 'totp');
            Http::json(['two_factor_required' => true, 'methods' => [$method, 'recovery_code'], 'expires_in' => max(0, (int) ($p['expires'] ?? 0) - time())]
                + ($method === 'email' ? ['code_sent' => ($p['sent']['status'] ?? '') === 'sent'] : []));
        }

        Http::json([
            'id'       => (int) $r['user']['id'],
            'username' => $r['user']['username'],
            'role'     => Auth::role(),
            'group_id' => Auth::groupId(),
        ] + (Auth::policyState()['status'] === 'setup' ? ['two_factor_setup_required' => true] : []));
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

        $username = (string) Auth::username();
        $retry = Login::passwordLockedFor($username);
        if ($retry > 0) {
            Http::error('Too many attempts. Try again in ' . Throttle::minutes($retry) . ' minute(s).', 429);
        }
        $home = (int) (Auth::homeTenantId() ?? Tenant::id());
        $user = Tenant::run($home, static fn () => Scoped::find('users', (int) Auth::id()));
        if (!$user || !password_verify($current, $user['password_hash'])) {
            Login::recordPasswordFailure($username);
            Http::error('Invalid current password', 403);
        }

        $hash = password_hash($new, PASSWORD_BCRYPT);
        Tenant::run($home, static fn () => Database::run('UPDATE users SET password_hash = ? WHERE id = ? AND tenant_id = @tenant', [$hash, Auth::id()]));
        if (!Auth::viaApiKey()) {
            Auth::passwordChanged($hash);
        }
        Sessions::revokeOthers((int) Auth::id(), $home);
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
        if ((int) $userId === Auth::id() && !Auth::viaApiKey()) {
            Auth::passwordChanged($hash);
        }
        Sessions::revokeOthers((int) $target['id'], Tenant::id());
        Audit::log(Auth::id(), Auth::username(), 'auth.password_reset', $target['username'], ['admin' => Auth::username()]);
        Http::json(['ok' => true]);
    }

    /** Who the request is: the session user, or with X-Api-Key the key's user and the tenant it acts in. */
    public function me(): void
    {
        Auth::tryApiKey();
        if (!Auth::check()) {
            Http::error('Not authenticated', 401);
        }
        $u = Auth::user();
        $tenant = Tenant::find(Tenant::id());
        [$userUuid, $tenantUuid] = Tenant::system(static fn (): array => [
            Database::scalar('SELECT uuid FROM users WHERE id = ?', [$u['id']]),
            Database::scalar('SELECT uuid FROM tenants WHERE id = ?', [Tenant::id()]),
        ]);
        Http::json([
            'id'             => $u['id'],
            'uuid'           => $userUuid,
            'username'       => $u['username'],
            'role'           => $u['role'],
            'group_id'       => $u['group_id'],
            'is_super_admin' => Auth::isSuperAdmin(),
            'tenant'         => $tenant !== null ? ['id' => $tenant['id'], 'uuid' => $tenantUuid, 'slug' => $tenant['slug'], 'name' => $tenant['name']] : null,
            'home_tenant_id' => Auth::homeTenantId(),
            'auth'           => Auth::viaApiKey() ? 'api_key' : 'session',
        ]);
    }
}
