<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scoped;
use App\Support\Tenant;

final class UserController
{
    private const ROLES = ['admin', 'operator', 'viewer', 'client'];

    public function index(): void
    {
        Acl::require('users', 'read');
        $rows = Database::all(
            'SELECT u.id, u.username, u.role, u.group_id, u.created_at, u.last_login_at, u.is_super_admin, g.name AS group_name,
                    (t.enabled_at IS NOT NULL) AS totp, COUNT(w.id) AS passkeys
             FROM users u
             LEFT JOIN ip_groups g ON g.id = u.group_id AND g.tenant_id = u.tenant_id
             LEFT JOIN user_totp t ON t.user_id = u.id AND t.tenant_id = u.tenant_id
             LEFT JOIN webauthn_credentials w ON w.user_id = u.id AND w.tenant_id = u.tenant_id
             WHERE u.tenant_id = @tenant
             GROUP BY u.id, u.username, u.role, u.group_id, u.created_at, u.last_login_at, u.is_super_admin, g.name, t.enabled_at
             ORDER BY u.id ASC'
        );
        $super = Auth::isSuperAdmin();
        Http::json(array_map(static function (array $u) use ($super): array {
            $u['totp'] = (int) $u['totp'] === 1;
            $u['passkeys'] = (int) $u['passkeys'];
            if ($super) {
                $u['is_super_admin'] = (int) $u['is_super_admin'] === 1;
            } else {
                unset($u['is_super_admin']);
            }
            return $u;
        }, $rows));
    }

    public function store(): void
    {
        Acl::require('users', 'write');
        $username = Http::input('username');
        $password = Http::input('password');
        $role = Http::input('role');
        $groupId = Http::input('group_id');

        if (!$username || !$password) {
            Http::error('Username and password required', 400);
        }
        if (strlen($password) < 6) {
            Http::error('Password must be at least 6 characters', 400);
        }
        if ($role && !in_array($role, self::ROLES, true)) {
            Http::error('Invalid role. Must be: admin, operator, viewer, or client', 400);
        }
        if (Tenant::system(static fn () => Database::scalar('SELECT 1 FROM users WHERE username = ?', [$username])) !== null) {
            Http::error('Username already exists', 409);
        }
        if ($groupId) {
            Scoped::findOr404('ip_groups', $groupId, 'Group', 'id');
        }

        $hash = password_hash($password, PASSWORD_BCRYPT);
        $res = Database::run(
            'INSERT INTO users (tenant_id, username, password_hash, role, group_id) VALUES (@tenant, ?, ?, ?, ?)',
            [$username, $hash, $role ?: 'viewer', $groupId ?: null]
        );
        Audit::log(Auth::id(), Auth::username(), 'user.create', $username, ['role' => $role ?: 'viewer']);
        Http::json(['id' => $res->lastInsertRowid, 'username' => $username, 'role' => $role ?: 'viewer'], 201);
    }

    public function update(string $id): void
    {
        Acl::require('users', 'write');
        $user = Scoped::findOr404('users', $id, 'User');
        self::guardSuperAdmin($user);
        $role = Http::input('role');
        $password = Http::input('password');
        $groupId = Http::input('group_id');
        if ($groupId) {
            Scoped::findOr404('ip_groups', $groupId, 'Group', 'id');
        }

        if ($role) {
            if (!in_array($role, self::ROLES, true)) {
                Http::error('Invalid role', 400);
            }
            Database::run('UPDATE users SET role = ? WHERE id = ? AND tenant_id = @tenant', [$role, $id]);
        }
        if ($groupId !== null) {
            Database::run('UPDATE users SET group_id = ? WHERE id = ? AND tenant_id = @tenant', [$groupId ?: null, $id]);
        }
        if ($password) {
            if (strlen($password) < 6) {
                Http::error('Password must be at least 6 characters', 400);
            }
            Database::run('UPDATE users SET password_hash = ? WHERE id = ? AND tenant_id = @tenant', [password_hash($password, PASSWORD_BCRYPT), $id]);
        }
        Audit::log(Auth::id(), Auth::username(), 'user.update', $user['username'], ['role' => $role ?: $user['role'], 'passwordChanged' => (bool) $password]);
        Http::json(['ok' => true]);
    }

    public function destroy(string $id): void
    {
        Acl::require('users', 'write');
        $user = Scoped::findOr404('users', $id, 'User');
        self::guardSuperAdmin($user);
        if ((int) $user['id'] === Auth::id()) {
            Http::error('Cannot delete yourself', 400);
        }
        if ((int) $user['is_super_admin'] === 1 && (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM users WHERE is_super_admin = 1')) <= 1) {
            Http::error('Cannot delete the last super-admin', 400);
        }
        $adminCount = (int) Database::scalar("SELECT COUNT(*) FROM users WHERE tenant_id = @tenant AND role = 'admin'", [], 0);
        if ($user['role'] === 'admin' && $adminCount <= 1) {
            Http::error('Cannot delete the last admin user', 400);
        }
        Database::run('DELETE FROM users WHERE id = ? AND tenant_id = @tenant', [$id]);
        Audit::log(Auth::id(), Auth::username(), 'user.delete', $user['username']);
        Http::json(['ok' => true]);
    }

    /** Only a super-admin may change, reset or delete a super-admin's account. */
    public static function guardSuperAdmin(array $user): void
    {
        if ((int) ($user['is_super_admin'] ?? 0) === 1 && !Auth::isSuperAdmin()) {
            Http::error('Only a super-admin can change a super-admin account', 403);
        }
    }
}
