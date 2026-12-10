<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;

final class UserController
{
    private const ROLES = ['admin', 'operator', 'viewer', 'client'];

    public function index(): void
    {
        Acl::require('users', 'read');
        Http::json(Database::all(
            'SELECT u.id, u.username, u.role, u.group_id, u.created_at, u.last_login_at, g.name AS group_name
             FROM users u LEFT JOIN ip_groups g ON u.group_id = g.id ORDER BY u.id ASC'
        ));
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
        if (Database::get('SELECT id FROM users WHERE username = ?', [$username])) {
            Http::error('Username already exists', 409);
        }

        $hash = password_hash($password, PASSWORD_BCRYPT);
        $res = Database::run(
            'INSERT INTO users (tenant_id, username, password_hash, role, group_id) VALUES (@tenant, ?, ?, ?, ?)',
            [$username, $hash, $role ?: 'viewer', $groupId ?: null]
        );
        Audit::log(Auth::id(), $_SESSION['username'], 'user.create', $username, ['role' => $role ?: 'viewer']);
        Http::json(['id' => $res->lastInsertRowid, 'username' => $username, 'role' => $role ?: 'viewer'], 201);
    }

    public function update(string $id): void
    {
        Acl::require('users', 'write');
        $user = Database::get('SELECT * FROM users WHERE id = ?', [$id]);
        if (!$user) {
            Http::error('User not found', 404);
        }
        $role = Http::input('role');
        $password = Http::input('password');
        $groupId = Http::input('group_id');

        if ($role) {
            if (!in_array($role, self::ROLES, true)) {
                Http::error('Invalid role', 400);
            }
            Database::run('UPDATE users SET role = ? WHERE id = ?', [$role, $id]);
        }
        if ($groupId !== null) {
            Database::run('UPDATE users SET group_id = ? WHERE id = ?', [$groupId ?: null, $id]);
        }
        if ($password) {
            if (strlen($password) < 6) {
                Http::error('Password must be at least 6 characters', 400);
            }
            Database::run('UPDATE users SET password_hash = ? WHERE id = ?', [password_hash($password, PASSWORD_BCRYPT), $id]);
        }
        Audit::log(Auth::id(), $_SESSION['username'], 'user.update', $user['username'], ['role' => $role ?: $user['role'], 'passwordChanged' => (bool) $password]);
        Http::json(['ok' => true]);
    }

    public function destroy(string $id): void
    {
        Acl::require('users', 'write');
        $user = Database::get('SELECT * FROM users WHERE id = ?', [$id]);
        if (!$user) {
            Http::error('User not found', 404);
        }
        if ((int) $user['id'] === Auth::id()) {
            Http::error('Cannot delete yourself', 400);
        }
        $adminCount = (int) Database::scalar("SELECT COUNT(*) FROM users WHERE role = 'admin'", [], 0);
        if ($user['role'] === 'admin' && $adminCount <= 1) {
            Http::error('Cannot delete the last admin user', 400);
        }
        Database::run('DELETE FROM users WHERE id = ?', [$id]);
        Audit::log(Auth::id(), $_SESSION['username'], 'user.delete', $user['username']);
        Http::json(['ok' => true]);
    }
}
