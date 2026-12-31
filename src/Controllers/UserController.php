<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\EmailVerification;
use App\Support\Http;
use App\Support\Scoped;
use App\Support\Sessions;
use App\Support\SignInPolicy;
use App\Support\Tenant;
use App\Support\Uuid;

final class UserController
{
    public function index(): void
    {
        Acl::require('users', 'read');
        $rows = Database::all(
            'SELECT u.id, u.uuid, u.username, u.role, u.group_id, u.created_at, u.last_login_at, u.is_super_admin, g.name AS group_name,
                    u.email, u.email_verified_at, u.email_2fa, (t.enabled_at IS NOT NULL) AS totp, COUNT(w.id) AS passkeys
             FROM users u
             LEFT JOIN ip_groups g ON g.id = u.group_id AND g.tenant_id = u.tenant_id
             LEFT JOIN user_totp t ON t.user_id = u.id AND t.tenant_id = u.tenant_id
             LEFT JOIN webauthn_credentials w ON w.user_id = u.id AND w.tenant_id = u.tenant_id
             WHERE u.tenant_id = @tenant
             GROUP BY u.id, u.uuid, u.username, u.role, u.group_id, u.created_at, u.last_login_at, u.is_super_admin, g.name, u.email, u.email_verified_at, u.email_2fa, t.enabled_at
             ORDER BY u.id ASC'
        );
        $super = Auth::isSuperAdmin();
        $policy = SignInPolicy::of(Tenant::id());
        $accounts = SignInPolicy::accounts($policy);
        $labels = array_column(Acl::roles(), 'label', 'name');
        Http::json(array_map(static function (array $u) use ($super, $policy, $accounts, $labels): array {
            $u['role_label'] = $labels[$u['role']] ?? $u['role'];
            $u['two_factor_required'] = SignInPolicy::covers($policy, (string) $u['role'], (int) $u['is_super_admin'] === 1);
            $u['two_factor_missing'] = $u['two_factor_required'] && !($accounts[(int) $u['id']]['has_factor'] ?? false);
            $u['totp'] = (int) $u['totp'] === 1;
            $u['passkeys'] = (int) $u['passkeys'];
            $u['email'] = ($u['email'] ?? '') === '' ? null : $u['email'];
            $u['email_verified'] = $u['email'] !== null && $u['email_verified_at'] !== null;
            $u['email_2fa'] = (int) $u['email_2fa'] === 1 && $u['email_verified'] && !$u['totp'] && $u['passkeys'] === 0;
            unset($u['email_verified_at']);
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
        $role = self::roleInput();
        $groupId = Http::input('group_id');

        if (!$username || !$password) {
            Http::error('Username and password required', 400);
        }
        if (strlen($password) < 6) {
            Http::error('Password must be at least 6 characters', 400);
        }
        self::guardDelegated(null, $role ?: 'viewer');
        if (Tenant::system(static fn () => Database::scalar('SELECT 1 FROM users WHERE username = ?', [$username])) !== null) {
            Http::error('Username already exists', 409);
        }
        if ($groupId) {
            Scoped::findOr404('ip_groups', $groupId, 'Group', 'id');
        }
        $email = self::emailInput();

        $hash = password_hash($password, PASSWORD_BCRYPT);
        $uuid = Uuid::v4();
        $res = Database::run(
            'INSERT INTO users (tenant_id, username, password_hash, role, group_id, email, uuid) VALUES (@tenant, ?, ?, ?, ?, ?, ?)',
            [$username, $hash, $role ?: 'viewer', $groupId ?: null, $email ?: null, $uuid]
        );
        Audit::log(Auth::id(), Auth::username(), 'user.create', $username, ['role' => $role ?: 'viewer'] + ($email ? ['email' => $email] : []));
        $verification = $email ? self::sendVerification((int) $res->lastInsertRowid, (string) $username) : null;
        Http::json(['id' => $res->lastInsertRowid, 'uuid' => $uuid, 'username' => $username, 'role' => $role ?: 'viewer', 'email' => $email ?: null, 'email_verified' => false, 'verification' => $verification], 201);
    }

    public function update(string $id): void
    {
        Acl::require('users', 'write');
        $user = Scoped::findOr404('users', $id, 'User');
        self::guardSuperAdmin($user);
        $role = self::roleInput();
        $password = Http::input('password');
        self::guardDelegated($user, $role);
        $groupId = Http::input('group_id');
        if ($groupId) {
            Scoped::findOr404('ip_groups', $groupId, 'Group', 'id');
        }

        if ($role) {
            if ($user['role'] === 'admin' && $role !== 'admin' && (int) Database::scalar("SELECT COUNT(*) FROM users WHERE tenant_id = @tenant AND role = 'admin'", [], 0) <= 1) {
                Http::error('This is the only admin of the organisation: make someone else an admin first', 400);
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
            $hash = password_hash($password, PASSWORD_BCRYPT);
            Database::run('UPDATE users SET password_hash = ? WHERE id = ? AND tenant_id = @tenant', [$hash, $id]);
            if ((int) $id === Auth::id() && !Auth::viaApiKey()) {
                Auth::passwordChanged($hash);
            }
            Sessions::revokeOthers((int) $user['id'], Tenant::id());
        }
        $details = ['role' => $role ?: $user['role']] + ($role !== null && $role !== $user['role'] ? ['role_from' => $user['role']] : []) + ['passwordChanged' => (bool) $password];
        $verification = null;
        if (array_key_exists('email', Http::body())) {
            $email = self::emailInput();
            $r = EmailVerification::setAddress((int) $user['id'], Tenant::id(), $email ?: null);
            if ($r['changed']) {
                $details += ['email' => ['from' => $user['email'], 'to' => $email ?: null], 'email_2fa_off' => $r['email_2fa_off']];
                $verification = $email ? self::sendVerification((int) $user['id'], (string) $user['username']) : null;
            }
        }
        Audit::log(Auth::id(), Auth::username(), 'user.update', $user['username'], $details);
        Http::json(['ok' => true, 'verification' => $verification]);
    }

    public function destroy(string $id): void
    {
        Acl::require('users', 'write');
        $user = Scoped::findOr404('users', $id, 'User');
        self::guardSuperAdmin($user);
        self::guardDelegated($user, null);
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

    /** The optional `role` of a create or update: one of the tenant's roles, built in or custom, null when absent, or a 400. */
    private static function roleInput(): ?string
    {
        $role = Http::input('role');
        if ($role === null || $role === '') {
            return null;
        }
        if (!is_string($role) || !Acl::roleExists($role)) {
            Http::error('Invalid role. It must be one of: ' . implode(', ', array_column(Acl::roles(), 'name')), 400);
        }
        return $role;
    }

    /** The optional `email` of a create or update: '' for none, else a valid address, or a 400. */
    private static function emailInput(): string
    {
        $raw = Http::input('email', '');
        $email = is_string($raw) ? trim($raw) : null;
        if ($email === null || ($email !== '' && !EmailVerification::validAddress($email))) {
            Http::error('Enter a valid email address (at most 191 characters), or leave it empty', 400);
        }
        return $email;
    }

    /**
     * Mails a verification link to the address an admin just set. The address stays unverified
     * until its owner, signed in, opens the link. @return array{status: string}
     */
    private static function sendVerification(int $userId, string $username): array
    {
        $r = EmailVerification::send($userId, Tenant::id());
        if ($r['status'] === 'sent') {
            Audit::log(Auth::id(), Auth::username(), 'auth.email_verification_sent', $username, ['to' => $r['address']]);
        } elseif ($r['status'] === 'failed') {
            Audit::log(Auth::id(), Auth::username(), 'auth.email_verification_failed', $username, ['to' => $r['address'], 'category' => $r['error']->category, 'error' => $r['error']->getMessage()]);
        } elseif ($r['status'] === 'limited') {
            Audit::log(Auth::id(), Auth::username(), 'auth.email_verification_limited', $username, ['to' => $r['address'], 'retry' => (int) $r['retry']]);
        }
        return ['status' => $r['status']];
    }

    /**
     * Users write can be granted to a role other than admin (Permissions). Such a user manages the
     * other non-admin accounts, but cannot make anyone an admin, change, reset or delete an admin's
     * account, or change their own role: otherwise the grant would be a way to become admin. For the
     * same reason a role that can do something theirs cannot is out of reach, to give out or to change
     * an account of.
     */
    private static function guardDelegated(?array $target, ?string $newRole): void
    {
        if (Auth::role() === 'admin') {
            return;
        }
        if ($newRole === 'admin') {
            Http::error('Only an admin can give the admin role', 403);
        }
        if ($target !== null && ($target['role'] ?? '') === 'admin') {
            Http::error("Only an admin can change an admin's account", 403);
        }
        if ($newRole !== null && !self::mayAssign($newRole)) {
            Http::error("You cannot give the role '{$newRole}': it can do things your own role cannot", 403);
        }
        if ($target !== null && (int) $target['id'] !== Auth::id() && !Acl::covers((string) Auth::role(), (string) $target['role'])) {
            Http::error("You cannot change this account: its role can do things your own role cannot", 403);
        }
        if ($target !== null && $newRole !== null && (int) $target['id'] === Auth::id() && $newRole !== ($target['role'] ?? '')) {
            Http::error('You cannot change your own role', 403);
        }
    }

    /** Whether the current user may give out $role: never one that can do more than their own. */
    public static function mayAssign(string $role): bool
    {
        return Acl::covers((string) Auth::role(), $role);
    }

    /** Only a super-admin may change, reset or delete a super-admin's account. */
    public static function guardSuperAdmin(array $user): void
    {
        if ((int) ($user['is_super_admin'] ?? 0) === 1 && !Auth::isSuperAdmin()) {
            Http::error('Only a super-admin can change a super-admin account', 403);
        }
    }
}
