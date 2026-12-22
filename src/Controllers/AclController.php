<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scope;

final class AclController
{
    public function index(): void
    {
        Auth::requireAdmin();
        Http::json([
            'resources' => Acl::RESOURCES,
            'actions'   => Acl::ACTIONS,
            'roles'     => Acl::roles(),
            'matrix'    => Acl::matrix(),
            'users'     => (object) self::userCounts(),
        ]);
    }

    /**
     * GET /api/roles: the roles a Users page can offer, for whoever may see users: what each grants,
     * how many users have it, and whether the caller may give it out (UserController::mayAssign).
     */
    public function assignable(): void
    {
        Acl::require('users', 'read');
        $matrix = Acl::matrix();
        $users = self::userCounts();
        Http::json([
            'resources' => Acl::RESOURCES,
            'roles' => array_map(static fn (array $r): array => $r + [
                'permissions' => $matrix[$r['name']],
                'users' => $users[$r['name']] ?? 0,
                'assignable' => Acl::can('users', 'write') && UserController::mayAssign($r['name']),
            ], Acl::roles()),
        ]);
    }

    /** @return array<string, int> users per role in the current tenant */
    private static function userCounts(): array
    {
        return array_map('intval', array_column(Database::all('SELECT role, COUNT(*) AS n FROM users WHERE tenant_id = @tenant GROUP BY role'), 'n', 'role'));
    }

    public function save(): void
    {
        Auth::requireAdmin();
        $role = trim((string) (Http::input('role') ?? ''));
        $perms = Http::input('permissions');
        if ($role === '' || $role === 'admin') {
            Http::error('Cannot edit this role', 400);
        }
        if (!in_array($role, array_column(Acl::roles(), 'name'), true)) {
            Http::error('Unknown role', 400);
        }
        if (!is_array($perms)) {
            Http::error('Invalid permissions payload', 400);
        }
        if ($role === 'client') {
            $refused = [];
            foreach ($perms as $resource => $actions) {
                if (isset(Acl::RESOURCES[$resource]) && is_array($actions) && !Acl::clientGrantable($resource)
                    && array_filter(Acl::ACTIONS, static fn (string $a) => !empty($actions[$a]))) {
                    $refused[] = $resource;
                }
            }
            if ($refused) {
                Http::error('The client role is limited to its IP group and can only be granted: '
                    . implode(', ', Scope::CLIENT_RESOURCES) . '. It cannot be granted: ' . implode(', ', $refused) . '.', 400);
            }
        }

        $before = Acl::matrix()[$role];
        Database::transaction(function () use ($role, $perms) {
            foreach ($perms as $resource => $actions) {
                if (!isset(Acl::RESOURCES[$resource]) || !is_array($actions)) {
                    continue;
                }
                foreach (Acl::ACTIONS as $action) {
                    $allowed = !empty($actions[$action]) ? 1 : 0;
                    Database::run(
                        'INSERT INTO role_permissions (tenant_id, role, resource, action, allowed) VALUES (@tenant, ?, ?, ?, ?)
                         ON DUPLICATE KEY UPDATE allowed = VALUES(allowed)',
                        [$role, $resource, $action, $allowed]
                    );
                }
            }
        });

        Acl::clearCache();
        $after = Acl::matrix();
        $changed = ['granted' => [], 'removed' => []];
        foreach ($after[$role] as $resource => $actions) {
            foreach ($actions as $action => $on) {
                if ($on !== $before[$resource][$action]) {
                    $changed[$on ? 'granted' : 'removed'][] = "{$resource}:{$action}";
                }
            }
        }
        Audit::log(Auth::id(), Auth::username(), 'acl.update', $role, $changed);
        Http::json(['ok' => true, 'matrix' => $after]);
    }

    public function createRole(): void
    {
        Auth::requireAdmin();
        $label = trim((string) (Http::input('label') ?? ''));
        if ($label === '') {
            Http::error('Role name is required', 400);
        }
        $name = strtolower(preg_replace('/[^a-z0-9]+/i', '_', $label));
        $name = trim($name, '_');
        if ($name === '' || strlen($name) > 64) {
            Http::error('Invalid role name', 400);
        }
        if (in_array($name, array_column(Acl::roles(), 'name'), true)) {
            Http::error('A role with that name already exists', 400);
        }
        Database::run('INSERT INTO roles (tenant_id, name, label, is_system) VALUES (@tenant, ?, ?, 0)', [$name, $label]);
        foreach (Acl::RESOURCES as $res => $_) {
            foreach (Acl::ACTIONS as $act) {
                Database::run(
                    'INSERT INTO role_permissions (tenant_id, role, resource, action, allowed) VALUES (@tenant, ?, ?, ?, 0)
                     ON DUPLICATE KEY UPDATE allowed = allowed',
                    [$name, $res, $act]
                );
            }
        }
        Acl::clearCache();
        Audit::log(Auth::id(), Auth::username(), 'acl.role_create', $name);
        Http::json(['ok' => true, 'name' => $name, 'label' => $label, 'roles' => Acl::roles(), 'matrix' => Acl::matrix()]);
    }

    public function deleteRole(string $name): void
    {
        Auth::requireAdmin();
        if (Acl::isSystemRole($name)) {
            Http::error('Cannot delete a system role', 400);
        }
        if (!Database::tableExists('roles')) {
            Http::error('Unknown role', 404);
        }
        $inUse = (int) Database::scalar('SELECT COUNT(*) FROM users WHERE role = ? AND tenant_id = @tenant', [$name], 0);
        if ($inUse > 0) {
            Http::error('This role is assigned to ' . $inUse . ' user(s). Reassign them first.', 400);
        }
        Database::run('DELETE FROM roles WHERE name = ? AND is_system = 0 AND tenant_id = @tenant', [$name]);
        Database::run('DELETE FROM role_permissions WHERE role = ? AND tenant_id = @tenant', [$name]);
        Acl::clearCache();
        Audit::log(Auth::id(), Auth::username(), 'acl.role_delete', $name);
        Http::json(['ok' => true, 'roles' => Acl::roles(), 'matrix' => Acl::matrix()]);
    }
}
