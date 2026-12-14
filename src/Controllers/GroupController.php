<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scope;
use App\Support\Scoped;

final class GroupController
{
    public function index(): void
    {
        Auth::requireAuth();
        if (Scope::isClient()) {
            if (!Auth::groupId()) {
                Http::json([]);
            }
            $groups = Database::all('SELECT * FROM ip_groups WHERE id = ? AND tenant_id = @tenant', [Auth::groupId()]);
        } elseif (Acl::can('groups', 'read')) {
            $groups = Database::all('SELECT * FROM ip_groups WHERE tenant_id = @tenant ORDER BY name');
        } else {
            Http::error('Forbidden', 403);
        }
        $result = array_map(function ($g) {
            $g['member_count'] = (int) Database::scalar('SELECT COUNT(*) FROM ip_group_members WHERE tenant_id = @tenant AND group_id = ?', [$g['id']], 0);
            return $g;
        }, $groups);
        Http::json($result);
    }

    public function store(): void
    {
        Acl::require('groups', 'write');
        $name = Http::input('name');
        if (!$name) {
            Http::error('Group name is required', 400);
        }
        if (Database::get('SELECT id FROM ip_groups WHERE tenant_id = @tenant AND name = ?', [$name])) {
            Http::error('A group with this name already exists', 409);
        }
        $res = Database::run(
            'INSERT INTO ip_groups (tenant_id, name, color, description) VALUES (@tenant, ?, ?, ?)',
            [$name, Http::input('color', '#6c63ff') ?: '#6c63ff', Http::input('description', '') ?: '']
        );
        Audit::log(Auth::id(), Auth::username(), 'group.create', $name);
        Http::json(Scoped::find('ip_groups', $res->lastInsertRowid), 201);
    }

    public function update(string $id): void
    {
        Acl::require('groups', 'write');
        $group = Scoped::findOr404('ip_groups', $id, 'Group');
        $name = Http::input('name');
        $color = Http::input('color');
        $description = Http::input('description');
        Database::run(
            'UPDATE ip_groups SET name = ?, color = ?, description = ? WHERE id = ? AND tenant_id = @tenant',
            [$name ?: $group['name'], $color ?: $group['color'], $description !== null ? $description : $group['description'], $id]
        );
        Audit::log(Auth::id(), Auth::username(), 'group.update', $name ?: $group['name']);
        Http::json(Scoped::find('ip_groups', $id));
    }

    public function destroy(string $id): void
    {
        Acl::require('groups', 'write');
        $group = Scoped::findOr404('ip_groups', $id, 'Group');
        Database::run('DELETE FROM ip_groups WHERE id = ? AND tenant_id = @tenant', [$id]);
        Audit::log(Auth::id(), Auth::username(), 'group.delete', $group['name']);
        Http::json(['ok' => true]);
    }

    public function show(string $id): void
    {
        Auth::requireAuth();
        if (Scope::isClient()) {
            if (Auth::groupId() !== (int) $id) {
                Http::error('Access denied to this group', 403);
            }
        } else {
            Acl::require('groups', 'read');
        }
        $group = Scoped::findOr404('ip_groups', $id, 'Group');
        $members = Database::all(
            'SELECT ia.*, s.name AS subnet_name, s.cidr AS subnet_cidr
             FROM ip_group_members m
             JOIN ip_addresses ia ON ia.id = m.ip_id AND ia.tenant_id = m.tenant_id
             JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
             WHERE m.tenant_id = @tenant AND m.group_id = ?
             ORDER BY INET_ATON(ia.ip)',
            [$id]
        );
        Http::json($group + ['member_count' => count($members), 'members' => $members]);
    }

    public function addMembers(string $id): void
    {
        Acl::require('groups', 'write');
        $ipIds = Http::input('ip_ids');
        if (!is_array($ipIds) || count($ipIds) === 0) {
            Http::error('ip_ids array is required', 400);
        }
        $group = Scoped::findOr404('ip_groups', $id, 'Group');
        $ipIds = array_values(array_unique(array_filter(array_map('intval', $ipIds), fn($v) => $v > 0)));
        if (count($ipIds) === 0) {
            Http::error('ip_ids array is required', 400);
        }
        $placeholders = implode(',', array_fill(0, count($ipIds), '?'));
        if ((int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND id IN ({$placeholders})", $ipIds, 0) !== count($ipIds)) {
            Http::error('IP not found', 404);
        }
        Database::transaction(function () use ($ipIds, $id) {
            foreach ($ipIds as $ipId) {
                Database::run('INSERT IGNORE INTO ip_group_members (tenant_id, group_id, ip_id) SELECT @tenant, ?, id FROM ip_addresses WHERE id = ? AND tenant_id = @tenant', [$id, $ipId]);
            }
        });
        $count = (int) Database::scalar('SELECT COUNT(*) FROM ip_group_members WHERE tenant_id = @tenant AND group_id = ?', [$id], 0);
        Audit::log(Auth::id(), Auth::username(), 'group.add_members', $group['name'], ['added' => count($ipIds)]);
        Http::json(['ok' => true, 'added' => count($ipIds), 'total_members' => $count]);
    }

    public function removeMembers(string $id): void
    {
        Acl::require('groups', 'write');
        $ipIds = Http::input('ip_ids');
        if (!is_array($ipIds) || count($ipIds) === 0) {
            Http::error('ip_ids array is required', 400);
        }
        $group = Scoped::findOr404('ip_groups', $id, 'Group');
        $ipIds = array_values(array_unique(array_filter(array_map('intval', $ipIds), fn($v) => $v > 0)));
        if (count($ipIds) === 0) {
            Http::error('ip_ids array is required', 400);
        }
        $placeholders = implode(',', array_fill(0, count($ipIds), '?'));
        Database::run("DELETE FROM ip_group_members WHERE tenant_id = @tenant AND group_id = ? AND ip_id IN ({$placeholders})", [$id, ...$ipIds]);
        Audit::log(Auth::id(), Auth::username(), 'group.remove_members', $group['name'], ['removed' => count($ipIds)]);
        Http::json(['ok' => true, 'removed' => count($ipIds)]);
    }
}
