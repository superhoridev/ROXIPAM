<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;

final class GroupController
{
    public function index(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            if (!Auth::groupId()) {
                Http::json([]);
            }
            $groups = Database::all('SELECT * FROM ip_groups WHERE id = ?', [Auth::groupId()]);
        } elseif (Acl::can('groups', 'read')) {
            $groups = Database::all('SELECT * FROM ip_groups ORDER BY name');
        } else {
            Http::error('Forbidden', 403);
        }
        $result = array_map(function ($g) {
            $g['member_count'] = (int) Database::scalar('SELECT COUNT(*) FROM ip_group_members WHERE group_id = ?', [$g['id']], 0);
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
        if (Database::get('SELECT id FROM ip_groups WHERE name = ?', [$name])) {
            Http::error('A group with this name already exists', 409);
        }
        $res = Database::run(
            'INSERT INTO ip_groups (tenant_id, name, color, description) VALUES (@tenant, ?, ?, ?)',
            [$name, Http::input('color', '#6c63ff') ?: '#6c63ff', Http::input('description', '') ?: '']
        );
        Audit::log(Auth::id(), $_SESSION['username'], 'group.create', $name);
        Http::json(Database::get('SELECT * FROM ip_groups WHERE id = ?', [$res->lastInsertRowid]), 201);
    }

    public function update(string $id): void
    {
        Acl::require('groups', 'write');
        $group = Database::get('SELECT * FROM ip_groups WHERE id = ?', [$id]);
        if (!$group) {
            Http::error('Group not found', 404);
        }
        $name = Http::input('name');
        $color = Http::input('color');
        $description = Http::input('description');
        Database::run(
            'UPDATE ip_groups SET name = ?, color = ?, description = ? WHERE id = ?',
            [$name ?: $group['name'], $color ?: $group['color'], $description !== null ? $description : $group['description'], $id]
        );
        Audit::log(Auth::id(), $_SESSION['username'], 'group.update', $name ?: $group['name']);
        Http::json(Database::get('SELECT * FROM ip_groups WHERE id = ?', [$id]));
    }

    public function destroy(string $id): void
    {
        Acl::require('groups', 'write');
        $group = Database::get('SELECT * FROM ip_groups WHERE id = ?', [$id]);
        if (!$group) {
            Http::error('Group not found', 404);
        }
        Database::run('DELETE FROM ip_groups WHERE id = ?', [$id]);
        Audit::log(Auth::id(), $_SESSION['username'], 'group.delete', $group['name']);
        Http::json(['ok' => true]);
    }

    public function show(string $id): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            if (Auth::groupId() !== (int) $id) {
                Http::error('Access denied to this group', 403);
            }
        } else {
            Acl::require('groups', 'read');
        }
        $group = Database::get('SELECT * FROM ip_groups WHERE id = ?', [$id]);
        if (!$group) {
            Http::error('Group not found', 404);
        }
        $members = Database::all(
            'SELECT ip_addresses.*, subnets.name AS subnet_name, subnets.cidr AS subnet_cidr
             FROM ip_group_members
             JOIN ip_addresses ON ip_addresses.id = ip_group_members.ip_id
             JOIN subnets ON subnets.id = ip_addresses.subnet_id
             WHERE ip_group_members.group_id = ?
             ORDER BY INET_ATON(ip_addresses.ip)',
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
        $group = Database::get('SELECT * FROM ip_groups WHERE id = ?', [$id]);
        if (!$group) {
            Http::error('Group not found', 404);
        }
        $ipIds = array_values(array_unique(array_filter(array_map('intval', $ipIds), fn($v) => $v > 0)));
        if (count($ipIds) === 0) {
            Http::error('ip_ids array is required', 400);
        }
        Database::transaction(function () use ($ipIds, $id) {
            foreach ($ipIds as $ipId) {
                Database::run('INSERT IGNORE INTO ip_group_members (tenant_id, group_id, ip_id) SELECT @tenant, ?, id FROM ip_addresses WHERE id = ?', [$id, $ipId]);
            }
        });
        $count = (int) Database::scalar('SELECT COUNT(*) FROM ip_group_members WHERE group_id = ?', [$id], 0);
        Audit::log(Auth::id(), $_SESSION['username'], 'group.add_members', $group['name'], ['added' => count($ipIds)]);
        Http::json(['ok' => true, 'added' => count($ipIds), 'total_members' => $count]);
    }

    public function removeMembers(string $id): void
    {
        Acl::require('groups', 'write');
        $ipIds = Http::input('ip_ids');
        if (!is_array($ipIds) || count($ipIds) === 0) {
            Http::error('ip_ids array is required', 400);
        }
        $placeholders = implode(',', array_fill(0, count($ipIds), '?'));
        Database::run("DELETE FROM ip_group_members WHERE group_id = ? AND ip_id IN ({$placeholders})", [$id, ...$ipIds]);
        $group = Database::get('SELECT * FROM ip_groups WHERE id = ?', [$id]);
        if ($group) {
            Audit::log(Auth::id(), $_SESSION['username'], 'group.remove_members', $group['name'], ['removed' => count($ipIds)]);
        }
        Http::json(['ok' => true, 'removed' => count($ipIds)]);
    }
}
