<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;

final class TagController
{
    public function index(): void
    {
        Acl::require('tags', 'read');
        $tags = Database::all('SELECT * FROM tags ORDER BY name ASC');
        $result = array_map(function ($t) {
            $t['usage_count'] = (int) Database::scalar('SELECT COUNT(*) FROM ip_tags WHERE tag_id = ?', [$t['id']], 0);
            return $t;
        }, $tags);
        Http::json($result);
    }

    public function store(): void
    {
        Acl::require('tags', 'write');
        $name = Http::input('name');
        $color = Http::input('color', '#6c63ff') ?: '#6c63ff';
        if (!$name) {
            Http::error('Tag name is required', 400);
        }
        if (Database::get('SELECT id FROM tags WHERE name = ?', [strtolower($name)])) {
            Http::error('Tag already exists', 409);
        }
        $res = Database::run('INSERT INTO tags (tenant_id, name, color) VALUES (@tenant, ?, ?)', [strtolower($name), $color]);
        Audit::log(Auth::id(), $_SESSION['username'], 'tag.create', $name);
        Http::json(['id' => $res->lastInsertRowid, 'name' => strtolower($name), 'color' => $color], 201);
    }

    public function destroy(string $id): void
    {
        Acl::require('tags', 'write');
        $tag = Database::get('SELECT * FROM tags WHERE id = ?', [$id]);
        if (!$tag) {
            Http::error('Tag not found', 404);
        }
        Database::run('DELETE FROM tags WHERE id = ?', [$id]);
        Audit::log(Auth::id(), $_SESSION['username'], 'tag.delete', $tag['name']);
        Http::json(['ok' => true]);
    }

    public function assign(string $ipId): void
    {
        Acl::require('tags', 'write');
        $tagIds = Http::input('tag_ids');
        if (!is_array($tagIds)) {
            Http::error('tag_ids array required', 400);
        }
        Database::transaction(function () use ($tagIds, $ipId) {
            foreach ($tagIds as $tagId) {
                Database::run('INSERT IGNORE INTO ip_tags (tenant_id, ip_id, tag_id) VALUES (@tenant, ?, ?)', [$ipId, $tagId]);
            }
        });
        Http::json(['ok' => true]);
    }

    public function unassign(string $ipId, string $tagId): void
    {
        Acl::require('tags', 'write');
        Database::run('DELETE FROM ip_tags WHERE ip_id = ? AND tag_id = ?', [$ipId, $tagId]);
        Http::json(['ok' => true]);
    }

    public function forIp(string $ipId): void
    {
        Acl::require('tags', 'read');
        Http::json(Database::all(
            'SELECT t.* FROM tags t JOIN ip_tags it ON it.tag_id = t.id WHERE it.ip_id = ? ORDER BY t.name',
            [$ipId]
        ));
    }
}
