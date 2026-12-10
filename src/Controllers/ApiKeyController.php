<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;

final class ApiKeyController
{
    public function index(): void
    {
        Acl::require('apikeys', 'read');
        Http::json(Database::all(
            'SELECT ak.id, ak.name, ak.prefix, ak.last_used, ak.created_at, u.username
             FROM api_keys ak JOIN users u ON u.id = ak.user_id
             ORDER BY ak.created_at DESC'
        ));
    }

    public function store(): void
    {
        Acl::require('apikeys', 'write');
        $name = Http::input('name');
        if (!$name) {
            Http::error('Key name is required', 400);
        }

        $rawKey = 'roxy_' . bin2hex(random_bytes(24));
        $prefix = substr($rawKey, 0, 12) . '...';
        $keyHash = hash('sha256', $rawKey);

        $res = Database::run(
            'INSERT INTO api_keys (tenant_id, name, key_hash, prefix, user_id) VALUES (@tenant, ?, ?, ?, ?)',
            [$name, $keyHash, $prefix, Auth::id()]
        );
        Audit::log(Auth::id(), $_SESSION['username'], 'apikey.create', $name);

        Http::json([
            'id' => $res->lastInsertRowid,
            'name' => $name,
            'key' => $rawKey,
            'prefix' => $prefix,
            'message' => 'Save this key now - it will not be shown again.',
        ], 201);
    }

    public function destroy(string $id): void
    {
        Acl::require('apikeys', 'write');
        $key = Database::get('SELECT * FROM api_keys WHERE id = ?', [$id]);
        if (!$key) {
            Http::error('API key not found', 404);
        }
        Database::run('DELETE FROM api_keys WHERE id = ?', [$id]);
        Audit::log(Auth::id(), $_SESSION['username'], 'apikey.revoke', $key['name']);
        Http::json(['ok' => true]);
    }
}
