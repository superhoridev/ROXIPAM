<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Reauth;
use App\Support\Scoped;
use App\Support\Tenant;

final class ApiKeyController
{
    public function index(): void
    {
        Acl::require('apikeys', 'read');
        Http::json(Database::all(
            'SELECT ak.id, ak.name, ak.prefix, ak.last_used, ak.created_at, u.username
             FROM api_keys ak JOIN users u ON u.id = ak.user_id AND u.tenant_id = ak.tenant_id
             WHERE ak.tenant_id = @tenant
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
        if (Auth::homeTenantId() !== null && Auth::homeTenantId() !== Tenant::id()) {
            Http::error('An API key belongs to your own organisation: switch back to it to create one', 400);
        }
        Reauth::require((int) Auth::id(), (int) Auth::homeTenantId(), (string) Auth::username());

        $rawKey = 'roxy_' . bin2hex(random_bytes(24));
        $prefix = substr($rawKey, 0, 12) . '...';
        $keyHash = hash('sha256', $rawKey);

        $res = Database::run(
            'INSERT INTO api_keys (tenant_id, name, key_hash, prefix, user_id) VALUES (@tenant, ?, ?, ?, ?)',
            [$name, $keyHash, $prefix, Auth::id()]
        );
        Audit::log(Auth::id(), Auth::username(), 'apikey.create', $name);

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
        $key = Scoped::findOr404('api_keys', $id, 'API key');
        Database::run('DELETE FROM api_keys WHERE id = ? AND tenant_id = @tenant', [$id]);
        Audit::log(Auth::id(), Auth::username(), 'apikey.revoke', $key['name']);
        Http::json(['ok' => true]);
    }
}
