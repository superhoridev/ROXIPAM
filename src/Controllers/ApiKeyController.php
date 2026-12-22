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
    /** The tenant's live keys, or with ?revoked=1 the revoked ones too (each with revoked_at and revoked_by). */
    public function index(): void
    {
        Acl::require('apikeys', 'read');
        $all = Http::query('revoked') === '1';
        Http::json(Database::all(
            'SELECT ak.id, ak.name, ak.prefix, ak.last_used, ak.created_at, ak.revoked_at, ak.revoked_by, u.username
             FROM api_keys ak JOIN users u ON u.id = ak.user_id AND u.tenant_id = ak.tenant_id
             WHERE ak.tenant_id = @tenant' . ($all ? '' : ' AND ak.revoked_at IS NULL') . '
             ORDER BY ak.revoked_at IS NOT NULL, ak.created_at DESC, ak.id DESC'
        ));
    }

    public function store(): void
    {
        Acl::require('apikeys', 'write');
        $name = Http::input('name');
        $name = is_string($name) ? trim((string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', $name)) : '';
        if ($name === '') {
            Http::error('Key name is required', 400);
        }
        if (mb_strlen($name) > 191) {
            Http::error('Key name: at most 191 characters', 400);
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
        Audit::log(Auth::id(), Auth::username(), 'apikey.create', $name, ['prefix' => $prefix]);

        Http::json([
            'id' => $res->lastInsertRowid,
            'name' => $name,
            'key' => $rawKey,
            'prefix' => $prefix,
            'message' => 'Save this key now - it will not be shown again.',
        ], 201);
    }

    /** Revokes a key: it stops working at once and stays on the list as revoked. */
    public function destroy(string $id): void
    {
        Acl::require('apikeys', 'write');
        $key = Scoped::findOr404('api_keys', $id, 'API key');
        $done = Database::run(
            'UPDATE api_keys SET revoked_at = UTC_TIMESTAMP(), revoked_by = ? WHERE id = ? AND tenant_id = @tenant AND revoked_at IS NULL',
            [Auth::username(), $id]
        )->changes;
        if ($done !== 1) {
            Http::error('API key not found', 404);
        }
        $owner = Scoped::find('users', (int) $key['user_id'], 'username');
        Audit::log(Auth::id(), Auth::username(), 'apikey.revoke', $key['name'], ['prefix' => $key['prefix'], 'owner' => $owner['username'] ?? null]);
        Http::json(['ok' => true]);
    }
}
