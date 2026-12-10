<?php

namespace App\Controllers;

use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scoped;

final class PortController
{
    public function index(): void
    {
        Acl::require('ports', 'read');
        Http::json(Database::all('SELECT * FROM custom_ports WHERE tenant_id = @tenant ORDER BY port ASC'));
    }

    public function store(): void
    {
        Acl::require('ports', 'write');
        $port = Http::input('port');
        $service = Http::input('service');
        $product = Http::input('product');

        $portValue = trim((string) $port);
        if (str_contains($portValue, '.')) {
            $portValue = explode('.', $portValue)[0];
        }
        if ($portValue === '') {
            Http::error('Port is required', 400);
        }
        if (!preg_match('/^\d+(-\d+)?$/', $portValue)) {
            Http::error('Invalid port format. Use "80" or "22005-22006".', 400);
        }
        if (!$service) {
            Http::error('Service name is required', 400);
        }
        if (Database::get('SELECT id FROM custom_ports WHERE tenant_id = @tenant AND port = ?', [$portValue])) {
            Http::error('This port/range is already configured.', 400);
        }

        try {
            $res = Database::run(
                'INSERT INTO custom_ports (tenant_id, port, service, product) VALUES (@tenant, ?, ?, ?)',
                [$portValue, strtolower(trim($service)), trim((string) ($product ?: $service))]
            );
            Http::json(Scoped::find('custom_ports', $res->lastInsertRowid), 201);
        } catch (\Throwable $e) {
            Http::error('Failed to add custom port', 500);
        }
    }

    public function destroy(string $id): void
    {
        Acl::require('ports', 'write');
        Scoped::findOr404('custom_ports', $id, 'Port', 'id');
        Database::run('DELETE FROM custom_ports WHERE id = ? AND tenant_id = @tenant', [$id]);
        Http::json(['success' => true]);
    }
}
