<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;

final class SubnetController
{
    public function index(): void
    {
        Acl::require('subnets', 'read');
        $subnets = Database::all('SELECT * FROM subnets ORDER BY name');
        $result = [];
        foreach ($subnets as $s) {
            $used = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE subnet_id = ? AND status = 'in_use'", [$s['id']], 0);
            $reserved = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE subnet_id = ? AND status = 'reserved'", [$s['id']], 0);
            if (str_starts_with($s['cidr'], 'custom:')) {
                $total = (int) Database::scalar('SELECT COUNT(*) FROM ip_addresses WHERE subnet_id = ?', [$s['id']], 0);
            } else {
                $total = IpUtils::getHostCount($s['cidr']);
            }
            $result[] = $s + ['used_ips' => $used, 'reserved_ips' => $reserved, 'total_ips' => $total];
        }
        Http::json($result);
    }

    public function show(string $id): void
    {
        Acl::require('subnets', 'read');
        $subnet = Database::get('SELECT * FROM subnets WHERE id = ?', [$id]);
        if (!$subnet) {
            Http::error('Subnet not found', 404);
        }
        Http::json($subnet);
    }

    public function store(): void
    {
        Acl::require('subnets', 'write');
        $name = Http::input('name');
        $cidr = Http::input('cidr');
        $description = Http::input('description', '');
        $vlanId = Http::input('vlan_id');

        if (!$name || !$cidr) {
            Http::error('Name and CIDR required', 400);
        }
        if (!str_starts_with($cidr, 'custom:') && !IpUtils::isValidCidr($cidr)) {
            Http::error('Invalid CIDR notation', 400);
        }

        if (Database::get('SELECT id FROM subnets WHERE cidr = ?', [$cidr])) {
            Http::error('CIDR already exists', 409);
        }

        try {
            $res = Database::run(
                'INSERT INTO subnets (tenant_id, name, cidr, description, vlan_id) VALUES (@tenant, ?, ?, ?, ?)',
                [$name, $cidr, $description ?: '', $vlanId ?: null]
            );
            $newId = $res->lastInsertRowid;

            if (!str_starts_with($cidr, 'custom:')) {
                $ips = IpUtils::expandCidr($cidr);
                Database::transaction(function () use ($ips, $newId) {
                    foreach ($ips as $ip) {
                        Database::run('INSERT IGNORE INTO ip_addresses (tenant_id, subnet_id, ip) VALUES (@tenant, ?, ?)', [$newId, $ip]);
                    }
                });
            }

            Audit::log(Auth::id(), $_SESSION['username'], 'subnet.create', $name, ['cidr' => $cidr, 'vlan_id' => $vlanId]);
            Http::json(Database::get('SELECT * FROM subnets WHERE id = ?', [$newId]), 201);
        } catch (\Throwable $e) {
            Http::error($e->getMessage(), 500);
        }
    }

    public function update(string $id): void
    {
        Acl::require('subnets', 'write');
        $subnet = Database::get('SELECT * FROM subnets WHERE id = ?', [$id]);
        if (!$subnet) {
            Http::error('Subnet not found', 404);
        }
        $name = Http::input('name');
        $description = Http::input('description');
        $vlanId = Http::input('vlan_id');

        Database::run(
            'UPDATE subnets SET name = ?, description = ?, vlan_id = ? WHERE id = ?',
            [
                $name ?: $subnet['name'],
                $description !== null ? $description : $subnet['description'],
                $vlanId !== null ? $vlanId : $subnet['vlan_id'],
                $id,
            ]
        );
        Audit::log(Auth::id(), $_SESSION['username'], 'subnet.update', $name ?: $subnet['name']);
        Http::json(Database::get('SELECT * FROM subnets WHERE id = ?', [$id]));
    }

    public function destroy(string $id): void
    {
        Acl::require('subnets', 'write');
        $subnet = Database::get('SELECT * FROM subnets WHERE id = ?', [$id]);
        if (!$subnet) {
            Http::error('Subnet not found', 404);
        }
        Database::run('DELETE FROM subnets WHERE id = ?', [$id]);
        Audit::log(Auth::id(), $_SESSION['username'], 'subnet.delete', $subnet['name']);
        Http::json(['ok' => true]);
    }
}
