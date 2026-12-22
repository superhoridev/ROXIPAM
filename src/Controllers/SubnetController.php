<?php

namespace App\Controllers;

use App\Scanner\AutoScan;
use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;
use App\Support\Scoped;
use App\Support\Settings;

final class SubnetController
{
    public function index(): void
    {
        Acl::require('subnets', 'read');
        $subnets = Database::all('SELECT * FROM subnets WHERE tenant_id = @tenant ORDER BY name');
        $settings = Settings::all();
        $now = time();
        $result = [];
        foreach ($subnets as $s) {
            $used = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ? AND status = 'in_use'", [$s['id']], 0);
            $reserved = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ? AND status = 'reserved'", [$s['id']], 0);
            if (str_starts_with($s['cidr'], 'custom:')) {
                $total = (int) Database::scalar('SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ?', [$s['id']], 0);
            } else {
                $total = IpUtils::getHostCount($s['cidr']);
            }
            $result[] = $s + ['used_ips' => $used, 'reserved_ips' => $reserved, 'total_ips' => $total, 'auto_scan' => AutoScan::describe($s, $settings, $now)];
        }
        Http::json($result);
    }

    public function show(string $id): void
    {
        Acl::require('subnets', 'read');
        Http::json(Scoped::findOr404('subnets', $id, 'Subnet'));
    }

    public function store(): void
    {
        Acl::require('subnets', 'write');
        $name = Http::input('name');
        $cidr = Http::input('cidr');
        $description = Http::input('description', '');
        $vlanId = self::vlan(Http::input('vlan_id'));

        if (!$name || !$cidr) {
            Http::error('Name and CIDR required', 400);
        }
        self::checkName($name);
        if (!str_starts_with($cidr, 'custom:') && !IpUtils::isValidCidr($cidr)) {
            Http::error('Invalid CIDR notation', 400);
        }

        $tooLarge = IpUtils::sizeProblem($cidr);
        if ($tooLarge !== null) {
            Http::error($tooLarge, 400);
        }

        if (Database::get('SELECT id FROM subnets WHERE tenant_id = @tenant AND cidr = ?', [$cidr])) {
            Http::error('CIDR already exists', 409);
        }

        try {
            $newId = Database::transaction(static function () use ($name, $cidr, $description, $vlanId) {
                $id = Database::run(
                    'INSERT INTO subnets (tenant_id, name, cidr, description, vlan_id) VALUES (@tenant, ?, ?, ?, ?)',
                    [$name, $cidr, $description ?: '', $vlanId ?: null]
                )->lastInsertRowid;
                foreach (IpUtils::hosts($cidr) as $ip) {
                    Database::run('INSERT IGNORE INTO ip_addresses (tenant_id, subnet_id, ip) VALUES (@tenant, ?, ?)', [$id, $ip]);
                }
                return $id;
            });

            Audit::log(Auth::id(), Auth::username(), 'subnet.create', $name, ['cidr' => $cidr, 'vlan_id' => $vlanId]);
            Http::json(Scoped::find('subnets', $newId), 201);
        } catch (\PDOException $e) {
            throw $e;
        } catch (\Throwable $e) {
            error_log('[Subnets] Creating subnet failed: ' . $e->getMessage());
            Http::error('The subnet could not be created', 500);
        }
    }

    private static function checkName(mixed $name): void
    {
        if (!is_string($name) || mb_strlen($name) > 191) {
            Http::error('Name must be text of at most 191 characters', 400);
        }
    }

    public function update(string $id): void
    {
        Acl::require('subnets', 'write');
        $subnet = Scoped::findOr404('subnets', $id, 'Subnet');
        $name = Http::input('name');
        $description = Http::input('description');
        $vlanId = Http::input('vlan_id') === null ? $subnet['vlan_id'] : self::vlan(Http::input('vlan_id'));
        if ($name !== null && $name !== '') {
            self::checkName($name);
        }

        $requests = Http::input('client_requests');
        if ($requests !== null && !is_bool($requests)) {
            Http::error('client_requests must be true or false', 400);
        }

        Database::run(
            'UPDATE subnets SET name = ?, description = ?, vlan_id = ?, client_requests = ? WHERE id = ? AND tenant_id = @tenant',
            [
                $name ?: $subnet['name'],
                $description !== null ? $description : $subnet['description'],
                $vlanId,
                $requests === null ? (int) $subnet['client_requests'] : (int) $requests,
                $id,
            ]
        );
        Audit::log(Auth::id(), Auth::username(), 'subnet.update', $name ?: $subnet['name'], $requests === null ? '' : ['client_requests' => $requests]);
        Http::json(Scoped::find('subnets', $id));
    }

    public function destroy(string $id): void
    {
        Acl::require('subnets', 'write');
        $subnet = Scoped::findOr404('subnets', $id, 'Subnet');
        Database::run('DELETE FROM subnets WHERE id = ? AND tenant_id = @tenant', [$id]);
        Audit::log(Auth::id(), Auth::username(), 'subnet.delete', $subnet['name']);
        Http::json(['ok' => true]);
    }

    /** A VLAN id from the request: null when empty, else a whole number from 1 to 4094 (400 otherwise). */
    private static function vlan(mixed $value): ?int
    {
        if ($value === null || $value === '' || $value === 0 || $value === '0') {
            return null;
        }
        if (!(is_int($value) || (is_string($value) && ctype_digit($value))) || (int) $value < 1 || (int) $value > 4094) {
            Http::error('vlan_id must be a whole number from 1 to 4094', 400);
        }
        return (int) $value;
    }
}
