<?php

declare(strict_types=1);

namespace App\Support;

final class Acl
{
    public const RESOURCES = [
        'subnets'     => 'Subnets',
        'ips'         => 'IP Addresses',
        'scans'       => 'Scans',
        'groups'      => 'Groups',
        'tags'        => 'Tags',
        'history'     => 'History',
        'audit'       => 'Audit Log',
        'alerts'      => 'Alerts',
        'ping'        => 'Ping Monitor',
        'tools'       => 'Network Tools',
        'ports'       => 'Custom Ports',
        'virtualizor' => 'Virtualizor',
        'proxmox'     => 'Proxmox VE',
        'settings'    => 'Settings',
        'branding'    => 'Branding',
        'users'       => 'Users',
        'apikeys'     => 'API Keys',
        'scanners'    => 'Scanner Nodes',
        'exposure'    => 'Exposure',
    ];

    public const ACTIONS = ['read', 'write', 'execute'];

    private const SYSTEM_ROLES = ['admin', 'operator', 'viewer', 'client'];

    /** @var array<int, array> permission matrix per tenant id */
    private static array $cache = [];

    private static function defaults(): array
    {
        $all = ['read' => true, 'write' => true, 'execute' => true];
        $ro = ['read' => true, 'write' => false, 'execute' => false];
        $none = ['read' => false, 'write' => false, 'execute' => false];

        $operator = [];
        foreach (self::RESOURCES as $res => $_) {
            $operator[$res] = ['read' => true, 'write' => true, 'execute' => true];
        }
        foreach (['users', 'apikeys', 'branding', 'settings', 'virtualizor', 'proxmox'] as $res) {
            $operator[$res] = $none;
        }
        $operator['scanners'] = ['read' => true, 'write' => false, 'execute' => true];

        $viewer = [];
        foreach (self::RESOURCES as $res => $_) {
            $viewer[$res] = $ro;
        }
        foreach (['groups', 'tags', 'audit', 'ports', 'virtualizor', 'proxmox', 'settings', 'branding', 'users', 'apikeys'] as $res) {
            $viewer[$res] = $none;
        }
        $viewer['alerts'] = ['read' => true, 'write' => true, 'execute' => false];
        $viewer['scans'] = ['read' => true, 'write' => false, 'execute' => false];

        $client = [];
        foreach (self::RESOURCES as $res => $_) {
            $client[$res] = $none;
        }
        $client['ips'] = $ro;

        return [
            'operator' => $operator,
            'viewer'   => $viewer,
            'client'   => $client,
        ];
    }

    private static function load(): array
    {
        $tenant = Tenant::id();
        if (isset(self::$cache[$tenant])) {
            return self::$cache[$tenant];
        }
        $matrix = self::defaults();
        foreach (Database::all('SELECT role, resource, action, allowed FROM role_permissions WHERE tenant_id = @tenant') as $row) {
            $matrix[$row['role']][$row['resource']][$row['action']] = (bool) $row['allowed'];
        }
        self::$cache[$tenant] = $matrix;
        return $matrix;
    }

    public static function clearCache(): void
    {
        self::$cache = [];
    }

    /** The client role is narrowed to its IP group only on these resources, so it can be granted nothing else. */
    public static function clientGrantable(string $resource): bool
    {
        return in_array($resource, Scope::CLIENT_RESOURCES, true);
    }

    public static function allows(string $role, string $resource, string $action): bool
    {
        if ($role === 'admin') {
            return true;
        }
        if ($role === 'client' && !self::clientGrantable($resource)) {
            return false;
        }
        $matrix = self::load();
        return (bool) ($matrix[$role][$resource][$action] ?? false);
    }

    public static function can(string $resource, string $action): bool
    {
        return self::allows((string) (Auth::role() ?? ''), $resource, $action);
    }

    public static function require(string $resource, string $action): void
    {
        Auth::requireAuth();
        if (!self::can($resource, $action)) {
            Http::error('You do not have permission to ' . $action . ' ' . ($resource) . '.', 403);
        }
    }

    public static function roles(): array
    {
        $roles = [];
        foreach (self::SYSTEM_ROLES as $r) {
            $roles[$r] = ['name' => $r, 'label' => ucfirst($r), 'is_system' => true];
        }
        foreach (Database::all('SELECT name, label, is_system FROM roles WHERE tenant_id = @tenant ORDER BY name') as $row) {
            $roles[$row['name']] = ['name' => $row['name'], 'label' => $row['label'], 'is_system' => (bool) $row['is_system']];
        }
        return array_values($roles);
    }

    /** Whether $role (compared exactly) is one of the current tenant's roles: built in or custom. */
    public static function roleExists(string $role): bool
    {
        return in_array($role, array_column(self::roles(), 'name'), true);
    }

    /** Whether $role can do everything $other can. */
    public static function covers(string $role, string $other): bool
    {
        if ($role === 'admin') {
            return true;
        }
        if ($other === 'admin') {
            return false;
        }
        foreach (self::RESOURCES as $res => $_) {
            foreach (self::ACTIONS as $act) {
                if (self::allows($other, $res, $act) && !self::allows($role, $res, $act)) {
                    return false;
                }
            }
        }
        return true;
    }

    public static function isSystemRole(string $role): bool
    {
        return in_array($role, self::SYSTEM_ROLES, true);
    }

    public static function matrix(): array
    {
        $out = [];
        foreach (self::roles() as $role) {
            $name = $role['name'];
            $out[$name] = [];
            foreach (self::RESOURCES as $res => $_) {
                foreach (self::ACTIONS as $act) {
                    $out[$name][$res][$act] = self::allows($name, $res, $act);
                }
            }
        }
        return $out;
    }
}
