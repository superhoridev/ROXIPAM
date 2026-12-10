<?php

namespace App\Scanner;

use App\Support\Database;

/**
 * Which ports must not be reachable from outside. Rules live in exposure_rules at three scopes:
 * global, per subnet and per IP. The narrowest scope that has a rule for a port decides, and inside
 * one scope an "allow" (allowed public) exception beats a "sensitive" rule.
 */
final class ExposurePolicy
{
    public const SCOPES = ['global', 'subnet', 'ip'];
    public const ACTIONS = ['sensitive', 'allow'];
    public const SEVERITIES = ['alert', 'warn'];

    /** [from, to, severity, label] */
    public const DEFAULTS = [
        [3306, 3306, 'alert', 'MySQL / MariaDB'],
        [5432, 5432, 'alert', 'PostgreSQL'],
        [6379, 6379, 'alert', 'Redis'],
        [27017, 27017, 'alert', 'MongoDB'],
        [9200, 9200, 'alert', 'Elasticsearch'],
        [11211, 11211, 'alert', 'Memcached'],
        [2375, 2375, 'alert', 'Docker API (plain)'],
        [2376, 2376, 'alert', 'Docker API (TLS)'],
        [4081, 4085, 'alert', 'Virtualizor panel'],
        [8006, 8006, 'alert', 'Proxmox VE'],
        [10000, 10000, 'alert', 'Webmin'],
        [9090, 9090, 'alert', 'Cockpit'],
        [3389, 3389, 'alert', 'RDP'],
        [5900, 5900, 'alert', 'VNC'],
        [22, 22, 'warn', 'SSH'],
        [10250, 10250, 'alert', 'Kubelet API'],
        [10255, 10255, 'alert', 'Kubelet read-only'],
        [2379, 2380, 'alert', 'etcd'],
    ];

    private const SEVERITY_RANK = ['warn' => 1, 'alert' => 2];

    public static function seedDefaults(): int
    {
        $names = self::customPortNames();
        $n = 0;
        foreach (self::DEFAULTS as [$from, $to, $severity, $label]) {
            Database::run(
                "INSERT INTO exposure_rules (tenant_id, scope, port_from, port_to, action, severity, label, note) VALUES (@tenant, 'global', ?, ?, 'sensitive', ?, ?, 'default')",
                [$from, $to, $severity, self::nameFor($from, $names, $label)]
            );
            $n++;
        }
        return $n;
    }

    public static function rules(): array
    {
        return Database::all('SELECT * FROM exposure_rules WHERE tenant_id = @tenant ORDER BY FIELD(scope, \'global\', \'subnet\', \'ip\'), port_from, id');
    }

    /** custom_ports rows as [[from, to, name], ...] */
    public static function customPortNames(): array
    {
        $out = [];
        foreach (Database::all('SELECT port, service, product FROM custom_ports WHERE tenant_id = @tenant') as $cp) {
            $spec = trim((string) $cp['port']);
            if (preg_match('/^(\d+)-(\d+)$/', $spec, $m)) {
                [$from, $to] = [(int) $m[1], (int) $m[2]];
            } elseif (ctype_digit($spec)) {
                $from = $to = (int) $spec;
            } else {
                continue;
            }
            $name = trim((string) $cp['product']) !== '' ? trim((string) $cp['product']) : trim((string) $cp['service']);
            if ($name !== '') {
                $out[] = [$from, $to, $name];
            }
        }
        return $out;
    }

    /** The custom_ports name for a port when one exists, otherwise the fallback. */
    public static function nameFor(int $port, array $customNames, string $fallback = ''): string
    {
        foreach ($customNames as [$from, $to, $name]) {
            if ($port >= $from && $port <= $to) {
                return $name;
            }
        }
        return $fallback;
    }

    /**
     * @return array{status: string, severity: ?string, label: string, rule_id: ?int, scope: ?string}
     *         status is sensitive, allowed or none.
     */
    public static function match(array $rules, string $ip, ?int $subnetId, int $port, array $customNames = []): array
    {
        foreach (['ip', 'subnet', 'global'] as $scope) {
            $allow = null;
            $sensitive = null;
            foreach ($rules as $r) {
                if ($r['scope'] !== $scope || $port < (int) $r['port_from'] || $port > (int) $r['port_to']) {
                    continue;
                }
                if ($scope === 'ip' && $r['ip'] !== $ip) {
                    continue;
                }
                if ($scope === 'subnet' && ($subnetId === null || (int) $r['subnet_id'] !== $subnetId)) {
                    continue;
                }
                if ($r['action'] === 'allow') {
                    $allow ??= $r;
                } elseif ($sensitive === null || (self::SEVERITY_RANK[$r['severity']] ?? 0) > (self::SEVERITY_RANK[$sensitive['severity']] ?? 0)) {
                    $sensitive = $r;
                }
            }
            $hit = $allow ?? $sensitive;
            if ($hit !== null) {
                return [
                    'status' => $allow ? 'allowed' : 'sensitive',
                    'severity' => $allow ? null : ($hit['severity'] === 'warn' ? 'warn' : 'alert'),
                    'label' => self::nameFor($port, $customNames, (string) $hit['label']),
                    'rule_id' => (int) $hit['id'],
                    'scope' => $scope,
                ];
            }
        }
        return ['status' => 'none', 'severity' => null, 'label' => self::nameFor($port, $customNames), 'rule_id' => null, 'scope' => null];
    }
}
