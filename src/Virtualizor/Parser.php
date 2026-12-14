<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Support\IpUtils;

/**
 * Turns Admin API act=vs responses into normalised VPS records. Pure functions: no I/O.
 */
final class Parser
{
    /** Most addresses kept per VPS and family; a VPS reporting more makes the sync incomplete. */
    public const MAX_ADDRESSES = 1024;

    public const STATES = ['running', 'stopped', 'suspended', 'network-suspended', 'bandwidth-suspended', 'locked', 'rescue', 'unknown'];

    /**
     * Accepts every shape `ips` has been seen in: a map of ipid => address, a list, a comma or
     * whitespace separated string, nested arrays carrying an `ip` key, and v6 entries with a prefix.
     *
     * @return array{v4: list<string>, v6: list<string>, truncated: bool}
     */
    public static function ips(mixed $raw): array
    {
        $tokens = [];
        self::collect($raw, $tokens);
        $v4 = [];
        $v6 = [];
        foreach ($tokens as $token) {
            [$addr, $prefix] = array_pad(explode('/', $token, 2), 2, null);
            $addr = trim((string) $addr);
            if ($addr === '') {
                continue;
            }
            if (IpUtils::isValidIPv4($addr)) {
                $v4[$addr] = true;
                continue;
            }
            if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                $canon = (string) inet_ntop((string) inet_pton($addr));
                if ($prefix !== null && ctype_digit(trim($prefix)) && (int) $prefix <= 128) {
                    $canon .= '/' . (int) $prefix;
                }
                $v6[$canon] = true;
            }
        }
        return [
            'v4' => array_slice(array_keys($v4), 0, self::MAX_ADDRESSES), 'v6' => array_slice(array_keys($v6), 0, self::MAX_ADDRESSES),
            'truncated' => count($v4) > self::MAX_ADDRESSES || count($v6) > self::MAX_ADDRESSES,
        ];
    }

    private static function collect(mixed $raw, array &$out): void
    {
        if (is_string($raw) || is_int($raw)) {
            foreach (preg_split('/[\s,;]+/', (string) $raw) ?: [] as $part) {
                if ($part !== '') {
                    $out[] = $part;
                }
            }
            return;
        }
        if (!is_array($raw)) {
            return;
        }
        foreach (['ip', 'ipaddress', 'address'] as $k) {
            if (isset($raw[$k]) && is_string($raw[$k])) {
                $entry = $raw[$k];
                $prefix = $raw['prefix'] ?? $raw['ipr_netmask'] ?? null;
                if (!str_contains($entry, '/') && is_scalar($prefix) && ctype_digit((string) $prefix) && str_contains($entry, ':')) {
                    $entry .= '/' . $prefix;
                }
                $out[] = $entry;
                return;
            }
        }
        foreach ($raw as $value) {
            self::collect($value, $out);
        }
    }

    /**
     * @return list<array<string,mixed>> raw VPS arrays from one page, in response order
     */
    public static function vpsList(array $json): array
    {
        $list = $json['vs'] ?? [];
        if (!is_array($list)) {
            return [];
        }
        $out = [];
        foreach ($list as $key => $vps) {
            if (!is_array($vps) || (isset($vps['vpsid']) && !is_scalar($vps['vpsid']))) {
                continue;
            }
            if (!isset($vps['vpsid']) || (string) $vps['vpsid'] === '') {
                $vps['vpsid'] = (string) $key;
            }
            if (!preg_match('/^[0-9]{1,20}$/', (string) $vps['vpsid'])) {
                continue;
            }
            $out[] = $vps;
        }
        return $out;
    }

    private static function truthy(mixed $v): bool
    {
        if ($v === null || $v === false || $v === '' || $v === 0 || $v === '0') {
            return false;
        }
        if (is_string($v) && in_array(strtolower(trim($v)), ['0', 'no', 'false', 'null'], true)) {
            return false;
        }
        return true;
    }

    /**
     * One entry of an `act=vs&vs_status=` response: either a bare 1/0/2 or an object with
     * `status` plus live usage. Returns null when the entry is unusable.
     *
     * @return array{power: ?int, network_suspended: bool, locked: bool, cpu_percent: ?float, ram_used_mb: ?int,
     *               ram_mb: ?int, disk_used_gb: ?float, disk_gb: ?float, bandwidth_used_gb: ?float,
     *               bandwidth_limit_gb: ?float, net_in: ?int, net_out: ?int}|null
     */
    public static function power(mixed $entry): ?array
    {
        if (is_scalar($entry)) {
            $entry = ['status' => $entry];
        }
        if (!is_array($entry)) {
            return null;
        }
        $raw = $entry['status'] ?? null;
        $power = is_scalar($raw) && is_numeric($raw) && in_array((int) $raw, [0, 1, 2], true) ? (int) $raw : null;
        $int = static fn ($v) => is_numeric($v) ? (int) round((float) $v) : null;
        return [
            'power'              => $power,
            'network_suspended'  => self::truthy($entry['network_status'] ?? null),
            'locked'             => self::truthy($entry['lock_status'] ?? null),
            'cpu_percent'        => self::num($entry['used_cpu'] ?? null),
            'ram_used_mb'        => $int($entry['used_ram'] ?? null),
            'ram_mb'             => $int($entry['ram'] ?? null),
            'disk_used_gb'       => self::num($entry['used_disk'] ?? null),
            'disk_gb'            => self::num($entry['disk'] ?? null),
            'bandwidth_used_gb'  => self::num($entry['used_bandwidth'] ?? null),
            'bandwidth_limit_gb' => self::num($entry['bandwidth'] ?? null),
            'net_in'             => $int($entry['net_in'] ?? null),
            'net_out'            => $int($entry['net_out'] ?? null),
        ];
    }

    /**
     * Suspension and lock flags win over power. Power comes only from the vs_status call
     * (`machine_status` in the list is not power state): 1 running, 0 stopped, 2 suspended,
     * and anything else, or no status entry at all, is unknown.
     */
    public static function state(array $vps, ?array $power = null): string
    {
        if (self::truthy($vps['suspended'] ?? null)) {
            return 'suspended';
        }
        if (self::truthy($vps['nw_suspended'] ?? null) || ($power['network_suspended'] ?? false)) {
            return 'network-suspended';
        }
        if (self::truthy($vps['band_suspend'] ?? null)) {
            return 'bandwidth-suspended';
        }
        if (self::truthy($vps['locked'] ?? null) || ($power['locked'] ?? false)) {
            return 'locked';
        }
        if (self::truthy($vps['rescue'] ?? null)) {
            return 'rescue';
        }
        return match ($power['power'] ?? null) {
            1 => 'running',
            0 => 'stopped',
            2 => 'suspended',
            default => 'unknown',
        };
    }

    private static function num(mixed $v): ?float
    {
        return is_numeric($v) ? (float) $v : null;
    }

    private static function str(mixed $v, int $max): ?string
    {
        if ($v === null || is_array($v)) {
            return null;
        }
        $s = trim((string) $v);
        return $s === '' ? null : mb_substr($s, 0, $max);
    }

    /**
     * @param array<string,mixed> $plans top-level `plans` map (plid => plan)
     */
    public static function normalize(array $vps, array $plans = [], ?array $power = null): array
    {
        $ips = self::ips($vps['ips'] ?? null);
        $plid = self::str($vps['plid'] ?? null, 16);
        $planName = null;
        if ($plid !== null && isset($plans[$plid]) && is_array($plans[$plid])) {
            $planName = self::str($plans[$plid]['plan_name'] ?? null, 191);
        }
        $ram = self::num($vps['ram'] ?? null);
        $cores = self::num($vps['cores'] ?? null);
        $cpu = self::num($vps['cpu'] ?? null);
        $hostname = self::str($vps['hostname'] ?? null, 255);
        $usage = $power === null ? null : array_intersect_key($power, array_flip(['cpu_percent', 'ram_used_mb', 'disk_used_gb', 'net_in', 'net_out']));
        if ($usage !== null && array_filter($usage, static fn ($x) => $x !== null) === []) {
            $usage = null;
        }
        return [
            'vpsid'              => (string) $vps['vpsid'],
            'vps_name'           => self::str($vps['vps_name'] ?? null, 64),
            'hostname'           => $hostname,
            'state'              => self::state($vps, $power),
            'suspend_reason'     => self::str($vps['suspend_reason'] ?? null, 255),
            'virt'               => self::str($vps['virt'] ?? null, 16),
            'os_name'            => self::str($vps['os_name'] ?? null, 128),
            'os_distro'          => self::str($vps['os_distro'] ?? null, 64),
            'plan_id'            => $plid,
            'plan_name'          => $planName,
            'ram_mb'             => $ram === null ? ($power['ram_mb'] ?? null) : (int) $ram,
            'cores'              => $cores === null ? null : (int) $cores,
            'cpu_units'          => $cpu === null ? null : (int) $cpu,
            'disk_gb'            => self::num($vps['space'] ?? null) ?? ($power['disk_gb'] ?? null),
            'bandwidth_limit_gb' => self::num($vps['bandwidth'] ?? null) ?? ($power['bandwidth_limit_gb'] ?? null),
            'bandwidth_used_gb'  => $power['bandwidth_used_gb'] ?? self::num($vps['used_bandwidth'] ?? null),
            'usage'              => $usage,
            'owner_uid'          => self::str($vps['uid'] ?? null, 16),
            'owner_email'        => self::str($vps['email'] ?? null, 191),
            'mac'                => self::str($vps['mac'] ?? null, 64),
            'ipv4'               => $ips['v4'],
            'ipv6'               => $ips['v6'],
            'ips_truncated'      => $ips['truncated'],
            'label'              => $hostname ?? self::str($vps['vps_name'] ?? null, 255) ?? (string) $vps['vpsid'],
        ];
    }

    public static function detectOs(string $raw): string
    {
        $raw = strtolower($raw);
        foreach (['freebsd', 'windows', 'ubuntu', 'debian', 'centos', 'almalinux', 'rocky', 'fedora', 'alpine', 'arch', 'proxmox', 'linux'] as $needle) {
            if (str_contains($raw, $needle)) {
                return $needle;
            }
        }
        return 'virtualizor';
    }
}
