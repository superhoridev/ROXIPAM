<?php

declare(strict_types=1);

namespace App\Proxmox;

/**
 * Pure parsing of guest addresses out of Proxmox answers, from the best source that answered:
 *  - LXC: `net0..netN` in the container config (`ip=`/`ip6=`), and for DHCP/SLAAC NICs of a
 *    running container the addresses /lxc/{vmid}/interfaces reports;
 *  - QEMU with the guest agent: /agent/network-get-interfaces;
 *  - QEMU otherwise: cloud-init `ipconfig0..N` (`ip=`/`ip6=`) from the config.
 * Loopback, link-local and the other noise a guest reports are dropped by the tenant's ignored
 * address classes (all on by default), not here: this class only refuses what is not a host address
 * at all. An operator override replaces all of this (Sync applies it) and is never filtered.
 */
final class Discovery
{
    /** Most addresses kept per guest; a guest reporting more makes the sync incomplete. */
    public const MAX_ADDRESSES = 1024;

    public const SOURCES = ['agent', 'lxc-config', 'lxc-interfaces', 'cloud-init', 'override', 'ignored', 'none'];

    /** "name=eth0,bridge=vmbr0,ip=192.0.2.10/24" => [name => eth0, ...]; a bare first item ("virtio=AA:..") stays a key. */
    public static function kv(string $value): array
    {
        $out = [];
        foreach (explode(',', $value) as $part) {
            $part = trim($part);
            if ($part === '') {
                continue;
            }
            [$k, $v] = array_pad(explode('=', $part, 2), 2, '');
            $out[strtolower(trim($k))] = trim($v);
        }
        return $out;
    }

    /** An address without its /prefix, or null when it is not an address at all (invalid, unspecified). */
    public static function usable(string $addr): ?string
    {
        $ip = strtolower(trim(explode('/', trim($addr))[0]));
        $ip = (string) preg_replace('/%.*$/', '', $ip);
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $ip === '0.0.0.0' ? null : $ip;
        }
        $bin = inet_pton($ip);
        if ($bin === false || $bin === inet_pton('::')) {
            return null;
        }
        return inet_ntop($bin);
    }

    /** Loopback and link-local: an operator IP override may not declare one, though discovery may report one. */
    public static function loopbackOrLinkLocal(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $n = ip2long($ip);
            return ($n & 0xFF000000) === 0x7F000000 || ($n & 0xFFFF0000) === 0xA9FE0000;
        }
        $bin = inet_pton($ip);
        if ($bin === false) {
            return true;
        }
        return $bin === inet_pton('::1') || (ord($bin[0]) === 0xFE && (ord($bin[1]) & 0xC0) === 0x80);
    }

    /** @param list<string> $addrs @return array{ipv4: list<string>, ipv6: list<string>} */
    public static function split(array $addrs): array
    {
        $v4 = [];
        $v6 = [];
        foreach ($addrs as $a) {
            $ip = self::usable((string) $a);
            if ($ip === null) {
                continue;
            }
            if (str_contains($ip, ':')) {
                $v6[$ip] = true;
            } else {
                $v4[$ip] = true;
            }
        }
        return ['ipv4' => array_keys($v4), 'ipv6' => array_keys($v6)];
    }

    /** @return array<int, string> netN/ipconfigN values in index order */
    private static function indexed(array $config, string $prefix): array
    {
        $out = [];
        foreach ($config as $k => $v) {
            if (is_string($k) && preg_match('/^' . $prefix . '(\d+)$/', $k, $m) && is_scalar($v)) {
                $out[(int) $m[1]] = (string) $v;
            }
        }
        ksort($out);
        return $out;
    }

    /**
     * LXC NICs from the config: static addresses, whether any NIC asks DHCP/SLAAC, and the MAC of
     * the first NIC. A NIC without an address or bridge contributes nothing.
     *
     * @return array{addrs: list<string>, dynamic: bool, mac: ?string, nics: int}
     */
    public static function lxcConfig(array $config): array
    {
        $addrs = [];
        $dynamic = false;
        $mac = null;
        $nics = 0;
        foreach (self::indexed($config, 'net') as $value) {
            $nic = self::kv($value);
            $nics++;
            $mac ??= isset($nic['hwaddr']) && $nic['hwaddr'] !== '' ? strtolower($nic['hwaddr']) : null;
            foreach (['ip', 'ip6'] as $key) {
                $v = strtolower($nic[$key] ?? '');
                if ($v === 'dhcp' || $v === 'auto') {
                    $dynamic = true;
                } elseif ($v !== '' && $v !== 'manual') {
                    $addrs[] = $v;
                }
            }
        }
        return ['addrs' => $addrs, 'dynamic' => $dynamic, 'mac' => $mac, 'nics' => $nics];
    }

    /** Addresses from /nodes/{node}/lxc/{vmid}/interfaces (inet / inet6, "a.b.c.d/nn"). @return list<string> */
    public static function lxcInterfaces(mixed $data): array
    {
        $addrs = [];
        foreach (is_array($data) ? $data : [] as $if) {
            if (!is_array($if) || ($if['name'] ?? '') === 'lo') {
                continue;
            }
            foreach (['inet', 'inet6'] as $k) {
                foreach (preg_split('/[\s,]+/', (string) ($if[$k] ?? '')) ?: [] as $a) {
                    if ($a !== '') {
                        $addrs[] = $a;
                    }
                }
            }
        }
        return $addrs;
    }

    /**
     * QEMU config: whether the guest agent is enabled, cloud-init static addresses, the first NIC's MAC.
     *
     * @return array{agent: bool, addrs: list<string>, mac: ?string}
     */
    public static function qemuConfig(array $config): array
    {
        $agent = false;
        if (isset($config['agent']) && is_scalar($config['agent'])) {
            $a = self::kv((string) $config['agent']);
            $agent = array_key_exists('1', $a) || ($a['enabled'] ?? '') === '1';
        }
        $addrs = [];
        foreach (self::indexed($config, 'ipconfig') as $value) {
            $c = self::kv($value);
            foreach (['ip', 'ip6'] as $key) {
                $v = strtolower($c[$key] ?? '');
                if ($v !== '' && !in_array($v, ['dhcp', 'auto'], true)) {
                    $addrs[] = $v;
                }
            }
        }
        $mac = null;
        foreach (self::indexed($config, 'net') as $value) {
            foreach (self::kv($value) as $k => $v) {
                if (preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i', $v) && $k !== 'hwaddr') {
                    $mac = strtolower($v);
                    break 2;
                }
            }
        }
        return ['agent' => $agent, 'addrs' => $addrs, 'mac' => $mac];
    }

    /** Addresses from the agent's network-get-interfaces answer ({result: [...]} or the list itself). @return list<string>|null null when the answer has no interface list */
    public static function agentInterfaces(mixed $data): ?array
    {
        $list = is_array($data) && isset($data['result']) ? $data['result'] : $data;
        if (!is_array($list) || !array_is_list($list)) {
            return null;
        }
        $addrs = [];
        foreach ($list as $if) {
            if (!is_array($if) || ($if['name'] ?? '') === 'lo') {
                continue;
            }
            foreach ((array) ($if['ip-addresses'] ?? []) as $a) {
                if (is_array($a) && is_string($a['ip-address'] ?? null)) {
                    $addrs[] = $a['ip-address'];
                }
            }
        }
        return $addrs;
    }

    /** Validates an operator override: a list of IPv4/IPv6 addresses (max 64). @return array{ipv4: list<string>, ipv6: list<string>}|string error */
    public static function override(mixed $input): array|string
    {
        if (is_string($input)) {
            $input = preg_split('/[\s,;]+/', trim($input)) ?: [];
        }
        if (!is_array($input)) {
            return 'ips must be a list of addresses';
        }
        $input = array_values(array_filter(array_map(static fn ($v) => is_scalar($v) ? trim((string) $v) : '', $input), static fn ($v) => $v !== ''));
        if (count($input) > 64) {
            return 'at most 64 addresses per guest';
        }
        foreach ($input as $a) {
            $ip = self::usable($a);
            if ($ip === null || self::loopbackOrLinkLocal($ip)) {
                return "{$a} is not a usable host address (loopback and link-local are not allowed)";
            }
        }
        return self::split($input);
    }
}
