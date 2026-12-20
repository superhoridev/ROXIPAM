<?php

declare(strict_types=1);

namespace App\Hypervisor;

/**
 * Where the panel may send a hypervisor API request, which carries that server's credentials.
 *
 * Always refused: unspecified, link-local (169.254.0.0/16, fe80::/10, where cloud metadata
 * services answer), the other well-known metadata addresses, multicast, broadcast and reserved
 * ranges, the same addresses embedded in IPv6 (IPv4-mapped, IPv4-compatible, NAT64, 6to4), and
 * metadata host names. Loopback is refused unless HYPERVISOR_ALLOW_LOOPBACK is true (tests, SSH
 * tunnels). Private ranges (RFC 1918, CGNAT/Tailscale, ULA) are allowed: that is where most
 * hypervisors live. An install that wants less sets HYPERVISOR_ALLOWED_NETWORKS (CIDRs every
 * destination must sit in) and HYPERVISOR_ALLOWED_PORTS.
 *
 * A host name is resolved once, every address it resolves to is checked, and the request is
 * pinned to those addresses (CURLOPT_RESOLVE), so a DNS answer that changes between the check and
 * the connection (rebinding) cannot move the request elsewhere.
 */
final class Egress
{
    /** v4 ranges never contacted: [network, prefix, why]. */
    private const BLOCKED_V4 = [
        ['0.0.0.0', 8, 'an unspecified ("this network") address'],
        ['169.254.0.0', 16, 'a link-local address, where cloud metadata services answer'],
        ['100.100.100.200', 32, 'a cloud metadata address'],
        ['168.63.129.16', 32, 'a cloud platform address (Azure wire server)'],
        ['192.0.0.192', 32, 'a cloud metadata address'],
        ['224.0.0.0', 4, 'a multicast address'],
        ['240.0.0.0', 4, 'a reserved or broadcast address'],
    ];

    /** v6 ranges never contacted (embedded v4 is checked separately). */
    private const BLOCKED_V6 = [
        ['::', 128, 'the unspecified address'],
        ['fe80::', 10, 'a link-local address'],
        ['fec0::', 10, 'a site-local address'],
        ['ff00::', 8, 'a multicast address'],
        ['fd00:ec2::254', 128, 'a cloud metadata address'],
        ['fd20:ce::254', 128, 'a cloud metadata address'],
    ];

    /** v4 ranges that are not on the public internet: refused where a policy asks for public destinations only. */
    private const PRIVATE_V4 = [
        ['10.0.0.0', 8, 'a private address (RFC 1918)'],
        ['172.16.0.0', 12, 'a private address (RFC 1918)'],
        ['192.168.0.0', 16, 'a private address (RFC 1918)'],
        ['100.64.0.0', 10, 'a shared address (CGNAT, Tailscale)'],
        ['192.0.0.0', 24, 'an IETF protocol address'],
        ['198.18.0.0', 15, 'a benchmarking address'],
    ];

    /** v6 ranges that are not on the public internet. */
    private const PRIVATE_V6 = [
        ['fc00::', 7, 'a unique local address (ULA)'],
    ];

    private const METADATA_NAMES = [
        'metadata', 'metadata.google.internal', 'metadata.goog', 'instance-data', 'instance-data.ec2.internal',
        'metadata.azure.internal', 'metadata.tencentyun.com', 'metadata.platformequinix.com',
    ];

    public static function allowLoopback(): bool
    {
        return env('HYPERVISOR_ALLOW_LOOPBACK', false) === true;
    }

    /** @return list<array{0: string, 1: int}>|null CIDRs from HYPERVISOR_ALLOWED_NETWORKS, null when unset */
    public static function allowedNetworks(): ?array
    {
        $raw = trim((string) env('HYPERVISOR_ALLOWED_NETWORKS', ''));
        return $raw === '' ? null : self::cidrList($raw);
    }

    /** @return list<array{0: string, 1: int}> the valid CIDRs (or bare addresses) of a comma- or space-separated list */
    public static function cidrList(string $raw): array
    {
        $out = [];
        foreach (preg_split('/[\s,]+/', trim($raw)) ?: [] as $cidr) {
            $parsed = $cidr === '' ? null : self::parseCidr($cidr);
            if ($parsed !== null) {
                $out[] = $parsed;
            }
        }
        return $out;
    }

    /** @return list<int>|null ports from HYPERVISOR_ALLOWED_PORTS, null when unset (any port) */
    public static function allowedPorts(): ?array
    {
        $raw = trim((string) env('HYPERVISOR_ALLOWED_PORTS', ''));
        if ($raw === '') {
            return null;
        }
        $ports = [];
        foreach (preg_split('/[\s,]+/', $raw) ?: [] as $p) {
            if (ctype_digit($p) && (int) $p >= 1 && (int) $p <= 65535) {
                $ports[] = (int) $p;
            }
        }
        return $ports;
    }

    /** @return array{0: string, 1: int}|null */
    private static function parseCidr(string $cidr): ?array
    {
        [$ip, $len] = array_pad(explode('/', trim($cidr), 2), 2, null);
        $bin = @inet_pton((string) $ip);
        if ($bin === false) {
            return null;
        }
        $max = strlen($bin) * 8;
        $len = $len === null ? $max : (ctype_digit($len) ? (int) $len : -1);
        return $len >= 0 && $len <= $max ? [$bin, $len] : null;
    }

    private static function inRange(string $bin, string $netBin, int $prefix): bool
    {
        if (strlen($bin) !== strlen($netBin)) {
            return false;
        }
        $bytes = intdiv($prefix, 8);
        if (strncmp($bin, $netBin, $bytes) !== 0) {
            return false;
        }
        $bits = $prefix % 8;
        if ($bits === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $bits)) & 0xFF;
        return (ord($bin[$bytes]) & $mask) === (ord($netBin[$bytes]) & $mask);
    }

    /** The IPv4 address an IPv6 address carries (mapped, compatible, NAT64, 6to4), or null. */
    private static function embeddedV4(string $bin): ?string
    {
        if (strlen($bin) !== 16) {
            return null;
        }
        if (self::inRange($bin, (string) inet_pton('::ffff:0:0'), 96) || self::inRange($bin, (string) inet_pton('64:ff9b::'), 96)) {
            return substr($bin, 12, 4);
        }
        if (self::inRange($bin, (string) inet_pton('::'), 96) && substr($bin, 12, 4) !== "\0\0\0\0" && substr($bin, 12, 4) !== "\0\0\0\1") {
            return substr($bin, 12, 4);
        }
        if (self::inRange($bin, (string) inet_pton('2002::'), 16)) {
            return substr($bin, 2, 4);
        }
        return null;
    }

    /** Why the panel must not connect to this IP address, or null when it may. */
    public static function addressProblem(string $ip): ?string
    {
        $problem = self::addressProblemWith($ip, self::allowLoopback(), true, []);
        if ($problem !== null) {
            return $problem;
        }
        $allowed = self::allowedNetworks();
        if ($allowed !== null) {
            $bin = (string) inet_pton(trim($ip, '[]'));
            $embedded = self::embeddedV4($bin);
            foreach ($allowed as [$net, $len]) {
                if (self::inRange($bin, $net, $len) || ($embedded !== null && self::inRange($embedded, $net, $len))) {
                    return null;
                }
            }
            return "{$ip} is outside HYPERVISOR_ALLOWED_NETWORKS";
        }
        return null;
    }

    /**
     * Why $ip is refused under a policy, or null. Unspecified, link-local, metadata, multicast and
     * reserved addresses are always refused (also when embedded in IPv6). Loopback is refused unless
     * $allowLoopback, private and shared ranges unless $allowPrivate; an address inside one of
     * $exempt (cidrList() entries) is let through both of those, never the first group.
     *
     * @param list<array{0: string, 1: int}> $exempt
     */
    public static function addressProblemWith(string $ip, bool $allowLoopback, bool $allowPrivate, array $exempt): ?string
    {
        $bin = @inet_pton(trim($ip, '[]'));
        if ($bin === false) {
            return "{$ip} is not an IP address";
        }
        $checks = [$bin];
        $embedded = self::embeddedV4($bin);
        if ($embedded !== null) {
            $checks[] = $embedded;
        }
        foreach ($checks as $b) {
            $v4 = strlen($b) === 4;
            $isExempt = false;
            foreach ($exempt as [$net, $len]) {
                if (self::inRange($b, $net, $len) || self::inRange($bin, $net, $len)) {
                    $isExempt = true;
                    break;
                }
            }
            foreach ($v4 ? self::BLOCKED_V4 : self::BLOCKED_V6 as [$net, $len, $why]) {
                if (self::inRange($b, (string) inet_pton($net), $len)) {
                    return "{$ip} is {$why}";
                }
            }
            if (($v4 && self::inRange($b, (string) inet_pton('127.0.0.0'), 8)) || (!$v4 && $b === inet_pton('::1'))) {
                if (!$allowLoopback && !$isExempt) {
                    return "{$ip} is a loopback address (this ROXIPAM server itself)";
                }
                continue;
            }
            if (!$allowPrivate && !$isExempt) {
                foreach ($v4 ? self::PRIVATE_V4 : self::PRIVATE_V6 as [$net, $len, $why]) {
                    if (self::inRange($b, (string) inet_pton($net), $len)) {
                        return "{$ip} is {$why}";
                    }
                }
            }
        }
        return null;
    }

    /** Whether $host is one of the well-known cloud metadata host names. */
    public static function isMetadataName(string $host): bool
    {
        return in_array(strtolower(rtrim(trim($host, '[]'), '.')), self::METADATA_NAMES, true);
    }

    public static function portProblem(int $port): ?string
    {
        $ports = self::allowedPorts();
        if ($ports !== null && !in_array($port, $ports, true)) {
            return "port {$port} is not in HYPERVISOR_ALLOWED_PORTS (" . implode(', ', $ports) . ')';
        }
        return null;
    }

    /** Checks that need no DNS, for the add/edit form: IP literals, metadata and localhost names, the port. */
    public static function hostProblem(string $host, int $port): ?string
    {
        $h = strtolower(rtrim(trim($host, '[]'), '.'));
        if (filter_var($h, FILTER_VALIDATE_IP) !== false) {
            $problem = self::addressProblem($h);
        } elseif (in_array($h, self::METADATA_NAMES, true)) {
            $problem = "{$h} is a cloud metadata host name";
        } elseif (($h === 'localhost' || str_ends_with($h, '.localhost')) && !self::allowLoopback()) {
            $problem = "{$h} is this ROXIPAM server itself";
        } else {
            $problem = null;
        }
        return $problem ?? self::portProblem($port);
    }

    /**
     * The addresses a name resolves to: the system resolver's IPv4 answer (hosts file and DNS, as
     * curl would see it), or, for a name with no IPv4 address, its AAAA records from DNS. A
     * dual-stack name is therefore reached over IPv4.
     *
     * @return list<string>
     */
    public static function resolve(string $host): array
    {
        $ips = @gethostbynamel($host) ?: [];
        if ($ips) {
            return array_values(array_unique($ips));
        }
        foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $rec) {
            if (isset($rec['ipv6']) && filter_var($rec['ipv6'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                $ips[] = (string) inet_ntop((string) inet_pton($rec['ipv6']));
            }
        }
        return array_values(array_unique($ips));
    }

    /**
     * Resolves and checks a destination. On success `resolve` is the CURLOPT_RESOLVE entry that
     * pins a host name to the checked addresses (empty for an IP literal).
     *
     * @return array{ok: true, resolve: list<string>, addresses: list<string>}|array{ok: false, error: string}
     */
    public static function check(string $host, int $port): array
    {
        $problem = self::hostProblem($host, $port);
        if ($problem !== null) {
            return ['ok' => false, 'error' => self::refusal($problem)];
        }
        $h = trim($host, '[]');
        if (filter_var($h, FILTER_VALIDATE_IP) !== false) {
            return ['ok' => true, 'resolve' => [], 'addresses' => [$h]];
        }
        $ips = self::resolve($h);
        if (!$ips) {
            return ['ok' => false, 'error' => "Cannot resolve {$h}: no A or AAAA record."];
        }
        foreach ($ips as $ip) {
            $problem = self::addressProblem($ip);
            if ($problem !== null) {
                return ['ok' => false, 'error' => self::refusal("{$h} resolves to {$problem}")];
            }
        }
        $pinned = implode(',', array_map(static fn ($ip) => str_contains($ip, ':') ? "[{$ip}]" : $ip, $ips));
        return ['ok' => true, 'resolve' => ["{$h}:{$port}:{$pinned}"], 'addresses' => $ips];
    }

    public static function refusal(string $why): string
    {
        return "Refused to contact the server: {$why}. ROXIPAM never sends hypervisor credentials to loopback, link-local, metadata, multicast or reserved addresses (see Hypervisor security in the docs).";
    }
}
