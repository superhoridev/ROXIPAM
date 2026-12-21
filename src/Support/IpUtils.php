<?php

namespace App\Support;

final class IpUtils
{
    private const U32 = 0xFFFFFFFF;

    public static function parseCidr(string $cidr): array
    {
        [$ip, $prefixStr] = array_pad(explode('/', $cidr), 2, '0');
        $prefix = (int) $prefixStr;
        $octets = array_map('intval', explode('.', $ip));
        $ipNum = (($octets[0] << 24) | ($octets[1] << 16) | ($octets[2] << 8) | ($octets[3] ?? 0)) & self::U32;
        $mask = $prefix === 0 ? 0 : ((~0 << (32 - $prefix)) & self::U32);
        $network = ($ipNum & $mask) & self::U32;

        return compact('ip', 'prefix', 'ipNum', 'mask', 'network');
    }

    public static function numToIp(int $num): string
    {
        $num &= self::U32;
        return implode('.', [
            ($num >> 24) & 255,
            ($num >> 16) & 255,
            ($num >> 8) & 255,
            $num & 255,
        ]);
    }

    /** Default for MAX_SUBNET_HOSTS: a /16 (65,534 hosts) fits, a /15 does not. */
    public const DEFAULT_MAX_HOSTS = 65536;

    /** The most addresses one subnet, scan target or fan-out may expand to (MAX_SUBNET_HOSTS, at least 1). */
    public static function maxHosts(): int
    {
        $max = filter_var(env('MAX_SUBNET_HOSTS', self::DEFAULT_MAX_HOSTS), FILTER_VALIDATE_INT);
        return $max === false || $max < 1 ? self::DEFAULT_MAX_HOSTS : $max;
    }

    /** Why $cidr is too large to expand (a message for the user), or null when it fits MAX_SUBNET_HOSTS. */
    public static function sizeProblem(string $cidr): ?string
    {
        if (str_starts_with($cidr, 'custom:') || !self::isValidCidr($cidr)) {
            return null;
        }
        $count = self::getHostCount($cidr);
        $max = self::maxHosts();
        if ($count <= $max) {
            return null;
        }
        return sprintf('%s has %s addresses, more than the %s this server allows (MAX_SUBNET_HOSTS); split it into smaller ranges', $cidr, number_format($count), number_format($max));
    }

    /**
     * The usable addresses of $cidr, one at a time (network and broadcast left out below a /31).
     * Nothing is allocated up front, and a range above MAX_SUBNET_HOSTS is refused before the first one.
     *
     * @return \Generator<int, string>
     * @throws \LengthException when $cidr has more addresses than MAX_SUBNET_HOSTS
     */
    public static function hosts(string $cidr): \Generator
    {
        if (str_starts_with($cidr, 'custom:')) {
            return;
        }
        $problem = self::sizeProblem($cidr);
        if ($problem !== null) {
            throw new \LengthException($problem);
        }
        $parsed = self::parseCidr($cidr);
        $prefix = $parsed['prefix'];
        $network = $parsed['network'];
        $totalIps = 2 ** (32 - $prefix);
        [$first, $last] = $prefix >= 31 ? [0, $totalIps - 1] : [1, $totalIps - 2];
        for ($i = $first; $i <= $last; $i++) {
            yield self::numToIp(($network + $i) & self::U32);
        }
    }

    /**
     * Every usable address of $cidr as a list (see hosts()).
     *
     * @return list<string>
     * @throws \LengthException when $cidr has more addresses than MAX_SUBNET_HOSTS
     */
    public static function expandCidr(string $cidr): array
    {
        return iterator_to_array(self::hosts($cidr), false);
    }

    public static function getHostCount(string $cidr): int
    {
        if (str_starts_with($cidr, 'custom:')) {
            return 0;
        }
        $prefix = self::parseCidr($cidr)['prefix'];
        $total = 2 ** (32 - $prefix);
        return $prefix >= 31 ? (int) $total : (int) ($total - 2);
    }

    public static function isValidIPv4(string $ip): bool
    {
        $parts = explode('.', $ip);
        if (count($parts) !== 4) {
            return false;
        }
        foreach ($parts as $p) {
            if (preg_match('/\A[0-9]+\z/', $p) !== 1) {
                return false;
            }
            $n = (int) $p;
            if ($n < 0 || $n > 255 || (string) $n !== $p) {
                return false;
            }
        }
        return true;
    }

    public static function isValidCidr(?string $cidr): bool
    {
        if (!$cidr) {
            return false;
        }
        $parts = explode('/', $cidr);
        if (count($parts) !== 2) {
            return false;
        }
        if (!self::isValidIPv4($parts[0])) {
            return false;
        }
        if (preg_match('/\A[0-9]+\z/', $parts[1]) !== 1) {
            return false;
        }
        $prefix = (int) $parts[1];
        return $prefix >= 0 && $prefix <= 32;
    }

    public static function isValidCidrOrPool(?string $cidr): bool
    {
        if ($cidr && str_starts_with($cidr, 'custom:')) {
            return true;
        }
        return self::isValidCidr($cidr);
    }

    public static function ipInSubnet(string $ip, string $cidr): bool
    {
        if (str_starts_with($cidr, 'custom:')) {
            return false;
        }
        $parsed = self::parseCidr($cidr);
        $octets = array_map('intval', explode('.', $ip));
        $ipNum = (($octets[0] << 24) | ($octets[1] << 16) | ($octets[2] << 8) | ($octets[3] ?? 0)) & self::U32;
        return (($ipNum & $parsed['mask']) & self::U32) === $parsed['network'];
    }
}
