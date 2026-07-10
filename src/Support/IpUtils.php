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

    public static function expandCidr(string $cidr): array
    {
        if (str_starts_with($cidr, 'custom:')) {
            return [];
        }

        $parsed = self::parseCidr($cidr);
        $prefix = $parsed['prefix'];
        $network = $parsed['network'];
        $totalIps = 2 ** (32 - $prefix);
        $ips = [];

        if ($prefix >= 31) {
            for ($i = 0; $i < $totalIps; $i++) {
                $ips[] = self::numToIp(($network + $i) & self::U32);
            }
        } else {
            for ($i = 1; $i < $totalIps - 1; $i++) {
                $ips[] = self::numToIp(($network + $i) & self::U32);
            }
        }

        return $ips;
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
            if (!ctype_digit($p)) {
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
        if (!ctype_digit($parts[1])) {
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
