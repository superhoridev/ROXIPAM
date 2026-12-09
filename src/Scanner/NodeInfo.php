<?php

namespace App\Scanner;

final class NodeInfo
{
    public const VERSION = '1.0.0';

    public static function capabilities(): array
    {
        $nmap = (string) env('NMAP_PATH', '/usr/bin/nmap');
        $nmapVersion = null;
        $out = @shell_exec(escapeshellarg($nmap) . ' --version 2>/dev/null');
        if (is_string($out) && preg_match('/Nmap version (\S+)/', $out, $m)) {
            $nmapVersion = $m[1];
        }

        return [
            'nmap' => $nmapVersion,
            'privileged' => self::privileged($nmap),
            'ipv6' => self::hasIpv6Route(),
            'udp' => function_exists('socket_create'),
            'php' => PHP_VERSION,
            'os' => php_uname('s') . ' ' . php_uname('r') . ' ' . php_uname('m'),
            'hostname' => (string) gethostname(),
        ];
    }

    private static function privileged(string $nmap): bool
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            return true;
        }
        if (!filter_var(env('NMAP_SUDO', false), FILTER_VALIDATE_BOOLEAN)) {
            return false;
        }
        $sudo = (string) env('SUDO_PATH', '/usr/bin/sudo');
        exec(escapeshellarg($sudo) . ' -n ' . escapeshellarg($nmap) . ' --version >/dev/null 2>&1', $_, $code);
        return $code === 0;
    }

    private static function hasIpv6Route(): bool
    {
        $sock = @stream_socket_client('udp://[2001:4860:4860::8888]:53', $errno, $errstr, 1);
        if ($sock === false) {
            return false;
        }
        $local = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        return $local !== '' && !str_starts_with($local, '[fe80') && !str_starts_with($local, '[::1]');
    }
}
