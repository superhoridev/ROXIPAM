<?php

namespace App\Scanner;

final class NodeInfo
{
    public const VERSION = '1.2.0';

    private const CACHE_TTL = 600;
    private static ?array $cache = null;

    /**
     * Cached for ten minutes, and recomputed at once when NMAP_PATH, its inode or ctime (which a
     * setcap, chmod or reinstall changes) or NMAP_SUDO change, so calling it on every heartbeat is
     * cheap and still notices a broken privileged setup on the next one.
     */
    public static function capabilities(): array
    {
        $nmap = (string) env('NMAP_PATH', '/usr/bin/nmap');
        clearstatcache(true, $nmap);
        $st = @stat($nmap);
        $key = implode('|', [$nmap, $st ? $st['ino'] . ':' . $st['ctime'] . ':' . $st['size'] : 'missing', (string) env('NMAP_SUDO', '')]);
        if (self::$cache !== null && self::$cache['key'] === $key && self::$cache['until'] > time()) {
            return self::$cache['value'];
        }
        $value = self::compute($nmap);
        self::$cache = ['key' => $key, 'until' => time() + self::CACHE_TTL, 'value' => $value];
        return $value;
    }

    private static function compute(string $nmap): array
    {
        $nmapVersion = null;
        $out = @shell_exec(escapeshellarg($nmap) . ' --version 2>/dev/null');
        if (is_string($out) && preg_match('/Nmap version (\S+)/', $out, $m)) {
            $nmapVersion = $m[1];
        }

        $privilege = self::detectPrivilege($nmap);

        return [
            'nmap' => $nmapVersion,
            'privileged' => $privilege !== null,
            'privilege' => $privilege,
            'ipv6' => self::hasIpv6Route(),
            'udp' => function_exists('socket_create'),
            'php' => PHP_VERSION,
            'os' => php_uname('s') . ' ' . php_uname('r') . ' ' . php_uname('m'),
            'hostname' => (string) gethostname(),
        ];
    }

    /**
     * How nmap gets raw sockets here: 'root', 'sudo' (NMAP_SUDO), 'caps' (NMAP_PATH can open raw
     * sockets on its own, e.g. file capabilities), or null. 'caps' comes from a real SYN probe of
     * 127.0.0.1, not from reading the file's capabilities.
     */
    private static function detectPrivilege(string $nmap): ?string
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            return 'root';
        }
        if (filter_var(env('NMAP_SUDO', false), FILTER_VALIDATE_BOOLEAN)) {
            $sudo = (string) env('SUDO_PATH', '/usr/bin/sudo');
            exec(escapeshellarg($sudo) . ' -n ' . escapeshellarg($nmap) . ' --version >/dev/null 2>&1', $_, $code);
            return $code === 0 ? 'sudo' : null;
        }
        if (!is_file($nmap) || !is_executable($nmap)) {
            return null;
        }
        $probe = escapeshellarg($nmap) . ' --privileged -sS -p 1 -n -Pn --max-retries 0 --host-timeout 10s -oX - 127.0.0.1 2>/dev/null';
        exec($probe, $out, $code);
        return $code === 0 && str_contains(implode("\n", $out), '<runstats>') ? 'caps' : null;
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
