<?php

namespace App\Scanner;

final class NodeInfo
{
    public const VERSION = '1.3.1';

    private const CACHE_TTL = 600;
    private const NETWORK_TTL = 120;
    private const NETWORK_MAX = 1024;
    private const IP_PATHS = ['/usr/sbin/ip', '/sbin/ip', '/usr/bin/ip', '/bin/ip'];
    private const SKIP_ROUTE_TYPES = ['default', 'local', 'broadcast', 'unreachable', 'blackhole', 'prohibit', 'throw', 'multicast', 'anycast', 'nat'];
    private static ?array $cache = null;
    private static ?array $networkCache = null;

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

    /**
     * This host's IPv4 interface addresses (CIDR, so the on-link network is known) and its non-default
     * IPv4 routes from every routing table (Tailscale keeps its routes in table 52). The server uses
     * them to decide, per subnet, whether this node looks at the subnet from inside or from outside.
     *
     * @return array{addresses: list<string>, routes: list<string>}
     */
    public static function network(): array
    {
        if (self::$networkCache !== null && self::$networkCache['until'] > time()) {
            return self::$networkCache['value'];
        }
        $ip = null;
        foreach (self::IP_PATHS as $candidate) {
            if (is_file($candidate) && is_executable($candidate)) {
                $ip = $candidate;
                break;
            }
        }
        $addresses = [];
        $routes = [];
        if ($ip !== null) {
            foreach (self::lines([$ip, '-o', '-4', 'addr', 'show']) as $line) {
                if (preg_match('/\binet (\d+\.\d+\.\d+\.\d+\/\d+)\b.*\bscope (\w+)/', $line, $m) && $m[2] !== 'host') {
                    $addresses[$m[1]] = true;
                }
            }
            foreach (self::lines([$ip, '-4', 'route', 'show', 'table', 'all']) as $line) {
                $dest = strtok(trim($line), ' ');
                if ($dest === false || in_array($dest, self::SKIP_ROUTE_TYPES, true)) {
                    continue;
                }
                if (filter_var($dest, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $dest .= '/32';
                }
                if (preg_match('/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/', $dest, $m) && filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && (int) $m[2] >= 8 && (int) $m[2] <= 32) {
                    $routes[$dest] = true;
                }
            }
        } elseif (function_exists('net_get_interfaces')) {
            foreach ((array) net_get_interfaces() as $iface) {
                foreach ($iface['unicast'] ?? [] as $u) {
                    $addr = (string) ($u['address'] ?? '');
                    $mask = (string) ($u['netmask'] ?? '');
                    if (!filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || str_starts_with($addr, '127.') || !filter_var($mask, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                        continue;
                    }
                    $addresses[$addr . '/' . substr_count(decbin(ip2long($mask) & 0xFFFFFFFF), '1')] = true;
                }
            }
        }
        $routes = array_keys($routes);
        usort($routes, static fn (string $a, string $b): int => (int) explode('/', $a)[1] <=> (int) explode('/', $b)[1] ?: strcmp($a, $b));
        $value = [
            'addresses' => array_slice(array_keys($addresses), 0, self::NETWORK_MAX),
            'routes' => array_slice($routes, 0, self::NETWORK_MAX),
        ];
        self::$networkCache = ['until' => time() + self::NETWORK_TTL, 'value' => $value];
        return $value;
    }

    /** @return list<string> */
    private static function lines(array $cmd): array
    {
        $proc = @proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        if (!is_resource($proc)) {
            return [];
        }
        $out = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        proc_close($proc);
        return array_filter(explode("\n", $out), static fn (string $l): bool => trim($l) !== '');
    }
}
