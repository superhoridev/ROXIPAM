<?php

namespace App\Deploy;

/** Reads the main server's own tailnet identity from the local tailscaled. */
final class Tailnet
{
    public static function binary(): string
    {
        $configured = trim((string) env('TAILSCALE_PATH', ''));
        if ($configured !== '') {
            return $configured;
        }
        foreach (explode(':', (string) (getenv('PATH') ?: '') . ':/usr/bin:/usr/local/bin:/usr/sbin') as $dir) {
            if ($dir !== '' && is_executable($dir . '/tailscale')) {
                return $dir . '/tailscale';
            }
        }
        return '/usr/bin/tailscale';
    }

    /** @return array{available:bool, ip:?string, dns_name:?string, url:?string, error:?string} */
    public static function detect(): array
    {
        $bin = self::binary();
        $out = ['available' => false, 'ip' => null, 'dns_name' => null, 'url' => null, 'error' => null];
        if (!is_executable($bin)) {
            $out['error'] = "tailscale not found ({$bin}); set TAILSCALE_PATH";
            return $out;
        }
        [$code, $json, $err] = self::run([$bin, 'status', '--json']);
        $status = $code === 0 ? json_decode($json, true) : null;
        if (is_array($status)) {
            $self = $status['Self'] ?? [];
            $dns = rtrim((string) ($self['DNSName'] ?? ''), '.');
            $out['dns_name'] = $dns !== '' ? $dns : null;
            foreach ((array) ($self['TailscaleIPs'] ?? []) as $ip) {
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $out['ip'] = $ip;
                    break;
                }
            }
            if (($status['BackendState'] ?? 'Running') !== 'Running') {
                $out['error'] = 'tailscaled is ' . ($status['BackendState'] ?? 'not running');
            }
        }
        if ($out['ip'] === null) {
            [$code, $ipOut, $ipErr] = self::run([$bin, 'ip', '-4']);
            $ip = trim(strtok($ipOut, "\n") ?: '');
            if ($code === 0 && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $out['ip'] = $ip;
            } elseif ($out['error'] === null) {
                $out['error'] = trim($ipErr ?: $err) ?: 'tailscale did not report an address';
            }
        }
        $host = $out['dns_name'] ?? $out['ip'];
        if ($host !== null) {
            $out['available'] = true;
            $out['url'] = 'http://' . $host;
        }
        return $out;
    }

    /** @return array{0:int,1:string,2:string} */
    private static function run(array $cmd): array
    {
        if (is_executable('/usr/bin/timeout')) {
            array_unshift($cmd, '/usr/bin/timeout', '5');
        }
        $proc = @proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) {
            return [127, '', 'could not run tailscale'];
        }
        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return [proc_close($proc), $stdout, $stderr];
    }

    public static function isPolicyDenied(string $text): bool
    {
        return (bool) preg_match('/policy does not permit|not permitted by (the )?tailnet policy|tailnet policy/i', $text);
    }
}
