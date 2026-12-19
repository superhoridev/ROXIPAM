<?php

namespace App\Scanner;

final class ScanProfile
{
    public const TIMING = ['0', '1', '2', '3', '4', '5'];
    public const TECHNIQUES = ['-sT', '-sS', '-sA', '-sN', '-sF', '-sX'];
    public const PING_MODES = ['none', 'icmp', 'tcp-syn', 'tcp-ack'];
    /** Techniques whose results separate open from closed/filtered; ACK, NULL, FIN and Xmas scans never report "open". */
    public const STATE_TECHNIQUES = ['-sT', '-sS'];

    public const PORT_PRESETS = [
        'common'  => '21,22,25,53,80,110,143,443,465,993,995,3306,5432,27017',
        'service' => '135,139,445,3389,4085,8006,8080,9090',
        'game'    => '25565,19132,27015,7777,30120,28015,2456,2457',
        'web'     => '80,443,8080,8443,8000,8888',
        'db'      => '3306,5432,1433,1521,6379,27017,5984,9200',
        'full'    => '1-65535',
        'top100'  => '',
        'top1000' => '',
    ];

    public static function normalize(array $in): array
    {
        $p = [];

        $ping = strtolower((string) ($in['ping'] ?? 'disable'));
        $p['ping'] = in_array($ping, self::PING_MODES, true) ? $ping : 'disable';
        if (!in_array($p['ping'], self::PING_MODES, true)) {
            $p['ping'] = 'disable';
        }

        $tech = (string) ($in['technique'] ?? '-sT');
        $p['technique'] = in_array($tech, self::TECHNIQUES, true) ? $tech : '-sT';

        $timing = (string) ($in['timing'] ?? '4');
        $p['timing'] = in_array($timing, self::TIMING, true) ? $timing : '4';

        $p['service_detection'] = !empty($in['service_detection']);
        $intensity = (int) ($in['version_intensity'] ?? 2);
        $p['version_intensity'] = max(0, min(9, $intensity));

        $p['os_detection'] = !empty($in['os_detection']);
        $p['no_dns'] = !empty($in['no_dns']);

        $portPreset = (string) ($in['port_preset'] ?? 'common');
        if (!array_key_exists($portPreset, self::PORT_PRESETS)) {
            $portPreset = 'common';
        }
        $p['port_preset'] = $portPreset;
        $p['custom_ports'] = self::sanitizePortList((string) ($in['custom_ports'] ?? ''));

        $hostTimeout = (int) ($in['host_timeout'] ?? 5);
        $p['host_timeout'] = max(1, min(60, $hostTimeout));

        $retries = (int) ($in['max_retries'] ?? 2);
        $p['max_retries'] = max(0, min(5, $retries));

        return $p;
    }

    public static function sanitizePortList(string $ports): string
    {
        $ports = trim($ports);
        if ($ports === '') {
            return '';
        }
        $out = [];
        foreach (explode(',', $ports) as $token) {
            $token = trim($token);
            if ($token === '') {
                continue;
            }
            if (preg_match('/^\d{1,5}$/', $token)) {
                if ((int) $token >= 1 && (int) $token <= 65535) {
                    $out[] = $token;
                }
            } elseif (preg_match('/^(\d{1,5})-(\d{1,5})$/', $token, $m)) {
                $lo = (int) $m[1];
                $hi = (int) $m[2];
                if ($lo >= 1 && $hi <= 65535 && $lo <= $hi) {
                    $out[] = "{$lo}-{$hi}";
                }
            }
        }
        return implode(',', array_slice($out, 0, 200));
    }

    public static function resolvePorts(array $p): string
    {
        if ($p['custom_ports'] !== '') {
            return $p['custom_ports'];
        }
        $preset = $p['port_preset'];
        if ($preset === 'top100' || $preset === 'top1000') {
            return '';
        }
        return self::PORT_PRESETS[$preset] ?? self::PORT_PRESETS['common'];
    }

    public static function buildArgs(array $p, string $xmlFile, array $targets): array
    {
        $args = ['-oX', $xmlFile, '-T' . $p['timing']];

        switch ($p['ping']) {
            case 'none':
                $args[] = '-Pn';
                break;
            case 'icmp':
                $args[] = '-PE';
                break;
            case 'tcp-syn':
                $args[] = '-PS';
                break;
            case 'tcp-ack':
                $args[] = '-PA';
                break;
            default:
                $args[] = '-Pn';
        }

        $args[] = $p['technique'];

        if ($p['service_detection']) {
            $args[] = '-sV';
            $args[] = '--version-intensity';
            $args[] = (string) $p['version_intensity'];
        }
        if ($p['os_detection']) {
            $args[] = '-O';
        }
        if ($p['no_dns']) {
            $args[] = '-n';
        }

        $preset = $p['port_preset'];
        if ($p['custom_ports'] === '' && $preset === 'top100') {
            $args[] = '--top-ports';
            $args[] = '100';
        } elseif ($p['custom_ports'] === '' && $preset === 'top1000') {
            $args[] = '--top-ports';
            $args[] = '1000';
        } else {
            $ports = self::resolvePorts($p);
            if ($ports !== '') {
                $args[] = '-p';
                $args[] = $ports;
            }
        }

        $args[] = '--host-timeout';
        $args[] = $p['host_timeout'] . 'm';
        $args[] = '--max-retries';
        $args[] = (string) $p['max_retries'];
        if (isset($p['max_rate'])) {
            $args[] = '--max-rate';
            $args[] = (string) $p['max_rate'];
        }

        return array_merge($args, $targets);
    }

    /**
     * The profile slowed down for a retry after the target blocked or rate-limited the first run,
     * like the built-in scan types' stealth retry: at most -T2, 10 packets a second, one retry and
     * version intensity 1. Ports, technique and detection options stay as the user chose them.
     */
    public static function stealthy(array $p): array
    {
        $p['timing'] = (string) min((int) $p['timing'], 2);
        $p['max_retries'] = min((int) $p['max_retries'], 1);
        $p['version_intensity'] = min((int) $p['version_intensity'], 1);
        $p['max_rate'] = 10;
        return $p;
    }

    /**
     * The profile without anything that needs raw sockets: a TCP connect scan, no OS detection and
     * no raw-packet host discovery. Used when nmap on this host turns out not to be privileged.
     */
    public static function unprivileged(array $p): array
    {
        $p['technique'] = '-sT';
        $p['os_detection'] = false;
        $p['ping'] = 'none';
        return $p;
    }

    public static function describe(array $p): string
    {
        $bits = [];
        $bits[] = 'nmap ' . $p['technique'];
        $bits[] = '-T' . $p['timing'];
        if ($p['service_detection']) {
            $bits[] = '-sV (intensity ' . $p['version_intensity'] . ')';
        }
        if ($p['os_detection']) {
            $bits[] = '-O';
        }
        $bits[] = 'ports: ' . ($p['custom_ports'] !== '' ? $p['custom_ports'] : $p['port_preset']);
        $bits[] = 'ping: ' . $p['ping'];
        return implode('  ', $bits);
    }

    /**
     * The TCP ports a job's nmap run covered, as sorted [from, to] ranges, or null when that cannot be
     * known (a --top-ports preset and no readable nmap-services file). Empty for techniques that
     * cannot tell open from closed, so their empty port lists never count as "closed from outside".
     *
     * @return list<array{0: int, 1: int}>|null
     */
    public static function coveredTcpPorts(string $scanType, ?array $params): ?array
    {
        if ($scanType === 'custom' && $params !== null && !in_array($params['technique'], self::STATE_TECHNIQUES, true)) {
            return [];
        }
        if ($scanType !== 'custom' || $params === null) {
            return self::parseRanges(Scanner::plannedPorts($scanType));
        }
        $spec = self::resolvePorts($params);
        if ($spec !== '') {
            return self::parseRanges($spec);
        }
        $top = $params['port_preset'] === 'top100' ? 100 : 1000;
        $ports = self::topTcpPorts($top);
        return $ports === null ? null : self::parseRanges(implode(',', $ports));
    }

    /** @return list<array{0: int, 1: int}> */
    public static function parseRanges(string $spec): array
    {
        $ranges = [];
        foreach (explode(',', $spec) as $token) {
            $token = trim($token);
            if (preg_match('/^(\d{1,5})(?:-(\d{1,5}))?$/', $token, $m)) {
                $lo = (int) $m[1];
                $hi = isset($m[2]) ? (int) $m[2] : $lo;
                if ($lo >= 1 && $hi <= 65535 && $lo <= $hi) {
                    $ranges[] = [$lo, $hi];
                }
            }
        }
        return self::mergeRanges($ranges);
    }

    /** @return list<array{0: int, 1: int}> */
    public static function mergeRanges(array $ranges): array
    {
        usort($ranges, static fn (array $a, array $b): int => $a[0] <=> $b[0]);
        $out = [];
        foreach ($ranges as [$lo, $hi]) {
            $last = count($out) - 1;
            if ($last >= 0 && $lo <= $out[$last][1] + 1) {
                $out[$last][1] = max($out[$last][1], $hi);
            } else {
                $out[] = [$lo, $hi];
            }
        }
        return $out;
    }

    public static function rangesContain(array $ranges, int $port): bool
    {
        foreach ($ranges as [$lo, $hi]) {
            if ($port >= $lo && $port <= $hi) {
                return true;
            }
        }
        return false;
    }

    public static function rangesToString(array $ranges): string
    {
        return implode(',', array_map(static fn (array $r): string => $r[0] === $r[1] ? (string) $r[0] : "{$r[0]}-{$r[1]}", $ranges));
    }

    /** nmap's --top-ports N set, read from nmap-services the way nmap ranks it (by open frequency). */
    private static function topTcpPorts(int $n): ?array
    {
        $candidates = array_filter([
            (string) env('NMAP_SERVICES', ''),
            dirname((string) env('NMAP_PATH', '/usr/bin/nmap'), 2) . '/share/nmap/nmap-services',
            '/usr/share/nmap/nmap-services',
            '/usr/local/share/nmap/nmap-services',
        ]);
        foreach ($candidates as $file) {
            if (!is_readable($file)) {
                continue;
            }
            $freq = [];
            foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
                if ($line[0] !== '#' && preg_match('/^\S+\s+(\d+)\/tcp\s+([0-9.]+)/', $line, $m)) {
                    $freq[(int) $m[1]] = max($freq[(int) $m[1]] ?? 0.0, (float) $m[2]);
                }
            }
            if ($freq === []) {
                continue;
            }
            arsort($freq);
            return array_slice(array_keys($freq), 0, $n);
        }
        return null;
    }
}
