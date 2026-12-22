<?php

namespace App\Scanner;

use App\Hypervisor\GuestAlerts;
use App\Support\Audit;
use App\Support\Database;
use App\Support\IpUtils;
use App\Support\Tenant;
use App\Support\Utf8;

final class Scanner
{
    private static array $nmapOutputBuffer = [];

    private const VERIFY_PORTS = [
        ['port' => 22,   'service' => 'ssh'],
        ['port' => 80,   'service' => 'http'],
        ['port' => 443,  'service' => 'https'],
        ['port' => 3389, 'service' => 'rdp'],
        ['port' => 5985, 'service' => 'winrm'],
        ['port' => 8006, 'service' => 'proxmox'],
        ['port' => 8080, 'service' => 'http-alt'],
    ];

    private static function concurrentTcpProbe(array $pairs, int $timeoutMs = 2000): array
    {
        $results = [];
        $sockets = [];
        $meta = [];
        $timeout = $timeoutMs / 1000;

        foreach ($pairs as $p) {
            $key = "{$p['ip']}:{$p['port']}";
            $errno = 0;
            $errstr = '';
            $sock = @stream_socket_client(
                "tcp://{$p['ip']}:{$p['port']}",
                $errno,
                $errstr,
                $timeout,
                STREAM_CLIENT_ASYNC_CONNECT | STREAM_CLIENT_CONNECT
            );
            $results[$key] = ['connected' => false, 'banner' => null, 'latencyMs' => null, 'service' => $p['service'], 'port' => $p['port']];
            if ($sock) {
                stream_set_blocking($sock, false);
                $sockets[$key] = $sock;
                $meta[$key] = ['ip' => $p['ip'], 'port' => $p['port'], 'service' => $p['service'], 'start' => microtime(true), 'connectedAt' => null];
            }
        }

        $deadline = microtime(true) + $timeout + 1.6;
        while (!empty($sockets) && microtime(true) < $deadline) {
            $read = $write = [];
            foreach ($sockets as $key => $sock) {
                if ($meta[$key]['connectedAt'] === null) {
                    $write[$key] = $sock;
                } else {
                    $read[$key] = $sock;
                }
            }
            if (empty($read) && empty($write)) {
                break;
            }
            $except = null;
            $r = $read;
            $w = $write;
            $ready = @stream_select($r, $w, $except, 0, 300_000);
            if ($ready === false) {
                break;
            }

            foreach ($w as $sock) {
                $key = array_search($sock, $sockets, true);
                if ($key === false) {
                    continue;
                }

                $meta[$key]['connectedAt'] = microtime(true);
                $latency = (int) round(($meta[$key]['connectedAt'] - $meta[$key]['start']) * 1000);
                $results[$key]['connected'] = true;
                $results[$key]['latencyMs'] = $latency;
            }

            foreach ($r as $sock) {
                $key = array_search($sock, $sockets, true);
                if ($key === false) {
                    continue;
                }
                $data = @fread($sock, 256);
                if ($data !== false && $data !== '') {
                    $results[$key]['banner'] = trim(substr($data, 0, 256));
                }

                @fclose($sock);
                unset($sockets[$key]);
            }

            $now = microtime(true);
            foreach ($sockets as $key => $sock) {
                if ($meta[$key]['connectedAt'] !== null && ($now - $meta[$key]['connectedAt']) > 1.5) {
                    @fclose($sock);
                    unset($sockets[$key]);
                }
            }
        }

        foreach ($sockets as $sock) {
            @fclose($sock);
        }

        return $results;
    }

    private static function icmpPing(string $ip): array
    {
        $ping = (string) env('PING_PATH', '/bin/ping');
        $cmd = [$ping, '-c', '3', '-W', '2', $ip];
        $out = self::runProcess($cmd, 10);
        if ($out !== null && preg_match('/time[=<](\d+\.?\d*)/i', $out, $m)) {
            return ['up' => true, 'latency' => (int) round((float) $m[1])];
        }
        return ['up' => false, 'latency' => null];
    }

    private static function runLayer2(array $ips): array
    {
        $results = [];
        $batchSize = 30;

        for ($i = 0; $i < count($ips); $i += $batchSize) {
            $chunk = array_slice($ips, $i, $batchSize);

            $pairs = [];
            foreach ($chunk as $ip) {
                foreach (self::VERIFY_PORTS as $vp) {
                    $pairs[] = ['ip' => $ip, 'port' => $vp['port'], 'service' => $vp['service']];
                }
            }
            $tcp = self::concurrentTcpProbe($pairs, 2000);

            foreach ($chunk as $ip) {
                $portResults = [];
                $scoreFromTcp = 0;
                $bestLatency = null;

                foreach (self::VERIFY_PORTS as $vp) {
                    $res = $tcp["{$ip}:{$vp['port']}"] ?? null;
                    if (!$res || !$res['connected']) {
                        continue;
                    }
                    if ($res['banner'] !== null && $res['banner'] !== '') {
                        $scoreFromTcp += 25;
                        $portResults[] = ['port' => $vp['port'], 'service' => $vp['service'], 'banner' => $res['banner'], 'hasBanner' => true];
                    } else {
                        $scoreFromTcp += 5;
                        $portResults[] = ['port' => $vp['port'], 'service' => $vp['service'], 'banner' => null, 'hasBanner' => false];
                    }
                    if ($res['latencyMs'] !== null && ($bestLatency === null || $res['latencyMs'] < $bestLatency)) {
                        $bestLatency = $res['latencyMs'];
                    }
                }

                $bannerCount = count(array_filter($portResults, fn ($p) => $p['hasBanner']));
                $connectOnly = count($portResults) - $bannerCount;
                if ($bannerCount === 0 && $connectOnly >= 4) {
                    $scoreFromTcp = min($scoreFromTcp, 10);
                }

                $ping = self::icmpPing($ip);
                $scoreFromPing = $ping['up'] ? 30 : 0;
                if ($ping['latency'] !== null && ($bestLatency === null || $ping['latency'] < $bestLatency)) {
                    $bestLatency = $ping['latency'];
                }

                $results[$ip] = [
                    'up' => $bannerCount > 0 || $ping['up'],
                    'latency' => $bestLatency,
                    'openPorts' => $portResults,
                    'pingOk' => $ping['up'],
                    'scoreFromTcp' => $scoreFromTcp,
                    'scoreFromPing' => $scoreFromPing,
                ];
            }
        }

        return $results;
    }

    private static function confidenceScore(bool $nmapProvenUp, array $nmapPorts, bool $hasClosedPorts, ?array $layer2, int $atlasScore): int
    {
        $score = 0;
        if ($nmapProvenUp) {
            $score += 40;
        }
        foreach ($nmapPorts as $p) {
            if (!empty($p['product']) || !empty($p['version'])) {
                $score += 30;
                break;
            }
        }
        $unknown = array_filter($nmapPorts, fn ($p) => empty($p['product']) && empty($p['version']));
        $score += min(count($unknown) * 15, 30);
        if ($hasClosedPorts && count($nmapPorts) > 0) {
            $score += 5;
        }
        if ($layer2) {
            $score += ($layer2['scoreFromTcp'] ?? 0) + ($layer2['scoreFromPing'] ?? 0);
        }
        return $score + $atlasScore;
    }

    /** The scan types nmap is run with; anything else is refused before nmap starts. */
    public const SCAN_TYPES = ['quick', 'standard', 'deep', 'custom'];

    /**
     * Checks what nmap is about to be given: every target a plain IPv4 address (nothing that nmap
     * could read as an option), a known scan type, and a custom profile re-normalised so only
     * allowlisted values reach the command line. Throws instead of scanning anything else.
     *
     * @return array{0: list<string>, 1: string, 2: ?array}
     */
    public static function checkedScan(array $targets, string $scanType, ?array $customParams): array
    {
        if (!in_array($scanType, self::SCAN_TYPES, true)) {
            throw new \InvalidArgumentException('Unknown scan type');
        }
        foreach ($targets as $ip) {
            if (!is_string($ip) || !IpUtils::isValidIPv4($ip)) {
                throw new \InvalidArgumentException('Scan targets must be IPv4 addresses');
            }
        }
        $customParams = $scanType === 'custom' && $customParams !== null ? ScanProfile::normalize($customParams) : null;
        return [array_values($targets), $scanType, $customParams];
    }

    /**
     * $opts: 'nse' runs the fixed ServiceDetails script allowlist (Standard and Deep only),
     * 'privileged' lets Deep add OS detection and a UDP scan (only when this nmap has raw sockets).
     */
    private static function buildNmapArgs(array $targets, string $scanType, string $outDir, bool $retryStealth = false, ?array $customParams = null, array $opts = []): array
    {
        [$targets, $scanType, $customParams] = self::checkedScan($targets, $scanType, $customParams);
        $xmlFile = $outDir . '/nmap.xml';
        $normalFile = $outDir . '/nmap.txt';

        if ($scanType === 'custom' && $customParams !== null) {
            $args = ScanProfile::buildArgs($retryStealth ? ScanProfile::stealthy($customParams) : $customParams, $xmlFile, $targets);
            array_splice($args, 2, 0, ['-oN', $normalFile]);
            return ['args' => $args, 'xmlFile' => $xmlFile, 'normalFile' => $normalFile];
        }

        $timing = $retryStealth
            ? ['-T2', '--max-rate', '10', '--max-retries', '1']
            : ['-T4', '--max-retries', '2'];

        $ports = self::plannedPorts($scanType);
        $versionIntensity = match ($scanType) {
            'deep' => $retryStealth ? '1' : '9',
            'standard' => $retryStealth ? '1' : '5',
            default => '2',
        };
        $privileged = $scanType === 'deep' && !empty($opts['privileged']);
        $nse = !empty($opts['nse']) && in_array($scanType, ['standard', 'deep'], true);

        $extra = [];
        if ($privileged) {
            $extra = ['-sU', '-O', '--osscan-guess'];
            $ports = 'T:' . $ports . ',U:' . ServiceDetails::DEEP_UDP_PORTS;
        }
        if ($nse) {
            $extra = array_merge($extra, ServiceDetails::scriptArgs($privileged));
        }

        $args = array_merge(
            ['-oX', $xmlFile, '-oN', $normalFile],
            $timing,
            ['--host-timeout', $scanType === 'deep' ? '10m' : '5m', '-Pn', '-sT', '-sV', '--version-intensity', $versionIntensity],
            $extra,
            ['-p', $ports],
            $targets
        );
        return ['args' => $args, 'xmlFile' => $xmlFile, 'normalFile' => $normalFile];
    }

    /** The nmap -p list of the built-in (non-custom) scan types; 'deep-legacy' is what Deep scanned before COVERAGE_VERSION 2. */
    public static function plannedPorts(string $scanType): string
    {
        $commonPorts = '21,22,25,53,80,110,143,443,465,993,995,3306,5432,27017';
        $gamePorts = '25565,19132,27015,7777,30120,28015,2456,2457';
        $servicePorts = '135,139,445,3389,4085,8006,8080,9090';
        $ports = "{$commonPorts},{$servicePorts},{$gamePorts}";
        if ($scanType === 'deep') {
            return ScanProfile::rangesToString(ScanProfile::parseRanges($ports . ',' . self::LEGACY_DEEP_EXTRA . ',' . ServiceDetails::TOP_1000_TCP));
        }
        if ($scanType === 'deep-legacy') {
            return $ports . ',' . self::LEGACY_DEEP_EXTRA;
        }
        return $ports;
    }

    public static function argsNeedPrivilege(array $args): bool
    {
        $privilegedFlags = ['-sS', '-sA', '-sF', '-sN', '-sX', '-sU', '-O', '-PE', '-PP', '-PM', '-PS', '-PA', '-PO'];
        foreach ($args as $arg) {
            if (in_array($arg, $privilegedFlags, true)) {
                return true;
            }
        }
        return false;
    }

    private const KNOWN_PORTS = [
        22 => ['service' => 'ssh', 'product' => 'SSH'],
        80 => ['service' => 'http', 'product' => 'HTTP'],
        443 => ['service' => 'https', 'product' => 'HTTPS'],
        135 => ['service' => 'msrpc', 'product' => 'Microsoft RPC'],
        139 => ['service' => 'netbios', 'product' => 'NetBIOS'],
        445 => ['service' => 'smb', 'product' => 'SMB/CIFS'],
        3389 => ['service' => 'rdp', 'product' => 'Remote Desktop'],
        4085 => ['service' => 'virtualizor', 'product' => 'Virtualizor'],
        8006 => ['service' => 'proxmox', 'product' => 'Proxmox VE'],
        8080 => ['service' => 'http-alt', 'product' => 'HTTP Alt'],
        9090 => ['service' => 'webmin', 'product' => 'Webmin/Cockpit'],
        25565 => ['service' => 'minecraft', 'product' => 'Minecraft Server'],
        19132 => ['service' => 'minecraft-bedrock', 'product' => 'Minecraft Bedrock'],
        27015 => ['service' => 'source', 'product' => 'Source/Steam Server'],
        7777 => ['service' => 'terraria', 'product' => 'Terraria/ARK Server'],
        30120 => ['service' => 'fivem', 'product' => 'FiveM Server'],
        28015 => ['service' => 'rust', 'product' => 'Rust Server'],
        2456 => ['service' => 'valheim', 'product' => 'Valheim Server'],
        2457 => ['service' => 'valheim', 'product' => 'Valheim Server'],
    ];

    /**
     * The product names the scanner fills in from a port number alone, which say nothing about what
     * is really running there.
     *
     * @param list<array{port: string, product: string}> $customPorts
     * @return list<string>
     */
    public static function genericProducts(int $port, array $customPorts): array
    {
        $names = [self::KNOWN_PORTS[$port]['product'] ?? null];
        foreach ($customPorts as $cp) {
            [$from, $to] = array_map('intval', explode('-', $cp['port'] . '-' . $cp['port']));
            if ($port >= $from && $port <= $to) {
                $names[] = (string) $cp['product'];
            }
        }
        return array_values(array_filter($names, 'is_string'));
    }

    private static function parseNmapXml(string $xml, array $customPorts): array
    {
        $hosts = [];
        if (trim($xml) === '') {
            return $hosts;
        }
        $sx = @simplexml_load_string($xml);
        if ($sx === false || !isset($sx->host)) {
            return $hosts;
        }

        $customMap = [];
        $customRanges = [];
        foreach ($customPorts as $cp) {
            if (str_contains($cp['port'], '-')) {
                [$start, $end] = array_map('intval', explode('-', $cp['port']));
                $customRanges[] = ['start' => $start, 'end' => $end, 'service' => $cp['service'], 'product' => $cp['product']];
            } else {
                $pNum = (int) $cp['port'];
                $customMap[$pNum] = ['service' => $cp['service'], 'product' => $cp['product']];
                $customRanges[] = ['start' => $pNum, 'end' => $pNum, 'service' => $cp['service'], 'product' => $cp['product']];
            }
        }
        $customLookup = function (int $pNum) use ($customMap, $customRanges) {
            if (isset($customMap[$pNum])) {
                return $customMap[$pNum];
            }
            foreach ($customRanges as $r) {
                if ($pNum >= $r['start'] && $pNum <= $r['end']) {
                    return $r;
                }
            }
            return null;
        };

        $builtInSpecials = [22, 3389, 4085, 8006, 9090, 25565, 19132, 27015, 7777, 30120, 28015, 2456, 2457];

        foreach ($sx->host as $host) {
            $entry = [
                'ip' => '', 'hostname' => '', 'status' => 'free', 'os' => 'unknown',
                'ports' => [], 'latency' => null, 'scan_reason' => '',
                'nmapProvenUp' => false, 'hasClosedPorts' => false,
                'methods' => [], 'wrapped' => [], 'nmapScanned' => false, 'details' => [],
            ];

            if (isset($host->times['srtt'])) {
                $entry['latency'] = (int) round((int) $host->times['srtt'] / 1000);
            }
            $statusState = (string) ($host->status['state'] ?? '');
            $statusReason = (string) ($host->status['reason'] ?? '');
            $entry['scan_reason'] = $statusReason;

            foreach ($host->address as $addr) {
                if ((string) $addr['addrtype'] === 'ipv4') {
                    $entry['ip'] = (string) $addr['addr'];
                }
            }
            if ($statusState === 'up' && $statusReason !== 'user-set') {
                $entry['nmapProvenUp'] = true;
            }
            $entry['nmapScanned'] = $statusState === 'up' && (string) ($host['timedout'] ?? '') !== 'true';
            if (isset($host->hostnames->hostname)) {
                $hn = $host->hostnames->hostname;
                $first = is_iterable($hn) ? ($hn[0] ?? $hn) : $hn;
                if (isset($first['name'])) {
                    $entry['hostname'] = (string) $first['name'];
                }
            }

            if (isset($host->ports->port)) {
                foreach ($host->ports->port as $p) {
                    $state = (string) ($p->state['state'] ?? '');
                    $proto = (string) ($p['protocol'] ?? 'tcp');
                    if ($state === 'open' && in_array($proto, ['tcp', 'udp'], true)) {
                        $portNum = (int) $p['portid'];
                        $svc = $p->service ?? null;
                        $svcName = $svc ? (string) ($svc['name'] ?? '') : '';
                        $svcProduct = $svc ? (string) ($svc['product'] ?? '') : '';
                        $svcVersion = $svc ? (string) ($svc['version'] ?? '') : '';
                        $svcExtra = $svc ? (string) ($svc['extrainfo'] ?? '') : '';
                        $svcMethod = $svc ? (string) ($svc['method'] ?? '') : '';

                        $isTcpWrapped = $svcName === 'tcpwrapped';
                        if ($isTcpWrapped && $svcProduct === '' && $svcVersion === '') {
                            if ((string) ($p['protocol'] ?? 'tcp') === 'tcp') {
                                $entry['wrapped'][] = $portNum;
                            }
                            continue;
                        }
                        if ($proto === 'tcp') {
                            $entry['methods'][$portNum] = $svcMethod;
                        }
                        $isUnknown = $svcName === '' || $svcName === 'unknown' || $isTcpWrapped;
                        $known = $customLookup($portNum) ?? (self::KNOWN_PORTS[$portNum] ?? null);
                        $isSpecial = in_array($portNum, $builtInSpecials, true);
                        foreach ($customRanges as $r) {
                            if ($portNum >= $r['start'] && $portNum <= $r['end']) {
                                $isSpecial = true;
                            }
                        }
                        $isKnownSpecial = !$isUnknown && $known && $isSpecial;

                        $entry['ports'][] = [
                            'port' => $portNum,
                            'proto' => $proto,
                            'service' => ServiceDetails::clean($isKnownSpecial ? $known['service'] : ($svcName !== '' ? $svcName : ($known['service'] ?? 'unknown')), 64),
                            'product' => ServiceDetails::clean($isKnownSpecial ? ($svcProduct !== '' ? $svcProduct : $known['product']) : $svcProduct, 160),
                            'version' => ServiceDetails::clean($svcVersion, 120),
                            'extrainfo' => ServiceDetails::clean($svcExtra, 200),
                        ] + ServiceDetails::fromNmapPort($p);
                    } elseif ($state === 'closed') {
                        $entry['hasClosedPorts'] = true;
                    }
                }
            }

            $entry['details'] = ServiceDetails::fromNmapHost($host);
            $entry['os'] = self::detectOs($entry['ports'], $entry['details']);

            if ($entry['ip'] !== '') {
                $hosts[] = $entry;
            }
        }

        return $hosts;
    }

    /**
     * The OS key for a host, from the most reliable evidence first: Proxmox's own port, what the
     * services themselves report (operating system CPEs, the ostype nmap read from a banner, product
     * strings such as "OpenSSH 9.6p1 Ubuntu", SMB and HTTP server headers), nmap's OS match when it
     * is at least 85% sure, then which ports are open, then a weaker OS match. A later reading only
     * replaces an earlier one when it is a more specific kind of it (Linux, then Ubuntu).
     */
    public static function detectOs(array $ports, array $details): string
    {
        $cands = [];
        $portNums = array_map('intval', array_column(array_filter($ports, static fn ($p) => ($p['proto'] ?? 'tcp') === 'tcp'), 'port'));
        $allText = strtolower(implode(' ', array_map(static fn ($p) => ($p['service'] ?? '') . ' ' . ($p['product'] ?? ''), $ports)));
        if (str_contains($allText, 'proxmox') || in_array(8006, $portNums, true)) {
            $cands[] = 'proxmox';
        }
        foreach (ServiceDetails::osHints($ports, $details) as $hint) {
            $cands[] = OsCatalog::detect($hint);
        }
        $weak = [];
        foreach ($details['os_matches'] ?? [] as $i => $m) {
            $read = OsCatalog::detect($m['name'] . ' ' . implode(' ', $m['cpe'] ?? []) . ' ' . implode(' ', $m['classes'] ?? []));
            if ($i === 0 && ($m['accuracy'] ?? 0) >= 85) {
                $cands[] = $read;
            } else {
                $weak[] = $read;
            }
        }
        if (in_array(4085, $portNums, true)) {
            $cands[] = 'linux';
        } elseif (array_intersect([3389, 445, 135, 5985], $portNums)) {
            $cands[] = 'windows';
        } elseif (in_array(22, $portNums, true)) {
            $cands[] = 'linux';
        }
        return OsCatalog::best(...array_filter([...$cands, ...$weak], 'is_string'));
    }

    /**
     * nmap runs as the worker or agent user with file capabilities on the binary, never through sudo
     * (a sudoers rule for nmap is root for whoever may use it: NSE scripts and output options run
     * and write as root). Raw-socket scans get --privileged so nmap uses those capabilities.
     */
    private static function runNmap(int $jobId, array $chunk, string $scanType, bool $retryStealth, ?array $customParams, array $opts = []): string
    {
        $outDir = self::privateTempDir('roxipam-nmap-');
        try {
            ['args' => $args, 'xmlFile' => $xmlFile, 'normalFile' => $normalFile] = self::buildNmapArgs($chunk, $scanType, $outDir, $retryStealth, $customParams, $opts);
            $nmap = (string) env('NMAP_PATH', '/usr/bin/nmap');

            if (filter_var(env('NMAP_SUDO', false), FILTER_VALIDATE_BOOLEAN)) {
                self::warnNmapSudo();
            }
            $command = array_merge([$nmap], self::argsNeedPrivilege($args) ? ['--privileged'] : [], $args);
            echo "[Scan {$jobId}] Chunk running: " . implode(' ', $command) . "\n";

            [$code, $stderr] = self::runProcessRaw($command, $scanType === 'deep' ? 1500 : 600);

            $xmlOutput = is_file($xmlFile) && !is_link($xmlFile) ? (string) @file_get_contents($xmlFile) : '';
            $normalOutput = is_file($normalFile) && !is_link($normalFile) ? (string) @file_get_contents($normalFile) : '';
        } finally {
            self::removeTree($outDir);
        }
        if (trim($normalOutput) !== '') {
            self::appendNmapOutput($jobId, $normalOutput);
        }

        if ($customParams !== null && self::argsNeedPrivilege($args) && self::lacksRawSockets((string) $stderr)) {
            // This nmap cannot open raw sockets (no file capabilities, e.g. an agent whose nmap
            // copy lost them): run the chunk again as a TCP connect scan instead of failing it.
            $note = '[ROXIPAM] nmap could not open raw sockets on this node, so the chunk ran again as a TCP connect scan (-sT) without OS detection or raw-packet host discovery.';
            echo "[Scan {$jobId}] {$note}\n";
            self::appendNmapOutput($jobId, $note);
            return self::runNmap($jobId, $chunk, $scanType, $retryStealth, ScanProfile::unprivileged(ScanProfile::normalize($customParams)), $opts);
        }
        if ($customParams === null && !empty($opts['privileged']) && self::argsNeedPrivilege($args) && self::lacksRawSockets((string) $stderr)) {
            $note = '[ROXIPAM] nmap could not open raw sockets on this node, so the chunk ran again without OS detection and the UDP scan.';
            echo "[Scan {$jobId}] {$note}\n";
            self::appendNmapOutput($jobId, $note);
            return self::runNmap($jobId, $chunk, $scanType, $retryStealth, null, ['privileged' => false] + $opts);
        }
        if (!empty($opts['nse']) && in_array('--script', $args, true) && $xmlOutput === '' && ServiceDetails::nseFailed((string) $stderr)) {
            $note = '[ROXIPAM] nmap could not start its service metadata scripts on this node, so the chunk ran again without them.';
            echo "[Scan {$jobId}] {$note}\n";
            self::appendNmapOutput($jobId, $note . ' ' . ServiceDetails::clean($stderr, 300));
            return self::runNmap($jobId, $chunk, $scanType, $retryStealth, $customParams, ['nse' => false] + $opts);
        }

        if ($code !== 0 && $xmlOutput === '') {
            $err = $stderr ?: "nmap exited with code {$code}";
            $lc = strtolower($err);
            $retryable = !$retryStealth && (str_contains($lc, 'too many') || str_contains($lc, 'refused') || str_contains($lc, 'blocked') || str_contains($lc, 'connection') || str_contains($lc, 'timeout'));
            if ($retryable) {
                echo "[Scan {$jobId}] Target blocked/limited - retrying stealthily...\n";
                return self::runNmap($jobId, $chunk, $scanType, true, $customParams, $opts);
            }
            throw new \RuntimeException($err);
        }

        return $xmlOutput;
    }

    public static function localContext(): array
    {
        return [
            'customPorts' => Database::all('SELECT port, service, product FROM custom_ports WHERE tenant_id = @tenant'),
            'previousState' => static function (array $chunk): array {
                $preScan = [];
                foreach ($chunk as $ip) {
                    $rec = Database::get('SELECT id, ip, status, os, os_source FROM ip_addresses WHERE tenant_id = @tenant AND ip = ?', [$ip]);
                    if ($rec) {
                        $preScan[$rec['ip']] = $rec;
                    }
                }
                return $preScan;
            },
            'atlas' => true,
            'nse' => \App\Support\Settings::bool(self::NSE_SETTING, true),
            'privileged' => (bool) (NodeInfo::capabilities()['privileged'] ?? false),
        ];
    }

    /** Tenant setting: run the service metadata scripts (ServiceDetails::TCP_SCRIPTS) in Standard and Deep scans. */
    public const NSE_SETTING = 'scan_nse_metadata';

    /** At most this many open TCP ports per host get a banner read (a tarpit answers on all of them). */
    private const BANNER_PORTS_PER_HOST = 64;

    /**
     * Reads what each open TCP port nmap found says first (SSH, SMTP, FTP, databases...), on a short
     * connection that sends nothing, and stores it as the port's info.banner. Ports already read
     * by layer 2 reuse that banner.
     */
    private static function readBanners(array &$hosts, array $layer2): void
    {
        $pairs = [];
        foreach ($hosts as $h) {
            $n = 0;
            foreach ($h['ports'] as $p) {
                if (($p['proto'] ?? 'tcp') !== 'tcp' || isset($layer2[$h['ip']]) && self::layer2Banner($layer2[$h['ip']], (int) $p['port']) !== null) {
                    continue;
                }
                if (++$n > self::BANNER_PORTS_PER_HOST) {
                    break;
                }
                $pairs[] = ['ip' => $h['ip'], 'port' => (int) $p['port'], 'service' => (string) ($p['service'] ?? '')];
            }
        }
        $read = [];
        foreach (array_chunk($pairs, 128) as $batch) {
            $read += self::concurrentTcpProbe($batch, 2000);
        }
        foreach ($hosts as &$h) {
            foreach ($h['ports'] as &$p) {
                if (($p['proto'] ?? 'tcp') !== 'tcp') {
                    continue;
                }
                $raw = isset($layer2[$h['ip']]) ? self::layer2Banner($layer2[$h['ip']], (int) $p['port']) : null;
                $raw ??= $read["{$h['ip']}:{$p['port']}"]['banner'] ?? null;
                $banner = $raw !== null ? ServiceDetails::banner($raw) : '';
                if ($banner !== '') {
                    $p['info'] = ['banner' => $banner] + ($p['info'] ?? []);
                }
            }
            unset($p);
        }
        unset($h);
    }

    private static function layer2Banner(array $l2, int $port): ?string
    {
        foreach ($l2['openPorts'] ?? [] as $lp) {
            if ((int) $lp['port'] === $port && $lp['hasBanner']) {
                return (string) $lp['banner'];
            }
        }
        return null;
    }

    public static function observeChunk(int $jobId, array $chunk, string $scanType, ?array $customParams, array $context): array
    {
        $opts = ['nse' => ($context['nse'] ?? false) === true, 'privileged' => ($context['privileged'] ?? false) === true];
        $xmlOutput = self::runNmap($jobId, $chunk, $scanType, false, $customParams, $opts);

        $completedAt = gmdate('Y-m-d H:i:s');

        $hosts = self::parseNmapXml($xmlOutput, $context['customPorts'] ?? []);
        echo "[Scan {$jobId}] Layer 1 (nmap): parsed " . count($hosts) . " hosts\n";

        $preScan = isset($context['previousState']) ? ($context['previousState'])($chunk) : [];

        $layer2 = self::runLayer2($chunk);
        echo "[Scan {$jobId}] Layer 2 (TCP+ping): verified " . count($layer2) . " IPs\n";

        $scannedSet = array_fill_keys(array_column($hosts, 'ip'), true);
        $serviceMap = [22 => 'ssh', 80 => 'http', 443 => 'https', 3389 => 'rdp', 5985 => 'winrm', 8006 => 'proxmox', 8080 => 'http-alt'];

        foreach ($chunk as $ip) {
            $l2 = $layer2[$ip] ?? null;
            if (!$l2 || !$l2['up']) {
                continue;
            }
            if (!isset($scannedSet[$ip])) {
                $l2Ports = [];
                foreach ($l2['openPorts'] as $p) {
                    if ($p['hasBanner']) {
                        $l2Ports[] = ['port' => $p['port'], 'proto' => 'tcp', 'service' => $serviceMap[$p['port']] ?? $p['service'] ?? 'unknown', 'product' => '', 'version' => '', 'extrainfo' => ''];
                    }
                }
                $l2PortNums = array_column($l2['openPorts'], 'port');
                $inferredOs = 'unknown';
                if (in_array(8006, $l2PortNums, true)) {
                    $inferredOs = 'proxmox';
                } elseif (in_array(3389, $l2PortNums, true) || in_array(5985, $l2PortNums, true)) {
                    $inferredOs = 'windows';
                } elseif (in_array(22, $l2PortNums, true)) {
                    $inferredOs = 'linux';
                }
                $hosts[] = ['ip' => $ip, 'hostname' => '', 'status' => 'free', 'os' => $inferredOs, 'ports' => $l2Ports, 'latency' => $l2['latency'], 'scan_reason' => 'layer2-discovery', 'nmapProvenUp' => false, 'hasClosedPorts' => false];
                $scannedSet[$ip] = true;
            } else {
                foreach ($hosts as &$h) {
                    if ($h['ip'] === $ip) {
                        $existingNums = array_column($h['ports'], 'port');
                        foreach ($l2['openPorts'] as $l2p) {
                            if ($l2p['hasBanner'] && !in_array($l2p['port'], $existingNums, true)) {
                                $h['ports'][] = ['port' => $l2p['port'], 'proto' => 'tcp', 'service' => $serviceMap[$l2p['port']] ?? $l2p['service'] ?? 'unknown', 'product' => '', 'version' => '', 'extrainfo' => ''];
                            }
                        }
                        if ($l2['latency'] !== null && ($h['latency'] === null || $l2['latency'] < $h['latency'])) {
                            $h['latency'] = $l2['latency'];
                        }
                    }
                }
                unset($h);
            }
        }

        $udp = UdpScanner::scan($chunk, 1500);
        foreach ($hosts as &$h) {
            foreach ($udp[$h['ip']] ?? [] as $uport) {
                $have = null;
                foreach ($h['ports'] as $i => $p) {
                    if (($p['proto'] ?? 'tcp') === 'udp' && (int) $p['port'] === (int) $uport['port']) {
                        $have = $i;
                    }
                }
                if ($have === null) {
                    $h['ports'][] = $uport;
                } elseif (!empty($uport['info'])) {
                    $h['ports'][$have]['info'] = ($h['ports'][$have]['info'] ?? []) + $uport['info'];
                }
            }
        }
        unset($h);
        self::readBanners($hosts, $layer2);
        foreach ($chunk as $ip) {
            if (!empty($udp[$ip]) && !isset($scannedSet[$ip])) {
                $hosts[] = ['ip' => $ip, 'hostname' => '', 'status' => 'free', 'os' => 'linux', 'ports' => $udp[$ip], 'latency' => null, 'scan_reason' => 'udp-discovery', 'nmapProvenUp' => false, 'hasClosedPorts' => false];
                $scannedSet[$ip] = true;
            }
        }

        $ambiguous = [];
        foreach ($hosts as &$h) {
            $l2 = $layer2[$h['ip']] ?? null;
            $score = self::confidenceScore($h['nmapProvenUp'], $h['ports'], $h['hasClosedPorts'], $l2, 0);
            $h['_score'] = $score;
            if ($score >= 30) {
                $h['status'] = 'in_use';
            } elseif ($score >= 15) {
                $ambiguous[] = $h['ip'];
                $h['status'] = 'free';
            } else {
                $h['status'] = 'free';
                $h['os'] = 'unknown';
            }
        }
        unset($h);

        $antiFlip = [];
        foreach ($hosts as $h) {
            if ($h['status'] === 'free' && ($preScan[$h['ip']]['status'] ?? '') === 'in_use') {
                $antiFlip[] = $h['ip'];
            }
        }
        foreach ($chunk as $ip) {
            if (($preScan[$ip]['status'] ?? '') === 'in_use' && !isset($scannedSet[$ip])) {
                $antiFlip[] = $ip;
            }
        }
        $allAmbiguous = array_values(array_unique(array_merge($ambiguous, $antiFlip)));

        $atlas = [];
        if (!empty($allAmbiguous) && !empty($context['atlas']) && RipeAtlas::isAvailable()) {
            echo "[Scan {$jobId}] Layer 3 (RIPE Atlas): verifying " . count($allAmbiguous) . " ambiguous IPs\n";
            $atlas = RipeAtlas::batchVerify($allAmbiguous);
            foreach ($hosts as &$h) {
                if (isset($atlas[$h['ip']])) {
                    $h['_score'] += $atlas[$h['ip']]['score'];
                    if ($h['_score'] >= 50) {
                        $h['status'] = 'in_use';
                        $h['scan_reason'] = "atlas-confirmed ({$atlas[$h['ip']]['probesUp']}/{$atlas[$h['ip']]['probesTotal']})";
                        if ($atlas[$h['ip']]['avgRtt'] && !$h['latency']) {
                            $h['latency'] = $atlas[$h['ip']]['avgRtt'];
                        }
                    }
                }
            }
            unset($h);
            foreach ($antiFlip as $ip) {
                if (!isset($scannedSet[$ip]) && !empty($atlas[$ip]['confirmed'])) {
                    $hosts[] = ['ip' => $ip, 'hostname' => '', 'status' => 'in_use', 'os' => $preScan[$ip]['os'] ?? 'unknown', 'ports' => [], 'latency' => $atlas[$ip]['avgRtt'], 'scan_reason' => "atlas-confirmed ({$atlas[$ip]['probesUp']}/{$atlas[$ip]['probesTotal']})", 'nmapProvenUp' => false, 'hasClosedPorts' => false, '_score' => $atlas[$ip]['score']];
                    $scannedSet[$ip] = true;
                }
            }
        }

        $inUse = count(array_filter($hosts, fn ($h) => $h['status'] === 'in_use'));
        echo "[Scan {$jobId}] Scoring complete: {$inUse} in_use / " . (count($hosts) - $inUse) . " free\n";

        return ['hosts' => $hosts, 'layer2' => $layer2, 'atlas' => $atlas, 'preScan' => $preScan, 'completedAt' => $completedAt];
    }

    private static function executeChunk(int $jobId, array $chunk, string $scanType, ?array $targetSubnet, bool $isCustomPool, ?array $customParams = null): void
    {
        $observed = self::observeChunk($jobId, $chunk, $scanType, $customParams, self::localContext());
        $nodeId = FanOut::localNodeId() ?? 0;
        $privileged = (bool) (NodeInfo::capabilities()['privileged'] ?? false);
        foreach ($observed['hosts'] as &$h) {
            $h['views'] = [$nodeId => ServiceTracker::view($scanType, $customParams, $privileged, (bool) ($h['nmapScanned'] ?? false), $h['ports'], $h['wrapped'] ?? [])];
            $h['thorough'] = in_array($scanType, ['standard', 'deep'], true);
        }
        unset($h);
        self::persistResults($jobId, $chunk, $observed['hosts'], $observed['preScan'], $targetSubnet, $isCustomPool, $observed['completedAt']);
    }

    /** The server takes at most this many ports per observation (AgentController::MAX_PORTS). */
    private const MAX_OBSERVED_PORTS = 512;

    /**
     * The port lists of the built-in scan types this code scans. Observations carry it, so exposure
     * analysis credits an observation from an older agent (none) only with what that agent scanned:
     * before 2, Deep was the base ports plus LEGACY_DEEP_EXTRA, not nmap's top 1000.
     */
    public const COVERAGE_VERSION = 2;

    public const LEGACY_DEEP_EXTRA = '587,636,1433,1521,5900,6379,8443,8888,10000';

    public static function toObservations(array $chunk, array $observed): array
    {
        $hostsByIp = [];
        foreach ($observed['hosts'] as $h) {
            $hostsByIp[$h['ip']] = $h;
        }
        $out = [];
        foreach ($chunk as $ip) {
            $h = $hostsByIp[$ip] ?? null;
            $l2 = $observed['layer2'][$ip] ?? null;
            $banners = [];
            foreach ($l2['openPorts'] ?? [] as $p) {
                if ($p['hasBanner']) {
                    $banners[(int) $p['port']] = (string) $p['banner'];
                }
            }
            $ports = [];
            $seen = [];
            foreach ($h['ports'] ?? [] as $p) {
                if (($p['proto'] ?? 'tcp') === 'tcp') {
                    if (isset($banners[(int) $p['port']])) {
                        $p['banner'] = $banners[(int) $p['port']];
                    }
                    $p['method'] = (string) ($h['methods'][(int) $p['port']] ?? '');
                    $seen[(int) $p['port']] = true;
                }
                $ports[] = $p;
            }
            foreach ($h['wrapped'] ?? [] as $num) {
                if (!isset($seen[$num])) {
                    $ports[] = ['port' => $num, 'proto' => 'tcp', 'service' => 'tcpwrapped', 'product' => '', 'version' => '', 'extrainfo' => '', 'method' => 'probed', 'wrapped' => true];
                }
            }
            $fitted = ServiceDetails::fitPorts(array_slice($ports, 0, self::MAX_OBSERVED_PORTS));
            $out[] = [
                'ip' => $ip,
                'status' => ($h['status'] ?? 'free') === 'in_use' ? 'up' : 'down',
                'hostname' => (string) ($h['hostname'] ?? ''),
                'os' => (string) ($h['os'] ?? 'unknown'),
                'ports' => $fitted,
                'latency' => $h['latency'] ?? ($l2['latency'] ?? null),
                'reason' => $h ? (string) $h['scan_reason'] : 'no-response',
                'host' => (object) ($h['details'] ?? []),
                'confidence' => [
                    'listed' => $h !== null,
                    'score' => (int) ($h['_score'] ?? 0),
                    'nmap_up' => (bool) ($h['nmapProvenUp'] ?? false),
                    'port_scanned' => (bool) ($h['nmapScanned'] ?? false),
                    'closed_ports' => (bool) ($h['hasClosedPorts'] ?? false),
                    'tcp' => (int) ($l2['scoreFromTcp'] ?? 0),
                    'ping' => (bool) ($l2['pingOk'] ?? false),
                    'atlas' => (int) ($observed['atlas'][$ip]['score'] ?? 0),
                    'ports_complete' => count($fitted) === count($ports),
                    'coverage_v' => self::COVERAGE_VERSION,
                ],
            ];
        }
        return $out;
    }

    public static function observeTargets(int $jobId, array $ips, string $scanType, ?array $customParams, array $context, int $chunkSize, callable $onChunk): void
    {
        $chunks = array_chunk($ips, max(1, $chunkSize));
        $total = count($ips);
        $done = 0;
        foreach ($chunks as $chunk) {
            $observed = self::observeChunk($jobId, $chunk, $scanType, $customParams, $context);
            $done += count($chunk);
            if ($onChunk($chunk, self::toObservations($chunk, $observed), $done, $total) === false) {
                return;
            }
        }
    }

    private static function appendNmapOutput(int $jobId, string $text): void
    {
        $existing = self::$nmapOutputBuffer[$jobId] ?? '';
        self::$nmapOutputBuffer[$jobId] = $existing === '' ? $text : $existing . "\n\n" . $text;
    }

    /** nmap's messages when a raw-socket scan type, OS detection or raw ping is not permitted. */
    public static function lacksRawSockets(string $stderr): bool
    {
        $lc = strtolower($stderr);
        return str_contains($lc, 'requires root privileges') || str_contains($lc, "couldn't open a raw socket")
            || str_contains($lc, 'operation not permitted') || str_contains($lc, 'dnet: failed to open device');
    }

    private static bool $warnedNmapSudo = false;

    private static function warnNmapSudo(): void
    {
        if (!self::$warnedNmapSudo) {
            self::$warnedNmapSudo = true;
            error_log('[Scanner] NMAP_SUDO is set but no longer used: nmap never runs through sudo. Remove NMAP_SUDO from .env and the nmap sudoers rule; give nmap file capabilities instead (see docs/guides/scanner-nodes.md).');
        }
    }

    /** A new directory only this user can enter (0700), with an unguessable name, for one run's files. */
    public static function privateTempDir(string $prefix): string
    {
        $base = rtrim(sys_get_temp_dir(), '/');
        for ($i = 0; $i < 5; $i++) {
            $dir = $base . '/' . $prefix . bin2hex(random_bytes(12));
            $old = umask(0077);
            try {
                $made = @mkdir($dir, 0700);
            } finally {
                umask($old);
            }
            if ($made) {
                @chmod($dir, 0700);
                return $dir;
            }
        }
        throw new \RuntimeException('Could not create a private temporary directory');
    }

    /** Removes a directory made by privateTempDir() and the files in it (never following links). */
    public static function removeTree(string $dir): void
    {
        if ($dir === '' || is_link($dir) || !is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $path = $dir . '/' . $entry;
            if (is_dir($path) && !is_link($path)) {
                self::removeTree($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }

    public static function takeNmapOutput(int $jobId): string
    {
        $out = self::$nmapOutputBuffer[$jobId] ?? '';
        unset(self::$nmapOutputBuffer[$jobId]);
        return $out;
    }

    public static function persistResults(int $jobId, array $chunk, array $hosts, array $preScan, ?array $targetSubnet, bool $isCustomPool, string $completedAt): void
    {
        foreach ($chunk as $ip) {
            Database::run(
                "UPDATE ip_addresses SET status = 'free', open_ports = '[]', host_details = NULL, latency = NULL, scan_reason = NULL WHERE tenant_id = @tenant AND ip = ? AND status != 'reserved'",
                [$ip]
            );
        }

        $subnets = Database::all('SELECT * FROM subnets WHERE tenant_id = @tenant');

        foreach ($hosts as $host) {
            $subnetId = null;
            if ($isCustomPool && $targetSubnet) {
                if (Database::get('SELECT id FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ? AND ip = ?', [$targetSubnet['id'], $host['ip']])) {
                    $subnetId = (int) $targetSubnet['id'];
                }
            }
            if (!$subnetId) {
                $any = Database::get('SELECT subnet_id FROM ip_addresses WHERE tenant_id = @tenant AND ip = ?', [$host['ip']]);
                if ($any) {
                    $subnetId = (int) $any['subnet_id'];
                }
            }
            if (!$subnetId) {
                foreach ($subnets as $s) {
                    if (!str_starts_with($s['cidr'], 'custom:') && IpUtils::ipInSubnet($host['ip'], $s['cidr'])) {
                        $subnetId = (int) $s['id'];
                        break;
                    }
                }
            }
            if (!$subnetId) {
                continue;
            }

            $ports = ServiceDetails::fitPorts(array_values($host['ports']));
            $portsJson = json_encode($ports, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            $details = $host['status'] === 'in_use' ? ServiceDetails::normalizeHost($host['details'] ?? []) : [];
            $detailsJson = $details === [] ? null : json_encode($details, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            $existing = Database::get('SELECT * FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ? AND ip = ?', [$subnetId, $host['ip']]);
            if ($existing) {
                $pre = $preScan[$host['ip']] ?? null;
                $oldStatus = $pre['status'] ?? $existing['status'];
                $oldOs = $pre['os'] ?? $existing['os'];
                $targetStatus = $oldStatus === 'reserved' ? 'reserved' : $host['status'];
                [$newOs, $newSource] = self::scanOs((string) $oldOs, $existing['os_source'] ?? null, (string) $host['os']);

                if ($oldStatus !== $targetStatus || $oldOs !== $newOs) {
                    Audit::logIpChange((int) $existing['id'], $oldStatus, $targetStatus, $oldOs, $newOs, 'scanner', "Scan #{$jobId} (confidence: " . ($host['_score'] ?? 0) . ')');
                }
                $offline = static function (?array $guest) use ($host, $existing, $subnetId): void {
                    [$label, $power] = GuestAlerts::tag($guest);
                    Audit::notify('ip_offline', "{$host['ip']} went offline", 'Previously online IP is now unreachable (confidence: ' . ($host['_score'] ?? 0) . ')' . GuestAlerts::suffix($guest), 'warning', "/ip/detail?id={$existing['id']}", "scan:subnet:{$subnetId}:offline", $host['ip'], null, $label, $power);
                };
                if (GuestAlerts::applies($existing)) {
                    GuestAlerts::evaluate((int) $existing['id'], $host['ip'], $host['status'] === 'in_use', $oldStatus === 'in_use', $offline, null);
                } elseif ($oldStatus === 'in_use' && $targetStatus === 'free') {
                    $offline(null);
                }

                $sets = ['status = ?', 'last_seen = ?', 'open_ports = ?', 'host_details = ?', 'latency = ?', 'scan_reason = ?'];
                $vals = [$targetStatus, $completedAt, $portsJson, $detailsJson, $host['latency'], $host['scan_reason']];
                if ($host['hostname']) {
                    $sets[] = 'hostname = ?';
                    $vals[] = ServiceDetails::clean($host['hostname'], 255);
                }
                if ($newOs !== $existing['os'] || $newSource !== ($existing['os_source'] ?? null)) {
                    $sets[] = 'os = ?';
                    $vals[] = $newOs;
                    $sets[] = 'os_source = ?';
                    $vals[] = $newSource;
                }
                $host['os'] = $newOs;
                $vals[] = $existing['id'];
                Database::run('UPDATE ip_addresses SET ' . implode(', ', $sets) . ' WHERE id = ? AND tenant_id = @tenant', $vals);
                $ipId = (int) $existing['id'];
                $osChange = ($existing['os_source'] ?? null) === 'scan' && $oldOs !== $newOs ? [(string) $oldOs, $newOs] : null;
            } else {
                $host['os'] = OsCatalog::isKey((string) $host['os']) ? (string) $host['os'] : 'unknown';
                $osChange = null;
                $targetStatus = $host['status'];
                $ipId = Database::run(
                    'INSERT INTO ip_addresses (tenant_id, subnet_id, ip, hostname, status, os, os_source, last_seen, open_ports, host_details, latency, scan_reason) VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    [$subnetId, $host['ip'], ServiceDetails::clean($host['hostname'] ?: '', 255), $host['status'], $host['os'], $host['os'] !== 'unknown' ? 'scan' : null, $completedAt, $portsJson, $detailsJson, $host['latency'], $host['scan_reason']]
                )->lastInsertRowid;
            }
            if ($host['status'] === 'in_use') {
                ServiceTracker::record($jobId, $ipId, ['status' => $targetStatus] + $host, $ports, $osChange, $completedAt);
            }

            if ($host['os'] !== 'unknown') {
                $ipRec = Database::get('SELECT id FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ? AND ip = ?', [$subnetId, $host['ip']]);
                if ($ipRec) {
                    $hasTag = Database::get('SELECT 1 FROM tags t JOIN ip_tags it ON t.id = it.tag_id AND it.tenant_id = t.tenant_id WHERE t.tenant_id = @tenant AND it.ip_id = ? AND t.name = ?', [$ipRec['id'], $host['os']]);
                    if (!$hasTag) {
                        $tag = Database::get('SELECT id FROM tags WHERE tenant_id = @tenant AND name = ?', [$host['os']]);
                        $tagId = $tag['id'] ?? Database::run('INSERT INTO tags (tenant_id, name, color) VALUES (@tenant, ?, ?)', [$host['os'], '#10b981'])->lastInsertRowid;
                        Database::run('INSERT IGNORE INTO ip_tags (tenant_id, ip_id, tag_id) VALUES (@tenant, ?, ?)', [$ipRec['id'], $tagId]);
                    }
                }
            }
        }
    }

    /**
     * The OS an address keeps after a scan that read $scanOs, and who set it. A recognised OS
     * replaces whatever was there (a hypervisor's, a manual one, an older scan's) and is marked as
     * the scan's, except that a generic reading never replaces a more specific one of the same
     * family (a scan that only sees "linux" keeps the "ubuntu" a hypervisor reported).
     *
     * @return array{0: string, 1: ?string}
     */
    public static function scanOs(string $current, ?string $source, string $scanOs): array
    {
        if (!OsCatalog::isKey($scanOs) || $scanOs === $current && $source === 'scan') {
            return [$current, $source];
        }
        if (OsCatalog::refines($current, $scanOs)) {
            return [$current, $source];
        }
        return [$scanOs, 'scan'];
    }

    /**
     * One line saying which ports opened or closed and which services changed product or version
     * between two port lists, or null when nothing did. Remote strings are cleaned and bounded;
     * the pages print this line through esc().
     */
    public static function portChanges(array $old, array $new): ?string
    {
        $index = static function (array $ports): array {
            $out = [];
            foreach ($ports as $p) {
                if (!is_array($p) || !empty($p['wrapped'])) {
                    continue;
                }
                $out[((int) ($p['port'] ?? 0)) . '/' . (($p['proto'] ?? 'tcp') === 'udp' ? 'udp' : 'tcp')] = $p;
            }
            ksort($out, SORT_NATURAL);
            return $out;
        };
        $label = static fn (array $p): string => ServiceDetails::clean(trim(($p['service'] ?? '') . ' ' . trim(($p['product'] ?? '') . ' ' . ($p['version'] ?? ''))), 80);
        $o = $index($old);
        $n = $index($new);
        $opened = $closed = $changed = [];
        foreach ($n as $k => $p) {
            if (!isset($o[$k])) {
                $opened[] = $k . ($label($p) !== '' ? ' ' . $label($p) : '');
            } else {
                $before = ServiceDetails::clean(trim(($o[$k]['product'] ?? '') . ' ' . ($o[$k]['version'] ?? '')), 80);
                $after = ServiceDetails::clean(trim(($p['product'] ?? '') . ' ' . ($p['version'] ?? '')), 80);
                if ($before !== '' && $after !== '' && $before !== $after || ($o[$k]['service'] ?? '') !== ($p['service'] ?? '') && ($p['service'] ?? '') !== '' && ($o[$k]['service'] ?? '') !== '') {
                    $changed[] = $k . ' ' . ($before !== '' ? $before : ($o[$k]['service'] ?? '')) . ' → ' . ($after !== '' ? $after : ($p['service'] ?? ''));
                }
            }
        }
        foreach ($o as $k => $p) {
            if (!isset($n[$k])) {
                $closed[] = $k . ($label($p) !== '' ? ' ' . $label($p) : '');
            }
        }
        $parts = [];
        if ($opened) {
            $parts[] = 'opened ' . implode(', ', $opened);
        }
        if ($closed) {
            $parts[] = 'closed ' . implode(', ', $closed);
        }
        if ($changed) {
            $parts[] = 'changed ' . implode(', ', $changed);
        }
        if ($parts === []) {
            return null;
        }
        $line = 'Ports ' . implode('; ', $parts);
        return Utf8::truncate($line, 1500);
    }

    public static function resolveTarget(string $target): array
    {
        $targetIps = [];
        $targetName = $target;
        $targetSubnet = null;
        $isCustomPool = str_starts_with($target, 'custom:');

        if ($isCustomPool) {
            $targetSubnet = Database::get('SELECT * FROM subnets WHERE tenant_id = @tenant AND cidr = ?', [$target]);
            if ($targetSubnet) {
                $targetName = "Pool '{$targetSubnet['name']}'";
                $targetIps = array_column(Database::all('SELECT ip FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ?', [$targetSubnet['id']]), 'ip');
            }
        } elseif (str_contains($target, '/')) {
            $targetSubnet = Database::get('SELECT * FROM subnets WHERE tenant_id = @tenant AND cidr = ?', [$target]);
            if ($targetSubnet) {
                $targetName = "Subnet '{$targetSubnet['name']}'";
            }
            $targetIps = IpUtils::expandCidr($target);
        } else {
            $targetIps = [$target];
            $targetSubnet = Database::get('SELECT * FROM subnets s WHERE s.tenant_id = @tenant AND s.id = (SELECT ia.subnet_id FROM ip_addresses ia WHERE ia.tenant_id = @tenant AND ia.ip = ? LIMIT 1)', [$target]);
        }

        return ['ips' => $targetIps, 'name' => $targetName, 'subnet' => $targetSubnet, 'isCustomPool' => $isCustomPool];
    }

    /**
     * Null when the current tenant may scan $target, else why not. A tenant without scan_any_target
     * may only scan inside its own subnets: a CIDR within one of them, an IP inside one of them or
     * listed in one of its custom pools, or one of its custom pools.
     */
    public static function targetPolicyError(string $target): ?string
    {
        if ((int) Database::scalar('SELECT scan_any_target FROM tenants WHERE id = ?', [Tenant::id()], 0) === 1) {
            return null;
        }
        $subnets = Database::all('SELECT cidr FROM subnets WHERE tenant_id = @tenant');
        if (str_starts_with($target, 'custom:')) {
            if (in_array($target, array_column($subnets, 'cidr'), true)) {
                return null;
            }
        } elseif (str_contains($target, '/')) {
            $t = IpUtils::parseCidr($target);
            foreach ($subnets as $s) {
                if (!str_starts_with($s['cidr'], 'custom:') && $t['prefix'] >= IpUtils::parseCidr($s['cidr'])['prefix']
                    && IpUtils::ipInSubnet(IpUtils::numToIp($t['network']), $s['cidr'])) {
                    return null;
                }
            }
        } else {
            foreach ($subnets as $s) {
                if (IpUtils::ipInSubnet($target, $s['cidr'])) {
                    return null;
                }
            }
            $inPool = Database::scalar(
                "SELECT 1 FROM ip_addresses ia JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
                 WHERE ia.tenant_id = @tenant AND ia.ip = ? AND s.cidr LIKE 'custom:%' LIMIT 1",
                [$target]
            );
            if ($inPool) {
                return null;
            }
        }
        return "Target {$target} is outside your subnets: this account can only scan its own subnets";
    }

    public static function customParams(array $job): ?array
    {
        if ($job['scan_type'] === 'custom' && !empty($job['scan_params'])) {
            $decoded = json_decode((string) $job['scan_params'], true);
            if (is_array($decoded)) {
                return ScanProfile::normalize($decoded);
            }
        }
        return null;
    }

    public static function runScan(int $jobId): void
    {
        $job = Database::get('SELECT * FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$jobId]);
        if (!$job) {
            return;
        }
        self::$nmapOutputBuffer[$jobId] = '';
        if (!in_array($job['status'], ['pending', 'running'], true)) {
            echo "[Scan {$jobId}] Skipping - status is '{$job['status']}'\n";
            return;
        }

        $now = gmdate('Y-m-d H:i:s');
        ['ips' => $targetIps, 'name' => $targetName, 'subnet' => $targetSubnet, 'isCustomPool' => $isCustomPool] = self::resolveTarget($job['target']);
        $customParams = self::customParams($job);

        if (empty($targetIps)) {
            Database::run(
                'UPDATE scan_jobs SET status = ?, completed_at = ?, progress = 100, error_message = ?, progress_text = ? WHERE id = ? AND tenant_id = @tenant',
                ['failed', $now, 'Target has no IPs to scan.', 'Scan aborted: No targets available', $jobId]
            );
            ScanAlerts::finished($jobId);
            return;
        }

        Database::run('UPDATE scan_jobs SET status = ?, started_at = ?, progress_text = ? WHERE id = ? AND tenant_id = @tenant', ['running', $now, "[{$targetName}] Starting scan...", $jobId]);

        $chunkSize = (int) env('SCAN_CHUNK_SIZE', 16);
        $chunks = array_chunk($targetIps, max(1, $chunkSize));
        $totalChunks = count($chunks);
        $completed = 0;

        try {
            foreach ($chunks as $chunk) {
                $current = Database::get('SELECT status FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$jobId]);
                if (!$current || $current['status'] !== 'running') {
                    echo "[Scan {$jobId}] Aborted mid-scan (status changed)\n";
                    break;
                }
                $pct = $totalChunks > 1 ? (int) round(($completed / $totalChunks) * 100) : 0;
                $text = "[{$targetName}] {$pct}% done";
                $text .= count($chunk) === 1 ? " (scanning {$chunk[0]})" : " (scanning {$chunk[0]} - " . end($chunk) . ')';
                Database::run('UPDATE scan_jobs SET progress = ?, progress_text = ? WHERE id = ? AND tenant_id = @tenant', [$pct, $text, $jobId]);

                self::executeChunk($jobId, $chunk, $job['scan_type'], $targetSubnet, $isCustomPool, $customParams);
                $completed++;
            }

            $final = Database::get('SELECT status FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$jobId]);
            if ($final && $final['status'] === 'running') {
                $completedAt = gmdate('Y-m-d H:i:s');
                $summary = self::buildResultSummary($targetIps, $targetName, $jobId);
                Database::run(
                    'UPDATE scan_jobs SET status = ?, completed_at = ?, progress = 100, progress_text = ?, result_summary = ? WHERE id = ? AND tenant_id = @tenant',
                    ['completed', $completedAt, "[{$targetName}] Scan complete. Checked " . count($targetIps) . ' IPs.', json_encode($summary), $jobId]
                );
                if ($targetSubnet && !empty($targetSubnet['id'])) {
                    Database::run('UPDATE subnets SET last_scan_at = ? WHERE id = ? AND tenant_id = @tenant', [$completedAt, $targetSubnet['id']]);
                }
                ScanAlerts::finished($jobId);
            }
        } catch (\Throwable $e) {
            echo "[Scan {$jobId}] Fatal error: {$e->getMessage()}\n";
            Database::run('UPDATE scan_jobs SET status = ?, completed_at = ?, error_message = ? WHERE id = ? AND tenant_id = @tenant', ['failed', gmdate('Y-m-d H:i:s'), $e->getMessage(), $jobId]);
            ScanAlerts::finished($jobId);
        }
    }

    public static function buildResultSummary(array $targetIps, string $targetName, int $jobId, ?string $nmapOutput = null): array
    {
        $hosts = [];
        $upCount = 0;
        $portCount = 0;
        $osCounts = [];
        if ($nmapOutput === null) {
            $nmapOutput = self::takeNmapOutput($jobId);
        }

        foreach ($targetIps as $ip) {
            $rec = Database::get('SELECT id, ip, hostname, status, os, open_ports, latency, scan_reason, last_seen FROM ip_addresses WHERE tenant_id = @tenant AND ip = ?', [$ip]);
            if (!$rec) {
                continue;
            }
            $isUp = $rec['status'] === 'in_use';
            $ports = [];
            $decoded = json_decode((string) ($rec['open_ports'] ?? '[]'), true);
            if (is_array($decoded)) {
                $ports = $decoded;
            }
            if ($isUp) {
                $upCount++;
                $portCount += count($ports);
                $osKey = $rec['os'] ?: 'unknown';
                $osCounts[$osKey] = ($osCounts[$osKey] ?? 0) + 1;
                $hosts[] = [
                    'id' => (int) $rec['id'],
                    'ip' => $rec['ip'],
                    'hostname' => $rec['hostname'],
                    'os' => $rec['os'],
                    'latency' => $rec['latency'],
                    'scan_reason' => $rec['scan_reason'],
                    'ports' => array_map(static fn ($p) => [
                        'port' => $p['port'] ?? null,
                        'proto' => $p['proto'] ?? 'tcp',
                        'service' => $p['service'] ?? '',
                        'product' => trim(($p['product'] ?? '') . ' ' . ($p['version'] ?? '')),
                        'detail' => Utf8::prefix((string) ($p['info']['title'] ?? $p['info']['tls_subject'] ?? $p['info']['server'] ?? $p['info']['banner'] ?? ''), 160),
                    ], $ports),
                ];
            }
        }

        return [
            'target' => $targetName,
            'scanned' => count($targetIps),
            'hosts_up' => $upCount,
            'total_open_ports' => $portCount,
            'os_breakdown' => $osCounts,
            'hosts' => $hosts,
            'nmap_output' => $nmapOutput,
            'generated_at' => gmdate('Y-m-d H:i:s'),
        ];
    }

    private static function runProcess(array $cmd, int $timeoutSec): ?string
    {
        [$code, , $stdout] = self::runProcessFull($cmd, $timeoutSec);
        return $code === 0 ? $stdout : null;
    }

    private static function runProcessRaw(array $cmd, int $timeoutSec): array
    {
        [$code, $stderr] = self::runProcessFull($cmd, $timeoutSec);
        return [$code, $stderr];
    }

    private static function runProcessFull(array $cmd, int $timeoutSec): array
    {
        $descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = @proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($proc)) {
            return [1, 'Failed to start process: ' . ($cmd[0] ?? ''), ''];
        }
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);

        $stdout = '';
        $stderr = '';
        $deadline = microtime(true) + $timeoutSec;
        do {
            $status = proc_get_status($proc);
            $stdout .= stream_get_contents($pipes[1]) ?: '';
            $stderr .= stream_get_contents($pipes[2]) ?: '';
            if (!$status['running']) {
                break;
            }
            if (microtime(true) > $deadline) {
                proc_terminate($proc, 9);
                break;
            }
            usleep(100_000);
        } while (true);

        $stdout .= stream_get_contents($pipes[1]) ?: '';
        $stderr .= stream_get_contents($pipes[2]) ?: '';
        foreach ($pipes as $p) {
            if (is_resource($p)) {
                fclose($p);
            }
        }
        $exit = proc_close($proc);
        return [$status['running'] ? $exit : ($status['exitcode'] ?? $exit), $stderr, $stdout];
    }
}
