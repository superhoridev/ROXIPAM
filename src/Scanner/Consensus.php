<?php

namespace App\Scanner;

final class Consensus
{
    public const MODES = ['majority', 'any', 'local_authoritative'];
    public const DEFAULT_MODE = 'majority';

    public static function normalizeMode(?string $mode): string
    {
        return in_array($mode, self::MODES, true) ? $mode : self::DEFAULT_MODE;
    }

    /**
     * @param array<int, array> $byNode observations for one IP keyed by node id
     */
    public static function decide(array $byNode, string $mode, ?int $localNodeId): array
    {
        $total = count($byNode);
        $up = 0;
        foreach ($byNode as $obs) {
            if (($obs['status'] ?? '') === 'up') {
                $up++;
            }
        }
        $local = $localNodeId !== null ? ($byNode[$localNodeId] ?? null) : null;
        $localUp = $local !== null && ($local['status'] ?? '') === 'up';

        $mode = self::normalizeMode($mode);
        if ($mode === 'local_authoritative' && $local === null) {
            $mode = 'majority';
            $rule = 'majority (no local view)';
        } else {
            $rule = $mode;
        }

        if ($mode === 'any') {
            $isUp = $up > 0;
        } elseif ($mode === 'local_authoritative') {
            $isUp = $localUp;
        } elseif ($up * 2 === $total) {
            $isUp = $local !== null ? $localUp : true;
            $rule .= $local !== null ? ', tie broken by local' : ', tie kept up';
        } else {
            $isUp = $up * 2 > $total;
        }

        return [
            'status' => $isUp ? 'in_use' : 'free',
            'up' => $up,
            'total' => $total,
            'rule' => $rule,
            'agree' => $up === 0 || $up === $total,
        ];
    }

    public static function mergePorts(array $byNode): array
    {
        $total = count($byNode);
        $merged = [];
        foreach ($byNode as $obs) {
            foreach ($obs['ports'] ?? [] as $p) {
                if (!empty($p['wrapped'])) {
                    continue;
                }
                if (!isset($p['detect']) && in_array($p['method'] ?? null, ['probed', 'table'], true)) {
                    $p['detect'] = $p['method'];
                }
                unset($p['method']);
                $banner = ServiceDetails::banner((string) ($p['banner'] ?? ''));
                unset($p['banner']);
                if ($banner !== '' && empty($p['info']['banner'])) {
                    $p['info'] = ['banner' => $banner] + (is_array($p['info'] ?? null) ? $p['info'] : []);
                }
                $key = ($p['proto'] ?? 'tcp') . '/' . (int) ($p['port'] ?? 0);
                if (!isset($merged[$key])) {
                    $p['seen_by'] = 0;
                    $p['nodes'] = $total;
                    $merged[$key] = $p;
                } else {
                    $prev = $merged[$key];
                    if (($prev['product'] ?? '') === '' && ($p['product'] ?? '') !== '') {
                        $merged[$key] = $p + ['seen_by' => $prev['seen_by'], 'nodes' => $total];
                    }
                    foreach (['info', 'scripts'] as $k) {
                        $both = (is_array($merged[$key][$k] ?? null) ? $merged[$key][$k] : []) + (is_array($prev[$k] ?? null) ? $prev[$k] : []) + (is_array($p[$k] ?? null) ? $p[$k] : []);
                        if ($both !== []) {
                            $merged[$key][$k] = $both;
                        }
                    }
                    foreach (['cpe', 'tunnel', 'conf', 'detect', 'ostype', 'devicetype'] as $k) {
                        if (!isset($merged[$key][$k]) && isset($p[$k])) {
                            $merged[$key][$k] = $p[$k];
                        }
                    }
                }
                $merged[$key]['seen_by']++;
            }
        }
        return array_values($merged);
    }

    /** A port nmap saw open but whose service it could not identify: tcpwrapped, port-table guess, or no service at all. */
    public static function handshakeOnly(array $p): bool
    {
        if (!empty($p['wrapped'])) {
            return true;
        }
        if (trim((string) ($p['banner'] ?? '')) !== '') {
            return false;
        }
        if (array_key_exists('method', $p)) {
            return $p['method'] !== 'probed' || ($p['service'] ?? '') === 'tcpwrapped';
        }
        return trim((string) ($p['product'] ?? '')) === '' && trim((string) ($p['version'] ?? '')) === '';
    }

    public static function portSignature(array $obs): string
    {
        $keys = [];
        foreach ($obs['ports'] ?? [] as $p) {
            if (!empty($p['wrapped'])) {
                continue;
            }
            $keys[] = ($p['proto'] ?? 'tcp') . '/' . (int) ($p['port'] ?? 0);
        }
        sort($keys);
        return implode(',', $keys);
    }

    public static function disagrees(array $byNode): bool
    {
        $statuses = [];
        $sigs = [];
        foreach ($byNode as $obs) {
            $statuses[$obs['status'] ?? ''] = true;
            $sigs[self::portSignature($obs)] = true;
        }
        return count($statuses) > 1 || count($sigs) > 1;
    }

    /**
     * Builds the host record Scanner::persistResults expects from every node's view of one IP.
     */
    public static function buildHost(string $ip, array $byNode, array $decision, ?int $localNodeId): array
    {
        $wantUp = $decision['status'] === 'in_use';
        $rep = null;
        if ($localNodeId !== null && isset($byNode[$localNodeId]) && (($byNode[$localNodeId]['status'] === 'up') === $wantUp)) {
            $rep = $byNode[$localNodeId];
        }
        if ($rep === null) {
            $best = -1;
            foreach ($byNode as $obs) {
                $score = (int) ($obs['confidence']['score'] ?? 0);
                if ((($obs['status'] === 'up') === $wantUp) && $score > $best) {
                    $best = $score;
                    $rep = $obs;
                }
            }
        }
        $rep ??= reset($byNode);

        $os = OsCatalog::best((string) ($rep['os'] ?? 'unknown'));
        $hostname = (string) ($rep['hostname'] ?? '');
        $details = is_array($rep['host'] ?? null) ? $rep['host'] : [];
        $latency = null;
        foreach ($byNode as $obs) {
            if (($obs['status'] === 'up') === $wantUp) {
                $os = OsCatalog::best($os, (string) ($obs['os'] ?? 'unknown'));
                if ($details === [] && !empty($obs['host']) && is_array($obs['host'])) {
                    $details = $obs['host'];
                }
            }
            if ($hostname === '' && !empty($obs['hostname'])) {
                $hostname = (string) $obs['hostname'];
            }
            if ($obs['status'] === 'up' && $obs['latency'] !== null && ($latency === null || (int) $obs['latency'] < $latency)) {
                $latency = (int) $obs['latency'];
            }
        }
        if ($latency === null && isset($rep['latency'])) {
            $latency = (int) $rep['latency'];
        }

        return [
            'ip' => $ip,
            'hostname' => $hostname,
            'status' => $decision['status'],
            'os' => $wantUp ? $os : 'unknown',
            'ports' => self::mergePorts($byNode),
            'details' => $wantUp ? $details : [],
            'latency' => $latency,
            'scan_reason' => substr("consensus {$decision['rule']}: up on {$decision['up']}/{$decision['total']} nodes", 0, 191),
            '_score' => (int) ($rep['confidence']['score'] ?? 0),
        ];
    }
}
