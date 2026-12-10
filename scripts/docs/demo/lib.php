<?php

declare(strict_types=1);

/*
 * Shared by seed-demo.php and fake-agents.php: turns the made-up world into the observations a
 * scanner node would report, and plays a node's part of a scan through the same FanOut calls
 * AgentController makes for a real agent.
 */

use App\Scanner\FanOut;
use App\Support\Database;
use App\Support\Tenant;

final class DemoWorld
{
    public static function load(): array
    {
        return require __DIR__ . '/world.php';
    }

    /** What $node (a scanner_nodes row) sees of $ip during $phase. */
    public static function observe(array $world, string $slug, array $node, string $ip, int $phase): array
    {
        $host = $world['hosts'][$slug][$ip] ?? null;
        $external = $node['kind'] === 'external';
        $down = ['ip' => $ip, 'status' => 'down', 'hostname' => '', 'ports' => [], 'latency' => null, 'os' => 'unknown',
            'reason' => 'no-response', 'confidence' => ['score' => 0, 'nmap_up' => false, 'port_scanned' => false]];
        if ($host === null) {
            return $down;
        }
        [$hostname, $os, $ports, $latency] = $host;
        $opts = $host[4] ?? [];
        if ((isset($opts['gone_in']) && $phase >= $opts['gone_in']) || in_array($node['name'], $opts['down_on'] ?? [], true)) {
            $down['confidence'] = ['score' => 60, 'nmap_up' => false, 'port_scanned' => false, 'listed' => true];
            return $down;
        }
        $seen = [];
        foreach ($ports as $p) {
            $flags = $p[4] ?? [];
            if ($flags === 'int') {
                if ($external) {
                    continue;
                }
                $flags = [];
            }
            if (isset($flags['from']) && $phase < $flags['from']) {
                continue;
            }
            if (isset($flags['until']) && $phase > $flags['until']) {
                continue;
            }
            $seen[] = ['port' => $p[0], 'proto' => 'tcp', 'service' => $p[1], 'product' => $p[2], 'version' => $p[3], 'extrainfo' => '', 'method' => 'probed'];
        }
        $jitter = abs(crc32($node['name'] . $ip)) % 7;
        return [
            'ip' => $ip,
            'status' => 'up',
            'hostname' => $hostname,
            'ports' => $seen,
            'latency' => $latency + ($external ? 18 + $jitter * 3 : $jitter),
            'os' => $os,
            'reason' => $seen === [] ? 'echo-reply' : 'syn-ack',
            'confidence' => ['score' => 90, 'nmap_up' => true, 'port_scanned' => true, 'listed' => true],
        ];
    }

    /** Claims, runs and finishes one assignment the way an agent would, all at once. */
    public static function playAssignment(array $world, string $slug, array $node, array $assignment, array $ips, int $phase): void
    {
        $obs = [];
        foreach ($ips as $ip) {
            $o = self::observe($world, $slug, $node, $ip, $phase);
            if ($o['status'] === 'up' || isset($world['hosts'][$slug][$ip])) {
                $obs[] = $o;
            }
        }
        FanOut::storeObservations($assignment, $obs);
        FanOut::recordProgress($assignment, count($ips), count($ips), 'Done');
        FanOut::finishAssignment((int) $assignment['id'], 'completed', null, self::nmapOutput($node, $obs));
    }

    public static function nmapOutput(array $node, array $obs): string
    {
        $out = "Starting Nmap 7.94 ( https://nmap.org ) on {$node['name']}\n";
        $up = 0;
        foreach ($obs as $o) {
            if ($o['status'] !== 'up') {
                continue;
            }
            $up++;
            $out .= "Nmap scan report for {$o['hostname']} ({$o['ip']})\nHost is up (0.0{$o['latency']}s latency).\n";
            if ($o['ports'] !== []) {
                $out .= "PORT      STATE SERVICE  VERSION\n";
                foreach ($o['ports'] as $p) {
                    $out .= str_pad($p['port'] . '/tcp', 10) . 'open  ' . str_pad($p['service'], 9) . trim($p['product'] . ' ' . $p['version']) . "\n";
                }
            }
            $out .= "\n";
        }
        return $out . "Nmap done: {$up} hosts up\n";
    }

    /** Pending or running assignments of a node, with their tenant. */
    public static function pendingFor(int $nodeId): array
    {
        return Tenant::system(static fn () => Database::all(
            "SELECT a.* FROM scan_assignments a JOIN scan_jobs j ON j.id = a.job_id AND j.tenant_id = a.tenant_id
             WHERE a.node_id = ? AND a.status IN ('pending','running') AND j.status IN ('pending','running') ORDER BY a.id",
            [$nodeId]
        ));
    }
}
