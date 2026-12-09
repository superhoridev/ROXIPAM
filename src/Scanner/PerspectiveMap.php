<?php

namespace App\Scanner;

/**
 * Perspectives of a set of nodes on the IPs of one scan target. A target with a CIDR is derived
 * once per node for the whole subnet; a custom pool or a loose IP is derived per IP. Per-IP admin
 * overrides apply in both cases. Derivation is pure CIDR arithmetic over each node's reported
 * network, so results are memoized per (node, IP) for the life of the map only.
 */
final class PerspectiveMap
{
    /** @var array<int, array> */
    private array $nodes = [];
    private ?array $subnet;
    private bool $perIp;
    /** @var array<int, string> */
    private array $subnetOverrides;
    /** @var array<string, array<int, string>> */
    private array $ipOverrides;
    /** @var array<int, array> */
    private array $subnetLevel = [];
    /** @var array<string, array<int, array>> */
    private array $cache = [];

    /** @param list<array> $nodes scanner_nodes rows */
    public function __construct(array $nodes, ?array $subnet)
    {
        foreach ($nodes as $n) {
            $this->nodes[(int) $n['id']] = $n;
        }
        $this->subnet = $subnet;
        $this->perIp = !Perspective::hasCidr($subnet);
        $this->subnetOverrides = $subnet && !empty($subnet['id']) ? Perspective::overrides((int) $subnet['id']) : [];
        $this->ipOverrides = Perspective::ipOverrides();
    }

    public function perIp(): bool
    {
        return $this->perIp;
    }

    /** @return array<int, array> node id => resolved perspective for this IP */
    public function forIp(string $ip): array
    {
        if (isset($this->cache[$ip])) {
            return $this->cache[$ip];
        }
        $out = [];
        foreach ($this->nodes as $id => $node) {
            $out[$id] = $this->one($id, $ip);
        }
        return $this->cache[$ip] = $out;
    }

    private function one(int $id, string $ip): array
    {
        $node = $this->nodes[$id];
        $ipOverride = $this->ipOverrides[$ip][$id] ?? null;
        if (!$this->perIp && $ipOverride === null) {
            return $this->subnetLevel[$id] ??= Perspective::resolve($node, $this->subnet, $this->subnetOverrides[$id] ?? null);
        }
        return Perspective::resolve($node, $this->subnet, $this->subnetOverrides[$id] ?? null, $ip, $ipOverride);
    }

    /**
     * One node's view of a set of IPs, summarised: the common result when every IP agrees, or
     * "mixed" with counts per perspective and the rule behind each.
     *
     * @param list<string> $ips
     */
    public function summary(int $id, array $ips): array
    {
        if (!isset($this->nodes[$id])) {
            return ['perspective' => 'unknown', 'source' => 'kind', 'rule' => 'kind', 'why' => 'Unknown node', 'counts' => [], 'total' => 0, 'text' => ''];
        }
        $groups = [];
        $first = [];
        if (!$this->perIp) {
            $base = $this->one($id, '');
            if ($ips === []) {
                return $base + ['counts' => [], 'total' => 0, 'text' => ''];
            }
            $overridden = [];
            $wanted = array_flip($ips);
            foreach ($this->ipOverrides as $ip => $byNode) {
                if (isset($byNode[$id], $wanted[$ip])) {
                    $overridden[] = (string) $ip;
                }
            }
            $rest = count($ips) - count($overridden);
            if ($rest > 0) {
                $groups[$base['perspective']][$base['rule']] = $rest;
                $first[$base['perspective']] = $base;
            }
            $ips = $overridden;
        }
        foreach ($ips as $ip) {
            $r = $this->one($id, (string) $ip);
            $groups[$r['perspective']][$r['rule']] = ($groups[$r['perspective']][$r['rule']] ?? 0) + 1;
            $first[$r['perspective']] ??= $r;
        }
        $total = array_sum(array_map('array_sum', $groups)) ?: 0;
        $counts = array_map('array_sum', $groups);
        arsort($counts);
        $parts = [];
        foreach ($counts as $p => $n) {
            arsort($groups[$p]);
            $rules = implode(', ', array_map(static fn (string $r): string => self::RULE_LABELS[$r] ?? $r, array_keys($groups[$p])));
            $parts[] = "{$p} for {$n}/{$total} ({$rules})";
        }
        $text = implode(', ', $parts);
        if (count($counts) === 1) {
            $only = $first[array_key_first($counts)];
            return $only + ['counts' => $counts, 'total' => $total, 'text' => $text];
        }
        return ['perspective' => $counts === [] ? 'unknown' : 'mixed', 'source' => 'per-ip', 'rule' => 'mixed', 'scope' => 'ip', 'why' => $text ?: 'No addresses', 'counts' => $counts, 'total' => $total, 'text' => $text];
    }

    public const RULE_LABELS = [
        'own' => 'own address', 'public' => 'own public address', 'link' => 'on-link', 'tailnet' => 'tailnet',
        'route' => 'specific route', 'none' => 'default route', 'kind' => 'fallback kind',
        'ip-override' => 'IP override', 'subnet-override' => 'subnet override',
    ];
}
