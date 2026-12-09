<?php

namespace App\Scanner;

use App\Support\Database;

/**
 * Whether a scanner node looks at a subnet from inside or from outside. It is a property of the
 * (node, subnet) pair: internal when the node has an address in the subnet, sits on a link that
 * overlaps it, or reaches a private/tailnet subnet through a specific (non-default) route; external
 * otherwise. An admin override per node and subnet wins; the node's kind is the fallback when the
 * pair cannot be derived (custom pools, agents older than 1.3.0 that do not report addresses).
 */
final class Perspective
{
    public const VALUES = ['internal', 'external'];
    public const PRIVATE_RANGES = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'];
    private const TAILNET = '100.64.0.0/10';

    /** @return array<int, string> node id => perspective */
    public static function overrides(int $subnetId): array
    {
        $out = [];
        foreach (Database::all('SELECT node_id, perspective FROM scanner_perspectives WHERE subnet_id = ?', [$subnetId]) as $r) {
            $out[(int) $r['node_id']] = $r['perspective'];
        }
        return $out;
    }

    /**
     * @param list<array> $nodes scanner_nodes rows
     * @return array<int, array{perspective: string, source: string, why: string, derived: string, derived_why: string}>
     */
    public static function forNodes(array $nodes, ?array $subnet): array
    {
        $overrides = $subnet && !empty($subnet['id']) ? self::overrides((int) $subnet['id']) : [];
        $out = [];
        foreach ($nodes as $node) {
            $out[(int) $node['id']] = self::resolve($node, $subnet, $overrides[(int) $node['id']] ?? null);
        }
        return $out;
    }

    public static function resolve(array $node, ?array $subnet, ?string $override): array
    {
        $derived = self::derive($node, $subnet);
        if (in_array($override, self::VALUES, true)) {
            return [
                'perspective' => $override,
                'source' => 'override',
                'why' => "Set by an admin for this subnet (derived: {$derived['perspective']})",
                'derived' => $derived['perspective'],
                'derived_why' => $derived['why'],
            ];
        }
        return $derived + ['derived' => $derived['perspective'], 'derived_why' => $derived['why']];
    }

    /** @return array{perspective: string, source: string, why: string} */
    public static function derive(array $node, ?array $subnet): array
    {
        $kind = in_array($node['kind'] ?? '', self::VALUES, true) ? $node['kind'] : 'internal';
        $cidr = (string) ($subnet['cidr'] ?? '');
        if ($subnet === null || self::parse($cidr) === null) {
            return ['perspective' => $kind, 'source' => 'kind', 'why' => ($subnet === null ? 'Target is not in a subnet' : 'Custom pool has no CIDR') . "; using the node's kind ({$kind})"];
        }
        $net = json_decode((string) ($node['network'] ?? ''), true);
        if (!is_array($net) || !isset($net['addresses'])) {
            return ['perspective' => $kind, 'source' => 'kind', 'why' => "Node has not reported its addresses (agent older than 1.3.0); using its kind ({$kind})"];
        }
        $addresses = array_values(array_filter((array) $net['addresses'], 'is_string'));
        $routes = array_values(array_filter((array) ($net['routes'] ?? []), 'is_string'));

        $own = array_map(static fn (string $a): string => explode('/', $a)[0], $addresses);
        if (!(int) ($node['is_local'] ?? 0) && filter_var($node['last_ip'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $own[] = $node['last_ip'];
        }
        foreach ($own as $ip) {
            if (self::contains($cidr, $ip)) {
                return ['perspective' => 'internal', 'source' => 'derived', 'why' => "Node address {$ip} is inside {$cidr}"];
            }
        }
        foreach ($addresses as $a) {
            [$ip, $len] = array_pad(explode('/', $a), 2, '32');
            $link = self::network($ip, (int) $len);
            if ((int) $len >= 8 && (int) $len < 32 && self::overlaps($link, $cidr)) {
                return ['perspective' => 'internal', 'source' => 'derived', 'why' => "Node is on link {$link}, which overlaps {$cidr}"];
            }
        }
        if (self::isPrivate($cidr)) {
            if (self::within($cidr, self::TAILNET)) {
                foreach ($own as $ip) {
                    if (self::contains(self::TAILNET, $ip)) {
                        return ['perspective' => 'internal', 'source' => 'derived', 'why' => "Tailnet range; node is on the tailnet as {$ip}"];
                    }
                }
            }
            foreach ($routes as $r) {
                $route = self::parse($r);
                if ($route !== null && $route[2] >= 8 && self::overlaps($r, $cidr)) {
                    return ['perspective' => 'internal', 'source' => 'derived', 'why' => "Private range reached through route {$r}, not the internet"];
                }
            }
            return ['perspective' => 'external', 'source' => 'derived', 'why' => "Private range with no address, link or route into it on this node"];
        }
        return ['perspective' => 'external', 'source' => 'derived', 'why' => "No address or link in {$cidr}; traffic leaves through the default route"];
    }

    public static function isPrivate(string $cidr): bool
    {
        foreach (self::PRIVATE_RANGES as $range) {
            if (self::within($cidr, $range)) {
                return true;
            }
        }
        return false;
    }

    /** @return array{0: int, 1: int, 2: int}|null [network, mask, prefix length] */
    public static function parse(string $cidr): ?array
    {
        if (!preg_match('/^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/', $cidr, $m) || !filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return null;
        }
        $len = isset($m[2]) ? (int) $m[2] : 32;
        if ($len > 32) {
            return null;
        }
        $mask = $len === 0 ? 0 : ((0xFFFFFFFF << (32 - $len)) & 0xFFFFFFFF);
        return [ip2long($m[1]) & $mask, $mask, $len];
    }

    public static function network(string $ip, int $len): string
    {
        $p = self::parse("{$ip}/{$len}");
        return $p === null ? $ip : long2ip($p[0]) . "/{$len}";
    }

    public static function contains(string $cidr, string $ip): bool
    {
        $p = self::parse($cidr);
        return $p !== null && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ((ip2long($ip) & $p[1]) === $p[0]);
    }

    /** True when every address of $inner lies inside $outer. */
    public static function within(string $inner, string $outer): bool
    {
        $i = self::parse($inner);
        $o = self::parse($outer);
        return $i !== null && $o !== null && $i[2] >= $o[2] && (($i[0] & $o[1]) === $o[0]);
    }

    public static function overlaps(string $a, string $b): bool
    {
        $x = self::parse($a);
        $y = self::parse($b);
        if ($x === null || $y === null) {
            return false;
        }
        $mask = $x[2] < $y[2] ? $x[1] : $y[1];
        return ($x[0] & $mask) === ($y[0] & $mask);
    }
}
