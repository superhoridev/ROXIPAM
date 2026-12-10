<?php

namespace App\Scanner;

use App\Support\Database;

/**
 * Whether a scanner node looks at a target from inside or from outside. It is a property of the
 * node and the target: a subnet with a CIDR, or a single IP when the target has no CIDR (a custom
 * pool member, or an address outside every subnet). Internal when the node has an address in the
 * target (an interface address, the address it calls home from, or a configured public address
 * such as a 1:1 NAT address), sits on a link that overlaps it, reaches it through a specific
 * (non-default) route, or is on the tailnet for a tailnet target; external otherwise. Admin
 * overrides win, per IP first and then per subnet. The node's kind is only the fallback for a node
 * that has not reported its network; with kind "auto" such a node is "unknown" and counts for
 * neither side.
 */
final class Perspective
{
    public const VALUES = ['internal', 'external'];
    public const KINDS = ['auto', 'internal', 'external'];
    public const PRIVATE_RANGES = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'];
    public const MAX_PUBLIC_ADDRESSES = 32;
    private const TAILNET = '100.64.0.0/10';
    private const LEARN_TTL = 600;

    /** @var array{until: int, key: string, value: list<string>}|null */
    private static ?array $learned = null;

    /** @return array<int, string> node id => perspective */
    public static function overrides(int $subnetId): array
    {
        $out = [];
        foreach (Database::all('SELECT node_id, perspective FROM scanner_perspectives WHERE tenant_id = @tenant AND subnet_id = ?', [$subnetId]) as $r) {
            $out[(int) $r['node_id']] = $r['perspective'];
        }
        return $out;
    }

    /** @return array<string, array<int, string>> ip => node id => perspective */
    public static function ipOverrides(?string $ip = null): array
    {
        $rows = $ip === null
            ? Database::all('SELECT node_id, ip, perspective FROM scanner_ip_perspectives WHERE tenant_id = @tenant')
            : Database::all('SELECT node_id, ip, perspective FROM scanner_ip_perspectives WHERE tenant_id = @tenant AND ip = ?', [$ip]);
        $out = [];
        foreach ($rows as $r) {
            $out[$r['ip']][(int) $r['node_id']] = $r['perspective'];
        }
        return $out;
    }

    /**
     * @param string|null $ip the target address, used when the subnet has no CIDR
     * @param string|null $ipOverride an admin override for this node and IP, which beats $override
     */
    public static function resolve(array $node, ?array $subnet, ?string $override, ?string $ip = null, ?string $ipOverride = null): array
    {
        $derived = self::derive($node, $subnet, $ip);
        if (Nodes::isForeign($node)) {
            $derived['why'] = 'Derived from the network of a node shared by another tenant ('
                . (PerspectiveMap::RULE_LABELS[$derived['rule']] ?? $derived['rule']) . '); its addresses stay with its owner';
        }
        $extra = ['derived' => $derived['perspective'], 'derived_why' => $derived['why'], 'derived_rule' => $derived['rule']];
        if (in_array($ipOverride, self::VALUES, true)) {
            return ['perspective' => $ipOverride, 'source' => 'override', 'rule' => 'ip-override', 'why' => "Set by an admin for {$ip} (derived: {$derived['perspective']})", 'scope' => $derived['scope']] + $extra;
        }
        if (in_array($override, self::VALUES, true)) {
            return ['perspective' => $override, 'source' => 'override', 'rule' => 'subnet-override', 'why' => "Set by an admin for this subnet (derived: {$derived['perspective']})", 'scope' => $derived['scope']] + $extra;
        }
        return $derived + $extra;
    }

    public static function hasCidr(?array $subnet): bool
    {
        return $subnet !== null && self::parse((string) ($subnet['cidr'] ?? '')) !== null;
    }

    /**
     * @return array{perspective: string, source: string, rule: string, why: string, scope: string}
     *   perspective is internal, external or unknown; scope is "subnet", "ip" or "none"
     */
    public static function derive(array $node, ?array $subnet, ?string $ip = null): array
    {
        if (self::hasCidr($subnet)) {
            $cidr = (string) $subnet['cidr'];
            $scope = 'subnet';
        } elseif ($ip !== null && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $cidr = "{$ip}/32";
            $scope = 'ip';
        } else {
            return self::fallback($node, $subnet === null ? 'Target is not in a subnet' : 'Custom pool has no CIDR', 'none');
        }
        $label = $scope === 'ip' ? $ip : $cidr;

        foreach (self::configuredAddresses($node) as [$addr, $how]) {
            if (self::contains($cidr, $addr)) {
                return self::internal('public', $scope, $scope === 'ip' ? "{$addr} is the node's own {$how}" : "Node's {$how} {$addr} is inside {$cidr}");
            }
        }
        $net = json_decode((string) ($node['network'] ?? ''), true);
        if (!is_array($net) || !isset($net['addresses'])) {
            return self::fallback($node, self::unreportedReason($node), $scope);
        }
        $addresses = array_values(array_filter((array) $net['addresses'], 'is_string'));
        $routes = array_values(array_filter((array) ($net['routes'] ?? []), 'is_string'));

        $own = array_map(static fn (string $a): string => explode('/', $a)[0], $addresses);
        if (!(int) ($node['is_local'] ?? 0) && filter_var($node['last_ip'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $own[] = $node['last_ip'];
        }
        foreach ($own as $addr) {
            if (self::contains($cidr, $addr)) {
                return self::internal('own', $scope, $scope === 'ip' ? "{$addr} is the node's own address" : "Node address {$addr} is inside {$cidr}");
            }
        }
        foreach ($addresses as $a) {
            [$addr, $len] = array_pad(explode('/', $a), 2, '32');
            $link = self::network($addr, (int) $len);
            if ((int) $len >= 8 && (int) $len < 32 && self::overlaps($link, $cidr)) {
                return self::internal('link', $scope, "Node is on link {$link}, which " . ($scope === 'ip' ? "contains {$ip}" : "overlaps {$cidr}"));
            }
        }
        $private = self::isPrivate($cidr);
        if ($private && self::within($cidr, self::TAILNET)) {
            foreach ($own as $addr) {
                if (self::contains(self::TAILNET, $addr)) {
                    return self::internal('tailnet', $scope, "Tailnet address; node is on the tailnet as {$addr}");
                }
            }
        }
        foreach ($routes as $r) {
            $route = self::parse($r);
            if ($route !== null && $route[2] >= 8 && self::overlaps($r, $cidr)) {
                return self::internal('route', $scope, "{$label} is reached through route {$r}, not the default route");
            }
        }
        return [
            'perspective' => 'external', 'source' => 'derived', 'rule' => 'none', 'scope' => $scope,
            'why' => $private
                ? "Private address with no address, link or route to {$label} on this node"
                : "No address, link or specific route to {$label}; traffic leaves through the default route",
        ];
    }

    private static function internal(string $rule, string $scope, string $why): array
    {
        return ['perspective' => 'internal', 'source' => 'derived', 'rule' => $rule, 'scope' => $scope, 'why' => $why];
    }

    /** Why a node has no reported network: never connected, an agent too old to report it, or not yet. */
    public static function unreportedReason(array $node): string
    {
        $version = trim((string) ($node['version'] ?? ''));
        if ((int) ($node['is_local'] ?? 0)) {
            return 'The local scanner has not reported its network yet (the worker reports it when it runs)';
        }
        if ($version === '' && empty($node['last_heartbeat_at'])) {
            return 'Node has not connected yet, so it has not reported its network';
        }
        if ($version !== '' && preg_match('/^\d+(\.\d+)*/', $version, $m) && version_compare($m[0], '1.3.0', '<')) {
            return "Node runs agent {$version}, older than 1.3.0, which does not report its network; update the agent";
        }
        return 'Node has not reported its network yet' . ($version !== '' ? " (agent {$version})" : '') . '; it does on its next heartbeat';
    }

    private static function fallback(array $node, string $reason, string $scope): array
    {
        $kind = in_array($node['kind'] ?? '', self::KINDS, true) ? $node['kind'] : 'auto';
        if ($kind === 'auto') {
            return ['perspective' => 'unknown', 'source' => 'kind', 'rule' => 'kind', 'scope' => $scope, 'why' => "{$reason}; the node's fallback is Auto, so its results count for neither side until it reports its network"];
        }
        return ['perspective' => $kind, 'source' => 'kind', 'rule' => 'kind', 'scope' => $scope, 'why' => "{$reason}; using the node's fallback kind ({$kind})"];
    }

    /** @return list<string> the admin-configured public addresses of a node */
    public static function publicAddresses(array $node): array
    {
        $list = json_decode((string) ($node['public_addresses'] ?? ''), true);
        return is_array($list) ? array_values(array_filter($list, static fn ($a): bool => is_string($a) && filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false)) : [];
    }

    /**
     * Addresses the server learns for the local node on its own: APP_URL's host when it is an IPv4
     * literal or resolves to IPv4 addresses. Loopback is ignored. Cached for ten minutes.
     *
     * @return list<string>
     */
    public static function learnedAddresses(array $node): array
    {
        if (!(int) ($node['is_local'] ?? 0)) {
            return [];
        }
        $host = (string) (parse_url((string) env('APP_URL', ''), PHP_URL_HOST) ?? '');
        if ($host === '') {
            return [];
        }
        if (self::$learned !== null && self::$learned['key'] === $host && self::$learned['until'] > time()) {
            return self::$learned['value'];
        }
        $ips = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? [$host] : (@gethostbynamel($host) ?: []);
        $ips = array_values(array_unique(array_filter($ips, static fn (string $a): bool => !str_starts_with($a, '127.'))));
        self::$learned = ['until' => time() + self::LEARN_TTL, 'key' => $host, 'value' => $ips];
        return $ips;
    }

    /** @return list<array{0: string, 1: string}> [address, how the node owns it] */
    private static function configuredAddresses(array $node): array
    {
        $out = [];
        foreach (self::publicAddresses($node) as $a) {
            $out[] = [$a, 'configured public address'];
        }
        foreach (self::learnedAddresses($node) as $a) {
            $out[] = [$a, 'address from APP_URL'];
        }
        return $out;
    }

    /** @return list<string>|null a valid public address list, or null when the input is not one */
    public static function parsePublicAddresses(mixed $input): ?array
    {
        $parts = is_array($input) ? $input : preg_split('/[\s,]+/', (string) $input, -1, PREG_SPLIT_NO_EMPTY);
        $out = [];
        foreach ($parts as $p) {
            $p = trim((string) $p);
            if ($p === '') {
                continue;
            }
            if (!filter_var($p, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || str_starts_with($p, '127.') || $p === '0.0.0.0') {
                return null;
            }
            $out[$p] = true;
        }
        $out = array_keys($out);
        return count($out) > self::MAX_PUBLIC_ADDRESSES ? null : $out;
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
