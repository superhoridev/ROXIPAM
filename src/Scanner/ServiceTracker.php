<?php

declare(strict_types=1);

namespace App\Scanner;

use App\Support\Audit;
use App\Support\Database;
use App\Support\Tenant;

/**
 * Keeps ip_services, what is known about every open port of every address, and turns the differences
 * between it and a scan into changes: one line in the address history and, through ServiceAlerts, the
 * notifications the tenant asked for.
 *
 * A scan only counts for what it looked at. Each node's view of an address says which ports it
 * covered, so a Quick scan never closes a port only Deep covers, a host that timed out closes
 * nothing, a port no earlier scan covered is recorded as a discovery and not as newly opened, and a
 * port only one node can reach is not closed because another node cannot. Each node's answer is
 * compared with what the same node saw before, so two nodes that are answered differently (a load
 * balancer, NAT, split networks) are not a change either. Details a scan did not
 * collect (a Quick scan runs no scripts) are kept, never read as removed. The first scan that
 * records an address only sets the baseline.
 *
 * Every value comes from the scanned host and was cleaned and bounded by ServiceDetails before it
 * gets here; it is bounded again to its column.
 */
final class ServiceTracker
{
    /** Consecutive covering scans that must miss a port before it counts as closed (a UDP answer is one packet, easily lost). */
    private const MISSES = ['tcp' => 1, 'udp' => 2];
    /** A port the node that found it no longer looks at closes once other nodes miss it and it is this old. */
    private const STALE_DAYS = 30;
    private const IDENTITY = ['service', 'product', 'version', 'extrainfo', 'cpe', 'probed'];
    private const CERT = ['cert_subject', 'cert_issuer', 'cert_san', 'cert_not_before', 'cert_not_after', 'cert_key', 'cert_sig', 'cert_fp'];
    /** Custom port lists remembered per node. */
    private const MAX_CUSTOM = 3;

    /** @var array<string, array{tcp: list<array{0: int, 1: int}>, udp: list<array{0: int, 1: int}>}> */
    private static array $ranges = [];

    /**
     * What one node looked at and saw on one address.
     *
     * @param list<array> $ports the ports it reported
     * @param list<int> $wrapped TCP ports that accept a connection and say nothing
     * @return array{covered: list<string>, seen: array<string, array|true>} seen: each port as this node reported it, true for a wrapped one
     */
    public static function view(string $scanType, ?array $params, bool $privileged, bool $scanned, array $ports, array $wrapped = []): array
    {
        $covered = [];
        if ($scanned) {
            if ($scanType === 'custom' && $params !== null) {
                $spec = ScanProfile::rangesToString(ScanProfile::coveredTcpPorts($scanType, $params) ?? []);
                if ($spec !== '' && strlen($spec) <= 8000) {
                    $covered[] = 'tcp:' . $spec;
                }
            } else {
                $covered[] = $scanType === 'deep' ? 'deep' : 'base';
            }
            $covered[] = 'udp';
            if ($scanType === 'deep' && $privileged) {
                $covered[] = 'udp-deep';
            }
        }
        $seen = array_fill_keys(array_map(static fn (int $p): string => "tcp/{$p}", $wrapped), true);
        foreach ($ports as $p) {
            $seen[self::key($p)] ??= empty($p['wrapped']) ? $p : true;
        }
        return ['covered' => $covered, 'seen' => $seen];
    }

    /** The same from a stored node observation (FanOut::observationsByIp()). */
    public static function observationView(string $scanType, ?array $params, array $node, array $obs): array
    {
        $c = $obs['confidence'] ?? [];
        $scanned = ($obs['status'] ?? '') === 'up' && ($c['ports_complete'] ?? true)
            && ($c['port_scanned'] ?? (!empty($c['nmap_up']) || ($obs['ports'] ?? []) !== []));
        $capabilities = json_decode((string) ($node['capabilities'] ?? ''), true);
        $view = self::view($scanType, $params, !empty($capabilities['privileged']), (bool) $scanned, $obs['ports'] ?? []);
        if ($scanType === 'deep' && ($c['coverage_v'] ?? 0) < Scanner::COVERAGE_VERSION) {
            $view['covered'] = array_map(static fn (string $l): string => $l === 'deep' ? 'tcp:' . Scanner::plannedPorts('deep-legacy') : $l, $view['covered']);
        }
        return $view;
    }

    /**
     * Records what a scan found on an address that is up, and reports what changed.
     *
     * @param array $host the host record of Scanner::persistResults(), with `views` (node id => view()) and `thorough`
     * @param list<array> $ports its open ports, as stored in open_ports
     * @param ?array{0: string, 1: string} $osChange the OS a scan had detected before and the one detected now
     * @return list<array> the changes
     */
    public static function record(int $jobId, int $ipId, array $host, array $ports, ?array $osChange, string $now): array
    {
        try {
            [$changes, $first] = Database::transaction(static fn (): array => self::apply($ipId, $host, $ports, $now));
        } catch (\Throwable $e) {
            error_log("[Services] Could not record the services of address #{$ipId}: " . $e->getMessage());
            return [];
        }
        $line = self::describe($changes);
        if ($line !== null) {
            Audit::logIpChange($ipId, $host['status'], $host['status'], $host['os'], $host['os'], 'scanner', "Scan #{$jobId}: {$line}");
        }
        if ($osChange !== null && !$first && OsCatalog::isKey($osChange[0]) && OsCatalog::isKey($osChange[1])
            && !OsCatalog::refines($osChange[1], $osChange[0]) && !OsCatalog::refines($osChange[0], $osChange[1])) {
            $changes[] = ['kind' => 'os', 'from' => $osChange[0], 'to' => $osChange[1]];
        }
        if ($changes !== []) {
            ServiceAlerts::changes($jobId, $ipId, (string) $host['ip'], $changes);
        }
        return $changes;
    }

    /** @return array{0: list<array>, 1: bool} the changes, and whether this is the address's first recorded scan */
    private static function apply(int $ipId, array $host, array $ports, string $now): array
    {
        $views = $host['views'] ?? [];
        $first = Database::run(
            'INSERT IGNORE INTO ip_service_hosts (ip_id, tenant_id, covered, first_at, last_at) VALUES (?, @tenant, NULL, ?, ?)',
            [$ipId, $now, $now]
        )->changes === 1;
        $before = json_decode((string) Database::scalar('SELECT covered FROM ip_service_hosts WHERE tenant_id = @tenant AND ip_id = ? FOR UPDATE', [$ipId]), true);
        $before = is_array($before) ? $before : [];
        $rows = [];
        foreach (Database::all('SELECT * FROM ip_services WHERE tenant_id = @tenant AND ip_id = ?', [$ipId]) as $row) {
            $rows["{$row['proto']}/{$row['port']}"] = $row;
        }
        $customPorts = $rows === [] ? [] : Database::all('SELECT port, product FROM custom_ports WHERE tenant_id = @tenant');

        $changes = [];
        $open = [];
        foreach ($ports as $p) {
            if (!empty($p['wrapped'])) {
                continue;
            }
            $key = self::key($p);
            if (isset($open[$key])) {
                continue;
            }
            $open[$key] = true;
            $answers = [];
            foreach ($views as $node => $view) {
                if (is_array($view['seen'][$key] ?? null)) {
                    $answers[$node] = self::columns($view['seen'][$key], $now);
                }
            }
            $answers = $answers ?: [0 => self::columns($p, $now)];
            $old = $rows[$key] ?? null;
            if ($old === null) {
                $row = self::shown($answers);
                self::insert($ipId, ['nodes' => self::encodeNodes($answers), 'first_seen' => $now] + $row);
                foreach ($first ? [] : array_keys($answers) as $node) {
                    if (self::covers($before[$node] ?? [], $row['proto'], $row['port'])) {
                        $changes[] = ['kind' => 'opened', 'key' => $key, 'to' => $row];
                        break;
                    }
                }
                continue;
            }
            $known = self::nodes($old);
            $found = [];
            foreach ($answers as $node => $new) {
                if (!isset($known[$node])) {
                    $known[$node] = $new;
                    continue;
                }
                [$known[$node], $differs] = self::merge($known[$node], $new, $customPorts, (bool) ($host['thorough'] ?? false));
                foreach ($differs as $c) {
                    $found[$c['kind']] ??= $c;
                }
            }
            foreach ($known as $node => $answer) {
                $missed = $old['proto'] === 'tcp' && isset($views[$node]) && self::covers($views[$node]['covered'], 'tcp', (int) $old['port']);
                if (!isset($answers[$node]) && !isset($views[$node]['seen'][$key]) && ($missed || self::isStale($answer['last_seen'], $now))) {
                    unset($known[$node]);
                }
            }
            $row = self::shown($known);
            self::update((int) $old['id'], [
                'nodes' => self::encodeNodes($known),
                'misses' => 0,
                'last_seen' => $now,
                'cert_alerted' => self::hasCert($old) && self::hasCert($row) && self::sameCert($old, $row) ? $old['cert_alerted'] : null,
            ] + $row);
            array_push($changes, ...array_values($found));
        }

        foreach ($rows as $key => $old) {
            if (isset($open[$key]) || array_filter($views, static fn (array $v): bool => isset($v['seen'][$key]))) {
                continue;
            }
            $looked = array_keys(array_filter($views, static fn (array $v): bool => self::covers($v['covered'], (string) $old['proto'], (int) $old['port'])));
            $finders = array_keys(self::nodes($old));
            $stale = self::isStale((string) $old['last_seen'], $now);
            if ($looked === [] || $finders !== [] && !array_intersect($finders, $looked) && !$stale) {
                continue;
            }
            if ((int) $old['misses'] + 1 < self::MISSES[$old['proto']]) {
                Database::run('UPDATE ip_services SET misses = misses + 1 WHERE tenant_id = @tenant AND id = ?', [$old['id']]);
                continue;
            }
            Database::run('DELETE FROM ip_services WHERE tenant_id = @tenant AND id = ?', [$old['id']]);
            $changes[] = ['kind' => 'closed', 'key' => $key, 'from' => $old];
        }

        foreach ($views as $node => $view) {
            $labels = array_values(array_unique([...($before[$node] ?? []), ...$view['covered']]));
            $custom = array_filter($labels, static fn (string $l): bool => str_starts_with($l, 'tcp:'));
            $before[$node] = array_values(array_diff($labels, array_slice($custom, 0, max(0, count($custom) - self::MAX_CUSTOM))));
        }
        Database::run(
            'UPDATE ip_service_hosts SET covered = ?, last_at = ? WHERE tenant_id = @tenant AND ip_id = ?',
            [json_encode((object) $before, JSON_UNESCAPED_SLASHES), $now, $ipId]
        );
        return [$changes, $first];
    }

    /**
     * What the pages show of a port several nodes see: the first node's identification, title, banner
     * and certificate, each from the next node when that one has none. The order is that of the first
     * sighting, so nodes that are answered differently do not take turns.
     *
     * @param array<int, array> $answers node id => columns()
     */
    private static function shown(array $answers): array
    {
        $first = static function (callable $has) use ($answers): array {
            foreach ($answers as $a) {
                if ($has($a)) {
                    return $a;
                }
            }
            return reset($answers);
        };
        $row = $identity = $first(static fn (array $a): bool => (int) $a['probed'] === 1);
        $row['title'] ??= $first(static fn (array $a): bool => $a['title'] !== null)['title'];
        $row['banner'] ??= $first(static fn (array $a): bool => $a['banner'] !== null)['banner'];
        $cert = self::hasCert($identity) ? $identity : $first(self::hasCert(...));
        foreach (self::CERT as $k) {
            $row[$k] = $cert[$k];
        }
        return $row;
    }

    private static function isStale(string $seen, string $now): bool
    {
        return strtotime($seen) < strtotime($now) - self::STALE_DAYS * 86400;
    }

    /**
     * What to remember when the same node sees a known port again, and what changed on it. A value only counts as
     * changed when both scans really read it: a probed service against a probed service, a title
     * against a title.
     *
     * @return array{0: array, 1: list<array>}
     */
    private static function merge(array $old, array $new, array $customPorts, bool $thorough): array
    {
        $key = "{$new['proto']}/{$new['port']}";
        $changes = [];
        $generic = Scanner::genericProducts($new['port'], $customPorts);
        if ($new['proto'] === 'udp') {
            $generic[] = (string) UdpScanner::product($new['port']);
        }
        $product = static fn (array $r): string => in_array($r['product'], $generic, true) && $r['version'] === '' ? '' : (string) $r['product'];
        $row = $new;
        $replaced = false;
        if (!$new['probed'] && ((int) $old['probed'] === 1 || $new['product'] === '' && $old['product'] !== '')) {
            foreach (self::IDENTITY as $k) {
                $row[$k] = $old[$k];
            }
        } elseif ($new['probed'] && (int) $old['probed'] === 1) {
            [$was, $is] = [$product($old), $product($new)];
            if ($was !== '' && $is !== '' ? $was !== $is : $old['service'] !== $new['service'] && $old['service'] !== '' && $new['service'] !== '') {
                $replaced = true;
                $changes[] = ['kind' => 'service', 'key' => $key, 'from' => $old, 'to' => $new];
            } elseif ($old['version'] !== '' && $new['version'] !== '' && $old['version'] !== $new['version']) {
                $changes[] = ['kind' => 'version', 'key' => $key, 'from' => $old, 'to' => $new];
            } elseif ($is === '' && $was !== '' || $new['version'] === '' && $old['version'] !== '') {
                foreach (self::IDENTITY as $k) {
                    $row[$k] = $old[$k];
                }
            }
        }

        $identified = $changes !== [];
        if ($new['title'] === null) {
            $row['title'] = $replaced ? null : $old['title'];
        } elseif ($old['title'] !== null && $old['title'] !== $new['title']) {
            $changes[] = ['kind' => 'title', 'key' => $key, 'from' => $old, 'to' => $new];
        }
        if ($new['banner'] === null) {
            $row['banner'] = $replaced ? null : $old['banner'];
        } elseif ($old['banner'] !== null && !$identified && self::bannerText($old) !== self::bannerText($new)) {
            $changes[] = ['kind' => 'banner', 'key' => $key, 'from' => $old, 'to' => $new];
        }

        $hadTls = (int) $old['tls'] === 1;
        $tlsGone = $hadTls && !$new['tls'] && $new['probed'] && $thorough && $new['cert_not_after'] === null && $new['cert_subject'] === null;
        if ($tlsGone) {
            $changes[] = ['kind' => 'tls', 'key' => $key, 'from' => $old, 'to' => null];
        } elseif (!$new['tls'] && $hadTls && !$replaced) {
            $row['tls'] = 1;
        }
        if (self::hasCert($new)) {
            $same = self::hasCert($old) ? self::sameCert($old, $new) : null;
            if ($same === false) {
                $changes[] = ['kind' => 'tls', 'key' => $key, 'from' => $old, 'to' => $new];
            }
        } elseif (!$tlsGone && ($new['tls'] || !$replaced)) {
            foreach (self::CERT as $k) {
                $row[$k] = $old[$k];
            }
        }
        return [$row, $changes];
    }

    private static function hasCert(array $r): bool
    {
        return $r['cert_subject'] !== null || $r['cert_not_after'] !== null || $r['cert_fp'] !== null;
    }

    /** By fingerprint when both have one of the same kind, else by subject and validity. */
    private static function sameCert(array $a, array $b): bool
    {
        $kind = static fn (array $r): string => strtok((string) $r['cert_fp'], ' ') ?: '';
        if ($kind($a) !== '' && $kind($a) === $kind($b)) {
            return strcasecmp((string) $a['cert_fp'], (string) $b['cert_fp']) === 0;
        }
        return $a['cert_subject'] === $b['cert_subject'] && $a['cert_not_before'] === $b['cert_not_before'] && $a['cert_not_after'] === $b['cert_not_after'];
    }

    /**
     * The part of a greeting that stays the same between connections: its first line without dates,
     * times, message ids and long random tokens. Empty (never a change) for services whose greeting
     * is a random challenge.
     */
    private static function bannerText(array $r): string
    {
        if (in_array($r['service'], ['mysql', 'mariadb'], true)) {
            return '';
        }
        $s = (string) strtok((string) $r['banner'], "\n");
        $s = (string) preg_replace('/<[^<>@\s]*@[^<>\s]*>/', '<id>', $s);
        $s = (string) preg_replace('/\b(?:mon|tue|wed|thu|fri|sat|sun)\w*,?\s+\d{1,2}\s+\w{3,9}\s+\d{4}.*$/i', '<date>', $s);
        $s = (string) preg_replace('/\b(?:mon|tue|wed|thu|fri|sat|sun)\s+\w{3}\s+\d{1,2}\s.*$/i', '<date>', $s);
        $s = (string) preg_replace('/\d{4}-\d\d-\d\d\S*|\d{1,2}:\d\d(?::\d\d)?/', '<date>', $s);
        $s = (string) preg_replace('/\b(?=[\w-]*\d)(?=[\w-]*[a-z])[a-z0-9-]{16,}\b|\b[0-9a-f]{12,}\b|\d{6,}/i', '<id>', $s);
        return trim($s);
    }

    private static function key(array $p): string
    {
        return (($p['proto'] ?? 'tcp') === 'udp' ? 'udp' : 'tcp') . '/' . (int) ($p['port'] ?? 0);
    }

    /**
     * Each node's last answer on a stored port, node id => columns(). Ports taken over by backfill()
     * from a scan of the main server alone are kept under 0.
     *
     * @return array<int, array>
     */
    private static function nodes(array $row): array
    {
        $nodes = json_decode((string) $row['nodes'], true);
        $empty = ['service' => '', 'product' => '', 'version' => '', 'extrainfo' => '', 'probed' => 0, 'tls' => 0]
            + array_fill_keys(['cpe', 'title', 'banner', ...self::CERT], null);
        $out = [];
        foreach (is_array($nodes) ? $nodes : [] as $node => $answer) {
            $out[$node ?: (FanOut::localNodeId() ?? 0)] = ['proto' => $row['proto'], 'port' => (int) $row['port']] + $answer + $empty;
        }
        return $out;
    }

    /** @param array<int, array> $answers */
    private static function encodeNodes(array $answers): string
    {
        $keep = array_flip([...self::IDENTITY, 'tls', 'title', 'banner', ...self::CERT, 'last_seen']);
        $slim = static fn (array $a): array => array_filter(array_intersect_key($a, $keep), static fn (mixed $v): bool => $v !== null && $v !== '' && $v !== 0);
        return (string) json_encode((object) array_map($slim, $answers), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    }

    /** @param list<string> $labels coverage labels of view() */
    private static function covers(array $labels, string $proto, int $port): bool
    {
        foreach ($labels as $label) {
            $r = self::$ranges[$label] ??= match (true) {
                $label === 'base' => ['tcp' => ScanProfile::parseRanges(Scanner::plannedPorts('standard')), 'udp' => []],
                $label === 'deep' => ['tcp' => ScanProfile::parseRanges(Scanner::plannedPorts('deep')), 'udp' => []],
                $label === 'udp' => ['tcp' => [], 'udp' => ScanProfile::parseRanges(implode(',', UdpScanner::ports()))],
                $label === 'udp-deep' => ['tcp' => [], 'udp' => ScanProfile::parseRanges(ServiceDetails::DEEP_UDP_PORTS)],
                str_starts_with($label, 'tcp:') => ['tcp' => ScanProfile::parseRanges(substr($label, 4)), 'udp' => []],
                default => ['tcp' => [], 'udp' => []],
            };
            if (ScanProfile::rangesContain($r[$proto], $port)) {
                return true;
            }
        }
        return false;
    }

    /** One open port as ip_services columns. */
    private static function columns(array $p, string $now): array
    {
        $info = is_array($p['info'] ?? null) ? $p['info'] : [];
        $text = static function (mixed $v, int $max): ?string {
            $v = ServiceDetails::clean($v ?? '', $max);
            return $v === '' ? null : $v;
        };
        $banner = ServiceDetails::clean($info['banner'] ?? '', 512, true);
        return [
            'proto' => ($p['proto'] ?? 'tcp') === 'udp' ? 'udp' : 'tcp',
            'port' => (int) ($p['port'] ?? 0),
            'service' => (string) $text($p['service'] ?? '', 64),
            'product' => (string) $text($p['product'] ?? '', 191),
            'version' => (string) $text($p['version'] ?? '', 128),
            'extrainfo' => (string) $text($p['extrainfo'] ?? '', 255),
            'cpe' => empty($p['cpe']) || !is_array($p['cpe']) ? null : implode(' ', $p['cpe']),
            'probed' => ($p['detect'] ?? '') === 'probed' && !in_array($p['service'] ?? '', ['', 'unknown', 'tcpwrapped'], true) ? 1 : 0,
            'tls' => ($p['tunnel'] ?? '') === 'ssl' ? 1 : 0,
            'title' => $text($info['title'] ?? null, 512),
            'banner' => $banner === '' ? null : $banner,
            'cert_subject' => $text($info['tls_subject'] ?? null, 512),
            'cert_issuer' => $text($info['tls_issuer'] ?? null, 512),
            'cert_san' => $text($info['tls_san'] ?? null, 4000),
            'cert_not_before' => self::certTime($info['tls_not_before'] ?? null),
            'cert_not_after' => self::certTime($info['tls_not_after'] ?? null),
            'cert_key' => $text($info['tls_key'] ?? null, 64),
            'cert_sig' => $text($info['tls_sig'] ?? null, 128),
            'cert_fp' => $text($info['tls_fingerprint'] ?? null, 128),
            'last_seen' => $now,
        ];
    }

    /** nmap's certificate time (UTC, 2027-01-01T00:22:44) as a DATETIME, or null when it is anything else. */
    public static function certTime(mixed $v): ?string
    {
        if (!is_string($v) || !preg_match('/^(\d{4})-(\d\d)-(\d\d)[T ]([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:Z|\+00:00)?$/', trim($v), $m)
            || (int) $m[1] < 1000 || !checkdate((int) $m[2], (int) $m[3], (int) $m[1])) {
            return null;
        }
        return "{$m[1]}-{$m[2]}-{$m[3]} {$m[4]}:{$m[5]}:{$m[6]}";
    }

    private static function insert(int $ipId, array $r): void
    {
        Database::run(
            'INSERT IGNORE INTO ip_services (tenant_id, ip_id, proto, port, service, product, version, extrainfo, cpe, probed, tls, title, banner,
                cert_subject, cert_issuer, cert_san, cert_not_before, cert_not_after, cert_key, cert_sig, cert_fp, nodes, first_seen, last_seen)
             VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $ipId, $r['proto'], $r['port'], $r['service'], $r['product'], $r['version'], $r['extrainfo'], $r['cpe'], $r['probed'], $r['tls'], $r['title'], $r['banner'],
                $r['cert_subject'], $r['cert_issuer'], $r['cert_san'], $r['cert_not_before'], $r['cert_not_after'], $r['cert_key'], $r['cert_sig'], $r['cert_fp'],
                $r['nodes'], $r['first_seen'], $r['last_seen'],
            ]
        );
    }

    private static function update(int $id, array $r): void
    {
        Database::run(
            'UPDATE ip_services SET service = ?, product = ?, version = ?, extrainfo = ?, cpe = ?, probed = ?, tls = ?, title = ?, banner = ?,
                cert_subject = ?, cert_issuer = ?, cert_san = ?, cert_not_before = ?, cert_not_after = ?, cert_key = ?, cert_sig = ?, cert_fp = ?, cert_alerted = ?,
                nodes = ?, misses = ?, last_seen = ?
             WHERE tenant_id = @tenant AND id = ?',
            [
                $r['service'], $r['product'], $r['version'], $r['extrainfo'], $r['cpe'], $r['probed'], $r['tls'], $r['title'], $r['banner'],
                $r['cert_subject'], $r['cert_issuer'], $r['cert_san'], $r['cert_not_before'], $r['cert_not_after'], $r['cert_key'], $r['cert_sig'], $r['cert_fp'], $r['cert_alerted'],
                $r['nodes'], $r['misses'], $r['last_seen'], $id,
            ]
        );
    }

    /** "commonName=www.example.com/organizationName=Example" as "www.example.com", or the whole subject when it names no CN. */
    public static function certName(?string $subject): string
    {
        return preg_match('#(?:^|/)commonName=(.+?)(?=/[A-Za-z0-9.]+=|$)#', (string) $subject, $m) ? $m[1] : (string) $subject;
    }

    /** "443/tcp" for a change's key. */
    public static function portLabel(string $key): string
    {
        [$proto, $port] = explode('/', $key);
        return "{$port}/{$proto}";
    }

    /** What a change says beyond its kind and port, for the history line and the alert. */
    public static function detail(array $c): string
    {
        $name = static fn (?array $r): string => $r === null ? '' : ServiceDetails::clean(trim($r['service'] . ' ' . trim($r['product'] . ' ' . $r['version'])), 160);
        $short = static fn (?string $s): string => ServiceDetails::clean(strtok((string) $s, "\n") ?: '', 160);
        $cert = static function (array $r): string {
            $who = self::certName($r['cert_subject']);
            return ServiceDetails::clean(($who === '' ? 'unnamed certificate' : $who) . ($r['cert_not_after'] !== null ? ' (until ' . substr((string) $r['cert_not_after'], 0, 10) . ')' : ''), 160);
        };
        return match ($c['kind']) {
            'opened' => $name($c['to']),
            'closed' => $name($c['from']),
            'service', 'version' => $name($c['from']) . ' → ' . $name($c['to']),
            'title' => '"' . $short($c['from']['title']) . '" → "' . $short($c['to']['title']) . '"',
            'banner' => '"' . $short($c['from']['banner']) . '" → "' . $short($c['to']['banner']) . '"',
            'tls' => $c['to'] === null ? 'TLS is no longer offered' : $cert($c['from']) . ' → ' . $cert($c['to']),
            'os' => "{$c['from']} → {$c['to']}",
        };
    }

    /** The history line of one scan's port changes, or null when there are none. */
    private static function describe(array $changes): ?string
    {
        $old = $new = $extra = [];
        foreach ($changes as $c) {
            if (in_array($c['kind'], ['closed', 'service', 'version'], true)) {
                $old[] = $c['from'];
            }
            if (in_array($c['kind'], ['opened', 'service', 'version'], true)) {
                $new[] = $c['to'];
            }
            $label = ['tls' => 'TLS certificate', 'title' => 'HTTP title', 'banner' => 'banner'][$c['kind']] ?? null;
            if ($label !== null) {
                $extra[] = $label . ' on ' . self::portLabel($c['key']) . ': ' . self::detail($c);
            }
        }
        $parts = array_filter([Scanner::portChanges($old, $new), ...$extra]);
        return $parts === [] ? null : mb_strimwidth(implode('; ', $parts), 0, 3000, '…', 'UTF-8');
    }

    /**
     * Fills an empty inventory from the open ports already stored, so the pages have content and the
     * next scan has something to compare with. No coverage is recorded, so that scan reports closed
     * and changed services but nothing as newly opened. A port merged from several nodes' answers has
     * no baseline per node, so the next answer of each node sets one.
     */
    public static function backfill(callable $say): void
    {
        $count = 0;
        $after = 0;
        while (true) {
            $rows = Tenant::system(static fn () => Database::all(
                "SELECT ia.id, ia.tenant_id, ia.last_seen, ia.open_ports FROM ip_addresses ia
                 WHERE ia.id > ? AND ia.open_ports IS NOT NULL AND ia.open_ports NOT IN ('', '[]')
                   AND NOT EXISTS (SELECT 1 FROM ip_service_hosts h WHERE h.ip_id = ia.id) ORDER BY ia.id LIMIT 500",
                [$after]
            ));
            if ($rows === []) {
                break;
            }
            foreach ($rows as $row) {
                $after = (int) $row['id'];
                $ports = json_decode((string) $row['open_ports'], true);
                $at = $row['last_seen'] ?? '1970-01-02 00:00:00';
                Tenant::run((int) $row['tenant_id'], static fn () => Database::transaction(static function () use ($after, $ports, $at, &$count): void {
                    Database::run('INSERT IGNORE INTO ip_service_hosts (ip_id, tenant_id, covered, first_at, last_at) VALUES (?, @tenant, NULL, ?, ?)', [$after, $at, $at]);
                    foreach (is_array($ports) ? $ports : [] as $p) {
                        if (is_array($p) && empty($p['wrapped']) && (int) ($p['port'] ?? 0) > 0) {
                            $answer = self::columns($p, $at);
                            self::insert($after, $answer + ['nodes' => isset($p['seen_by']) ? null : self::encodeNodes([0 => $answer]), 'first_seen' => $at]);
                            $count++;
                        }
                    }
                }));
            }
        }
        if ($count > 0) {
            $say("  services inventory: {$count} open port(s) taken over from the last scans");
        }
    }
}
