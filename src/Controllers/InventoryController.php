<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Scanner\Exposure;
use App\Scanner\ServiceAlerts;
use App\Scanner\ServiceTracker;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Csv;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scope;
use App\Support\Sql;

/**
 * The services and certificates scans found, across the whole tenant (ip_services), and the settings
 * of their alerts. Reading needs `ips` read; a client sees its own addresses' ports on their IP pages
 * and none of this. Exposure is only shown to, and only filters for, a role with `exposure` read.
 */
final class InventoryController
{
    /** An export above this many rows is refused with a hint to filter, never silently cut. */
    public const MAX_EXPORT = 50000;
    private const MAX_OPTIONS = 300;

    private const SERVICE_SORT = [
        'ip' => 'INET_ATON(ia.ip)', 'port' => 's.port', 'service' => 's.service', 'product' => 's.product', 'os' => 'ia.os',
        'subnet' => 'sn.name', 'first_seen' => 's.first_seen', 'last_seen' => 's.last_seen',
    ];
    private const SOFTWARE_SORT = ['service' => 's.service', 'product' => 's.product', 'version' => 's.version', 'hosts' => 'hosts', 'endpoints' => 'endpoints'];
    private const CERT_SORT = [
        'expires' => 's.cert_not_after IS NULL, s.cert_not_after', 'ip' => 'INET_ATON(ia.ip)', 'port' => 's.port', 'subject' => 's.cert_subject', 'issuer' => 's.cert_issuer',
        'last_seen' => 's.last_seen',
    ];
    private const CERT_WARN_DAYS = 30;

    public function services(): void
    {
        self::guard();
        [$where, $params] = self::serviceFilter();
        [$page, $limit, $offset] = self::paging();
        $total = (int) Database::scalar("SELECT COUNT(*) FROM ip_services s JOIN ip_addresses ia ON ia.id = s.ip_id AND ia.tenant_id = s.tenant_id WHERE s.tenant_id = @tenant{$where}", $params, 0);
        $hosts = (int) Database::scalar("SELECT COUNT(DISTINCT s.ip_id) FROM ip_services s JOIN ip_addresses ia ON ia.id = s.ip_id AND ia.tenant_id = s.tenant_id WHERE s.tenant_id = @tenant{$where}", $params, 0);
        Http::json([
            'services' => self::serviceRows($where, $params, $limit, $offset),
            'hosts' => $hosts,
            'exposure' => Acl::can('exposure', 'read'),
            'pagination' => self::pagination($page, $limit, $total),
        ]);
    }

    public function exportServices(): void
    {
        self::guard();
        [$where, $params] = self::serviceFilter();
        $rows = self::serviceRows($where, $params, self::MAX_EXPORT + 1, 0);
        self::exportable($rows);
        if (Http::query('format') === 'json') {
            self::sendJson('services', $rows);
        }
        Csv::send('services.csv', [
            'IP', 'Hostname', 'Subnet', 'Status', 'OS', 'Port', 'Protocol', 'Service', 'Product', 'Version', 'Extra Info', 'TLS', 'CPE', 'HTTP Title', 'Banner', 'Exposure', 'First Seen', 'Last Seen',
        ], array_map(static fn (array $r): array => [
            $r['ip'], $r['hostname'], $r['subnet_name'], $r['status'], $r['os'], $r['port'], $r['proto'], $r['service'], $r['product'], $r['version'], $r['extrainfo'],
            $r['tls'] ? 'yes' : 'no', $r['cpe'], $r['title'], $r['banner'], $r['exposure']['state'] ?? '', $r['first_seen'], $r['last_seen'],
        ], $rows));
    }

    /** Every service, product and version, with how many addresses and ports run it. */
    public function software(): void
    {
        self::guard();
        [$where, $params] = self::serviceFilter();
        [$page, $limit, $offset] = self::paging();
        $total = (int) Database::scalar(
            "SELECT COUNT(*) FROM (SELECT 1 FROM ip_services s JOIN ip_addresses ia ON ia.id = s.ip_id AND ia.tenant_id = s.tenant_id
             WHERE s.tenant_id = @tenant{$where} GROUP BY s.service, s.product, s.version) x",
            $params,
            0
        );
        $order = self::order(self::SOFTWARE_SORT, 'hosts', 'DESC');
        $rows = Database::all(
            "SELECT s.service, s.product, s.version, COUNT(DISTINCT s.ip_id) AS hosts, COUNT(*) AS endpoints,
                    GROUP_CONCAT(DISTINCT s.port ORDER BY s.port SEPARATOR ', ') AS ports
             FROM ip_services s JOIN ip_addresses ia ON ia.id = s.ip_id AND ia.tenant_id = s.tenant_id
             WHERE s.tenant_id = @tenant{$where} GROUP BY s.service, s.product, s.version
             ORDER BY {$order}, s.service, s.product, s.version LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );
        foreach ($rows as &$r) {
            $r['hosts'] = (int) $r['hosts'];
            $r['endpoints'] = (int) $r['endpoints'];
        }
        unset($r);
        Http::json(['software' => $rows, 'pagination' => self::pagination($page, $limit, $total)]);
    }

    public function certificates(): void
    {
        self::guard();
        [$where, $params] = self::certFilter();
        [$page, $limit, $offset] = self::paging();
        $total = (int) Database::scalar("SELECT COUNT(*) FROM ip_services s JOIN ip_addresses ia ON ia.id = s.ip_id AND ia.tenant_id = s.tenant_id WHERE s.tenant_id = @tenant{$where}", $params, 0);
        $counts = Database::get(
            "SELECT COUNT(*) AS total, COALESCE(SUM(s.cert_not_after <= UTC_TIMESTAMP()), 0) AS expired,
                    COALESCE(SUM(s.cert_not_after > UTC_TIMESTAMP() AND s.cert_not_after <= UTC_TIMESTAMP() + INTERVAL ? DAY), 0) AS expiring,
                    COALESCE(SUM(s.cert_subject = s.cert_issuer), 0) AS self_signed
             FROM ip_services s JOIN ip_addresses ia ON ia.id = s.ip_id AND ia.tenant_id = s.tenant_id
             WHERE s.tenant_id = @tenant AND (s.cert_subject IS NOT NULL OR s.cert_not_after IS NOT NULL) AND ia.status <> 'free'",
            [self::CERT_WARN_DAYS]
        );
        $alerts = ServiceAlerts::certSettings();
        Http::json([
            'certificates' => self::certRows($where, $params, $limit, $offset),
            'counts' => array_map('intval', $counts ?? []) + ['warn_days' => self::CERT_WARN_DAYS],
            'alerts' => $alerts + ['can_edit' => Acl::can('settings', 'read')],
            'pagination' => self::pagination($page, $limit, $total),
        ]);
    }

    public function exportCertificates(): void
    {
        self::guard();
        [$where, $params] = self::certFilter();
        $rows = self::certRows($where, $params, self::MAX_EXPORT + 1, 0);
        self::exportable($rows);
        if (Http::query('format') === 'json') {
            self::sendJson('certificates', $rows);
        }
        Csv::send('certificates.csv', [
            'IP', 'Hostname', 'Subnet', 'Status', 'Port', 'Protocol', 'Service', 'Subject', 'Issuer', 'Names', 'Valid From', 'Valid To', 'Days Left', 'Key', 'Signature', 'Fingerprint', 'Last Seen',
        ], array_map(static fn (array $r): array => [
            $r['ip'], $r['hostname'], $r['subnet_name'], $r['status'], $r['port'], $r['proto'], $r['service'], $r['subject'], $r['issuer'], $r['san'],
            $r['not_before'], $r['not_after'], $r['days_left'], $r['key'], $r['signature'], $r['fingerprint'], $r['last_seen'],
        ], $rows));
    }

    /** What the filter menus offer: only values that occur in this tenant. */
    public function filters(): void
    {
        self::guard();
        $from = "FROM ip_services s JOIN ip_addresses ia ON ia.id = s.ip_id AND ia.tenant_id = s.tenant_id WHERE s.tenant_id = @tenant AND ia.status <> 'free'";
        $max = self::MAX_OPTIONS;
        Http::json([
            'services' => Database::all("SELECT s.service AS value, COUNT(*) AS n {$from} AND s.service <> '' GROUP BY s.service ORDER BY n DESC, value LIMIT ?", [$max]),
            'products' => Database::all("SELECT s.product AS value, COUNT(*) AS n {$from} AND s.product <> '' GROUP BY s.product ORDER BY n DESC, value LIMIT ?", [$max]),
            'os' => Database::all("SELECT ia.os AS value, COUNT(DISTINCT ia.id) AS n {$from} GROUP BY ia.os ORDER BY n DESC, value LIMIT ?", [$max]),
            'issuers' => Database::all("SELECT s.cert_issuer AS value, COUNT(*) AS n {$from} AND s.cert_issuer IS NOT NULL GROUP BY s.cert_issuer ORDER BY n DESC, value LIMIT ?", [$max]),
            'subnets' => Database::all('SELECT id, name, cidr FROM subnets WHERE tenant_id = @tenant ORDER BY name'),
            'tags' => Database::all('SELECT t.id, t.name FROM tags t WHERE t.tenant_id = @tenant AND EXISTS (SELECT 1 FROM ip_tags it WHERE it.tenant_id = @tenant AND it.tag_id = t.id) ORDER BY t.name'),
            'exposure' => Acl::can('exposure', 'read'),
        ]);
    }

    public function alertSettings(): void
    {
        Acl::require('settings', 'read');
        Http::json(ServiceAlerts::forApi());
    }

    public function saveAlertSettings(): void
    {
        Acl::require('settings', 'write');
        $error = ServiceAlerts::save(Http::body());
        if ($error !== null) {
            Http::error($error, 422);
        }
        Audit::log(Auth::id(), Auth::username(), 'settings.update', 'Scan alerts', ['changes' => ServiceAlerts::changeSettings(), 'certificates' => ServiceAlerts::certSettings()]);
        Http::json(ServiceAlerts::forApi());
    }

    private static function guard(): void
    {
        Acl::require('ips', 'read');
        if (Scope::isClient()) {
            Http::error('Access denied', 403);
        }
    }

    /** A query parameter as trimmed text; '' when absent or not text. */
    private static function text(string $key): string
    {
        $v = Http::query($key, '');
        return is_string($v) ? trim($v) : '';
    }

    /** @return array{0: int, 1: int, 2: int} */
    private static function paging(): array
    {
        $page = Sql::page(Http::query('page'));
        $limit = Sql::limit(Http::query('limit'), 50, 200);
        return [$page, $limit, ($page - 1) * $limit];
    }

    private static function pagination(int $page, int $limit, int $total): array
    {
        return ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / $limit)];
    }

    /** ORDER BY text from ?sort= and ?dir=, both only ever picking one of the literals here. */
    private static function order(array $columns, string $default, string $defaultDir): string
    {
        $sort = self::text('sort');
        $dir = ['asc' => 'ASC', 'desc' => 'DESC'][strtolower(self::text('dir'))] ?? null;
        return isset($columns[$sort]) ? $columns[$sort] . ' ' . ($dir ?? 'ASC') : $columns[$default] . ' ' . ($dir ?? $defaultDir);
    }

    /** The conditions both lists share. @return array{0: string, 1: list<mixed>} */
    private static function hostFilter(): array
    {
        $where = '';
        $params = [];
        if (self::text('offline') !== 'true') {
            $where .= " AND ia.status <> 'free'";
        }
        if (($subnet = self::text('subnet_id')) !== '') {
            $where .= ' AND ia.subnet_id = ?';
            $params[] = (int) $subnet;
        }
        if (($tag = self::text('tag')) !== '') {
            $where .= ' AND EXISTS (SELECT 1 FROM ip_tags it WHERE it.tenant_id = @tenant AND it.ip_id = s.ip_id AND it.tag_id = ?)';
            $params[] = (int) $tag;
        }
        if (($port = self::text('port')) !== '') {
            $where .= ' AND s.port = ?';
            $params[] = (int) $port;
        }
        return [$where, $params];
    }

    /** @return array{0: string, 1: list<mixed>} */
    private static function serviceFilter(): array
    {
        [$where, $params] = self::hostFilter();
        $exact = self::text('exact') === 'true';
        if (($service = self::text('service')) !== '' || $exact) {
            $where .= ' AND s.service = ?';
            $params[] = $service;
        }
        if (($product = self::text('product')) !== '' || $exact) {
            $where .= ' AND s.product = ?';
            $params[] = $product;
        }
        $version = self::text('version');
        if ($exact) {
            $where .= ' AND s.version = ?';
            $params[] = $version;
        } elseif ($version !== '') {
            $where .= " AND s.version LIKE ? ESCAPE '!'";
            $params[] = Sql::likeLiteral($version) . '%';
        }
        if (in_array($proto = self::text('proto'), ['tcp', 'udp'], true)) {
            $where .= ' AND s.proto = ?';
            $params[] = $proto;
        }
        if (($os = self::text('os')) !== '') {
            $where .= ' AND ia.os = ?';
            $params[] = $os;
        }
        if (in_array($exposure = self::text('exposure'), ['open', 'accepted', 'any'], true) && Acl::can('exposure', 'read')) {
            $where .= " AND EXISTS (SELECT 1 FROM exposure_findings f WHERE f.tenant_id = @tenant AND f.ip = ia.ip AND f.proto = s.proto AND f.port = s.port
                AND f.kind IN (?, ?) AND f.state IN (?, ?))";
            array_push($params, ...Exposure::EXTERNAL_KINDS, ...($exposure === 'any' ? ['open', 'accepted'] : [$exposure, $exposure]));
        }
        if (($search = self::text('search')) !== '') {
            $where .= " AND (ia.ip LIKE ? ESCAPE '!' OR ia.hostname LIKE ? ESCAPE '!' OR s.service LIKE ? ESCAPE '!' OR s.product LIKE ? ESCAPE '!' OR s.version LIKE ? ESCAPE '!'
                OR s.extrainfo LIKE ? ESCAPE '!' OR s.title LIKE ? ESCAPE '!' OR s.banner LIKE ? ESCAPE '!' OR s.cpe LIKE ? ESCAPE '!')";
            array_push($params, ...array_fill(0, 9, Sql::contains($search)));
        }
        return [$where, $params];
    }

    /** @return array{0: string, 1: list<mixed>} */
    private static function certFilter(): array
    {
        [$where, $params] = self::hostFilter();
        $where .= ' AND (s.cert_subject IS NOT NULL OR s.cert_not_after IS NOT NULL)';
        if (($issuer = self::text('issuer')) !== '') {
            $where .= ' AND s.cert_issuer = ?';
            $params[] = $issuer;
        }
        switch (self::text('state')) {
            case 'expired':
                $where .= ' AND s.cert_not_after <= UTC_TIMESTAMP()';
                break;
            case 'expiring':
                $where .= ' AND s.cert_not_after > UTC_TIMESTAMP() AND s.cert_not_after <= UTC_TIMESTAMP() + INTERVAL ? DAY';
                $params[] = Sql::limit(Http::query('days'), self::CERT_WARN_DAYS, 3650);
                break;
            case 'self_signed':
                $where .= ' AND s.cert_subject = s.cert_issuer';
                break;
        }
        if (($search = self::text('search')) !== '') {
            $where .= " AND (ia.ip LIKE ? ESCAPE '!' OR ia.hostname LIKE ? ESCAPE '!' OR s.cert_subject LIKE ? ESCAPE '!' OR s.cert_issuer LIKE ? ESCAPE '!' OR s.cert_san LIKE ? ESCAPE '!' OR s.cert_fp LIKE ? ESCAPE '!')";
            array_push($params, ...array_fill(0, 6, Sql::contains($search)));
        }
        return [$where, $params];
    }

    private static function serviceRows(string $where, array $params, int $limit, int $offset): array
    {
        $order = self::order(self::SERVICE_SORT, 'ip', 'ASC');
        $rows = Database::all(
            "SELECT s.ip_id, ia.ip, ia.hostname, ia.status, ia.os, sn.name AS subnet_name, s.proto, s.port, s.service, s.product, s.version, s.extrainfo, s.cpe, s.tls, s.title, s.banner, s.first_seen, s.last_seen
             FROM ip_services s
             JOIN ip_addresses ia ON ia.id = s.ip_id AND ia.tenant_id = s.tenant_id
             JOIN subnets sn ON sn.id = ia.subnet_id AND sn.tenant_id = ia.tenant_id
             WHERE s.tenant_id = @tenant{$where} ORDER BY {$order}, INET_ATON(ia.ip), s.proto, s.port, s.id LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );
        $findings = Acl::can('exposure', 'read') ? self::findings(array_values(array_unique(array_column($rows, 'ip')))) : [];
        foreach ($rows as &$r) {
            $r['ip_id'] = (int) $r['ip_id'];
            $r['port'] = (int) $r['port'];
            $r['tls'] = (int) $r['tls'] === 1;
            $r['exposure'] = $findings["{$r['ip']} {$r['proto']}/{$r['port']}"] ?? null;
        }
        return $rows;
    }

    /** The open, else accepted, external finding of each port of these addresses. @param list<string> $ips */
    private static function findings(array $ips): array
    {
        $out = [];
        foreach (array_chunk($ips, 500) as $chunk) {
            $marks = implode(',', array_fill(0, count($chunk), '?'));
            foreach (Database::all(
                "SELECT id, ip, proto, port, state, severity FROM exposure_findings
                 WHERE tenant_id = @tenant AND ip IN ({$marks}) AND kind IN (?, ?) AND state IN ('open', 'accepted') ORDER BY state = 'open', id",
                [...$chunk, ...Exposure::EXTERNAL_KINDS]
            ) as $f) {
                $out["{$f['ip']} {$f['proto']}/{$f['port']}"] = ['id' => (int) $f['id'], 'state' => $f['state'], 'severity' => $f['severity']];
            }
        }
        return $out;
    }

    private static function certRows(string $where, array $params, int $limit, int $offset): array
    {
        $order = self::order(self::CERT_SORT, 'expires', 'ASC');
        $rows = Database::all(
            "SELECT s.ip_id, ia.ip, ia.hostname, ia.status, sn.name AS subnet_name, s.proto, s.port, s.service, s.cert_subject AS subject, s.cert_issuer AS issuer, s.cert_san AS san,
                    s.cert_not_before AS not_before, s.cert_not_after AS not_after, s.cert_key AS `key`, s.cert_sig AS signature, s.cert_fp AS fingerprint, s.first_seen, s.last_seen
             FROM ip_services s
             JOIN ip_addresses ia ON ia.id = s.ip_id AND ia.tenant_id = s.tenant_id
             JOIN subnets sn ON sn.id = ia.subnet_id AND sn.tenant_id = ia.tenant_id
             WHERE s.tenant_id = @tenant{$where} ORDER BY {$order}, INET_ATON(ia.ip), s.port, s.id LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );
        foreach ($rows as &$r) {
            $r['ip_id'] = (int) $r['ip_id'];
            $r['port'] = (int) $r['port'];
            $r['name'] = ServiceTracker::certName($r['subject']);
            $r['issuer_name'] = ServiceTracker::certName($r['issuer']);
            $r['self_signed'] = $r['subject'] !== null && $r['subject'] === $r['issuer'];
            $r['days_left'] = $r['not_after'] === null ? null : (int) floor((strtotime($r['not_after'] . ' UTC') - time()) / 86400);
        }
        return $rows;
    }

    private static function exportable(array $rows): void
    {
        if (count($rows) > self::MAX_EXPORT) {
            Http::error('This export has more than ' . self::MAX_EXPORT . ' rows. Narrow it with the filters and export again.', 422);
        }
    }

    private static function sendJson(string $name, array $rows): never
    {
        Http::send((string) json_encode($rows, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), 'application/json', ['Content-Disposition' => 'attachment; filename="' . $name . '.json"']);
    }
}
