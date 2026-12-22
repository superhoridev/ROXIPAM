<?php

declare(strict_types=1);

namespace App\Scanner;

use App\Support\Audit;
use App\Support\Database;
use App\Support\Notifications;
use App\Support\Settings;
use App\Support\Tenant;

/**
 * Which service changes and certificate expiries a tenant is told about, and the notifications
 * themselves. Every kind of change has its own notification type, switch and severity; the change
 * history on the address is written whatever is switched here.
 */
final class ServiceAlerts
{
    public const CHANGES = 'service_change_alerts';
    public const CERTS = 'cert_expiry_alerts';

    public const SEVERITIES = ['info', 'warning', 'danger'];
    public const DEFAULT_DAYS = [30, 14, 7];
    public const MAX_DAYS = 365;
    public const MAX_THRESHOLDS = 10;

    /** Changes of one address in one scan that get a notification each; the rest share one. */
    private const MAX_PER_SCAN = 20;
    private const TICK_SECONDS = 60;

    /** kind => [notification type, on by default, default severity, label] */
    public const KINDS = [
        'opened' => ['port_opened', true, 'warning', 'New open port'],
        'closed' => ['port_closed', false, 'info', 'Port closed'],
        'service' => ['service_changed', true, 'warning', 'Different service or product'],
        'version' => ['version_changed', true, 'info', 'Version changed'],
        'tls' => ['tls_changed', true, 'info', 'TLS certificate replaced or TLS removed'],
        'title' => ['title_changed', false, 'info', 'HTTP title changed'],
        'banner' => ['banner_changed', false, 'info', 'Banner changed'],
        'os' => ['os_changed', true, 'warning', 'Operating system changed'],
    ];

    private static int $nextTick = 0;

    /** @return array{enabled: bool, kinds: array<string, array{on: bool, severity: string}>} */
    public static function changeSettings(): array
    {
        $stored = json_decode((string) Settings::get(self::CHANGES, ''), true);
        $out = ['enabled' => (bool) ($stored['enabled'] ?? true), 'kinds' => []];
        foreach (self::KINDS as $kind => [, $on, $severity]) {
            $s = $stored['kinds'][$kind] ?? [];
            $out['kinds'][$kind] = [
                'on' => (bool) ($s['on'] ?? $on),
                'severity' => in_array($s['severity'] ?? null, self::SEVERITIES, true) ? $s['severity'] : $severity,
            ];
        }
        return $out;
    }

    /** @return array{enabled: bool, expired: bool, days: list<int>} */
    public static function certSettings(): array
    {
        $stored = json_decode((string) Settings::get(self::CERTS, ''), true);
        $days = self::cleanDays($stored['days'] ?? null);
        return [
            'enabled' => (bool) ($stored['enabled'] ?? true),
            'expired' => (bool) ($stored['expired'] ?? true),
            'days' => is_array($days) ? $days : self::DEFAULT_DAYS,
        ];
    }

    /** The thresholds, unique and largest first, or null when the list is not usable. @return ?list<int> */
    private static function cleanDays(mixed $days): ?array
    {
        if (!is_array($days) || $days === [] || count($days) > self::MAX_THRESHOLDS) {
            return null;
        }
        $out = [];
        foreach ($days as $d) {
            $d = is_int($d) || is_string($d) ? filter_var($d, FILTER_VALIDATE_INT) : false;
            if ($d === false || $d < 1 || $d > self::MAX_DAYS) {
                return null;
            }
            $out[$d] = $d;
        }
        rsort($out);
        return $out;
    }

    /** Validates and stores what $body names; everything else keeps its value. Returns why it was refused, or null. */
    public static function save(array $body): ?string
    {
        $changes = self::changeSettings();
        $certs = self::certSettings();
        $in = $body['changes'] ?? [];
        if (!is_array($in) || !is_array($in['kinds'] ?? [])) {
            return 'changes must be an object';
        }
        if (array_key_exists('enabled', $in)) {
            if (!is_bool($in['enabled'])) {
                return 'changes.enabled must be true or false';
            }
            $changes['enabled'] = $in['enabled'];
        }
        foreach ($in['kinds'] ?? [] as $kind => $v) {
            if (!isset(self::KINDS[$kind]) || !is_array($v)) {
                return 'changes.kinds may only name: ' . implode(', ', array_keys(self::KINDS));
            }
            if (array_key_exists('on', $v)) {
                if (!is_bool($v['on'])) {
                    return "changes.kinds.{$kind}.on must be true or false";
                }
                $changes['kinds'][$kind]['on'] = $v['on'];
            }
            if (array_key_exists('severity', $v)) {
                if (!in_array($v['severity'], self::SEVERITIES, true)) {
                    return "changes.kinds.{$kind}.severity must be one of: " . implode(', ', self::SEVERITIES);
                }
                $changes['kinds'][$kind]['severity'] = $v['severity'];
            }
        }
        $in = $body['certificates'] ?? [];
        if (!is_array($in)) {
            return 'certificates must be an object';
        }
        foreach (['enabled', 'expired'] as $k) {
            if (array_key_exists($k, $in)) {
                if (!is_bool($in[$k])) {
                    return "certificates.{$k} must be true or false";
                }
                $certs[$k] = $in[$k];
            }
        }
        if (array_key_exists('days', $in)) {
            $days = self::cleanDays($in['days']);
            if ($days === null) {
                return 'certificates.days must list 1 to ' . self::MAX_THRESHOLDS . ' whole numbers of days from 1 to ' . self::MAX_DAYS;
            }
            $certs['days'] = $days;
        }
        Database::transaction(static function () use ($changes, $certs): void {
            Settings::set(self::CHANGES, (string) json_encode($changes));
            Settings::set(self::CERTS, (string) json_encode($certs));
        });
        return null;
    }

    public static function forApi(): array
    {
        return [
            'changes' => self::changeSettings(),
            'certificates' => self::certSettings(),
            'kinds' => array_map(static fn (string $k): array => ['kind' => $k, 'type' => self::KINDS[$k][0], 'label' => self::KINDS[$k][3], 'default' => ['on' => self::KINDS[$k][1], 'severity' => self::KINDS[$k][2]]], array_keys(self::KINDS)),
            'severities' => self::SEVERITIES,
            'default_days' => self::DEFAULT_DAYS,
            'max_days' => self::MAX_DAYS,
            'max_thresholds' => self::MAX_THRESHOLDS,
        ];
    }

    /**
     * Raises the notifications of one scan's changes on one address, one per change, all in the
     * address's group.
     *
     * @param list<array> $changes from ServiceTracker::record()
     */
    public static function changes(int $jobId, int $ipId, string $ip, array $changes): void
    {
        $settings = self::changeSettings();
        if (!$settings['enabled']) {
            return;
        }
        $changes = array_values(array_filter($changes, static fn (array $c): bool => $settings['kinds'][$c['kind']]['on']));
        $rank = array_flip(self::SEVERITIES);
        usort($changes, static fn (array $a, array $b): int => $rank[$settings['kinds'][$b['kind']]['severity']] <=> $rank[$settings['kinds'][$a['kind']]['severity']]);
        $rest = count($changes) > self::MAX_PER_SCAN ? array_splice($changes, self::MAX_PER_SCAN - 1) : [];
        $notify = static fn (string $kind, string $title, string $message) => Audit::notify(
            self::KINDS[$kind][0], $title, $message, $settings['kinds'][$kind]['severity'], "/ip/detail?id={$ipId}", "changes:{$ip}", $ip
        );
        foreach ($changes as $c) {
            $port = isset($c['key']) ? ServiceTracker::portLabel($c['key']) : '';
            $title = match ($c['kind']) {
                'opened' => "port {$port} opened",
                'closed' => "port {$port} closed",
                'service' => "a different service on {$port}",
                'version' => "version changed on {$port}",
                'tls' => ($c['to'] ?? null) === null ? "TLS removed on {$port}" : "TLS certificate changed on {$port}",
                'title' => "HTTP title changed on {$port}",
                'banner' => "banner changed on {$port}",
                'os' => 'operating system changed',
            };
            $detail = ServiceTracker::detail($c);
            $notify($c['kind'], "{$ip}: {$title}", ($detail !== '' ? "{$detail}. " : '') . "Seen by scan #{$jobId}.");
        }
        if ($rest !== []) {
            $notify($rest[0]['kind'], "{$ip}: " . count($rest) . ' more service changes', "Scan #{$jobId} found " . (count($rest) + count($changes)) . ' changes on this address; the address history lists them all.');
        }
    }

    /** Checks every active tenant's certificates, at most once a minute (called from the worker loop). */
    public static function tick(): void
    {
        if (time() < self::$nextTick) {
            return;
        }
        self::$nextTick = time() + self::TICK_SECONDS;
        foreach (Tenant::activeIds() as $tenantId) {
            try {
                Tenant::run($tenantId, static fn () => self::checkCertificates());
            } catch (\Throwable $e) {
                echo "[Worker] Certificate check of tenant #{$tenantId} failed: {$e->getMessage()}\n";
            }
        }
    }

    /**
     * Notifies once per certificate, port and threshold. ip_services.cert_alerted holds the last
     * threshold told about (0 = expired), claimed with a compare-and-set in the same transaction as
     * the notification, and goes back to NULL when the port serves another certificate. A certificate
     * already past several thresholds is told about once, for the nearest. Addresses that do not
     * answer are left out, and keep what was told about them.
     *
     * @return int notifications raised
     */
    public static function checkCertificates(?int $now = null): int
    {
        $settings = self::certSettings();
        if (!$settings['enabled']) {
            return 0;
        }
        $now ??= time();
        $rows = Database::all(
            "SELECT s.id, s.ip_id, s.proto, s.port, s.cert_subject, s.cert_issuer, s.cert_not_after, s.cert_alerted, ia.ip
             FROM ip_services s JOIN ip_addresses ia ON ia.id = s.ip_id AND ia.tenant_id = s.tenant_id
             WHERE s.tenant_id = @tenant AND s.cert_not_after <= ? AND (s.cert_alerted IS NULL OR s.cert_alerted > 0) AND ia.status <> 'free'
             ORDER BY s.cert_not_after, s.id",
            [gmdate('Y-m-d H:i:s', $now + $settings['days'][0] * 86400)]
        );
        $raised = 0;
        foreach ($rows as $r) {
            $left = strtotime($r['cert_not_after'] . ' UTC') - $now;
            if ($left <= 0) {
                if (!$settings['expired']) {
                    continue;
                }
                $threshold = 0;
            } else {
                $threshold = min(array_filter($settings['days'], static fn (int $d): bool => $left <= $d * 86400));
            }
            if ($r['cert_alerted'] !== null && $threshold >= (int) $r['cert_alerted']) {
                continue;
            }
            $raised += Database::transaction(static function () use ($r, $left, $threshold): int {
                $claimed = Database::run(
                    'UPDATE ip_services SET cert_alerted = ? WHERE tenant_id = @tenant AND id = ? AND cert_not_after = ? AND cert_alerted <=> ?',
                    [$threshold, $r['id'], $r['cert_not_after'], $r['cert_alerted']]
                )->changes;
                if ($claimed !== 1) {
                    return 0;
                }
                $days = intdiv(max(0, $left), 86400);
                $when = $threshold === 0 ? 'has expired' : ($days === 0 ? 'expires within a day' : "expires in {$days} day" . ($days === 1 ? '' : 's'));
                $name = ServiceDetails::clean(ServiceTracker::certName($r['cert_subject']), 160);
                $issuer = ServiceDetails::clean(ServiceTracker::certName($r['cert_issuer']), 160);
                Notifications::create(
                    'cert_expiry',
                    "{$r['ip']}:{$r['port']} certificate {$when}",
                    ($name !== '' ? $name : 'A certificate without a name') . ($issuer !== '' ? ", issued by {$issuer}," : '') . ($threshold === 0 ? ' was' : ' is') . " valid until {$r['cert_not_after']} UTC.",
                    $threshold <= 7 ? 'danger' : 'warning',
                    "/ip/detail?id={$r['ip_id']}",
                    "cert:{$r['ip']}:{$r['proto']}/{$r['port']}",
                    $r['ip']
                );
                return 1;
            });
        }
        return $raised;
    }
}
