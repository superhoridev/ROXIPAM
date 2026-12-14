<?php

declare(strict_types=1);

namespace App\Scanner;

use App\Support\Database;
use App\Support\Settings;
use App\Support\Tenant;

/**
 * The ping monitor's schedule (bin/ping-monitor.php runs one tick after another).
 *
 * Each target is due its tenant's `ping_monitor_interval` seconds after it was last pinged; a
 * target this process has not pinged yet is due at once. Every tick reads the targets and each
 * tenant's interval again, so a changed setting applies on the next tick without a restart. The
 * due targets are probed together in batches, the tenants taking turns, so one tenant's short
 * interval or long target list never holds back another tenant's targets, and each result is
 * recorded inside its own tenant.
 * Ping history older than 7 days is pruned on its own clock, apart from any tenant's schedule.
 *
 * `ping_targets.interval_ms` is not read: the tenant setting is the only interval.
 */
final class PingMonitor
{
    public const SETTING = 'ping_monitor_interval';
    public const DEFAULT_INTERVAL = 30;
    public const MIN_INTERVAL = 10;
    public const MAX_INTERVAL = 3600;
    /** The longest the daemon sleeps between ticks, so new targets and setting changes are seen quickly. */
    public const MAX_SLEEP = 5;
    public const PRUNE_EVERY = 300;
    public const BATCH = 32;

    /** @var array<int, float> ping_targets.id => when this process last pinged it */
    private array $last = [];
    private ?float $pruned = null;
    private \Closure $probe;
    private \Closure $clock;
    private \Closure $log;

    /**
     * @param callable(list<string>): list<array{0: bool, 1: ?int}> $probe pings the addresses at once; one [reachable, latency ms] per address, in order
     * @param (callable(): float)|null $clock seconds, microtime(true) by default
     * @param (callable(string): void)|null $log
     */
    public function __construct(callable $probe, ?callable $clock = null, ?callable $log = null)
    {
        $this->probe = \Closure::fromCallable($probe);
        $this->clock = \Closure::fromCallable($clock ?? static fn (): float => microtime(true));
        $this->log = \Closure::fromCallable($log ?? static function (string $line): void {
            echo "[PingMonitor] {$line}\n";
        });
    }

    /** A submitted interval in whole seconds within the bounds, or null when it is anything else. */
    public static function interval(mixed $value): ?int
    {
        if (!is_int($value) && !is_string($value)) {
            return null;
        }
        $n = filter_var($value, FILTER_VALIDATE_INT);
        return $n !== false && $n >= self::MIN_INTERVAL && $n <= self::MAX_INTERVAL ? $n : null;
    }

    /** The interval a stored value stands for: the default when nothing (or nothing valid) is stored. */
    public static function effective(?string $stored): int
    {
        return $stored === null ? self::DEFAULT_INTERVAL : (self::interval($stored) ?? self::DEFAULT_INTERVAL);
    }

    /** The current tenant's interval in seconds. */
    public static function current(): int
    {
        return self::effective(Settings::get(self::SETTING));
    }

    /**
     * One round: ping every due target, record each result in its tenant, prune old history when its
     * time has come. Returns the ids pinged (in order) and how long to sleep before the next tick.
     *
     * @return array{pinged: list<int>, sleep: float, pruned: bool}
     */
    public function tick(): array
    {
        $now = ($this->clock)();
        $targets = self::targets();
        $seen = [];
        $due = [];
        $next = null;
        foreach ($targets as $t) {
            $id = (int) $t['id'];
            $seen[$id] = true;
            $at = isset($this->last[$id]) ? $this->last[$id] + self::effective($t['ping_interval']) : $now;
            if ($at <= $now) {
                $due[] = [$at, $t];
            } else {
                $next = $next === null ? $at : min($next, $at);
            }
        }
        $this->last = array_intersect_key($this->last, $seen);
        $due = self::interleave($due);

        $pinged = [];
        foreach (array_chunk($due, self::BATCH) as $chunk) {
            $started = ($this->clock)();
            $results = ($this->probe)(array_map(static fn (array $d): string => (string) $d[1]['ip'], $chunk));
            foreach ($chunk as $i => [, $t]) {
                $id = (int) $t['id'];
                $this->last[$id] = $started;
                $at = $started + self::effective($t['ping_interval']);
                $next = $next === null ? $at : min($next, $at);
                [$reachable, $latency] = $results[$i] ?? [false, null];
                try {
                    Tenant::run((int) $t['tenant_id'], static fn () => PingRecorder::record($t, (bool) $reachable, $latency));
                } catch (\Throwable $e) {
                    ($this->log)("Error recording {$t['ip']} (tenant #{$t['tenant_id']}): {$e->getMessage()}");
                }
                $pinged[] = $id;
            }
        }

        $pruned = false;
        $now = ($this->clock)();
        if ($this->pruned === null || $now - $this->pruned >= self::PRUNE_EVERY) {
            Tenant::system(static fn () => Database::run('DELETE FROM ping_history WHERE checked_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 7 DAY)'));
            $this->pruned = $now;
            $pruned = true;
        }

        $sleep = $next === null ? self::MAX_SLEEP : max(0.0, min((float) self::MAX_SLEEP, $next - $now));
        return ['pinged' => $pinged, 'sleep' => $sleep, 'pruned' => $pruned];
    }

    /**
     * The due targets, oldest due first within each tenant, taken one tenant at a time in turn
     * (the tenant with the oldest due target first), so a tenant with many due targets never pushes
     * another tenant's due target out of the first batch.
     *
     * @param list<array{0: float, 1: array}> $due
     * @return list<array{0: float, 1: array}>
     */
    private static function interleave(array $due): array
    {
        usort($due, static fn (array $a, array $b): int => [$a[0], (int) $a[1]['id']] <=> [$b[0], (int) $b[1]['id']]);
        $byTenant = [];
        foreach ($due as $d) {
            $byTenant[(int) $d[1]['tenant_id']][] = $d;
        }
        $out = [];
        for ($i = 0; count($out) < count($due); $i++) {
            foreach ($byTenant as $list) {
                if (isset($list[$i])) {
                    $out[] = $list[$i];
                }
            }
        }
        return $out;
    }

    /** Every enabled target of every active tenant with the monitor on, with its tenant's stored interval (null = default). */
    private static function targets(): array
    {
        return Tenant::system(static fn () => Database::all(
            "SELECT pt.id, pt.tenant_id, pt.ip_id, ia.ip, ia.hostname, ia.status, ia.vmid, ia.guest_alert, iv.value AS ping_interval
             FROM ping_targets pt
             JOIN ip_addresses ia ON ia.id = pt.ip_id AND ia.tenant_id = pt.tenant_id
             JOIN tenants t ON t.id = pt.tenant_id AND t.status = 'active'
             JOIN tenant_settings ts ON ts.tenant_id = pt.tenant_id AND ts.`key` = 'ping_monitor_enabled' AND ts.value = 'true'
             LEFT JOIN tenant_settings iv ON iv.tenant_id = pt.tenant_id AND iv.`key` = ?
             WHERE pt.enabled = 1
             ORDER BY pt.tenant_id, pt.id",
            [self::SETTING]
        ));
    }

    /**
     * A probe that runs `ping -c 1 -W 2` for every address at once and reads each answer.
     *
     * @return \Closure(list<string>): list<array{0: bool, 1: ?int}>
     */
    public static function icmp(string $binary): \Closure
    {
        return static function (array $ips) use ($binary): array {
            $running = [];
            foreach ($ips as $i => $ip) {
                $proc = @proc_open([$binary, '-c', '1', '-W', '2', $ip], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
                $running[$i] = is_resource($proc) ? [$proc, $pipes] : null;
            }
            $results = [];
            foreach ($ips as $i => $ip) {
                if ($running[$i] === null) {
                    $results[$i] = [false, null];
                    continue;
                }
                [$proc, $pipes] = $running[$i];
                $out = stream_get_contents($pipes[1]);
                foreach ($pipes as $p) {
                    if (is_resource($p)) {
                        fclose($p);
                    }
                }
                $code = proc_close($proc);
                $results[$i] = $code === 0 && preg_match('/time[=<](\d+\.?\d*)/', (string) $out, $m)
                    ? [true, (int) round((float) $m[1])]
                    : [false, null];
            }
            return $results;
        };
    }
}
