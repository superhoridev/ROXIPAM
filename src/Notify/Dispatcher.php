<?php

declare(strict_types=1);

namespace App\Notify;

use App\Mail\MailBrand;
use App\Mail\Mailer;
use App\Mail\MailError;
use App\Mail\SmtpConfig;
use App\Mail\Templates;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Database;
use App\Support\Tenant;

/**
 * Sends what waits in the outbox. Called from bin/worker.php's loop, outside any tenant: each tenant
 * with something due gets its own forked child (one at a time per tenant, also held by a named lock),
 * so a slow mail server or webhook never stalls the scan queue or another tenant.
 *
 * Waiting rows become deliveries in one transaction: one per recipient for a mail, one per request
 * for a webhook. A mail waits EMAIL_WAIT seconds for the rest of a burst, so a subnet going down is
 * one mail; past the hourly cap rows keep waiting and go out together in the next mail. A webhook
 * request that is being retried holds the later ones back, which keeps the order and stops a dead
 * endpoint from being hammered. A delivery interrupted by a crash is tried again when its LEASE ends,
 * so a receiver can see one twice (same delivery id) but never misses one.
 */
final class Dispatcher
{
    public const EMAIL_WAIT = 60;
    public const EMAIL_BACKOFF = [120, 600, 1800];
    /** Seconds before each webhook retry; the setting `retries` says how many are used. */
    public const WEBHOOK_BACKOFF = [30, 120, 600, 1800, 3600, 7200, 14400, 28800];
    public const MAX_LISTED = 50;
    private const LEASE = 600;
    private const RUN_SECONDS = 120;
    private const MAX_CHILDREN = 4;

    /** @var array<int, int> tenant => pid */
    private static array $children = [];
    private static int $purgedAt = 0;

    public static function tick(bool $canFork): void
    {
        foreach (self::$children as $tenant => $pid) {
            if (pcntl_waitpid($pid, $status, WNOHANG) !== 0) {
                unset(self::$children[$tenant]);
            }
        }
        if (time() - self::$purgedAt >= 3600) {
            self::$purgedAt = time();
            foreach (Tenant::activeIds() as $tenant) {
                Tenant::run($tenant, self::purge(...));
            }
        }
        $waiting = array_column(Tenant::system(static fn () => Database::all(
            "SELECT tenant_id FROM notification_outbox UNION SELECT tenant_id FROM notification_deliveries WHERE status IN ('pending', 'sending')"
        )), 'tenant_id');
        foreach (array_intersect(Tenant::activeIds(), array_map('intval', $waiting)) as $tenant) {
            if (isset(self::$children[$tenant]) || count(self::$children) >= self::MAX_CHILDREN || !Tenant::run($tenant, static fn (): bool => self::due(time()))) {
                continue;
            }
            $pid = -1;
            if ($canFork) {
                Database::disconnect();
                $pid = pcntl_fork();
            }
            if ($pid > 0) {
                self::$children[$tenant] = $pid;
                continue;
            }
            try {
                $n = Tenant::run($tenant, static fn (): int => self::run());
                if ($n > 0) {
                    echo "[Worker] Notification delivery for tenant {$tenant}: {$n} attempt(s)\n";
                }
            } catch (\Throwable $e) {
                echo "[Worker] Notification delivery error for tenant {$tenant}: " . get_class($e) . "\n";
                error_log("[Notification delivery] tenant {$tenant}: " . $e->getMessage());
            }
            if ($pid === 0) {
                exit(0);
            }
        }
    }

    /** Whether the current tenant has anything to do at $now. */
    public static function due(int $now): bool
    {
        if (self::nextDelivery($now) !== null) {
            return true;
        }
        $cfg = DeliveryConfig::load();
        return self::ready($cfg, 'email', $now) !== null || self::ready($cfg, 'webhook', $now) !== null;
    }

    /** Sends everything due for the current tenant, within RUN_SECONDS. Returns the number of attempts. */
    public static function run(?int $now = null): int
    {
        $lock = 'roxipam:deliver:' . Tenant::id();
        if ((int) Database::scalar('SELECT GET_LOCK(?, 0)', [$lock]) !== 1) {
            return 0;
        }
        Acl::clearCache();
        $clock = static fn (): int => $now ?? time();
        $until = microtime(true) + self::RUN_SECONDS;
        $attempts = 0;
        try {
            while (microtime(true) < $until) {
                $id = self::nextDelivery($clock());
                if ($id !== null) {
                    self::attempt($id, $clock());
                    $attempts++;
                    continue;
                }
                $cfg = DeliveryConfig::load();
                $made = false;
                foreach (DeliveryConfig::CHANNELS as $channel) {
                    $pick = self::ready($cfg, $channel, $clock());
                    $made = ($pick !== null && self::batch($cfg, $channel, $pick, $clock())) || $made;
                }
                if (!$made) {
                    break;
                }
            }
        } finally {
            Database::scalar('SELECT RELEASE_LOCK(?)', [$lock]);
        }
        return $attempts;
    }

    private static function at(int $time): string
    {
        return gmdate('Y-m-d H:i:s', $time);
    }

    /** The oldest delivery due at $now that quiet hours and the hourly webhook cap let through, retries included. */
    private static function nextDelivery(int $now): ?int
    {
        $cfg = DeliveryConfig::load();
        $zone = DeliveryConfig::timezone();
        $id = Database::scalar(
            "SELECT id FROM notification_deliveries WHERE tenant_id = @tenant AND status IN ('pending', 'sending') AND next_attempt_at <= ?
             AND (kind <> 'alert' OR (channel = 'email' AND ? = 0) OR (channel = 'webhook' AND ? = 0) OR (? = 1 AND payload LIKE '%\"severity\":\"danger\"%'))
             AND (channel <> 'webhook' OR kind = 'test' OR ? = 1) ORDER BY id LIMIT 1",
            [
                self::at($now), (int) self::quiet($cfg['quiet'], 'email', $zone, $now), (int) self::quiet($cfg['quiet'], 'webhook', $zone, $now),
                (int) $cfg['quiet']['danger_bypass'], (int) (self::requests($now) < $cfg['webhook']['max_per_hour']),
            ]
        );
        return $id === null ? null : (int) $id;
    }

    /** Webhook requests made in the hour before $now, each retry counted, tests not. */
    private static function requests(int $now): int
    {
        $rows = Database::all(
            "SELECT tries FROM notification_deliveries WHERE tenant_id = @tenant AND channel = 'webhook' AND kind <> 'test' AND tries IS NOT NULL AND (finished_at IS NULL OR finished_at > ?)",
            [self::at($now - 3600)]
        );
        $times = array_merge(...array_map(static fn (array $r): array => explode(',', (string) $r['tries']), $rows));
        return count(array_filter($times, static fn (string $t): bool => (int) $t > $now - 3600));
    }

    /**
     * Which waiting rows of $channel may go out at $now, or null for none: everything created up to
     * `before`, only danger rows when `danger` (quiet hours that let them through).
     *
     * @return array{before: string, danger: int, kind: string}|null
     */
    public static function ready(array $cfg, string $channel, int $now): ?array
    {
        $c = $cfg[$channel];
        $pick = ['before' => self::at($now), 'danger' => 0, 'kind' => 'alert'];
        $wait = $now;
        if ($channel === 'email' && $c['mode'] === 'digest') {
            $wait = self::lastDigest($c['digest_time'], DeliveryConfig::timezone(), $now);
            $pick = ['before' => self::at($wait), 'danger' => 0, 'kind' => 'digest'];
        } elseif (self::quiet($cfg['quiet'], $channel, DeliveryConfig::timezone(), $now)) {
            if (!$cfg['quiet']['danger_bypass']) {
                return null;
            }
            $pick['danger'] = 1;
        }
        if ($channel === 'email' && $c['mode'] !== 'digest') {
            $wait = $now - self::EMAIL_WAIT;
        }
        $any = Database::scalar(
            "SELECT 1 FROM notification_outbox WHERE tenant_id = @tenant AND channel = ? AND created_at <= ? AND (? = 0 OR severity = 'danger') LIMIT 1",
            [$channel, self::at($wait), $pick['danger']]
        );
        if ($any === null) {
            return null;
        }
        if ($channel === 'webhook' && Database::scalar(
            "SELECT 1 FROM notification_deliveries WHERE tenant_id = @tenant AND channel = 'webhook' AND status IN ('pending', 'sending') AND (? = 0 OR payload LIKE '%\"severity\":\"danger\"%') LIMIT 1",
            [$pick['danger']]
        ) !== null) {
            return null;
        }
        $sent = $channel === 'webhook' ? self::requests($now) : (int) Database::scalar(
            "SELECT COUNT(DISTINCT batch) FROM notification_deliveries WHERE tenant_id = @tenant AND channel = ? AND kind <> 'test' AND created_at > ?",
            [$channel, self::at($now - 3600)]
        );
        return $sent < $c['max_per_hour'] ? $pick : null;
    }

    /** The latest time at or before $now when the digest was due. */
    public static function lastDigest(string $time, \DateTimeZone $zone, int $now): int
    {
        [$h, $m] = array_map('intval', explode(':', $time));
        $today = (new \DateTimeImmutable('@' . $now))->setTimezone($zone);
        $due = $today->setTime($h, $m)->getTimestamp();
        return $due <= $now ? $due : $today->modify('-1 day')->setTime($h, $m)->getTimestamp();
    }

    /** Whether $now is inside the channel's quiet hours: from start up to, not including, end; may span midnight. */
    public static function quiet(array $quiet, string $channel, \DateTimeZone $zone, int $now): bool
    {
        if (!$quiet['enabled'] || !$quiet[$channel]) {
            return false;
        }
        $t = (new \DateTimeImmutable('@' . $now))->setTimezone($zone)->format('H:i');
        return $quiet['start'] < $quiet['end']
            ? $t >= $quiet['start'] && $t < $quiet['end']
            : $t >= $quiet['start'] || $t < $quiet['end'];
    }

    /** Turns the picked waiting rows into deliveries. Returns whether it took any row. */
    private static function batch(array $cfg, string $channel, array $pick, int $now): bool
    {
        $format = $cfg['webhook']['format'];
        $rows = Database::all(
            "SELECT * FROM notification_outbox WHERE tenant_id = @tenant AND channel = ? AND created_at <= ? AND (? = 0 OR severity = 'danger') ORDER BY id LIMIT ?",
            [$channel, $pick['before'], $pick['danger'], $channel === 'webhook' ? Webhook::BATCH[$format] : Outbox::MAX_WAITING]
        );
        if (!$rows) {
            return false;
        }
        $events = [];
        foreach ($rows as $r) {
            if ($cfg[$channel]['enabled'] && DeliveryConfig::wants($cfg, $channel, (string) $r['type'])) {
                $events[] = Outbox::event($r);
            }
        }
        Database::transaction(static function () use ($cfg, $channel, $pick, $now, $rows, $events, $format): void {
            foreach (array_chunk(array_column($rows, 'id'), 500) as $ids) {
                Database::run('DELETE FROM notification_outbox WHERE tenant_id = @tenant AND id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', $ids);
            }
            if (!$events) {
                return;
            }
            $payload = ['events' => $events];
            if ($channel === 'email') {
                $payload = ['events' => self::worst($events), 'total' => count($events), 'types' => array_count_values(array_column($events, 'type'))];
                $targets = DeliveryConfig::recipients($cfg);
            } else {
                $targets = [self::webhookLabel()];
            }
            $batch = bin2hex(random_bytes(8));
            foreach ($targets ?: [''] as $target) {
                $problem = $target === '' ? 'No recipient: no chosen user has a verified email address and the custom list is empty' : null;
                $id = self::insert($batch, $channel, $pick['kind'], $target, $events, $channel === 'webhook' ? $format : null, $payload, $now, $problem);
                if ($problem !== null) {
                    self::warn(Database::get('SELECT * FROM notification_deliveries WHERE id = ? AND tenant_id = @tenant', [$id]), $problem);
                }
            }
        });
        return true;
    }

    /** At most MAX_LISTED events, the most severe kept, in the order they happened. */
    private static function worst(array $events): array
    {
        if (count($events) <= self::MAX_LISTED) {
            return $events;
        }
        $rank = ['danger' => 0, 'warning' => 1, 'info' => 2, 'success' => 3];
        uasort($events, static fn (array $a, array $b): int => ($rank[$a['severity']] ?? 2) <=> ($rank[$b['severity']] ?? 2));
        $kept = array_slice($events, 0, self::MAX_LISTED, true);
        ksort($kept);
        return array_values($kept);
    }

    private static function insert(string $batch, string $channel, string $kind, string $target, array $events, ?string $format, array $payload, int $now, ?string $problem): int
    {
        $n = count($events);
        return Database::run(
            'INSERT INTO notification_deliveries (tenant_id, batch, channel, kind, target, summary, events, types, format, status, error, payload, next_attempt_at, created_at, finished_at)
             VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $batch, $channel, $kind, mb_strcut($target === '' ? '(nobody)' : $target, 0, 255),
                mb_strcut($n === 1 ? (string) $events[0]['title'] : "{$n} notifications", 0, 255), $n,
                mb_strcut(implode(', ', array_values(array_unique(array_column($events, 'type')))), 0, 255), $format,
                $problem === null ? 'pending' : 'failed', $problem,
                $problem === null ? json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) : null,
                $problem === null ? self::at($now) : null, self::at($now), $problem === null ? null : self::at($now),
            ]
        )->lastInsertRowid;
    }

    /** The webhook as the log names it: scheme and host only. */
    private static function webhookLabel(): string
    {
        try {
            return WebhookTarget::parse((string) DeliveryConfig::url())->origin();
        } catch (\InvalidArgumentException) {
            return 'webhook';
        }
    }

    private static function attempt(int $id, int $now): void
    {
        $claimed = Database::run(
            "UPDATE notification_deliveries SET status = 'sending', attempts = attempts + 1, tries = CONCAT_WS(',', tries, ?), next_attempt_at = ?
             WHERE id = ? AND tenant_id = @tenant AND status IN ('pending', 'sending')",
            [(string) $now, self::at($now + self::LEASE), $id]
        )->changes === 1;
        $d = $claimed ? Database::get('SELECT * FROM notification_deliveries WHERE id = ? AND tenant_id = @tenant', [$id]) : null;
        if ($d === null) {
            return;
        }
        $payload = json_decode((string) $d['payload'], true);
        if (!is_array($payload) || !is_array($payload['events'] ?? null)) {
            self::finish($d, 'failed', null, 'The stored content of this delivery is damaged', $now);
            return;
        }
        $cfg = DeliveryConfig::load();
        $backoff = $d['channel'] === 'email' ? self::EMAIL_BACKOFF : array_slice(self::WEBHOOK_BACKOFF, 0, $cfg['webhook']['retries']);
        $r = $d['channel'] === 'email' ? self::mail($d, $payload) : self::hook($d, $payload['events'], $cfg['webhook']['timeout']);
        if ($r['ok']) {
            self::finish($d, 'sent', $r['status'], null, $now);
            return;
        }
        $delay = $r['retry'] ? ($backoff[(int) $d['attempts'] - 1] ?? null) : null;
        if ($delay === null) {
            self::finish($d, 'failed', $r['status'], $r['error'], $now);
            return;
        }
        Database::run(
            "UPDATE notification_deliveries SET status = 'pending', http_status = ?, error = ?, next_attempt_at = ? WHERE id = ? AND tenant_id = @tenant AND status = 'sending'",
            [$r['status'], mb_strcut($r['error'], 0, 500), self::at($now + max($delay, min(3600, (int) $r['after']))), $id]
        );
    }

    /** @return array{ok: bool, status: ?int, error: string, retry: bool, after: ?int} */
    private static function mail(array $d, array $payload): array
    {
        try {
            Mailer::sendTemplate($d['kind'] === 'digest' ? 'notification-digest' : 'notification-alert', (string) $d['target'], MailBrand::forTenant(Tenant::id()), $payload + self::context(), Tenant::id());
        } catch (MailError $e) {
            $retry = in_array($e->category, ['connect', 'timeout', 'tls', 'other'], true) || str_starts_with($e->smtpCode, '4');
            return ['ok' => false, 'status' => null, 'error' => $e->getMessage(), 'retry' => $retry, 'after' => null];
        }
        return ['ok' => true, 'status' => null, 'error' => '', 'retry' => false, 'after' => null];
    }

    /** What the mail templates need besides the events. */
    private static function context(): array
    {
        return ['timezone' => DeliveryConfig::timezone()->getName()];
    }

    /** @return array{ok: bool, status: ?int, error: string, retry: bool, after: ?int} */
    private static function hook(array $d, array $events, int $timeout): array
    {
        $url = DeliveryConfig::url();
        $secret = DeliveryConfig::secret();
        if ($url === null || $url === '' || $secret === null) {
            return ['ok' => false, 'status' => null, 'error' => 'The stored webhook URL or secret is missing or cannot be decrypted; enter it again under Settings > Notification delivery', 'retry' => false, 'after' => null];
        }
        $delivery = $d['batch'] . '-' . $d['id'];
        $test = $d['kind'] === 'test';
        $body = Webhook::body((string) $d['format'], $events, $delivery, (string) $d['created_at'], MailBrand::forTenant(Tenant::id()), $test);
        return Webhook::post($url, $secret, $body, $delivery, $test ? 'test' : 'notifications', $timeout);
    }

    private static function finish(array $d, string $status, ?int $http, ?string $error, int $now): void
    {
        Database::run(
            "UPDATE notification_deliveries SET status = ?, http_status = ?, error = ?, payload = NULL, next_attempt_at = NULL, finished_at = ? WHERE id = ? AND tenant_id = @tenant AND status = 'sending'",
            [$status, $http, $error === null ? null : mb_strcut($error, 0, 500), self::at($now), $d['id']]
        );
        if ($status !== 'failed' || $d['kind'] === 'test') {
            return;
        }
        self::warn($d, (string) $error);
    }

    /** Says in the app that $d failed, unless the channel's delivery before it failed too. */
    private static function warn(array $d, string $error): void
    {
        $before = Database::scalar(
            "SELECT status FROM notification_deliveries WHERE tenant_id = @tenant AND channel = ? AND kind <> 'test' AND status IN ('sent', 'failed') AND id < ? ORDER BY id DESC LIMIT 1",
            [$d['channel'], $d['id']]
        );
        if ($before !== 'failed') {
            $what = $d['channel'] === 'email' ? 'email' : 'webhook';
            Audit::notify(
                DeliveryConfig::FAILED_TYPE,
                "Notification {$what} not delivered",
                "{$d['summary']} could not be sent to {$d['target']}: {$error}. Further failures are only listed in the delivery log until one succeeds.",
                'warning', '/settings#notification-delivery', "delivery:{$what}"
            );
        }
    }

    /**
     * One test message to $to (email) or to the stored webhook, right now and without retries, through
     * the same rendering and transport as the real ones, and into the delivery log.
     *
     * @return array{ok: bool, status: ?int, error: string, retry: bool, after: ?int, target: string}
     */
    public static function test(string $channel, string $to, string $by): array
    {
        $cfg = DeliveryConfig::load();
        $now = time();
        $event = [
            'id' => null, 'type' => 'test', 'severity' => 'info', 'title' => 'Test notification',
            'message' => "{$by} pressed Send test on the notification delivery settings. Real notifications look like this one.",
            'target_url' => '/alerts', 'subject' => null, 'guest' => null, 'at' => self::at($now),
        ];
        $target = $channel === 'email' ? $to : self::webhookLabel();
        $payload = ['events' => [$event], 'total' => 1, 'types' => ['test' => 1]];
        $id = self::insert(bin2hex(random_bytes(8)), $channel, 'test', $target, [$event], $channel === 'webhook' ? $cfg['webhook']['format'] : null, $payload, $now + self::LEASE, null);
        Database::run("UPDATE notification_deliveries SET status = 'sending', attempts = 1, created_at = ? WHERE id = ? AND tenant_id = @tenant", [self::at($now), $id]);
        $d = Database::get('SELECT * FROM notification_deliveries WHERE id = ? AND tenant_id = @tenant', [$id]);
        $r = $channel === 'email' ? self::mail($d, $payload) : self::hook($d, [$event], $cfg['webhook']['timeout']);
        self::finish($d, $r['ok'] ? 'sent' : 'failed', $r['status'], $r['ok'] ? null : $r['error'], time());
        return $r + ['target' => $target];
    }

    /** Drops log rows older than the tenant's `log_days`, and the oldest waiting rows beyond Outbox::MAX_WAITING. */
    public static function purge(): void
    {
        Database::run(
            "DELETE FROM notification_deliveries WHERE tenant_id = @tenant AND created_at < UTC_TIMESTAMP() - INTERVAL ? DAY AND status NOT IN ('pending', 'sending') LIMIT 20000",
            [DeliveryConfig::load()['log_days']]
        );
        foreach (DeliveryConfig::CHANNELS as $channel) {
            $newest = Database::scalar(
                'SELECT id FROM notification_outbox WHERE tenant_id = @tenant AND channel = ? ORDER BY id DESC LIMIT 1 OFFSET ?',
                [$channel, Outbox::MAX_WAITING]
            );
            $n = $newest === null ? 0 : Database::run('DELETE FROM notification_outbox WHERE tenant_id = @tenant AND channel = ? AND id <= ?', [$channel, $newest])->changes;
            if ($n > 0) {
                Database::run(
                    "INSERT INTO notification_deliveries (tenant_id, batch, channel, kind, target, summary, events, types, status, error, created_at, finished_at)
                     VALUES (@tenant, ?, ?, 'alert', '(nobody)', ?, ?, '', 'dropped', 'Too many notifications were waiting; the oldest were dropped from delivery (they are still on Alerts)', UTC_TIMESTAMP(), UTC_TIMESTAMP())",
                    [bin2hex(random_bytes(8)), $channel, "{$n} notifications", $n]
                );
            }
        }
    }
}
