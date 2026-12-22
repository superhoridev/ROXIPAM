<?php

namespace App\Support;

use App\Notify\Outbox;

/**
 * Notification rows stay individual; grouping is a view over them.
 *
 * Every row carries a group key (explicit from its producer, or derived from type + normalised title) and an
 * occurrence id: the id of the first row of the burst it belongs to. A new event joins the group's current
 * occurrence while the group's last event is within the burst window, otherwise it starts a new occurrence.
 * `notification_groups` holds one summary row per occurrence, recomputed from its items after every write, so
 * the list and the bell read a few rows instead of aggregating the whole table.
 *
 * Host flapping is coalesced inside the occurrence (so inside the burst window, with no timer of its own):
 * for a group about one address (ping, scan and guest alerts), from the second state change on, every
 * further change is folded into one "<address> is flapping" item that counts the events and state changes instead of adding an item each. Folding never marks the
 * group unread again, so a flapping host stops relighting the bell, and the group stays listed (and is
 * found with the `flapping` filter even when dismissed) with its cycle count.
 */
final class Notifications
{
    public const DEFAULT_WINDOW_HOURS = 24;
    public const MAX_WINDOW_HOURS = 720;
    public const MAX_DEDUPE_MINUTES = 1440;
    /** The ping monitor checks every 30 s and notifies on every transition, so a flapping host emits up to 120 rows an hour. */
    public const DEFAULT_DEDUPE = ['ping_failed' => 10, 'ping_recovered' => 10];
    public const KNOWN_TYPES = ['ping_failed', 'ping_recovered', 'ip_offline', 'guest_anomaly', 'guest_stopped', 'virtualizor', 'proxmox', 'exposure', 'reservation', 'ip_request',
        'port_opened', 'port_closed', 'service_changed', 'version_changed', 'tls_changed', 'title_changed', 'banner_changed', 'os_changed', 'cert_expiry', 'scan_completed', 'scan_failed'];
    /** State changes an occurrence takes one item each before further changes fold into its flapping item. */
    public const COALESCE_AFTER = 1;
    public const ITEMS_LIMIT = 200;

    private const RANK_SQL = "CASE severity WHEN 'danger' THEN 3 WHEN 'warning' THEN 2 WHEN 'success' THEN 0 ELSE 1 END";
    private const RANKS = [0 => 'success', 1 => 'info', 2 => 'warning', 3 => 'danger'];

    /** @return int|null the id of the row created, or of the row an identical repeat was folded into */
    public static function create(
        string $type,
        string $title,
        string $message = '',
        string $severity = 'info',
        string $targetUrl = '',
        ?string $groupKey = null,
        ?string $subject = null,
        ?string $state = null,
        ?string $at = null,
        ?string $guest = null,
        ?string $guestPower = null
    ): ?int {
        [$derivedKey, $derivedSubject, $derivedState] = self::derive($type, $title);
        $key = self::clampKey($groupKey !== null && $groupKey !== '' ? $groupKey : $derivedKey);
        $subject = self::clampSubject($subject ?? $derivedSubject);
        $state ??= $groupKey === null ? $derivedState : null;

        $lock = 'roxipam:notify:' . Tenant::id() . ':' . md5($key);
        Database::scalar('SELECT GET_LOCK(?, 5)', [$lock]);
        try {
            $now = $at ?? (string) Database::scalar('SELECT NOW()');
            [$occurrence, $prevState] = self::currentOccurrence($key, $now);
            $flap = $occurrence !== null && $state !== null && $prevState !== null && $prevState !== $state ? 1 : 0;
            $guest = $guest === null || $guest === '' ? null : mb_strcut($guest, 0, 191);

            if ($flap === 1 && $subject !== null && filter_var($subject, FILTER_VALIDATE_IP) !== false) {
                $folded = self::coalesce((int) $occurrence, $type, $key, $subject, $state, $now, $targetUrl, $guest, $guestPower);
                if ($folded !== null) {
                    return $folded;
                }
            }

            $minutes = $occurrence !== null ? self::dedupeMinutes($type) : 0;
            if ($minutes > 0) {
                $dup = Database::scalar(
                    'SELECT id FROM notifications WHERE tenant_id = @tenant AND occurrence_id = ? AND type = ? AND title = ? AND created_at >= ? - INTERVAL ? MINUTE
                     ORDER BY id DESC LIMIT 1',
                    [$occurrence, $type, $title, $now, $minutes]
                );
                $folded = $dup && self::write(static fn () => Database::run(
                    'UPDATE notifications SET repeats = repeats + 1, flaps = flaps + ?, last_event_at = GREATEST(last_event_at, ?), `read` = 0, dismissed = 0
                     WHERE id = ? AND tenant_id = @tenant',
                    [$flap, $now, $dup]
                )->changes) > 0;
                if ($folded) {
                    self::refresh($occurrence);
                    return (int) $dup;
                }
            }

            $insert = static function () use ($type, $title, $message, $severity, $targetUrl, $key, $subject, $state, $flap, $now, $occurrence, $guest, $guestPower): int {
                $id = Database::run(
                    'INSERT INTO notifications (tenant_id, type, title, message, severity, target_url, group_key, subject, state, flaps, occurrence_id, created_at, last_event_at, guest, guest_power)
                     VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    [$type, $title, $message, $severity, $targetUrl, $key, $subject, $state, $flap, $occurrence, $now, $now, $guest, $guestPower]
                )->lastInsertRowid;
                if ($occurrence === null) {
                    Database::run('UPDATE notifications SET occurrence_id = ? WHERE id = ? AND tenant_id = @tenant', [$id, $id]);
                }
                return $id;
            };
            $id = self::write($insert);
            self::refresh($occurrence ?? $id);
            Outbox::capture($id, $type, $title, $message, $severity, $targetUrl, $subject, $guest);
            return $id;
        } finally {
            Database::scalar('SELECT RELEASE_LOCK(?)', [$lock]);
        }
    }

    public static function flapTitle(?string $subject, string $key): string
    {
        return mb_strcut(($subject ?? $key) . ' is flapping', 0, 255);
    }

    /**
     * Folds a state change into the occurrence's flapping item once the occurrence has already changed
     * state COALESCE_AFTER times; creates that item on the first fold. Null when it is too early to fold.
     */
    private static function coalesce(int $occurrence, string $type, string $key, ?string $subject, string $state, string $now, string $targetUrl, ?string $guest, ?string $guestPower): ?int
    {
        $flaps = (int) Database::scalar('SELECT COALESCE(SUM(flaps), 0) FROM notifications WHERE tenant_id = @tenant AND occurrence_id = ?', [$occurrence], 0);
        if ($flaps < self::COALESCE_AFTER) {
            return null;
        }
        $title = self::flapTitle($subject, $key);
        $message = 'Up/down changes inside the burst window are counted on this item instead of raising one alert each. Last state: ' . $state . '.';
        $row = Database::scalar(
            'SELECT id FROM notifications WHERE tenant_id = @tenant AND occurrence_id = ? AND title = ? ORDER BY id DESC LIMIT 1',
            [$occurrence, $title]
        );
        if ($row !== null) {
            self::write(static fn () => Database::run(
                'UPDATE notifications SET repeats = repeats + 1, flaps = flaps + 1, state = ?, message = ?, last_event_at = GREATEST(last_event_at, ?),
                    guest = COALESCE(?, guest), guest_power = COALESCE(?, guest_power)
                 WHERE id = ? AND tenant_id = @tenant',
                [$state, $message, $now, $guest, $guestPower, $row]
            ));
            self::refresh($occurrence);
            return (int) $row;
        }
        $id = self::write(static fn () => Database::run(
            'INSERT INTO notifications (tenant_id, type, title, message, severity, target_url, group_key, subject, state, flaps, occurrence_id, created_at, last_event_at, guest, guest_power)
             SELECT @tenant, ?, ?, ?, \'warning\', target_url, group_key, subject, ?, 1, occurrence_id, ?, ?, ?, ?
             FROM notifications WHERE tenant_id = @tenant AND occurrence_id = ? ORDER BY id DESC LIMIT 1',
            [$type, $title, $message, $state, $now, $now, $guest, $guestPower, $occurrence]
        )->lastInsertRowid);
        self::refresh($occurrence);
        Outbox::capture($id, $type, $title, $message, 'warning', $targetUrl, $subject, $guest);
        return $id;
    }

    /**
     * Runs a notification write as its own short READ COMMITTED transaction (no gap locks, and INSERT ... SELECT
     * reads without share locks), retrying deadlocks and lock waits so a producer's event is never dropped.
     * Inside a caller's transaction it simply runs there.
     */
    private static function write(callable $fn): mixed
    {
        $pdo = Database::connection();
        if ($pdo->inTransaction()) {
            return $fn();
        }
        for ($attempt = 1; ; $attempt++) {
            try {
                $pdo->exec('SET TRANSACTION ISOLATION LEVEL READ COMMITTED');
                return Database::transaction($fn);
            } catch (\PDOException $e) {
                if ($attempt >= 5 || !in_array((int) ($e->errorInfo[1] ?? 0), [1205, 1213], true)) {
                    throw $e;
                }
                usleep(random_int(10000, 50000) * $attempt);
            }
        }
    }

    /** @return array{0: ?int, 1: ?string} the group's current occurrence (null when a new one must start) and its current state */
    private static function currentOccurrence(string $key, string $now): array
    {
        $last = Database::get('SELECT id, occurrence_id FROM notifications WHERE tenant_id = @tenant AND group_key = ? ORDER BY id DESC LIMIT 1', [$key]);
        if (!$last || $last['occurrence_id'] === null) {
            return [null, null];
        }
        $occurrence = (int) $last['occurrence_id'];
        $head = Database::get(
            'SELECT last_event_at, state FROM notifications WHERE tenant_id = @tenant AND occurrence_id = ? ORDER BY last_event_at DESC, id DESC LIMIT 1',
            [$occurrence]
        );
        if (!$head || !self::withinWindow((string) $head['last_event_at'], $now)) {
            return [null, null];
        }
        return [$occurrence, $head['state']];
    }

    private static function withinWindow(string $last, string $now, ?int $windowSeconds = null): bool
    {
        $windowSeconds ??= self::windowHours() * 3600;
        return strtotime($now) - strtotime($last) <= $windowSeconds;
    }

    /**
     * Key, subject and state for a row whose producer gave no key. Rows from the known producers' title formats
     * (including legacy rows written before producers set keys) get the producer's own key; anything else gets
     * `auto:<type>:<title with IPs, numbers and counts stripped>`.
     *
     * @return array{0: string, 1: ?string, 2: ?string}
     */
    public static function derive(string $type, string $title): array
    {
        $ip = self::firstIp($title);
        if (($type === 'ping_failed' || $type === 'ping_recovered') && $ip !== null) {
            return ["ping:{$ip}", $ip, $type === 'ping_failed' ? 'down' : 'up'];
        }
        if ($type === 'virtualizor' && preg_match('/^Virtualizor: (.+) sync (failing|incomplete|recovered)$/', $title, $m)) {
            return ["virtualizor:{$m[1]}", $m[1], $m[2] === 'recovered' ? 'up' : 'down'];
        }
        if ($type === 'virtualizor' && preg_match('/^Virtualizor: \d+ stale IP links? /', $title)) {
            return ['virtualizor:orphans', null, null];
        }
        if ($type === 'proxmox' && preg_match('/^Proxmox: (.+) sync (failing|incomplete|recovered)$/', $title, $m)) {
            return ["proxmox:{$m[1]}", $m[1], $m[2] === 'recovered' ? 'up' : 'down'];
        }
        if ($type === 'proxmox' && preg_match('/^Proxmox: \d+ stale IP links? /', $title)) {
            return ['proxmox:orphans', null, null];
        }
        return ['auto:' . $type . ':' . self::normaliseTitle($title), $ip, null];
    }

    public static function normaliseTitle(string $title): string
    {
        $s = mb_strtolower($title);
        $s = (string) preg_replace_callback('/[0-9a-f:.]*[:.][0-9a-f:.]*/', static function (array $m): string {
            $token = rtrim($m[0], ':.');
            return filter_var($token, FILTER_VALIDATE_IP) !== false ? '<ip>' . substr($m[0], strlen($token)) : $m[0];
        }, $s);
        $s = (string) preg_replace('/#?\d+(?:[.,]\d+)*/', '#', $s);
        $s = trim((string) preg_replace('/\s+/', ' ', $s));
        return $s;
    }

    /** The first IP address (or CIDR, when a prefix length follows it) in the text. */
    private static function firstIp(string $text): ?string
    {
        if (preg_match_all('#([0-9A-Fa-f:.]*[:.][0-9A-Fa-f:.]*)(/\d{1,3}\b)?#', $text, $m, PREG_SET_ORDER)) {
            foreach ($m as $hit) {
                $token = rtrim($hit[1], ':.');
                if (filter_var($token, FILTER_VALIDATE_IP) !== false) {
                    return $token . (isset($hit[2]) && $token === $hit[1] ? $hit[2] : '');
                }
            }
        }
        return null;
    }

    private static function subjectNoun(?string $a, ?string $b): string
    {
        $isIp = static fn (?string $v): bool => $v !== null && filter_var($v, FILTER_VALIDATE_IP) !== false;
        $isCidr = static fn (?string $v): bool => $v !== null && preg_match('#^(.+)/\d{1,3}$#', $v, $m) === 1 && filter_var($m[1], FILTER_VALIDATE_IP) !== false;
        if ($isIp($a) && $isIp($b)) {
            return 'hosts';
        }
        return $isCidr($a) && $isCidr($b) ? 'subnets' : 'subjects';
    }

    private static function clampKey(string $key): string
    {
        if (strlen($key) <= 191) {
            return $key;
        }
        return mb_strcut($key, 0, 170) . '~' . substr(sha1($key), 0, 16);
    }

    private static function clampSubject(?string $subject): ?string
    {
        return $subject === null || $subject === '' ? null : mb_strcut($subject, 0, 191);
    }

    public static function windowHours(): int
    {
        $v = (int) Settings::get('notify_group_window_hours', (string) self::DEFAULT_WINDOW_HOURS);
        return $v >= 1 ? min($v, self::MAX_WINDOW_HOURS) : self::DEFAULT_WINDOW_HOURS;
    }

    /** @return array<string, int> per-type "at most one row per group per N minutes" */
    public static function dedupeSettings(): array
    {
        $raw = Settings::get('notify_dedupe_minutes');
        $map = $raw === null ? self::DEFAULT_DEDUPE : json_decode($raw, true);
        if (!is_array($map)) {
            return self::DEFAULT_DEDUPE;
        }
        $out = [];
        foreach ($map as $type => $minutes) {
            if (is_string($type) && is_numeric($minutes) && (int) $minutes > 0) {
                $out[$type] = min((int) $minutes, self::MAX_DEDUPE_MINUTES);
            }
        }
        return $out;
    }

    public static function dedupeMinutes(string $type): int
    {
        return self::dedupeSettings()[$type] ?? 0;
    }

    /** Every type the settings page should offer: the known producers plus any type present in the table. */
    public static function types(): array
    {
        $types = array_merge(self::KNOWN_TYPES, array_column(Database::all('SELECT DISTINCT type FROM notifications WHERE tenant_id = @tenant'), 'type'));
        $types = array_values(array_unique(array_map('strval', $types)));
        sort($types);
        return $types;
    }

    // ---- grouped view -------------------------------------------------------------------------------------

    /** INSERT ... SELECT that rebuilds the current tenant's summary rows for the occurrences $where picks. */
    private static function summarySql(string $where): string
    {
        $rank = self::RANK_SQL;
        return "INSERT INTO notification_groups (occurrence_id, tenant_id, group_key, head_id, items, events, unread, visible, first_at, last_at, max_rank, unread_rank, flaps, subjects, subject_min, subject_max)
             SELECT occurrence_id, MIN(tenant_id), MAX(group_key),
                SUBSTRING(MAX(CONCAT(DATE_FORMAT(last_event_at, '%Y%m%d%H%i%s'), LPAD(id, 12, '0'))), 15) + 0,
                COUNT(*), SUM(1 + repeats), SUM(`read` = 0), SUM(dismissed = 0), MIN(created_at), MAX(last_event_at),
                MAX({$rank}), MAX(IF(`read` = 0, {$rank}, NULL)), SUM(flaps),
                COUNT(DISTINCT subject), MIN(subject), MAX(subject)
             FROM notifications WHERE tenant_id = @tenant AND {$where} GROUP BY occurrence_id";
    }

    /** Recomputes the summary row of each occurrence from its items (or drops it when no items are left). */
    public static function refresh(int ...$occurrences): void
    {
        foreach (array_unique($occurrences) as $occurrence) {
            $lock = 'roxipam_ngrp_' . $occurrence;
            Database::scalar('SELECT GET_LOCK(?, 5)', [$lock]);
            try {
                self::write(static function () use ($occurrence): void {
                    Database::run('DELETE FROM notification_groups WHERE occurrence_id = ? AND tenant_id = @tenant', [$occurrence]);
                    Database::run(self::summarySql('occurrence_id = ?'), [$occurrence]);
                });
            } finally {
                Database::scalar('SELECT RELEASE_LOCK(?)', [$lock]);
            }
        }
    }

    /** Builds summaries for every occurrence that has none (first migration, imports, rows from an older process), tenant by tenant. */
    public static function rebuildMissing(): int
    {
        $tenants = Tenant::system(static fn () => Database::all(
            'SELECT DISTINCT tenant_id FROM notifications
             WHERE occurrence_id IS NOT NULL AND occurrence_id NOT IN (SELECT occurrence_id FROM notification_groups)'
        ));
        $built = 0;
        foreach (array_map('intval', array_column($tenants, 'tenant_id')) as $tenant) {
            $built += Tenant::run($tenant, static fn (): int => Database::run(self::summarySql(
                'occurrence_id IS NOT NULL AND occurrence_id NOT IN (SELECT occurrence_id FROM notification_groups WHERE tenant_id = @tenant)'
            ))->changes);
        }
        return $built;
    }

    /**
     * One entry per occurrence with at least one non-dismissed item (or every occurrence with $filters['dismissed']).
     * Filters keep a group when any of its items matches; the group's figures always cover all its items.
     */
    public static function groups(array $filters, int $limit, int $offset): array
    {
        $where = empty($filters['dismissed']) ? 'g.visible > 0' : '1=1';
        $params = [];
        if (!empty($filters['unread'])) {
            $where .= ' AND g.unread > 0';
        }
        if (!empty($filters['flapping'])) {
            $where = 'g.flaps >= 2' . (empty($filters['unread']) ? '' : ' AND g.unread > 0');
        }
        $match = [];
        if (!empty($filters['severity'])) {
            $match[] = 'severity = ?';
            $params[] = (string) $filters['severity'];
        }
        if (!empty($filters['type'])) {
            $match[] = 'type = ?';
            $params[] = (string) $filters['type'];
        }
        if (!empty($filters['search'])) {
            $match[] = "(title LIKE ? ESCAPE '!' OR message LIKE ? ESCAPE '!' OR group_key LIKE ? ESCAPE '!')";
            $like = Sql::contains($filters['search']);
            array_push($params, $like, $like, $like);
        }
        if ($match) {
            $where .= ' AND g.occurrence_id IN (SELECT occurrence_id FROM notifications WHERE tenant_id = @tenant AND ' . implode(' AND ', $match) . ')';
        }
        $total = (int) Database::scalar("SELECT COUNT(*) FROM notification_groups g WHERE g.tenant_id = @tenant AND {$where}", $params, 0);
        $rows = Database::all(
            "SELECT g.* FROM notification_groups g WHERE g.tenant_id = @tenant AND {$where} ORDER BY g.last_at DESC, g.head_id DESC LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );
        return [self::decorate($rows), $total];
    }

    public static function group(int $occurrence): ?array
    {
        $rows = Database::all('SELECT * FROM notification_groups WHERE occurrence_id = ? AND tenant_id = @tenant', [$occurrence]);
        return $rows ? (self::decorate($rows)[0] ?? null) : null;
    }

    /** True when the occurrence has items in the current tenant. */
    public static function hasGroup(int $occurrence): bool
    {
        return Database::scalar('SELECT 1 FROM notifications WHERE tenant_id = @tenant AND occurrence_id = ? LIMIT 1', [$occurrence]) !== null;
    }

    public static function items(int $occurrence, int $limit = self::ITEMS_LIMIT): array
    {
        return array_map(static function (array $r): array {
            foreach (['id', 'read', 'dismissed', 'repeats', 'flaps', 'occurrence_id'] as $k) {
                $r[$k] = (int) $r[$k];
            }
            return $r;
        }, Database::all(
            'SELECT id, type, title, message, severity, `read`, dismissed, target_url, group_key, subject, state, repeats, flaps, occurrence_id, created_at, last_event_at, guest, guest_power
             FROM notifications WHERE tenant_id = @tenant AND occurrence_id = ? ORDER BY last_event_at DESC, id DESC LIMIT ?',
            [$occurrence, $limit]
        ));
    }

    /** Flapping groups, dismissed ones included: the list's "Flapping" filter shows them all. */
    public static function flappingCount(): int
    {
        return (int) Database::scalar('SELECT COUNT(*) FROM notification_groups WHERE tenant_id = @tenant AND flaps >= 2', [], 0);
    }

    /** Unread groups by their highest unread severity; the bell shows the sum. */
    public static function unreadCounts(): array
    {
        $counts = ['danger' => 0, 'warning' => 0, 'info' => 0, 'success' => 0];
        foreach (Database::all('SELECT unread_rank, COUNT(*) AS n FROM notification_groups WHERE tenant_id = @tenant AND unread > 0 GROUP BY unread_rank') as $r) {
            $counts[self::RANKS[(int) $r['unread_rank']] ?? 'info'] += (int) $r['n'];
        }
        return ['total' => array_sum($counts), 'severity' => $counts];
    }

    private static function decorate(array $rows): array
    {
        if (!$rows) {
            return [];
        }
        $heads = [];
        foreach (Database::all(
            'SELECT id, type, title, message, severity, target_url, group_key, subject, state, guest, guest_power FROM notifications WHERE tenant_id = @tenant AND id IN ('
                . implode(',', array_fill(0, count($rows), '?')) . ')',
            array_map(static fn ($r) => (int) $r['head_id'], $rows)
        ) as $h) {
            $heads[(int) $h['id']] = $h;
        }
        $out = [];
        foreach ($rows as $r) {
            $h = $heads[(int) $r['head_id']] ?? null;
            if ($h === null) {
                continue;
            }
            $subjects = (int) $r['subjects'];
            $key = (string) $r['group_key'];
            $state = $h['state'];
            $flaps = (int) $r['flaps'];
            $out[] = [
                'id' => (int) $r['occurrence_id'],
                'group_key' => $key,
                'derived' => str_starts_with($key, 'auto:'),
                'type' => $h['type'],
                'title' => $h['title'],
                'message' => $h['message'],
                'severity' => $h['severity'],
                'max_severity' => self::RANKS[(int) $r['max_rank']] ?? 'info',
                'target_url' => $h['target_url'],
                'count' => (int) $r['events'],
                'items' => (int) $r['items'],
                'unread' => (int) $r['unread'],
                'read' => (int) $r['unread'] === 0,
                'dismissed' => (int) $r['visible'] === 0,
                'first_at' => $r['first_at'],
                'last_at' => $r['last_at'],
                'subjects' => $subjects,
                'subjects_label' => $subjects > 1 ? $subjects . ' ' . self::subjectNoun($r['subject_min'], $r['subject_max']) : null,
                'state' => $state,
                'state_label' => $state === null ? null : self::stateLabel($key, $state),
                'flaps' => $flaps,
                'flapping' => $state !== null && $flaps >= 2,
                'cycles' => intdiv($flaps + 1, 2),
                'guest' => $h['guest'],
                'guest_power' => $h['guest_power'],
            ];
        }
        return $out;
    }

    private static function stateLabel(string $key, string $state): string
    {
        if (str_starts_with($key, 'guest:')) {
            return $state === 'anomaly' ? 'answering while stopped' : 'expected offline';
        }
        if (str_starts_with($key, 'virtualizor:') || str_starts_with($key, 'proxmox:')) {
            return $state === 'up' ? 'recovered' : 'failing';
        }
        return $state === 'up' ? 'up' : 'down';
    }

    // ---- actions ------------------------------------------------------------------------------------------

    public static function markGroupRead(int $occurrence): int
    {
        $n = self::write(static fn () => Database::run('UPDATE notifications SET `read` = 1 WHERE tenant_id = @tenant AND occurrence_id = ? AND `read` = 0', [$occurrence])->changes);
        self::refresh($occurrence);
        return $n;
    }

    public static function dismissGroup(int $occurrence): int
    {
        $n = self::write(static fn () => Database::run('UPDATE notifications SET `read` = 1, dismissed = 1 WHERE tenant_id = @tenant AND occurrence_id = ?', [$occurrence])->changes);
        self::refresh($occurrence);
        return $n;
    }

    public static function deleteGroup(int $occurrence): int
    {
        $n = self::write(static fn () => Database::run('DELETE FROM notifications WHERE tenant_id = @tenant AND occurrence_id = ?', [$occurrence])->changes);
        self::refresh($occurrence);
        return $n;
    }

    public static function markRead(int $id): int
    {
        return self::onItem($id, 'UPDATE notifications SET `read` = 1 WHERE id = ? AND tenant_id = @tenant');
    }

    public static function dismiss(int $id): int
    {
        return self::onItem($id, 'UPDATE notifications SET `read` = 1, dismissed = 1 WHERE id = ? AND tenant_id = @tenant');
    }

    public static function delete(int $id): int
    {
        return self::onItem($id, 'DELETE FROM notifications WHERE id = ? AND tenant_id = @tenant');
    }

    private static function onItem(int $id, string $sql): int
    {
        $occurrence = Database::scalar('SELECT occurrence_id FROM notifications WHERE id = ? AND tenant_id = @tenant', [$id]);
        $n = self::write(static fn () => Database::run($sql, [$id])->changes);
        if ($occurrence !== null) {
            self::refresh((int) $occurrence);
        }
        return $n;
    }

    public static function markAllRead(): int
    {
        return self::write(static function (): int {
            $n = Database::run('UPDATE notifications SET `read` = 1 WHERE tenant_id = @tenant AND `read` = 0')->changes;
            Database::run('UPDATE notification_groups SET unread = 0, unread_rank = NULL WHERE tenant_id = @tenant AND unread > 0');
            return $n;
        });
    }

    /**
     * Deletes every group whose items are all read, so no group is left with a partial history. Only read rows are
     * ever deleted, after rechecking the rows themselves: an event that lands while clearing (its summary not yet
     * refreshed) survives, and its group is rebuilt from what is left.
     */
    public static function clearRead(): int
    {
        $deleted = 0;
        $candidates = array_map('intval', array_column(Database::all('SELECT occurrence_id FROM notification_groups WHERE tenant_id = @tenant AND unread = 0'), 'occurrence_id'));
        foreach (array_chunk($candidates, 500) as $chunk) {
            $in = implode(',', array_fill(0, count($chunk), '?'));
            $unread = array_map('intval', array_column(Database::all("SELECT DISTINCT occurrence_id FROM notifications WHERE tenant_id = @tenant AND occurrence_id IN ({$in}) AND `read` = 0", $chunk), 'occurrence_id'));
            $chunk = array_values(array_diff($chunk, $unread));
            if ($unread) {
                self::refresh(...$unread);
            }
            if (!$chunk) {
                continue;
            }
            $in = implode(',', array_fill(0, count($chunk), '?'));
            $deleted += self::write(static fn () => Database::run("DELETE FROM notifications WHERE tenant_id = @tenant AND occurrence_id IN ({$in}) AND `read` = 1", $chunk)->changes);
            self::write(static fn () => Database::run(
                "DELETE FROM notification_groups WHERE tenant_id = @tenant AND occurrence_id IN ({$in})
                 AND NOT EXISTS (SELECT 1 FROM notifications n WHERE n.occurrence_id = notification_groups.occurrence_id AND n.tenant_id = @tenant)",
                $chunk
            ));
            $left = array_map('intval', array_column(Database::all("SELECT occurrence_id FROM notification_groups WHERE tenant_id = @tenant AND occurrence_id IN ({$in})", $chunk), 'occurrence_id'));
            if ($left) {
                self::refresh(...$left);
            }
        }
        return $deleted;
    }

    // ---- migration ----------------------------------------------------------------------------------------

    /**
     * Gives rows written before grouping (or by an older process during a deploy) a group key, subject, state and
     * occurrence, replaying the burst-window rule in id order. Idempotent: only rows without an occurrence are touched.
     * Runs tenant by tenant, so the same key in two tenants never joins one occurrence, each with its own window;
     * $windowHours overrides every tenant's window when given.
     */
    public static function backfill(?callable $log = null, ?int $windowHours = null): int
    {
        $tenants = Tenant::system(static fn () => Database::all(
            'SELECT DISTINCT tenant_id FROM notifications WHERE occurrence_id IS NULL OR last_event_at IS NULL'
        ));
        $done = 0;
        foreach (array_map('intval', array_column($tenants, 'tenant_id')) as $tenant) {
            $done += Tenant::run($tenant, static fn (): int => self::backfillTenant($windowHours));
        }
        $built = self::rebuildMissing();
        if ($log && $done > 0) {
            $log("  grouped {$done} existing notification" . ($done === 1 ? '' : 's'));
        }
        if ($log && $built > 0) {
            $log("  built {$built} notification group summar" . ($built === 1 ? 'y' : 'ies'));
        }
        return $done;
    }

    private static function backfillTenant(?int $windowHours): int
    {
        Database::run('UPDATE notifications SET last_event_at = created_at WHERE tenant_id = @tenant AND last_event_at IS NULL');
        $window = ($windowHours ?? self::windowHours()) * 3600;
        $groups = [];
        $touched = [];
        $done = 0;
        $after = 0;
        while (true) {
            $rows = Database::all(
                'SELECT id, type, title, group_key, subject, state, created_at FROM notifications
                 WHERE tenant_id = @tenant AND occurrence_id IS NULL AND id > ? ORDER BY id LIMIT 2000',
                [$after]
            );
            if (!$rows) {
                break;
            }
            Database::transaction(static function () use ($rows, $window, &$groups, &$touched, &$done, &$after): void {
                foreach ($rows as $r) {
                    $after = (int) $r['id'];
                    [$dKey, $dSubject, $dState] = self::derive((string) $r['type'], (string) $r['title']);
                    $explicit = $r['group_key'] !== null && $r['group_key'] !== '';
                    $key = self::clampKey($explicit ? (string) $r['group_key'] : $dKey);
                    $subject = self::clampSubject($r['subject'] ?? $dSubject);
                    $state = $r['state'] ?? ($explicit ? null : $dState);
                    if (!array_key_exists($key, $groups)) {
                        $prev = Database::get(
                            'SELECT occurrence_id FROM notifications WHERE tenant_id = @tenant AND group_key = ? AND occurrence_id IS NOT NULL AND id < ? ORDER BY id DESC LIMIT 1',
                            [$key, $r['id']]
                        );
                        $head = $prev ? Database::get(
                            'SELECT last_event_at, state FROM notifications WHERE tenant_id = @tenant AND occurrence_id = ? ORDER BY last_event_at DESC, id DESC LIMIT 1',
                            [$prev['occurrence_id']]
                        ) : null;
                        $groups[$key] = $head ? [(int) $prev['occurrence_id'], (string) $head['last_event_at'], $head['state']] : null;
                    }
                    $g = $groups[$key];
                    $join = $g !== null && self::withinWindow($g[1], (string) $r['created_at'], $window);
                    $occurrence = $join ? $g[0] : (int) $r['id'];
                    $flap = $join && $state !== null && $g[2] !== null && $g[2] !== $state ? 1 : 0;
                    Database::run(
                        'UPDATE notifications SET group_key = ?, subject = ?, state = ?, occurrence_id = ?, flaps = ? WHERE id = ? AND tenant_id = @tenant',
                        [$key, $subject, $state, $occurrence, $flap, $r['id']]
                    );
                    $last = $join && strtotime($g[1]) > strtotime((string) $r['created_at']) ? $g[1] : (string) $r['created_at'];
                    $groups[$key] = [$occurrence, $last, $state ?? ($join ? $g[2] : null)];
                    $touched[$occurrence] = true;
                    $done++;
                }
            });
        }
        foreach (array_chunk(array_keys($touched), 1000) as $chunk) {
            Database::run('DELETE FROM notification_groups WHERE tenant_id = @tenant AND occurrence_id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')', $chunk);
        }
        return $done;
    }
}
