<?php

declare(strict_types=1);

namespace App\Hypervisor;

use App\Support\Database;
use App\Support\Tenant;

/**
 * What the guest detail panel shares between providers: the per-server power and console
 * switches (schema v7, off on every new server), the note and tag rules, and the short stats
 * cache that keeps the panel from becoming a request amplifier.
 *
 * The feature set is closed on purpose: stats, start/shutdown/stop/reboot, a console session,
 * notes and tags. Nothing here, and nothing a provider client accepts, can delete a guest, touch
 * a disk, volume, snapshot, backup, ISO or storage, or reinstall a guest.
 */
final class GuestFeatures
{
    public const POWER = ['start', 'shutdown', 'stop', 'reboot'];

    /** Proxmox keeps a guest description of at most 8 KiB; the same cap applies to Virtualizor notes. */
    public const NOTES_MAX_BYTES = 8192;
    public const TAGS_MAX = 16;
    public const TAG_MAX_LENGTH = 32;

    /** Most hypervisor requests one detail read may make. */
    public const MAX_CALLS = 4;

    /** Points kept from a provider's history; a longer series is thinned evenly. */
    public const MAX_POINTS = 240;

    public const TIMEFRAMES = ['hour', 'day', 'week'];

    /** Seconds a detail read is served from the cache (HYPERVISOR_STATS_CACHE, 5 to 300, default 20). */
    public static function cacheSeconds(): int
    {
        return max(5, min(300, (int) env('HYPERVISOR_STATS_CACHE', 20)));
    }

    public static function timeframe(mixed $in): string
    {
        return in_array($in, self::TIMEFRAMES, true) ? (string) $in : 'hour';
    }

    /** Why a power action or console is refused for this server row, or null when it is turned on. */
    /**
     * A link into a hypervisor's own web UI (an "Open in Proxmox / Virtualizor" button), or null
     * when its host fails the egress policy: ROXIPAM never hands out a link to a host it would
     * refuse to connect to itself.
     */
    public static function outLink(string $host, int $port, string $url): ?string
    {
        return Egress::hostProblem($host, $port) === null ? $url : null;
    }

    public static function switchProblem(array $server, string $feature): ?string
    {
        $on = (int) ($server[$feature === 'power' ? 'power_enabled' : 'console_enabled'] ?? 0) === 1;
        if ($on) {
            return null;
        }
        return $feature === 'power'
            ? 'Power controls are turned off for this server. An admin can turn them on in the server\'s settings.'
            : 'Console access is turned off for this server. An admin can turn it on in the server\'s settings.';
    }

    /** @return array{power: bool, console: bool} */
    public static function switches(array $server): array
    {
        return ['power' => (int) ($server['power_enabled'] ?? 0) === 1, 'console' => (int) ($server['console_enabled'] ?? 0) === 1];
    }

    /** The switch values of an edit form: each one given as a boolean, or absent to keep the stored value. */
    public static function switchInput(array $body, array $row): array
    {
        $out = self::switches($row);
        foreach (['power' => 'power_enabled', 'console' => 'console_enabled'] as $k => $field) {
            if (array_key_exists($field, $body)) {
                $v = $body[$field];
                $out[$k] = $v === true || $v === 1 || $v === '1' || $v === 'true' || $v === 'on';
            }
        }
        return $out;
    }

    public static function saveSwitches(int $serverId, array $switches): void
    {
        Database::run(
            'UPDATE virtualizor_servers SET power_enabled = ?, console_enabled = ? WHERE id = ? AND tenant_id = @tenant',
            [$switches['power'] ? 1 : 0, $switches['console'] ? 1 : 0, $serverId]
        );
    }

    /**
     * A note as typed: line breaks normalised, control characters other than tab and newline
     * refused, at most NOTES_MAX_BYTES of UTF-8. Returns the note, or why it is refused.
     *
     * @return array{0: ?string, 1: ?string} note, error
     */
    public static function notes(mixed $in): array
    {
        if ($in === null) {
            $in = '';
        }
        if (!is_string($in)) {
            return [null, 'notes must be text'];
        }
        if (!mb_check_encoding($in, 'UTF-8')) {
            return [null, 'notes must be UTF-8 text'];
        }
        $note = rtrim(str_replace(["\r\n", "\r"], "\n", $in));
        if (preg_match('/[\x00-\x08\x0B-\x1F\x7F]/', $note)) {
            return [null, 'notes may not contain control characters'];
        }
        if (strlen($note) > self::NOTES_MAX_BYTES) {
            return [null, 'notes are limited to ' . self::NOTES_MAX_BYTES . ' bytes (' . strlen($note) . ' given)'];
        }
        return [$note, null];
    }

    /**
     * Tags as typed (a list, or one string split on commas, semicolons and spaces): each one
     * letter, digit or underscore first, then letters, digits and _ - + . (Proxmox's own rule),
     * at most TAG_MAX_LENGTH characters, duplicates (ignoring case) dropped, at most TAGS_MAX.
     *
     * @return array{0: ?list<string>, 1: ?string} tags, error
     */
    public static function tags(mixed $in): array
    {
        if (is_string($in)) {
            $in = preg_split('/[\s,;]+/', $in, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        }
        if (!is_array($in) || !array_is_list($in)) {
            return [null, 'tags must be a list'];
        }
        $out = [];
        foreach ($in as $t) {
            if (!is_string($t)) {
                return [null, 'each tag must be text'];
            }
            $t = trim($t);
            if ($t === '') {
                continue;
            }
            if (strlen($t) > self::TAG_MAX_LENGTH || !preg_match('/^[A-Za-z0-9_][A-Za-z0-9_\-+.]*$/', $t)) {
                return [null, 'a tag starts with a letter, digit or underscore and has only letters, digits and _ - + . (up to ' . self::TAG_MAX_LENGTH . ' characters)'];
            }
            $out[strtolower($t)] ??= $t;
        }
        if (count($out) > self::TAGS_MAX) {
            return [null, 'at most ' . self::TAGS_MAX . ' tags'];
        }
        return [array_values($out), null];
    }

    /** A stored tags column (comma- or semicolon-separated) as a list. */
    public static function tagList(?string $stored): array
    {
        return $stored === null || $stored === '' ? [] : array_values(array_filter(preg_split('/[,;]/', $stored) ?: [], static fn ($t) => $t !== ''));
    }

    /** The cached detail of a guest for $timeframe when it is younger than cacheSeconds(), with its age. */
    public static function cached(array $guest, string $timeframe): ?array
    {
        if (empty($guest['stats_cache']) || empty($guest['stats_at'])) {
            return null;
        }
        $age = (int) Database::scalar('SELECT TIMESTAMPDIFF(SECOND, ?, UTC_TIMESTAMP())', [$guest['stats_at']], PHP_INT_MAX);
        if ($age < 0 || $age >= self::cacheSeconds()) {
            return null;
        }
        $data = json_decode((string) $guest['stats_cache'], true);
        if (!is_array($data) || ($data['timeframe'] ?? null) !== $timeframe) {
            return null;
        }
        $data['cached'] = true;
        $data['age'] = $age;
        return $data;
    }

    public static function store(int $guestId, array $payload): void
    {
        Database::run(
            'UPDATE virtualizor_vps SET stats_cache = ?, stats_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant',
            [json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE), $guestId]
        );
    }

    public static function invalidate(int $guestId): void
    {
        Database::run('UPDATE virtualizor_vps SET stats_cache = NULL, stats_at = NULL WHERE id = ? AND tenant_id = @tenant', [$guestId]);
    }

    /** The reason a detail read shows the last sync when another read of the guest still holds its lock. */
    public const BUSY = 'Another read of this guest is still waiting for the hypervisor; these are the last synced figures. Try again in a moment.';

    /**
     * Runs $fn holding a named lock for this guest, so concurrent detail reads of one guest make
     * one set of hypervisor requests: the second waits, then finds the first one's answer cached.
     * $fn gets whether the lock was taken; when the wait timed out it must not contact the hypervisor.
     */
    public static function withGuestLock(int $guestId, callable $fn): mixed
    {
        $name = 'roxipam:' . substr(hash('sha256', 'hv-detail:' . Tenant::id() . ':' . $guestId), 0, 40);
        $held = (int) Database::scalar('SELECT GET_LOCK(?, 15)', [$name], 0) === 1;
        try {
            return $fn($held);
        } finally {
            if ($held) {
                try {
                    Database::scalar('SELECT RELEASE_LOCK(?)', [$name]);
                } catch (\Throwable) {
                }
            }
        }
    }

    /** Evenly thins a series to at most MAX_POINTS, keeping the last point. */
    public static function thin(array $points): array
    {
        $n = count($points);
        if ($n <= self::MAX_POINTS) {
            return $points;
        }
        $out = [];
        $step = $n / self::MAX_POINTS;
        for ($i = 0; $i < self::MAX_POINTS - 1; $i++) {
            $out[] = $points[(int) floor($i * $step)];
        }
        $out[] = $points[$n - 1];
        return $out;
    }

    /** A finite, non-negative number from an untrusted answer, or null. */
    public static function num(mixed $v, float $max = 1e18): ?float
    {
        if (!is_int($v) && !is_float($v) && !(is_string($v) && is_numeric($v))) {
            return null;
        }
        $f = (float) $v;
        return is_finite($f) && $f >= 0 && $f <= $max ? $f : null;
    }
}
