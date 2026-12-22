<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Last-run timestamps of the always-on daemons (the scan worker and the ping monitor), kept in the
 * global daemon_heartbeats table so the Health page can say whether each is alive and when it last ran.
 */
final class DaemonHeartbeat
{
    public const WORKER = 'worker';
    public const PING_MONITOR = 'ping-monitor';

    /** Record that the daemon ran now, with a few non-sensitive numbers for its details. */
    public static function beat(string $daemon, array $details = []): void
    {
        $json = $details === [] ? null : json_encode($details, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        Database::run(
            'INSERT INTO daemon_heartbeats (daemon, last_run_at, details) VALUES (?, UTC_TIMESTAMP(), ?)
             ON DUPLICATE KEY UPDATE last_run_at = UTC_TIMESTAMP(), details = VALUES(details)',
            [$daemon, $json]
        );
    }

    /**
     * @return array<string, array{last_run_at: string, details: ?array}>
     */
    public static function all(): array
    {
        $out = [];
        foreach (Database::all('SELECT daemon, last_run_at, details FROM daemon_heartbeats') as $row) {
            $details = json_decode((string) ($row['details'] ?? ''), true);
            $out[(string) $row['daemon']] = [
                'last_run_at' => (string) $row['last_run_at'],
                'details' => is_array($details) ? $details : null,
            ];
        }
        return $out;
    }
}
