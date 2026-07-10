<?php

namespace App\Support;

final class RateLimiter
{
    private const MAX_ATTEMPTS = 5;
    private const WINDOW_SECONDS = 900;

    private static function dir(): string
    {
        $dir = base_path('storage/cache/ratelimit');
        if (!is_dir($dir)) {
            @mkdir($dir, 0770, true);
        }
        return $dir;
    }

    private static function file(string $key): string
    {
        return self::dir() . '/' . sha1($key) . '.json';
    }

    private static function read(string $key): array
    {
        $file = self::file($key);
        if (!is_file($file)) {
            return ['count' => 0, 'locked_until' => 0];
        }
        $data = json_decode((string) @file_get_contents($file), true);
        return is_array($data) ? $data + ['count' => 0, 'locked_until' => 0] : ['count' => 0, 'locked_until' => 0];
    }

    private static function write(string $key, array $data): void
    {
        @file_put_contents(self::file($key), json_encode($data), LOCK_EX);
    }

    public static function check(string $key): array
    {
        $entry = self::read($key);
        $now = time();

        if ($entry['locked_until'] > 0 && $now < $entry['locked_until']) {
            return ['allowed' => false, 'remaining_minutes' => (int) ceil(($entry['locked_until'] - $now) / 60)];
        }
        if ($entry['locked_until'] > 0 && $now >= $entry['locked_until']) {
            self::clear($key);
        }
        return ['allowed' => true];
    }

    public static function recordFailure(string $key): void
    {
        $entry = self::read($key);
        $entry['count'] = (int) $entry['count'] + 1;
        if ($entry['count'] >= self::MAX_ATTEMPTS) {
            $entry['locked_until'] = time() + self::WINDOW_SECONDS;
        }
        self::write($key, $entry);
    }

    public static function clear(string $key): void
    {
        @unlink(self::file($key));
    }
}
