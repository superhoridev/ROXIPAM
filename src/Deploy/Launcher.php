<?php

namespace App\Deploy;

/**
 * Starts bin/deploy.php detached from the web request. The credentials go to the child over an
 * inherited pipe (fd 3) and are never put in argv, the environment, a file or the database.
 * The child gets the app's environment, so settings that come only from the container or FPM
 * (DB_HOST, DEPLOY_SECRET_KEY, ...) reach it too.
 */
final class Launcher
{
    public static function phpBinary(): string
    {
        $configured = trim((string) env('PHP_CLI_PATH', ''));
        if ($configured !== '') {
            return $configured;
        }
        if (in_array(PHP_SAPI, ['cli', 'cli-server'], true) && PHP_BINARY !== '') {
            return PHP_BINARY;
        }
        foreach ([PHP_BINDIR . '/php', '/usr/bin/php', '/usr/local/bin/php'] as $candidate) {
            if (is_file($candidate) && is_executable($candidate)) {
                return $candidate;
            }
        }
        return 'php';
    }

    /** The app's own environment (container env, FPM env entries, .env values) for the child. */
    private static function environment(): array
    {
        $env = [];
        foreach ([getenv() ?: [], $_ENV] as $source) {
            foreach ($source as $k => $v) {
                if (is_string($k) && $k !== '' && is_scalar($v) && !isset($env[$k])) {
                    $env[$k] = (string) $v;
                }
            }
        }
        $env['PATH'] ??= '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
        $env['LANG'] ??= 'C.UTF-8';
        return $env;
    }

    public static function start(int $deployId, array $secrets, ?string $requireHostKey = null): bool
    {
        $log = base_path('storage/logs/deploy-runner.log');
        $script = 'S=$(command -v setsid || true); $S "$0" "$1" "$2" 3<&3 </dev/null >>"$3" 2>&1 &';
        $proc = @proc_open(
            ['/bin/sh', '-c', $script, self::phpBinary(), base_path('bin/deploy.php'), (string) $deployId, $log],
            [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w'], 3 => ['pipe', 'r']],
            $pipes,
            base_path(),
            self::environment()
        );
        if (!is_resource($proc)) {
            return false;
        }
        fwrite($pipes[3], json_encode([
            'secrets' => array_intersect_key($secrets, array_flip(Credentials::FIELDS)),
            'require_host_key' => $requireHostKey,
        ], JSON_UNESCAPED_SLASHES));
        fclose($pipes[3]);
        return proc_close($proc) === 0;
    }
}
