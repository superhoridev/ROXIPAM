<?php

declare(strict_types=1);

namespace App\Hypervisor;

/**
 * The one HTTPS request path of every hypervisor client. It enforces what the clients must not
 * get wrong on their own: the destination policy (Egress, pinned against DNS rebinding), HTTPS
 * only, no redirects, no proxy from the environment, a connect and a total timeout, a cap on the
 * response size (HYPERVISOR_MAX_RESPONSE_MB) and on the headers, and an optional deadline shared
 * by every request of one sync (HYPERVISOR_SYNC_BUDGET), so a slow or hostile server cannot hold a
 * sync, a worker or memory without bound.
 *
 * It returns raw results; each client classifies them and scrubs its own credentials.
 */
final class Transport
{
    public const MAX_HEADER_BYTES = 65536;
    public const JSON_DEPTH = 64;

    private static ?float $deadline = null;

    public static function maxResponseBytes(): int
    {
        return max(1, min(256, (int) env('HYPERVISOR_MAX_RESPONSE_MB', 16))) * 1048576;
    }

    /** Seconds one server's sync may spend talking to it. */
    public static function syncBudget(): int
    {
        return max(30, min(7200, (int) env('HYPERVISOR_SYNC_BUDGET', 600)));
    }

    /** Runs $fn with every request inside it sharing one deadline of $seconds. */
    public static function withBudget(int $seconds, callable $fn): mixed
    {
        $outer = self::$deadline;
        $mine = microtime(true) + $seconds;
        self::$deadline = $outer === null ? $mine : min($outer, $mine);
        try {
            return $fn();
        } finally {
            self::$deadline = $outer;
        }
    }

    /** JSON decoded with a depth limit; null when it is not JSON (or nested deeper than JSON_DEPTH). */
    public static function json(string $body): mixed
    {
        try {
            return json_decode($body, true, self::JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
    }

    /**
     * @param array{host: string, port: int, url: string, method?: string, headers?: list<string>, body?: ?string,
     *              timeout: int, connect_timeout?: int, verify: bool, ca?: ?string} $req
     * @return array{body: string|false, status: int, errno: int, error: string, reason: string, kind: ?string}
     *         kind: 'blocked' (policy refused, nothing sent), 'budget' (sync deadline passed, nothing sent),
     *         'too_large' (response over the cap), or null
     */
    public static function send(#[\SensitiveParameter] array $req): array
    {
        $fail = static fn (string $kind, string $error, int $errno = 0) => ['body' => false, 'status' => 0, 'errno' => $errno, 'error' => $error, 'reason' => '', 'kind' => $kind];
        $timeout = $req['timeout'];
        if (self::$deadline !== null) {
            $left = (int) floor(self::$deadline - microtime(true));
            if ($left < 1) {
                return $fail('budget', 'the sync time budget (HYPERVISOR_SYNC_BUDGET) is used up', 28);
            }
            $timeout = min($timeout, $left);
        }
        $dest = Egress::check($req['host'], $req['port']);
        if (!$dest['ok']) {
            return $fail('blocked', $dest['error']);
        }

        $max = self::maxResponseBytes();
        $buffer = '';
        $tooLarge = false;
        $headerBytes = 0;
        $reason = '';
        $ch = curl_init($req['url']);
        $opts = [
            CURLOPT_RETURNTRANSFER  => false,
            CURLOPT_FOLLOWLOCATION  => false,
            CURLOPT_MAXREDIRS       => 0,
            CURLOPT_PROTOCOLS       => CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_PROXY           => '',
            CURLOPT_NOPROXY         => '*',
            CURLOPT_TIMEOUT         => $timeout,
            CURLOPT_CONNECTTIMEOUT  => min($req['connect_timeout'] ?? 10, $timeout),
            CURLOPT_SSL_VERIFYPEER  => $req['verify'],
            CURLOPT_SSL_VERIFYHOST  => $req['verify'] ? 2 : 0,
            CURLOPT_USERAGENT       => 'ROXIPAM',
            CURLOPT_HTTPHEADER      => $req['headers'] ?? [],
            CURLOPT_MAXFILESIZE     => $max,
            CURLOPT_RESOLVE         => $dest['resolve'],
            CURLOPT_HEADERFUNCTION  => static function ($ch, string $line) use (&$reason, &$headerBytes): int {
                $headerBytes += strlen($line);
                if ($headerBytes > self::MAX_HEADER_BYTES) {
                    return 0;
                }
                if (preg_match('#^HTTP/\S+\s+\d{3}\s*(.*)$#', rtrim($line), $m)) {
                    $reason = mb_substr(trim($m[1]), 0, 200);
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION   => static function ($ch, string $chunk) use (&$buffer, &$tooLarge, $max): int {
                if (strlen($buffer) + strlen($chunk) > $max) {
                    $tooLarge = true;
                    return 0;
                }
                $buffer .= $chunk;
                return strlen($chunk);
            },
        ];
        if ($req['verify'] && ($req['ca'] ?? '') !== '') {
            $opts[CURLOPT_CAINFO] = $req['ca'];
        }
        $method = $req['method'] ?? 'GET';
        if ($method !== 'GET') {
            $opts[CURLOPT_CUSTOMREQUEST] = $method;
            $opts[CURLOPT_POSTFIELDS] = (string) ($req['body'] ?? '');
        }
        curl_setopt_array($ch, $opts);
        unset($req, $opts);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        curl_close($ch);

        if ($tooLarge || $errno === 63) {
            return ['body' => false, 'status' => $status, 'errno' => $errno, 'error' => 'the response is larger than ' . intdiv($max, 1048576) . ' MiB (HYPERVISOR_MAX_RESPONSE_MB)', 'reason' => $reason, 'kind' => 'too_large'];
        }
        if ($headerBytes > self::MAX_HEADER_BYTES) {
            return ['body' => false, 'status' => $status, 'errno' => $errno, 'error' => 'the response headers are larger than 64 KiB', 'reason' => '', 'kind' => 'too_large'];
        }
        return ['body' => $ok === false || $errno !== 0 ? false : $buffer, 'status' => $status, 'errno' => $errno, 'error' => $error, 'reason' => $reason, 'kind' => null];
    }
}
