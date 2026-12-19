<?php

namespace App\Support;

final class Http
{
    /**
     * The Content-Security-Policy of every answer (public/index.php); pages with stricter needs send
     * their own. Scripts come only from this origin: no inline script or event handler runs, so markup
     * that slips past escaping stays inert. Styles may be inline (style="" attributes and <style>
     * blocks are used throughout the pages). Everything else is this origin only, apart from the
     * stylesheet and font hosts.
     */
    public const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; font-src 'self' data: https://fonts.gstatic.com https://cdnjs.cloudflare.com; img-src 'self' data: blob:; connect-src 'self'; frame-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'";

    private static ?array $bodyCache = null;

    public static function body(): array
    {
        if (self::$bodyCache !== null) {
            return self::$bodyCache;
        }
        $raw = file_get_contents('php://input') ?: '';
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {

            $decoded = $_POST ?: [];
        }
        return self::$bodyCache = $decoded;
    }

    public static function input(string $key, mixed $default = null): mixed
    {
        return self::body()[$key] ?? $default;
    }

    public static function query(string $key, mixed $default = null): mixed
    {
        return $_GET[$key] ?? $default;
    }

    public static function header(string $name): ?string
    {
        $key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
        return $_SERVER[$key] ?? null;
    }

    /**
     * The client address: REMOTE_ADDR, unless the connection comes from a proxy listed in
     * TRUSTED_PROXIES (comma-separated addresses or CIDRs, IPv4 or IPv6; empty by default). Then
     * X-Forwarded-For is read from the right, skipping trusted proxies, and the first other valid
     * address is the client. Any client can send X-Forwarded-For, so it is never read otherwise.
     */
    public static function ip(): string
    {
        $remote = self::remoteIp();
        if (!self::fromTrustedProxy()) {
            return $remote;
        }
        $proxies = self::trustedProxies();
        $fwd = (string) self::header('X-Forwarded-For');
        $hops = array_reverse(array_map('trim', explode(',', $fwd)));
        $client = $remote;
        foreach ($hops as $hop) {
            if (filter_var($hop, FILTER_VALIDATE_IP) === false) {
                break;
            }
            $client = $hop;
            if (!self::inList($hop, $proxies)) {
                break;
            }
        }
        return $client;
    }

    /** The peer address of the connection, ignoring X-Forwarded-For. */
    public static function remoteIp(): string
    {
        return (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    }

    /** Whether the connection comes from an address in TRUSTED_PROXIES. */
    public static function fromTrustedProxy(): bool
    {
        $proxies = self::trustedProxies();
        return $proxies !== [] && self::inList(self::remoteIp(), $proxies);
    }

    /** @return list<string> TRUSTED_PROXIES entries (addresses or CIDRs) */
    public static function trustedProxies(): array
    {
        return array_values(array_filter(array_map('trim', explode(',', (string) env('TRUSTED_PROXIES', ''))), static fn (string $s): bool => $s !== ''));
    }

    /** @param list<string> $list addresses or CIDRs */
    private static function inList(string $ip, array $list): bool
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        foreach ($list as $entry) {
            [$net, $len] = array_pad(explode('/', $entry, 2), 2, null);
            $netBin = @inet_pton($net);
            if ($netBin === false || strlen($netBin) !== strlen($bin)) {
                continue;
            }
            $bits = $len === null ? strlen($bin) * 8 : (int) $len;
            if ($len !== null && (!ctype_digit($len) || $bits > strlen($bin) * 8)) {
                continue;
            }
            $bytes = intdiv($bits, 8);
            $rest = $bits % 8;
            if (substr($bin, 0, $bytes) !== substr($netBin, 0, $bytes)) {
                continue;
            }
            if ($rest === 0) {
                return true;
            }
            $mask = (0xFF << (8 - $rest)) & 0xFF;
            if ((ord($bin[$bytes]) & $mask) === (ord($netBin[$bytes]) & $mask)) {
                return true;
            }
        }
        return false;
    }

    public static function json(mixed $data, int $status = 200): never
    {
        if (!headers_sent()) {
            http_response_code($status);
            header('Content-Type: application/json; charset=utf-8');
        }
        echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        exit;
    }

    public static function error(string $message, int $status = 400): never
    {
        self::json(['error' => $message], $status);
    }

    public static function send(string $body, string $contentType = 'text/plain; charset=utf-8', array $headers = []): never
    {
        if (!headers_sent()) {
            header('Content-Type: ' . $contentType);
            foreach ($headers as $name => $value) {
                header($name . ': ' . $value);
            }
        }
        echo $body;
        exit;
    }
}
