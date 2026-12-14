<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Support\SystemSettings;

/**
 * Admin API transport. Virtualizor only accepts adminapikey/adminapipass in the query string, so
 * every request URL carries credentials: URLs are built here, used once, and never returned,
 * logged or embedded in an error. Errors carry only a status, a curl error with credentials
 * scrubbed, or a short scrubbed API message.
 */
final class Client
{
    public const PORT = 4085;

    public static function pageSize(): int
    {
        return max(5, min(500, (int) SystemSettings::get('virtualizor_page_size')));
    }

    public static function maxPages(): int
    {
        return max(1, min(1000, (int) SystemSettings::get('virtualizor_max_pages')));
    }

    public static function vpsAct(): string
    {
        $act = trim((string) SystemSettings::get('virtualizor_vps_act'));
        return preg_match('/^[a-z_]+$/', $act) ? $act : 'managevps';
    }

    /** Only 'false' turns verification off (for Virtualizor's stock self-signed certificate). */
    public static function verifyTls(): bool
    {
        return strtolower(trim((string) SystemSettings::get('virtualizor_verify_tls'))) !== 'false';
    }

    public static function baseUrl(string $host): string
    {
        $h = str_contains($host, ':') ? '[' . $host . ']' : $host;
        return 'https://' . $h . ':' . self::PORT . '/';
    }

    public static function manageUrl(string $host, string $vpsid): string
    {
        return self::baseUrl($host) . 'index.php?act=' . self::vpsAct() . '&vpsid=' . rawurlencode($vpsid);
    }

    /** Removes the server's credentials (raw and URL-encoded) and any auth query parameters. */
    public static function scrub(string $text, array $server): string
    {
        foreach (['key', 'pass'] as $f) {
            $secret = (string) ($server[$f] ?? '');
            if ($secret === '') {
                continue;
            }
            $text = str_replace([$secret, rawurlencode($secret), urlencode($secret)], '[redacted]', $text);
        }
        $text = (string) preg_replace('/((?:admin)?api(?:key|pass))=[^&\s"\']*/i', '$1=[redacted]', $text);
        $text = (string) preg_replace('#(https?://[^\s?"\']+)\?[^\s"\']*#i', '$1?[redacted]', $text);
        return mb_substr(trim($text), 0, 240);
    }

    /**
     * @return array{ok: bool, json?: array, error?: string, status?: int}
     */
    private static function call(array $server, array $params, int $timeout = 25, bool $allowText = false): array
    {
        if (($server['key'] ?? '') === '' || ($server['pass'] ?? '') === '') {
            return ['ok' => false, 'error' => $server['credential_problem'] ?? 'no API credentials'];
        }
        $query = array_merge(['act' => 'vs', 'api' => 'json'], $params, [
            'adminapikey'  => $server['key'],
            'adminapipass' => $server['pass'],
            'apikey'       => $server['key'],
            'apipass'      => $server['pass'],
        ]);
        $url = self::baseUrl((string) $server['host']) . 'index.php?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        $verify = self::verifyTls();
        $ch = curl_init($url);
        unset($url, $query);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTPS,
            CURLOPT_TIMEOUT        => $timeout,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => $verify,
            CURLOPT_SSL_VERIFYHOST => $verify ? 2 : 0,
            CURLOPT_USERAGENT      => 'ROXIPAM',
        ]);
        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errno = curl_errno($ch);
        $curlErr = curl_error($ch);
        curl_close($ch);

        if ($body === false || $errno !== 0) {
            return ['ok' => false, 'error' => 'connection failed: ' . self::scrub($curlErr !== '' ? $curlErr : "curl error {$errno}", $server)];
        }
        if ($status >= 300) {
            return ['ok' => false, 'status' => $status, 'error' => "HTTP {$status}"];
        }
        $json = json_decode((string) $body, true);
        if (!is_array($json) && $allowText) {
            return ['ok' => true, 'status' => $status, 'json' => [], 'text' => trim((string) $body)];
        }
        if (!is_array($json)) {
            return ['ok' => false, 'status' => $status, 'error' => 'response is not JSON (check the Admin API key/pass and the API IP allowlist)'];
        }
        if (!empty($json['error'])) {
            $msg = is_array($json['error']) ? implode('; ', array_filter(array_map(static fn ($v) => is_scalar($v) ? (string) $v : '', $json['error']))) : (string) $json['error'];
            return ['ok' => false, 'status' => $status, 'error' => 'API error: ' . self::scrub($msg !== '' ? $msg : 'unspecified', $server)];
        }
        return ['ok' => true, 'status' => $status, 'json' => $json];
    }

    /**
     * Walks act=vs page by page until a short or empty page.
     *
     * status: ok (every page fetched), partial (some pages, then an error, a repeated page or the
     * page cap), failed (nothing usable).
     *
     * Power state is then read with fetchPower(); its outcome is reported separately under
     * `power` and never changes `status`, because it is display data only.
     *
     * @return array{status: string, error: ?string, vps: array<string,array>, pages: int, power: array}
     */
    public static function fetchAll(array $server, bool $withPower = true): array
    {
        $size = self::pageSize();
        $max = self::maxPages();
        $raw = [];
        $plans = [];
        $status = 'ok';
        $error = null;
        $pages = 0;

        for ($page = 1; ; $page++) {
            if ($page > $max) {
                $status = 'partial';
                $error = "stopped after {$max} pages (system setting virtualizor_max_pages); the list may be incomplete";
                break;
            }
            $res = self::call($server, ['page' => $page, 'reslen' => $size]);
            if (!$res['ok']) {
                if ($page === 1) {
                    return ['status' => 'failed', 'error' => $res['error'], 'vps' => [], 'pages' => 0, 'power' => self::NO_POWER];
                }
                $status = 'partial';
                $error = "page {$page}: " . $res['error'];
                break;
            }
            $json = $res['json'];
            if (!array_key_exists('vs', $json) || !(is_array($json['vs']) || ($page === 1 && $json['vs'] === null))) {
                $why = 'response has no VPS list (check the Admin API key/pass and the API IP allowlist)';
                if ($page === 1) {
                    return ['status' => 'failed', 'error' => $why, 'vps' => [], 'pages' => 0, 'power' => self::NO_POWER];
                }
                $status = 'partial';
                $error = "page {$page}: {$why}";
                break;
            }
            $pages++;
            if (isset($json['plans']) && is_array($json['plans'])) {
                $plans += $json['plans'];
            }
            $list = Parser::vpsList($json);
            if (count($list) !== count($json['vs'] ?? [])) {
                $why = 'response has malformed VPS entries';
                if ($page === 1) {
                    return ['status' => 'failed', 'error' => $why, 'vps' => [], 'pages' => 0, 'power' => self::NO_POWER];
                }
                $status = 'partial';
                $error = "page {$page}: {$why}";
                break;
            }
            if (!$list) {
                break;
            }
            $new = 0;
            foreach ($list as $vps) {
                $id = (string) $vps['vpsid'];
                if (!isset($raw[$id])) {
                    $raw[$id] = $vps;
                    $new++;
                }
            }
            if ($new === 0) {
                $status = 'partial';
                $error = "page {$page} repeated earlier VPS; the server did not honour paging";
                break;
            }
            if (count($list) < $size) {
                break;
            }
        }

        $power = $withPower && $raw ? self::fetchPower($server, array_map('strval', array_keys($raw))) : self::NO_POWER + ['entries' => []];
        $vps = [];
        foreach ($raw as $id => $v) {
            $vps[(string) $id] = Parser::normalize($v, $plans, $power['entries'][(string) $id] ?? null);
        }
        unset($power['entries']);
        return ['status' => $status, 'error' => $error, 'vps' => $vps, 'pages' => $pages, 'power' => $power];
    }

    public const STATUS_CHUNK = 50;
    private const NO_POWER = ['status' => 'skipped', 'error' => null, 'known' => 0, 'unknown' => 0, 'requests' => 0];

    /**
     * Live power state and usage via `act=vs&vs_status=<id,id,...>` (GET only; the ids go in the
     * query string next to the credentials, so they are sent STATUS_CHUNK at a time). A chunk that
     * fails, or an id missing from its answer, leaves those VPS without an entry, and an entry
     * whose `status` is not 0/1/2 keeps its flags and usage without a power value: the power state
     * of those VPS is `unknown`, never `stopped`. A connection failure skips the remaining chunks instead of
     * waiting out the timeout on each.
     *
     * @param list<string> $ids
     * @return array{status: string, error: ?string, known: int, unknown: int, requests: int, entries: array<string, array>}
     */
    public static function fetchPower(array $server, array $ids): array
    {
        $entries = [];
        $error = null;
        $requests = 0;
        foreach (array_chunk($ids, self::STATUS_CHUNK) as $chunk) {
            $requests++;
            $res = self::call($server, ['vs_status' => implode(',', $chunk)], 20);
            if (!$res['ok'] || !isset($res['json']['status']) || !is_array($res['json']['status'])) {
                $error ??= $res['ok'] ? 'vs_status response has no status map' : $res['error'];
                if (!$res['ok'] && !isset($res['status'])) {
                    break;
                }
                continue;
            }
            $map = $res['json']['status'];
            foreach ($chunk as $id) {
                $entry = Parser::power($map[$id] ?? null);
                if ($entry !== null) {
                    $entries[$id] = $entry;
                }
            }
        }
        $known = count(array_filter($entries, static fn ($e) => $e['power'] !== null));
        $unknown = count($ids) - $known;
        $status = $unknown === 0 ? 'ok' : ($known === 0 ? 'failed' : 'partial');
        if ($unknown > 0 && $error === null) {
            $error = "{$unknown} VPS without a power state in the vs_status answer";
        }
        return ['status' => $status, 'error' => $error, 'known' => $known, 'unknown' => $unknown, 'requests' => $requests, 'entries' => $entries];
    }

    /**
     * @return array{ok: bool, vps_count?: int, complete?: bool, error?: string}
     */
    public static function test(array $server): array
    {
        $r = self::fetchAll($server, false);
        if ($r['status'] === 'failed') {
            return ['ok' => false, 'error' => $r['error']];
        }
        return ['ok' => true, 'vps_count' => count($r['vps']), 'complete' => $r['status'] === 'ok', 'error' => $r['error'], 'pages' => $r['pages']];
    }

    /** Admin SSO session URL, or null when the panel did not hand one out. */
    public static function sso(array $server): ?string
    {
        $res = self::call($server, ['act' => 'sso'], 20, true);
        if (!$res['ok']) {
            return null;
        }
        $json = $res['json'];
        $candidates = [];
        if (isset($res['text'])) {
            $candidates[] = $res['text'];
        }
        foreach (['sso', 'url', 'link', 'sso_url'] as $k) {
            if (!empty($json[$k]) && is_string($json[$k])) {
                $candidates[] = $json[$k];
            }
        }
        foreach ($candidates as $url) {
            if (str_starts_with($url, 'http') && !self::containsSecret($url, $server)) {
                return $url;
            }
        }
        if (!empty($json['token_key']) && !empty($json['sid'])) {
            return self::baseUrl((string) $server['host']) . rawurlencode((string) $json['token_key']) . '/index.php?as=' . rawurlencode((string) $json['sid']);
        }
        return null;
    }

    private static function containsSecret(string $text, array $server): bool
    {
        foreach (['key', 'pass'] as $f) {
            $secret = (string) ($server[$f] ?? '');
            if ($secret !== '' && (str_contains($text, $secret) || str_contains($text, rawurlencode($secret)) || str_contains($text, urlencode($secret)))) {
                return true;
            }
        }
        return (bool) preg_match('/adminapi(key|pass)=/i', $text);
    }
}
