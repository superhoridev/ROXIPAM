<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Hypervisor\Transport;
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
    public static function scrub(string $text, #[\SensitiveParameter] array $server): string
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

    /** ROXIPAM's power action => Virtualizor's act=vs action. */
    public const POWER_ACTIONS = ['start' => 'start', 'shutdown' => 'stop', 'stop' => 'poweroff', 'reboot' => 'restart'];

    /** The Admin API calls ROXIPAM makes, by act, with the only parameters each may carry. */
    private const ALLOWED = [
        'vs'        => ['page', 'reslen', 'vs_status', 'action', 'vpsid'],
        'sso'       => [],
        'vps_stats' => ['svs', 'show'],
        'vnc'       => ['novnc'],
    ];

    /**
     * Whether ROXIPAM may send this Admin API call at all: listing, power state, one of the four
     * power actions on one VPS, usage history, the SSO session, and one VPS's VNC details for the
     * console relay. Anything else (an act or a
     * parameter outside ALLOWED, such as delete, rebuild, editvs, a backup, snapshot or storage
     * call) is refused before a request exists, so no code path can destroy a VPS or its storage.
     */
    public static function allowedCall(array $params): bool
    {
        $act = (string) ($params['act'] ?? 'vs');
        if (!isset(self::ALLOWED[$act]) || array_diff(array_keys($params), ['act', ...self::ALLOWED[$act]]) !== []) {
            return false;
        }
        $id = static fn ($v) => is_scalar($v) && preg_match('/^[1-9][0-9]{0,9}$/', (string) $v);
        if (array_key_exists('action', $params) || array_key_exists('vpsid', $params)) {
            return in_array($params['action'] ?? null, self::POWER_ACTIONS, true) && $id($params['vpsid'] ?? null) && count(array_diff(array_keys($params), ['act'])) === 2;
        }
        if ($act === 'vps_stats') {
            return $id($params['svs'] ?? null) && (!isset($params['show']) || preg_match('/^\d{6}$/', (string) $params['show']));
        }
        if ($act === 'vnc') {
            return $id($params['novnc'] ?? null);
        }
        return true;
    }

    /**
     * @return array{ok: bool, json?: array, error?: string, status?: int}
     */
    private static function call(#[\SensitiveParameter] array $server, array $params, int $timeout = 25, bool $allowText = false): array
    {
        if (!self::allowedCall($params)) {
            return ['ok' => false, 'error' => 'ROXIPAM does not send this Admin API call'];
        }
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
        unset($query);
        $sent = Transport::send(['host' => (string) $server['host'], 'port' => self::PORT, 'url' => $url, 'timeout' => $timeout, 'connect_timeout' => 10, 'verify' => self::verifyTls()]);
        unset($url);
        ['body' => $body, 'status' => $status, 'errno' => $errno, 'error' => $curlErr] = $sent;

        if ($sent['kind'] === 'blocked') {
            return ['ok' => false, 'error' => $sent['error']];
        }
        if ($sent['kind'] !== null) {
            return ['ok' => false, 'error' => 'connection failed: ' . $sent['error']];
        }
        if ($body === false || $errno !== 0) {
            return ['ok' => false, 'error' => 'connection failed: ' . self::scrub($curlErr !== '' ? $curlErr : "curl error {$errno}", $server)];
        }
        if ($status >= 300) {
            return ['ok' => false, 'status' => $status, 'error' => "HTTP {$status}"];
        }
        $json = Transport::json((string) $body);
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
    public static function fetchAll(#[\SensitiveParameter] array $server, bool $withPower = true): array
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
        $truncated = array_keys(array_filter($vps, static fn ($v) => $v['ips_truncated']));
        if ($truncated) {
            $why = 'VPS ' . implode(', ', array_slice($truncated, 0, 5)) . ' report more than ' . Parser::MAX_ADDRESSES . ' addresses; only the first ' . Parser::MAX_ADDRESSES . ' are kept';
            $error = $error === null ? $why : "{$error}; {$why}";
            $status = 'partial';
        }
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
    public static function fetchPower(#[\SensitiveParameter] array $server, array $ids): array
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
    public static function test(#[\SensitiveParameter] array $server): array
    {
        $r = self::fetchAll($server, false);
        if ($r['status'] === 'failed') {
            return ['ok' => false, 'error' => $r['error']];
        }
        return ['ok' => true, 'vps_count' => count($r['vps']), 'complete' => $r['status'] === 'ok', 'error' => $r['error'], 'pages' => $r['pages']];
    }

    /**
     * One power action on one VPS (act=vs&action=...&vpsid=...). Virtualizor answers a `done`
     * entry when it accepted the action; anything else is a failure.
     *
     * @return array{ok: bool, error?: string}
     */
    public static function power(#[\SensitiveParameter] array $server, string $vpsid, string $action): array
    {
        $act = self::POWER_ACTIONS[$action] ?? null;
        if ($act === null) {
            return ['ok' => false, 'error' => 'unknown power action'];
        }
        $res = self::call($server, ['action' => $act, 'vpsid' => $vpsid], 30);
        if (!$res['ok']) {
            return ['ok' => false, 'error' => $res['error']];
        }
        if (empty($res['json']['done'])) {
            return ['ok' => false, 'error' => 'Virtualizor did not confirm the action (no "done" in its answer)'];
        }
        return ['ok' => true];
    }

    /** Live power state and usage of one VPS (act=vs&vs_status=<id>). @return array{ok: bool, entry?: ?array, error?: string} */
    public static function liveStatus(#[\SensitiveParameter] array $server, string $vpsid): array
    {
        $res = self::call($server, ['vs_status' => $vpsid], 15);
        if (!$res['ok']) {
            return ['ok' => false, 'error' => $res['error']];
        }
        if (!isset($res['json']['status']) || !is_array($res['json']['status'])) {
            return ['ok' => false, 'error' => 'the vs_status answer has no status map'];
        }
        return ['ok' => true, 'entry' => Parser::power($res['json']['status'][$vpsid] ?? null)];
    }

    /** This month's usage series of one VPS (act=vps_stats&svs=<id>). @return array{ok: bool, rows?: array, error?: string} */
    public static function usageHistory(#[\SensitiveParameter] array $server, string $vpsid): array
    {
        $res = self::call($server, ['act' => 'vps_stats', 'svs' => $vpsid, 'show' => gmdate('Ym')], 20);
        if (!$res['ok']) {
            return ['ok' => false, 'error' => $res['error']];
        }
        $rows = $res['json']['vps_stats'] ?? null;
        if (!is_array($rows)) {
            return ['ok' => false, 'error' => 'the vps_stats answer has no usage series'];
        }
        return ['ok' => true, 'rows' => array_values($rows)];
    }

    /**
     * One VPS's VNC details (act=vnc&novnc=<id>, Virtualizor's "Launch VNC" API): the host and port
     * its VNC server listens on and the VNC password. Only the console relay asks, and the answer
     * never leaves its process. A host that is not a plain host name or IP, a port outside
     * 5900-65535 (VNC's range) or a password over 64 bytes is refused rather than trusted.
     *
     * @return array{ok: true, host: string, port: int, password: string}|array{ok: false, error: string}
     */
    public static function vnc(#[\SensitiveParameter] array $server, string $vpsid): array
    {
        $res = self::call($server, ['act' => 'vnc', 'novnc' => $vpsid], 15);
        if (!$res['ok']) {
            $error = (string) $res['error'];
            $api = str_starts_with($error, 'API error: ') ? substr($error, 11) : '';
            if ($api !== '' && self::vncPermissionText($api)) {
                return ['ok' => false, 'error' => self::vncPermissionError($api, $server)];
            }
            return ['ok' => false, 'error' => $error];
        }
        $json = $res['json'];
        $message = self::vncFatalText($json);
        if ($message !== null) {
            return ['ok' => false, 'error' => self::vncPermissionError($message, $server)];
        }
        $info = $json['info'] ?? null;
        if (!is_array($info) || $info === []) {
            return ['ok' => false, 'error' => 'the vnc answer has no VNC details (is VNC enabled for this VPS?)'];
        }
        $host = trim((string) (is_scalar($info['vnc_hostname'] ?? null) && (string) $info['vnc_hostname'] !== '' ? $info['vnc_hostname'] : (is_scalar($info['ip'] ?? null) ? $info['ip'] : '')));
        $port = filter_var($info['port'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 5900, 'max_range' => 65535]]);
        $password = is_scalar($info['password'] ?? null) ? (string) $info['password'] : '';
        if ($port === false || strlen($password) > 64 || ($host !== '' && !preg_match('/^(?:[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?|\[?[0-9A-Fa-f:.]{2,45}\]?)$/', $host))) {
            return ['ok' => false, 'error' => 'the vnc answer has no usable VNC port or host'];
        }
        return ['ok' => true, 'host' => trim($host, '[]'), 'port' => $port, 'password' => $password];
    }

    /**
     * The server's message when an act=vnc answer is a fatal/Access Denied page rather than a VNC
     * answer, else null. Virtualizor answers a missing Launch VNC privilege with HTTP 200 and
     * {"title":"Access Denied","fatal_error_text":"..."}; a clean success with an empty info block
     * is not fatal. An explicit error field with access-denied wording counts too.
     */
    private static function vncFatalText(array $json): ?string
    {
        $fatal = self::scalarText($json['fatal_error_text'] ?? null);
        $title = self::scalarText($json['title'] ?? null);
        if ($fatal !== '') {
            return $fatal;
        }
        if ($title !== '' && (self::vncPermissionText($title) || preg_match('/\b(?:error|fatal)\b/i', $title))) {
            return $title;
        }
        foreach (['msg', 'message', 'fatal_error'] as $key) {
            $explicit = self::scalarText($json[$key] ?? null);
            if ($explicit !== '' && self::vncPermissionText($explicit)) {
                return $explicit;
            }
        }
        return null;
    }

    private static function vncPermissionText(string $text): bool
    {
        return (bool) preg_match('/\b(?:access\s+denied|denied|forbidden|unauthori[sz]ed|permission|privileg(?:e|es)|not\s+allowed|refused)\b/i', $text);
    }

    /** The text of a JSON field that may be a string or a list of strings. */
    private static function scalarText(mixed $value): string
    {
        if (is_scalar($value)) {
            return trim((string) $value);
        }
        if (!is_array($value)) {
            return '';
        }
        $parts = [];
        foreach ($value as $part) {
            if (is_scalar($part) && trim((string) $part) !== '') {
                $parts[] = trim((string) $part);
            }
        }
        return implode('; ', $parts);
    }

    /**
     * An act=vnc access refusal: names the missing Virtualizor privilege and where to grant it,
     * quoting the scrubbed server message. Kept within the 123 bytes a WebSocket close frame can
     * carry, so the console page displays the whole reason and the audit .denied line matches it.
     */
    private static function vncPermissionError(string $message, #[\SensitiveParameter] array $server): string
    {
        $hint = "Grant Launch VNC in Virtualizor admin (API key user permissions)";
        $quoted = self::scrub($message, $server);
        if ($quoted === '') {
            return $hint . '.';
        }
        $room = 123 - strlen($hint) - 4;
        if (strlen($quoted) > $room) {
            $quoted = mb_strcut($quoted, 0, max(0, $room - 3), 'UTF-8') . '...';
        }
        return $hint . ': "' . $quoted . '"';
    }

    /** Admin SSO session URL, or null when the panel did not hand one out. */
    public static function sso(#[\SensitiveParameter] array $server): ?string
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
            if (self::onServer($url, (string) $server['host']) && !self::containsSecret($url, $server)) {
                return $url;
            }
        }
        if (!empty($json['token_key']) && !empty($json['sid'])) {
            return self::baseUrl((string) $server['host']) . rawurlencode((string) $json['token_key']) . '/index.php?as=' . rawurlencode((string) $json['sid']);
        }
        return null;
    }

    /**
     * Whether an SSO URL the panel handed out points back at that panel over https. Anything else
     * (another host, another scheme) is never passed to the browser: a hostile or compromised
     * panel could otherwise send users to a page of its choosing.
     */
    public static function onServer(string $url, string $host): bool
    {
        $parts = parse_url(trim($url));
        if (!is_array($parts) || strtolower((string) ($parts['scheme'] ?? '')) !== 'https' || isset($parts['user']) || isset($parts['pass'])) {
            return false;
        }
        return Servers::normalizeHost(trim((string) ($parts['host'] ?? ''), '[]')) === Servers::normalizeHost($host);
    }

    private static function containsSecret(string $text, #[\SensitiveParameter] array $server): bool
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
