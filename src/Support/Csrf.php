<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Cross-site request forgery defences.
 *
 * Every state-changing request (anything but GET, HEAD and OPTIONS) passes guard() before routing:
 *   - a browser request from another origin is refused: an Origin header that is not this host or
 *     a CORS_ORIGINS entry, or, without Origin, Sec-Fetch-Site cross-site or same-site;
 *   - an /api request that carries the session cookie must also send X-Requested-With:
 *     XMLHttpRequest (a header another site cannot add without a CORS preflight) or use an API
 *     key instead. Requests without the cookie (API keys, the scanner agents' bearer tokens,
 *     anonymous sign-in calls) have no session to ride on.
 * The server-rendered forms (/login, /login/2fa, /setup) also post the per-session token below,
 * which their controllers check.
 */
final class Csrf
{
    public static function token(): string
    {
        if (empty($_SESSION['csrf']) || !is_string($_SESSION['csrf'])) {
            $_SESSION['csrf'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['csrf'];
    }

    public static function valid(mixed $posted): bool
    {
        return is_string($posted) && !empty($_SESSION['csrf']) && is_string($_SESSION['csrf']) && hash_equals($_SESSION['csrf'], $posted);
    }

    /** Refuses a forged state-changing request (403) before it reaches a controller. */
    public static function guard(string $method, string $path): void
    {
        if (in_array(strtoupper($method), ['GET', 'HEAD', 'OPTIONS'], true)) {
            return;
        }
        $refusal = self::refusal($path);
        if ($refusal === null) {
            return;
        }
        if (str_starts_with($path, '/api/')) {
            Http::error($refusal, 403);
        }
        http_response_code(403);
        Http::send(
            '<!doctype html><meta charset="utf-8"><title>Refused</title><p>' . htmlspecialchars($refusal) . ' Go back, reload the page and try again.</p>',
            'text/html; charset=utf-8'
        );
    }

    /** Why the current state-changing request is refused, or null when it may proceed. */
    public static function refusal(string $path): ?string
    {
        $origin = Http::header('Origin');
        if ($origin !== null && $origin !== '') {
            if (!self::sameOrigin($origin)) {
                return 'Cross-site request refused.';
            }
        } elseif (in_array(strtolower((string) Http::header('Sec-Fetch-Site')), ['cross-site', 'same-site'], true)) {
            return 'Cross-site request refused.';
        }
        if (str_starts_with($path, '/api/') && self::hasSessionCookie()
            && Http::header('X-Requested-With') !== 'XMLHttpRequest' && (string) Http::header('X-Api-Key') === '') {
            return 'Direct API access is not allowed';
        }
        return null;
    }

    private static function sameOrigin(string $origin): bool
    {
        $allowed = array_filter(array_map('trim', explode(',', (string) env('CORS_ORIGINS', ''))));
        if (in_array($origin, $allowed, true)) {
            return true;
        }
        $parts = parse_url($origin);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host']) || !in_array(strtolower($parts['scheme']), ['http', 'https'], true)) {
            return false;
        }
        $authority = strtolower($parts['host']) . (isset($parts['port']) ? ':' . $parts['port'] : '');
        $hosts = [(string) ($_SERVER['HTTP_HOST'] ?? '')];
        if (Http::fromTrustedProxy()) {
            $hosts[] = trim(explode(',', (string) Http::header('X-Forwarded-Host'))[0]);
        }
        return in_array($authority, array_map('strtolower', array_filter($hosts)), true);
    }

    private static function hasSessionCookie(): bool
    {
        return isset($_COOKIE[(string) env('SESSION_COOKIE', 'roxy_ipam_sid')]);
    }
}
