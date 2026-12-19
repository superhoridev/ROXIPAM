<?php

namespace App\Deploy;

use App\Support\Http;

/** The URL a scanner node uses to reach this server (its AGENT_URL). */
final class ServerUrl
{
    public const TRANSPORTS = ['public', 'tailnet', 'custom'];

    public static function public(): string
    {
        return rtrim((string) env('APP_URL', ''), '/');
    }

    public static function for(array $node): string
    {
        $custom = rtrim((string) ($node['server_url'] ?? ''), '/');
        return ($node['transport'] ?? 'public') !== 'public' && $custom !== '' ? $custom : self::public();
    }

    /** Validates an admin-entered URL; returns it normalised or stops the request with a 400. */
    public static function validate(mixed $raw): string
    {
        $url = rtrim(trim((string) $raw), '/');
        $parts = parse_url($url);
        if ($url === '' || strlen($url) > 255 || !is_array($parts)
            || !in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true)
            || ($parts['host'] ?? '') === '' || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment']) || !self::plain($url)) {
            Http::error('Server URL must be an http:// or https:// URL with a host and no credentials, query, fragment or shell characters', 400);
        }
        return $url;
    }

    /**
     * Only the characters a host, port and plain path need. The URL lands in generated shell
     * commands and env files; those quote it, and this keeps $, `, quotes, ;, |, &, (), {} and
     * whitespace out of it as a second line of defence.
     */
    public static function plain(string $url): bool
    {
        return (bool) preg_match('#^https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%/-]*)?$#D', $url)
            || (bool) preg_match('#^https?://\[[0-9A-Fa-f:.]+\](:[0-9]{1,5})?(/[A-Za-z0-9._~%/-]*)?$#D', $url);
    }
}
