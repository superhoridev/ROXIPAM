<?php

declare(strict_types=1);

namespace App\Mail;

use App\Support\Branding;
use App\Support\Database;
use App\Support\Tenant;

/**
 * A tenant's branding as an email needs it: the site name, the palette (each colour checked to be a
 * plain #rrggbb, else the panel default) and absolute URLs on the tenant's own host for the logo and
 * links. The domain is the host the request came in on when that host is one of the tenant's mapped
 * domains (so a per-domain branding override applies), or APP_URL's host for the tenant it serves;
 * else the tenant's primary domain, else APP_URL's host. Any other Host header is only what the
 * client sent, so it never becomes a link (ZOR-1094).
 */
final class MailBrand
{
    /** @param array<string, string> $b */
    private function __construct(public readonly array $b, public readonly string $domain, public readonly string $baseUrl)
    {
    }

    public static function forTenant(int $tenantId, ?string $domain = null): self
    {
        $requestDomain = Branding::currentDomain();
        if ($domain !== null && $domain !== '') {
            $domain = Branding::normalizeDomain($domain);
        } else {
            $domain = self::trustedRequestDomain($tenantId) ?? self::primaryDomain($tenantId);
        }
        $app = (string) env('APP_URL', '');
        $appDomain = self::appDomain();
        if ($domain === '') {
            $domain = $appDomain;
        }
        if ($domain !== '' && $domain === $appDomain && preg_match('#^https?://#i', $app) && ($domain !== $requestDomain || !self::mapped($domain))) {
            $port = parse_url($app, PHP_URL_PORT);
            $base = strtolower((string) parse_url($app, PHP_URL_SCHEME)) . '://' . $domain . ($port ? ':' . $port : '');
            return new self(Branding::all($tenantId, $domain), $domain, $base);
        }
        $https = $domain === $requestDomain && $requestDomain !== ''
            ? self::requestIsHttps()
            : !str_starts_with($app, 'http://');
        $host = $domain;
        if ($domain === $requestDomain && preg_match('/:(\d+)$/', (string) ($_SERVER['HTTP_HOST'] ?? ''), $m)) {
            $host .= ':' . $m[1];
        }
        return new self(Branding::all($tenantId, $domain), $domain, ($https ? 'https' : 'http') . '://' . $host);
    }

    /**
     * The branding for mail to a user of $tenantId: the request host when it is one of that
     * tenant's domains or APP_URL's host serving it (so links open where the user is signed in),
     * else the tenant's primary domain, else APP_URL's host.
     */
    public static function forUserOf(int $tenantId): self
    {
        return self::forTenant($tenantId);
    }

    /**
     * The request's domain when mail for $tenantId may link to it: a domain mapped to that tenant,
     * or APP_URL's host when it is unmapped and serves that tenant (the default tenant). Null for
     * any other Host header.
     */
    private static function trustedRequestDomain(int $tenantId): ?string
    {
        $here = Branding::currentDomain();
        if ($here === '') {
            return null;
        }
        $owner = Tenant::system(static fn () => Database::scalar('SELECT tenant_id FROM domains WHERE domain = ?', [$here]));
        if ($owner !== null) {
            return (int) $owner === $tenantId ? $here : null;
        }
        return $here === self::appDomain() && Tenant::defaultIdOrNull() === $tenantId ? $here : null;
    }

    /** Whether $domain is mapped to a tenant: a request on it then keeps its own scheme and port, as on any mapped domain. */
    private static function mapped(string $domain): bool
    {
        return Tenant::system(static fn () => Database::scalar('SELECT 1 FROM domains WHERE domain = ?', [$domain])) !== null;
    }

    private static function primaryDomain(int $tenantId): string
    {
        return (string) Tenant::system(static fn () => Database::scalar(
            'SELECT domain FROM domains WHERE tenant_id = ? ORDER BY is_primary DESC, id LIMIT 1',
            [$tenantId]
        ));
    }

    private static function appDomain(): string
    {
        return Branding::normalizeDomain((string) parse_url((string) env('APP_URL', ''), PHP_URL_HOST));
    }

    private static function requestIsHttps(): bool
    {
        return (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
            || strtolower((string) ($_SERVER['REQUEST_SCHEME'] ?? '')) === 'https'
            || (\App\Support\Http::fromTrustedProxy() && strtolower((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https');
    }

    public function siteName(): string
    {
        $name = trim($this->b['site_name'] ?? '');
        return $name !== '' ? $name : Branding::DEFAULTS['site_name'];
    }

    public function tagline(): string
    {
        return trim($this->b['tagline'] ?? '');
    }

    public function color(string $key): string
    {
        $v = (string) ($this->b[$key] ?? '');
        return preg_match('/^#[0-9a-fA-F]{6}$/', $v) ? strtolower($v) : (string) Branding::DEFAULTS[$key];
    }

    public function logoUrl(): string
    {
        return $this->baseUrl . '/logo.png';
    }

    public function url(string $path): string
    {
        return $this->baseUrl . '/' . ltrim($path, '/');
    }
}
