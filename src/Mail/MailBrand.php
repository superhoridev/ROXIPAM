<?php

declare(strict_types=1);

namespace App\Mail;

use App\Support\Branding;
use App\Support\Database;
use App\Support\Tenant;

/**
 * A tenant's branding as an email needs it: the site name, the palette (each colour checked to be a
 * plain #rrggbb, else the panel default) and absolute URLs on the tenant's own host for the logo and
 * links. The domain is the host the request came in on unless another tenant owns it (so a
 * per-domain branding override applies, and a super-admin switched to another tenant gets that
 * tenant's host), else the tenant's primary domain, else APP_URL's host.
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
        $primary = (string) Tenant::system(static fn () => Database::scalar(
            'SELECT domain FROM domains WHERE tenant_id = ? ORDER BY is_primary DESC, id LIMIT 1',
            [$tenantId]
        ));
        if ($domain !== null && $domain !== '') {
            $domain = Branding::normalizeDomain($domain);
        } else {
            $owner = $requestDomain === '' ? null : Tenant::system(static fn () => Database::scalar('SELECT tenant_id FROM domains WHERE domain = ?', [$requestDomain]));
            $domain = $requestDomain !== '' && ($owner === null || (int) $owner === $tenantId) ? $requestDomain : $primary;
        }
        $app = (string) env('APP_URL', '');
        if ($domain === '') {
            $domain = Branding::normalizeDomain((string) parse_url($app, PHP_URL_HOST));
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
