<?php

namespace App\Support;

final class Branding
{

    public const DEFAULTS = [
        'site_name'       => 'ROXIPAM',
        'tagline'         => 'Network Manager',
        'primary_color'   => '#ff2bd6',
        'accent_color'    => '#ff8a55',
        'color_magenta'   => '#ff2bd6',
        'color_cyan'      => '#4de1ff',
        'color_amber'     => '#ff8a55',
        'color_pink'      => '#ff8df2',
        'color_green'     => '#45f5b0',
        'color_red'       => '#ff4d6d',
        'color_yellow'    => '#ffcf5c',
        'color_bg'        => '#0c0511',
        'color_bg2'       => '#100714',
        'color_surface'   => '#170c1f',
        'color_surface2'  => '#1e1024',
        'color_text'      => '#fbf1f8',
        'color_text_dim'  => '#b79dbb',
        'login_subtitle'  => 'Self-hosted IP Address Management',
        'footer_text'     => '',
        'logo_file'       => '',
        'favicon_file'    => '',
    ];

    public const COLOR_KEYS = [
        'primary_color', 'accent_color',
        'color_magenta', 'color_cyan', 'color_amber',
        'color_pink', 'color_green', 'color_red', 'color_yellow',
        'color_bg', 'color_bg2', 'color_surface', 'color_surface2',
        'color_text', 'color_text_dim',
    ];

    /** Uploaded logos and favicons: outside the web root, served only by BrandingController::sendImage(). */
    public const UPLOAD_DIR = 'storage/branding';
    /** Where uploads lived before: inside the web root, where a web server could serve them directly. */
    public const LEGACY_UPLOAD_DIR = 'public/uploads/branding';
    /** Files from the legacy directory that are not plain images (or are SVGs with active content). */
    public const QUARANTINE_DIR = 'storage/branding-quarantine';

    /** Longest value of each branding text field, in characters. */
    public const TEXT_LIMITS = [
        'site_name'      => 100,
        'tagline'        => 150,
        'login_subtitle' => 200,
        'footer_text'    => 500,
    ];

    public const IMAGE_EXTENSIONS = ['png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'ico'];
    public const DEFAULT_LOGO = 'public/assets/brand/logo.gif';
    public const DEFAULT_FAVICON = 'public/assets/brand/favicon.ico';

    private static ?string $currentDomain = null;

    public static function normalizeDomain(string $domain): string
    {
        $domain = strtolower(trim($domain));
        $domain = preg_replace('/:\d+$/', '', $domain);
        $domain = preg_replace('/^www\./', '', (string) $domain);
        return (string) $domain;
    }

    public static function currentDomain(): string
    {
        if (self::$currentDomain === null) {
            $host = $_SERVER['HTTP_HOST'] ?? ($_SERVER['SERVER_NAME'] ?? '');
            self::$currentDomain = self::normalizeDomain((string) $host);
        }
        return self::$currentDomain;
    }

    /**
     * The branding of a tenant (default: the current one) as seen at $domain (default: the
     * request host). Each key resolves from the domain override (branding_d_<domain>_<key>),
     * then the tenant's branding_<key>, then DEFAULTS; empty values fall through.
     */
    public static function all(?int $tenantId = null, ?string $domain = null): array
    {
        $domain = $domain !== null ? self::normalizeDomain($domain) : self::currentDomain();
        $stored = self::stored($tenantId);
        $out = self::DEFAULTS;
        foreach (array_keys(self::DEFAULTS) as $key) {
            $scoped = $domain !== '' ? ($stored['branding_d_' . $domain . '_' . $key] ?? '') : '';
            $value = $scoped !== '' ? $scoped : ($stored['branding_' . $key] ?? '');
            if ($value !== '') {
                $out[$key] = $value;
            }
        }
        return $out;
    }

    /** @return array<string, string> every branding_* row of the tenant */
    private static function stored(?int $tenantId): array
    {
        if ($tenantId !== null) {
            return Tenant::run($tenantId, static fn () => self::stored(null));
        }
        $out = [];
        foreach (Database::all("SELECT `key`, value FROM tenant_settings WHERE tenant_id = @tenant AND `key` LIKE 'branding\\_%'") as $row) {
            $out[(string) $row['key']] = (string) $row['value'];
        }
        return $out;
    }

    public static function get(string $key, ?string $domain = null): string
    {
        return self::all(null, $domain)[$key] ?? '';
    }

    public static function title(?string $domain = null): string
    {
        $b = self::all(null, $domain);
        return $b['tagline'] !== '' ? "{$b['site_name']} - {$b['tagline']}" : $b['site_name'];
    }

    public static function save(array $data, ?string $domain = null): void
    {
        $prefix = $domain !== null && self::normalizeDomain($domain) !== ''
            ? 'branding_d_' . self::normalizeDomain($domain) . '_'
            : 'branding_';
        foreach (self::DEFAULTS as $key => $_) {
            if (array_key_exists($key, $data)) {
                Settings::set($prefix . $key, (string) $data[$key]);
            }
        }
    }

    /** Removes stored values (the defaults show again) for $keys of the current tenant at $domain, or its own branding. */
    public static function forget(array $keys, ?string $domain = null): void
    {
        $prefix = $domain !== null && self::normalizeDomain($domain) !== ''
            ? 'branding_d_' . self::normalizeDomain($domain) . '_'
            : 'branding_';
        foreach ($keys as $key) {
            Settings::delete($prefix . $key);
        }
    }

    public static function logoPath(?string $domain = null): ?string
    {
        $file = self::get('logo_file', $domain);
        if ($file !== '') {
            $path = base_path(self::UPLOAD_DIR . '/' . basename($file));
            if (is_file($path)) {
                return $path;
            }
        }
        $default = base_path(self::DEFAULT_LOGO);
        return is_file($default) ? $default : null;
    }

    public static function faviconPath(?string $domain = null): ?string
    {
        $file = self::get('favicon_file', $domain);
        if ($file !== '') {
            $path = base_path(self::UPLOAD_DIR . '/' . basename($file));
            if (is_file($path)) {
                return $path;
            }
        }
        $default = base_path(self::DEFAULT_FAVICON);
        return is_file($default) ? $default : null;
    }

    /**
     * Moves uploads left in the web root by an older version into UPLOAD_DIR, so no web server can
     * serve them directly any more. Plain images move as they are; anything else, and any SVG with
     * active content, goes to QUARANTINE_DIR (never served) instead. Runs on every boot and is a
     * no-op once the old directory is empty. Returns what it did, one line per file.
     *
     * @return list<string>
     */
    public static function moveLegacyUploads(): array
    {
        $legacy = base_path(self::LEGACY_UPLOAD_DIR);
        if (!is_dir($legacy)) {
            return [];
        }
        $names = array_values(array_filter(scandir($legacy) ?: [], static fn (string $n): bool => $n !== '.' && $n !== '..' && $n !== '.gitkeep' && $n !== '.htaccess'));
        if ($names === []) {
            return [];
        }
        $done = [];
        foreach ($names as $name) {
            $from = $legacy . '/' . $name;
            if (is_link($from) || !is_file($from)) {
                continue;
            }
            $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
            $safe = preg_match('/^[A-Za-z0-9._-]+$/', $name) && in_array($ext, self::IMAGE_EXTENSIONS, true);
            if ($safe && $ext === 'svg') {
                $why = SvgGuard::problem((string) @file_get_contents($from));
                $safe = $why === null;
            }
            $dir = base_path($safe ? self::UPLOAD_DIR : self::QUARANTINE_DIR);
            if (!is_dir($dir) && !@mkdir($dir, 0770, true) && !is_dir($dir)) {
                continue;
            }
            $to = $dir . '/' . basename($name);
            if (is_file($to)) {
                $to = $dir . '/' . date('YmdHis') . '-' . basename($name);
            }
            if (@rename($from, $to) || (@copy($from, $to) && @unlink($from))) {
                $line = ($safe ? 'moved ' : 'quarantined ') . self::LEGACY_UPLOAD_DIR . '/' . $name . ' to ' . ($safe ? self::UPLOAD_DIR : self::QUARANTINE_DIR) . '/' . basename($to);
                error_log('[Branding] ' . $line);
                $done[] = $line;
            }
        }
        return $done;
    }

    public static function publicPayload(?string $domain = null): array
    {
        $b = self::all(null, $domain);
        $logo = self::logoPath($domain);
        $favicon = self::faviconPath($domain);

        return [
            'site_name'      => $b['site_name'],
            'tagline'        => $b['tagline'],
            'title'          => self::title($domain),
            'primary_color'  => $b['primary_color'],
            'accent_color'   => $b['accent_color'],
            'color_magenta'  => $b['color_magenta'],
            'color_cyan'     => $b['color_cyan'],
            'color_amber'    => $b['color_amber'],
            'color_pink'     => $b['color_pink'],
            'color_green'    => $b['color_green'],
            'color_red'      => $b['color_red'],
            'color_yellow'   => $b['color_yellow'],
            'color_bg'       => $b['color_bg'],
            'color_bg2'      => $b['color_bg2'],
            'color_surface'  => $b['color_surface'],
            'color_surface2' => $b['color_surface2'],
            'color_text'     => $b['color_text'],
            'color_text_dim' => $b['color_text_dim'],
            'login_subtitle' => $b['login_subtitle'],
            'footer_text'    => $b['footer_text'],
            'logo_url'       => '/logo.png' . ($logo ? '?v=' . filemtime($logo) : ''),
            'favicon_url'    => '/favicon.ico' . ($favicon ? '?v=' . filemtime($favicon) : ''),
        ];
    }

    public static function cssVars(?string $domain = null): string
    {
        $b = self::all(null, $domain);
        $d = self::DEFAULTS;
        $primary = self::hex($b['primary_color'], $d['primary_color']);
        $map = [
            '--brand-primary' => $primary,
            '--brand-accent'  => self::hex($b['accent_color'], $d['accent_color']),
            '--magenta'       => self::hex($b['color_magenta'], $d['color_magenta']),
            '--cyan'          => self::hex($b['color_cyan'], $d['color_cyan']),
            '--amber'         => self::hex($b['color_amber'], $d['color_amber']),
            '--pink'          => self::hex($b['color_pink'], $d['color_pink']),
            '--green'         => self::hex($b['color_green'], $d['color_green']),
            '--red'           => self::hex($b['color_red'], $d['color_red']),
            '--yellow'        => self::hex($b['color_yellow'], $d['color_yellow']),
            '--void'          => self::hex($b['color_bg'], $d['color_bg']),
            '--void-2'        => self::hex($b['color_bg2'], $d['color_bg2']),
            '--ink'           => self::hex($b['color_surface'], $d['color_surface']),
            '--ink-2'         => self::hex($b['color_surface2'], $d['color_surface2']),
            '--paper'         => self::hex($b['color_text'], $d['color_text']),
            '--paper-dim'     => self::hex($b['color_text_dim'], $d['color_text_dim']),
        ];
        $out = '';
        foreach ($map as $var => $val) {
            $out .= $var . ': ' . $val . '; ';
        }
        $out .= '--line: ' . self::rgba($primary, 0.16) . '; ';
        return trim($out);
    }

    private static function hex(?string $value, string $default): string
    {
        $value = (string) $value;
        return preg_match('/^#[0-9a-fA-F]{6}$/', $value) ? $value : $default;
    }

    private static function rgba(string $hex, float $alpha): string
    {
        $hex = ltrim($hex, '#');
        $r = hexdec(substr($hex, 0, 2));
        $g = hexdec(substr($hex, 2, 2));
        $bl = hexdec(substr($hex, 4, 2));
        return "rgba({$r}, {$g}, {$bl}, {$alpha})";
    }
}
