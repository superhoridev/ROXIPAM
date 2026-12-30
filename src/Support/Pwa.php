<?php

declare(strict_types=1);

namespace App\Support;

/**
 * The installable app: the web app manifest, its icons, the service worker and the offline page.
 * Everything here shows the branding of the host the browser asked (its domain's tenant and that
 * domain's overrides), never the signed-in session's: browsers fetch the manifest and icons
 * without cookies, and a super-admin acting in another tenant must not change what is installed.
 */
final class Pwa
{
    /** name => [size in px, share of the edge the logo may fill] (maskable keeps to the 80% safe circle) */
    public const ICONS = [
        'icon-192'        => [192, 0.8],
        'icon-512'        => [512, 0.8],
        'maskable-512'    => [512, 0.56],
        'apple-touch-180' => [180, 0.8],
    ];

    public const MARK = 'public/assets/brand/mark-512.png';

    /** Static files the service worker precaches (under public/assets/); public and the same for every tenant. */
    public const SHELL_ASSETS = ['vendor/fonts/fonts.css', 'vendor/fontawesome/css/all.min.css', 'app.css', 'app.js', 'pwa.js', 'login.js'];

    private const CACHE_DIR = 'storage/cache/pwa';
    private const SW_TEMPLATE = 'src/views/pwa/sw.js';

    /** Bump when the icon output for the same source changes. */
    private const GENERATOR = 1;

    /** @return array<string, string> the host's branding (Branding::DEFAULTS before any tenant exists) */
    public static function branding(): array
    {
        $host = Tenant::hostId();
        return $host === null ? Branding::DEFAULTS : Branding::all($host);
    }

    /** /assets/<file>?v=<mtime>, the URL the pages use, so a precached copy is the one they ask for. */
    public static function asset(string $file): string
    {
        return '/assets/' . $file . '?v=' . (int) @filemtime(base_path('public/assets/' . $file));
    }

    public static function manifest(): array
    {
        $b = self::branding();
        $name = $b['site_name'] !== '' ? $b['site_name'] : Branding::DEFAULTS['site_name'];
        $v = self::iconVersion($b);
        return [
            'id'               => '/',
            'name'             => $name,
            'short_name'       => self::shortName($name),
            'description'      => $b['login_subtitle'] !== '' ? $b['login_subtitle'] : $b['tagline'],
            'lang'             => 'en',
            'start_url'        => '/',
            'scope'            => '/',
            'display'          => 'standalone',
            'background_color' => self::color($b, 'color_bg'),
            'theme_color'      => self::color($b, 'primary_color'),
            'icons'            => [
                ['src' => '/pwa/icon-192.png?v=' . $v, 'sizes' => '192x192', 'type' => 'image/png', 'purpose' => 'any'],
                ['src' => '/pwa/icon-512.png?v=' . $v, 'sizes' => '512x512', 'type' => 'image/png', 'purpose' => 'any'],
                ['src' => '/pwa/maskable-512.png?v=' . $v, 'sizes' => '512x512', 'type' => 'image/png', 'purpose' => 'maskable'],
            ],
        ];
    }

    /** The tags every page head carries; $b is the host's branding. */
    public static function headTags(?array $b = null): array
    {
        $b ??= self::branding();
        return [
            'theme_color' => self::color($b, 'primary_color'),
            'title'       => self::shortName($b['site_name'] !== '' ? $b['site_name'] : Branding::DEFAULTS['site_name']),
            'apple_icon'  => '/apple-touch-icon.png?v=' . self::iconVersion($b),
            'script'      => self::asset('pwa.js'),
        ];
    }

    public static function shortName(string $name): string
    {
        if (mb_strlen($name) <= 12) {
            return $name;
        }
        $first = (string) strtok($name, ' ');
        return mb_strlen($first) <= 12 && $first !== '' ? $first : mb_substr($name, 0, 12);
    }

    public static function color(array $b, string $key): string
    {
        $value = (string) ($b[$key] ?? '');
        return preg_match('/^#[0-9a-fA-F]{6}$/', $value) ? strtolower($value) : Branding::DEFAULTS[$key];
    }

    /** The PNG bytes of one of ICONS, made from the host's logo (or the default mark) on its background colour. */
    public static function icon(string $name): string
    {
        $b = self::branding();
        $version = self::iconVersion($b);
        $dir = base_path(self::CACHE_DIR);
        $cached = "{$dir}/{$version}-{$name}.png";
        if (is_file($cached)) {
            return (string) file_get_contents($cached);
        }

        $source = self::source($b);
        $image = self::read($source);
        if ($image === null && $source !== base_path(self::MARK)) {
            $image = self::read(base_path(self::MARK));
        }
        if ($image === null) {
            throw new \RuntimeException('The default mark ' . self::MARK . ' cannot be read');
        }
        $background = self::color($b, 'color_bg');
        $out = [];
        foreach (self::ICONS as $n => [$size, $share]) {
            $out[$n] = Png::icon($image[0], $image[1], $image[2], $size, (int) round($size * $share), $background);
        }
        if ((is_dir($dir) || @mkdir($dir, 0775, true)) && is_writable($dir)) {
            foreach (glob("{$dir}/*.png") ?: [] as $old) {
                if (filemtime($old) < time() - 86400 * 30) {
                    @unlink($old);
                }
            }
            foreach ($out as $n => $png) {
                $tmp = "{$dir}/.{$version}-{$n}." . bin2hex(random_bytes(4));
                if (@file_put_contents($tmp, $png) !== false) {
                    @rename($tmp, "{$dir}/{$version}-{$n}.png");
                }
            }
        }
        return $out[$name];
    }

    /** Changes whenever the icons would: the source file, its contents' timestamp and size, the background. */
    public static function iconVersion(array $b): string
    {
        $source = self::source($b);
        return substr(sha1(json_encode([self::GENERATOR, $source, @filemtime($source), @filesize($source), self::color($b, 'color_bg')])), 0, 12);
    }

    /**
     * The offline page's policy: the site's, with its one inline script allowed by hash. The page is
     * precached and must work with no network, so the script stays inline; a hash (unlike a nonce)
     * stays valid in the cached copy and allows that exact script only.
     */
    public static function offlinePolicy(string $html): string
    {
        $hashes = '';
        if (preg_match_all('#<script>(.*?)</script>#s', $html, $m)) {
            foreach ($m[1] as $script) {
                $hashes .= " 'sha256-" . base64_encode(hash('sha256', $script, true)) . "'";
            }
        }
        return str_replace("script-src 'self'", "script-src 'self'" . $hashes, Http::CSP);
    }

    /** The service worker script for this host, with its cache name and precache list filled in. */
    public static function serviceWorker(): string
    {
        $b = self::branding();
        $template = (string) file_get_contents(base_path(self::SW_TEMPLATE));
        $shell = array_merge(['/offline'], array_map(self::asset(...), self::SHELL_ASSETS));
        $offline = (string) @file_get_contents(base_path('src/views/pwa/offline.php'));
        $cache = 'roxipam-shell-' . substr(sha1(json_encode([$template, $shell, sha1($offline), $b])), 0, 16);
        return strtr($template, [
            "'__CACHE__'" => json_encode($cache),
            "'__SHELL__'" => json_encode($shell, JSON_UNESCAPED_SLASHES),
        ]);
    }

    /** The uploaded logo of the host's branding, or the default mark (never the animated default GIF). */
    private static function source(array $b): string
    {
        $file = (string) ($b['logo_file'] ?? '');
        if ($file !== '') {
            $path = base_path(Branding::UPLOAD_DIR . '/' . basename($file));
            if (is_file($path)) {
                return $path;
            }
        }
        return base_path(self::MARK);
    }

    /** @return array{0: int, 1: int, 2: string}|null */
    private static function read(string $path): ?array
    {
        $data = (string) @file_get_contents($path);
        if ($data === '') {
            return null;
        }
        return Png::decode($data) ?? (extension_loaded('gd') ? self::readWithGd($data) : null);
    }

    /** JPEG, GIF, WebP and large or interlaced PNGs when the GD extension is there; scaled to at most 512 px first. */
    private static function readWithGd(string $data): ?array
    {
        $im = @imagecreatefromstring($data);
        if ($im === false) {
            return null;
        }
        $w = imagesx($im);
        $h = imagesy($im);
        $scale = min(1, 512 / max($w, $h));
        $dw = max(1, (int) round($w * $scale));
        $dh = max(1, (int) round($h * $scale));
        $out = imagecreatetruecolor($dw, $dh);
        imagealphablending($out, false);
        imagesavealpha($out, true);
        imagefill($out, 0, 0, imagecolorallocatealpha($out, 0, 0, 0, 127));
        imagecopyresampled($out, $im, 0, 0, 0, 0, $dw, $dh, $w, $h);
        $rgba = '';
        for ($y = 0; $y < $dh; $y++) {
            $row = [];
            for ($x = 0; $x < $dw; $x++) {
                $c = imagecolorat($out, $x, $y);
                array_push($row, ($c >> 16) & 0xff, ($c >> 8) & 0xff, $c & 0xff, (int) round((127 - (($c >> 24) & 0x7f)) * 255 / 127));
            }
            $rgba .= pack('C*', ...$row);
        }
        return [$dw, $dh, $rgba];
    }
}
