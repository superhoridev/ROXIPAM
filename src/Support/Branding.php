<?php

namespace App\Support;

final class Branding
{

    public const DEFAULTS = [
        'site_name'       => 'Roxy IPAM',
        'tagline'         => 'Network Manager',
        'primary_color'   => '#6c63ff',
        'accent_color'    => '#8b5cf6',
        'login_subtitle'  => 'Self-hosted IP Address Management',
        'footer_text'     => '',
        'logo_file'       => '',
        'favicon_file'    => '',
    ];

    public const UPLOAD_DIR = 'public/uploads/branding';
    public const DEFAULT_LOGO = 'public/assets/brand/logo.gif';
    public const DEFAULT_FAVICON = 'public/assets/brand/favicon.ico';

    public static function all(): array
    {
        $out = self::DEFAULTS;
        foreach (array_keys(self::DEFAULTS) as $key) {
            $value = Settings::get('branding_' . $key);
            if ($value !== null && $value !== '') {
                $out[$key] = $value;
            }
        }
        return $out;
    }

    public static function get(string $key): string
    {
        return self::all()[$key] ?? '';
    }

    public static function title(): string
    {
        $b = self::all();
        return $b['tagline'] !== '' ? "{$b['site_name']} - {$b['tagline']}" : $b['site_name'];
    }

    public static function save(array $data): void
    {
        foreach (self::DEFAULTS as $key => $_) {
            if (array_key_exists($key, $data)) {
                Settings::set('branding_' . $key, (string) $data[$key]);
            }
        }
    }

    public static function logoPath(): ?string
    {
        $file = self::get('logo_file');
        if ($file !== '') {
            $path = base_path(self::UPLOAD_DIR . '/' . basename($file));
            if (is_file($path)) {
                return $path;
            }
        }
        $default = base_path(self::DEFAULT_LOGO);
        return is_file($default) ? $default : null;
    }

    public static function faviconPath(): ?string
    {
        $file = self::get('favicon_file');
        if ($file !== '') {
            $path = base_path(self::UPLOAD_DIR . '/' . basename($file));
            if (is_file($path)) {
                return $path;
            }
        }
        $default = base_path(self::DEFAULT_FAVICON);
        return is_file($default) ? $default : null;
    }

    public static function publicPayload(): array
    {
        $b = self::all();
        $logo = self::logoPath();
        $favicon = self::faviconPath();

        return [
            'site_name'      => $b['site_name'],
            'tagline'        => $b['tagline'],
            'title'          => self::title(),
            'primary_color'  => $b['primary_color'],
            'accent_color'   => $b['accent_color'],
            'login_subtitle' => $b['login_subtitle'],
            'footer_text'    => $b['footer_text'],
            'logo_url'       => '/logo.png' . ($logo ? '?v=' . filemtime($logo) : ''),
            'favicon_url'    => '/favicon.ico' . ($favicon ? '?v=' . filemtime($favicon) : ''),
        ];
    }
}
