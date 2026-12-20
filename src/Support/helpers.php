<?php

if (!function_exists('base_path')) {

    function base_path(string $path = ''): string
    {
        $root = dirname(__DIR__, 2);
        return $path === '' ? $root : $root . '/' . ltrim($path, '/');
    }
}

if (!function_exists('env')) {

    /**
     * A setting from the real process environment (Docker, systemd, a PHP-FPM pool's env[...],
     * a shell export), else from .env (which phpdotenv puts in $_ENV and $_SERVER only). The process
     * environment is asked first under every SAPI, so `php -S` reads the same values as PHP-FPM and
     * the CLI; an empty process value counts as unset. Missing or empty: $default.
     */
    function env(string $key, mixed $default = null): mixed
    {
        $value = getenv($key);
        if ($value === false || $value === '') {
            $value = $_ENV[$key] ?? $_SERVER[$key] ?? null;
        }
        if ($value === false || $value === null || $value === '') {
            return $default;
        }
        return match (strtolower((string) $value)) {
            'true', '(true)'   => true,
            'false', '(false)' => false,
            'null', '(null)'   => null,
            default            => $value,
        };
    }
}

if (!function_exists('e')) {

    function e(?string $value): string
    {
        return htmlspecialchars($value ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}

if (!function_exists('render')) {

    function render(string $view, array $data = []): string
    {
        $file = base_path('src/views/' . ltrim($view, '/') . '.php');
        if (!is_file($file)) {
            throw new RuntimeException("View not found: {$view}");
        }
        extract($data, EXTR_SKIP);
        ob_start();
        require $file;
        return (string) ob_get_clean();
    }
}
