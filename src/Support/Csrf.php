<?php

declare(strict_types=1);

namespace App\Support;

/** A per-session token for the server-rendered sign-in forms (/login, /login/2fa). */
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
}
