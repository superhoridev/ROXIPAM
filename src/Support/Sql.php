<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Helpers for the parts of a statement that cannot be a `?` parameter on their own. Values always
 * travel as parameters; see "SQL safety" in docs/developers/architecture.md.
 */
final class Sql
{
    /** The escape character of every `LIKE ? ESCAPE '!'` in the code. Backslash is not special under it. */
    public const LIKE_ESCAPE = '!';

    /** A `LIKE ? ESCAPE '!'` pattern that matches $text anywhere, with %, _ and ! taken literally. */
    public static function contains(mixed $text): string
    {
        return '%' . self::likeLiteral($text) . '%';
    }

    /** $text with the LIKE wildcards % and _ and the escape character ! escaped. */
    public static function likeLiteral(mixed $text): string
    {
        $text = is_scalar($text) ? (string) $text : '';
        return strtr($text, ['!' => '!!', '%' => '!%', '_' => '!_']);
    }

    /** A LIMIT from request input: an integer from 1 to $max, $default when absent or not a number. */
    public static function limit(mixed $value, int $default, int $max): int
    {
        $n = is_numeric($value) ? (int) $value : $default;
        return max(1, min($max, $n));
    }

    /** A 1-based page number from request input, clamped so (page - 1) * limit never overflows. */
    public static function page(mixed $value, int $max = 1_000_000): int
    {
        return max(1, min($max, is_numeric($value) ? (int) $value : 1));
    }

    /** An OFFSET from request input: an integer from 0 to $max. */
    public static function offset(mixed $value, int $max = 1_000_000_000): int
    {
        return max(0, min($max, is_numeric($value) ? (int) $value : 0));
    }

    /**
     * $columns when it is a plain column list (`*`, `col`, `a.col`, `a.*`, comma-separated), else
     * InvalidArgumentException. For helpers that take a column list from their (code-only) callers.
     */
    public static function columns(string $columns): string
    {
        if (!preg_match('/^\s*(?:[a-z_][a-z0-9_]*\.)?(?:\*|[a-z_][a-z0-9_]*)(?:\s*,\s*(?:[a-z_][a-z0-9_]*\.)?(?:\*|[a-z_][a-z0-9_]*))*\s*$/i', $columns)) {
            throw new \InvalidArgumentException("Not a column list: {$columns}");
        }
        return $columns;
    }
}
