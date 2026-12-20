<?php

declare(strict_types=1);

namespace App\Support;

/**
 * The one CSV writer of every export. Every cell is quoted (quotes doubled), line breaks inside a
 * cell become spaces, and a text cell a spreadsheet would read as a formula (starting with = + - @,
 * a tab or a carriage return) gets a leading apostrophe, so a hostname, note, username or anything
 * else a user, a scanned host or an anonymous sign-in attempt wrote is shown as text and never run.
 * A plain number (like -12 or 3.5) is left as it is.
 */
final class Csv
{
    private const FORMULA_START = ['=', '+', '-', '@', "\t", "\r"];

    public static function cell(mixed $value): string
    {
        $v = match (true) {
            $value === null => '',
            is_bool($value) => $value ? '1' : '0',
            is_scalar($value) => (string) $value,
            default => (string) json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        };
        if ($v !== '' && in_array($v[0], self::FORMULA_START, true) && preg_match('/^-?\d+(\.\d+)?$/', $v) !== 1) {
            $v = "'" . $v;
        }
        $v = str_replace(["\r\n", "\r", "\n"], ' ', $v);
        return '"' . str_replace('"', '""', $v) . '"';
    }

    /** @param list<mixed> $cells */
    public static function row(array $cells): string
    {
        return implode(',', array_map(self::cell(...), $cells));
    }

    /**
     * The header (fixed column names written by the code, so left unquoted) and the rows.
     *
     * @param list<string> $header
     * @param iterable<list<mixed>> $rows
     */
    public static function document(array $header, iterable $rows): string
    {
        $out = [implode(',', $header)];
        foreach ($rows as $r) {
            $out[] = self::row($r);
        }
        return implode("\n", $out);
    }

    /** A download file name: letters, digits, dot, dash and underscore only. */
    public static function filename(string $name): string
    {
        $clean = trim((string) preg_replace('/[^A-Za-z0-9._-]+/', '-', $name), '-.');
        return $clean === '' ? 'export' : $clean;
    }

    /**
     * Sends the document as an attachment and ends the request.
     *
     * @param list<string> $header
     * @param iterable<list<mixed>> $rows
     */
    public static function send(string $filename, array $header, iterable $rows): never
    {
        Http::send(self::document($header, $rows), 'text/csv; charset=utf-8', ['Content-Disposition' => 'attachment; filename="' . self::filename($filename) . '"']);
    }
}
