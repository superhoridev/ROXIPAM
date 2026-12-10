<?php

declare(strict_types=1);

/*
 * Tenant SQL lint: runs TenantGuard::unanchored() over every SQL statement written in the PHP
 * files under src/, bin/, public/ and database/, without a database.
 *
 * Statements are rebuilt from the tokens: string literals joined with `.` form one statement,
 * and every other operand in the expression (a variable, a call, a nested expression) becomes
 * an opaque placeholder. So the tenant anchor has to be written in the literal SQL, next to the
 * table it anchors; a filter passed in through a variable never counts as one.
 *
 * A statement written lexically inside a `Tenant::system(...)` call is skipped, because the
 * guard skips it at run time too. Files that only ever run under Tenant::system() (the schema
 * migrations) are listed in SYSTEM_FILES with the reason.
 *
 *   php tests/tenant-sql-lint.php            exit 1 and list every unanchored statement
 *   php tests/tenant-sql-lint.php --stats    also print per-file counts
 */

$root = dirname(__DIR__);
require $root . '/vendor/autoload.php';

use App\Support\TenantGuard;

/** Files whose every statement runs inside Tenant::system(); the guard skips them at run time. */
const SYSTEM_FILES = [
    'src/Support/TenancyMigration.php' => 'schema migration; Migrator runs it inside Tenant::system()',
    'src/Support/TenantMover.php' => 'platform CLI (bin/tenant.php); apply() refuses to run outside Tenant::system()',
];

const DIRS = ['src', 'bin', 'public', 'database'];

const BREAK_TOKENS = [';', ',', '=', '?', ':', '{', '}'];

$files = [];
foreach (DIRS as $dir) {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/' . $dir, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) {
        if ($f->isFile() && $f->getExtension() === 'php') {
            $files[] = substr($f->getPathname(), strlen($root) + 1);
        }
    }
}
sort($files);

/**
 * Every SQL-looking statement in $code with its line and whether it sits inside Tenant::system().
 *
 * @return list<array{line: int, sql: string, system: bool}>
 */
function statements(string $code): array
{
    $tokens = token_get_all($code);
    $n = count($tokens);
    $out = [];
    // A stack of open expressions. Each frame collects the text of the current chunk.
    $stack = [['text' => '', 'line' => 0, 'hasLit' => false, 'system' => false]];
    $pendingSystem = false;
    $inString = false;   // inside "..." or a heredoc
    $curly = 0;          // {$...} depth inside a string

    $flush = static function (array &$frame) use (&$out): void {
        if ($frame['hasLit']) {
            $out[] = ['line' => $frame['line'], 'sql' => $frame['text'], 'system' => $frame['system']];
        }
        $frame['text'] = '';
        $frame['hasLit'] = false;
        $frame['line'] = 0;
    };
    $addText = static function (array &$frame, string $text, int $line): void {
        if (!$frame['hasLit']) {
            $frame['line'] = $line;
        }
        $frame['hasLit'] = true;
        $frame['text'] .= $text;
    };
    $placeholder = static function (array &$frame): void {
        if (!str_ends_with($frame['text'], ' __x__ ')) {
            $frame['text'] .= ' __x__ ';
        }
    };

    $line = 1;
    for ($i = 0; $i < $n; $i++) {
        $t = $tokens[$i];
        $id = is_array($t) ? $t[0] : null;
        $text = is_array($t) ? $t[1] : $t;
        if (is_array($t)) {
            $line = $t[2];
        }
        $top = count($stack) - 1;

        if ($inString) {
            if ($curly > 0) {
                if ($text === '{' || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                    $curly++;
                } elseif ($text === '}') {
                    $curly--;
                }
                continue;
            }
            if ($id === T_ENCAPSED_AND_WHITESPACE) {
                $addText($stack[$top], $text, $line);
            } elseif ($text === '"' || $id === T_END_HEREDOC) {
                $inString = false;
            } elseif ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $placeholder($stack[$top]);
                $curly = 1;
            } else {
                $placeholder($stack[$top]);
            }
            continue;
        }

        if (in_array($id, [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG, T_CLOSE_TAG, T_INLINE_HTML], true)) {
            if ($id === T_INLINE_HTML || $id === T_CLOSE_TAG) {
                $flush($stack[$top]);
            }
            continue;
        }
        if ($id === T_CONSTANT_ENCAPSED_STRING) {
            $q = $text[0];
            $body = substr($text, 1, -1);
            $body = $q === "'" ? str_replace(["\\'", '\\\\'], ["'", '\\'], $body) : stripcslashes($body);
            $addText($stack[$top], $body, $line);
            continue;
        }
        if ($text === '"' || $id === T_START_HEREDOC) {
            $inString = true;
            $stack[$top]['hasLit'] || $stack[$top]['line'] = $line;
            $stack[$top]['hasLit'] = true;
            continue;
        }
        if ($text === '.') {
            continue;
        }
        if ($text === '(' || $text === '[' || $id === T_CURLY_OPEN) {
            $system = $stack[$top]['system'] || $pendingSystem;
            $pendingSystem = false;
            $placeholder($stack[$top]);
            $stack[] = ['text' => '', 'line' => 0, 'hasLit' => false, 'system' => $system, 'open' => $text];
            continue;
        }
        if (($text === ')' || $text === ']') && $top > 0) {
            $flush($stack[$top]);
            array_pop($stack);
            continue;
        }
        if ($text === '{' ) {
            $flush($stack[$top]);
            $stack[] = ['text' => '', 'line' => 0, 'hasLit' => false, 'system' => $stack[$top]['system'], 'open' => '{'];
            continue;
        }
        if ($text === '}' && $top > 0) {
            $flush($stack[$top]);
            array_pop($stack);
            continue;
        }
        if (in_array($text, BREAK_TOKENS, true) || in_array($id, [T_DOUBLE_ARROW, T_CONCAT_EQUAL, T_COALESCE, T_RETURN, T_ECHO, T_BOOLEAN_AND, T_BOOLEAN_OR, T_FN, T_FUNCTION], true)) {
            $flush($stack[$top]);
            continue;
        }
        // Tenant::system( ... ) marks the parenthesised argument list as system context.
        if (($id === T_STRING || $id === T_NAME_QUALIFIED || $id === T_NAME_FULLY_QUALIFIED) && preg_match('/(^|\\\\)Tenant$/', $text)) {
            $j = $i + 1;
            while ($j < $n && is_array($tokens[$j]) && $tokens[$j][0] === T_WHITESPACE) {
                $j++;
            }
            if (($tokens[$j][0] ?? null) === T_DOUBLE_COLON) {
                $k = $j + 1;
                while ($k < $n && is_array($tokens[$k]) && $tokens[$k][0] === T_WHITESPACE) {
                    $k++;
                }
                if (is_array($tokens[$k]) && $tokens[$k][1] === 'system') {
                    $pendingSystem = true;
                }
            }
        }
        $placeholder($stack[$top]);
    }
    foreach ($stack as &$frame) {
        $flush($frame);
    }
    return $out;
}

$stats = in_array('--stats', $argv, true);
$problems = [];
$perFile = [];
$checked = 0;
foreach ($files as $file) {
    $system = isset(SYSTEM_FILES[$file]);
    foreach (statements((string) file_get_contents($root . '/' . $file)) as $st) {
        $sql = $st['sql'];
        if (!preg_match('/\b(select|update|delete|insert|replace|from|join)\b/i', $sql)) {
            continue;
        }
        $checked++;
        if ($system || $st['system']) {
            continue;
        }
        $bad = TenantGuard::unanchored($sql);
        if ($bad !== null) {
            $problems[] = sprintf('%s:%d unscoped %s: %s', $file, $st['line'], $bad, substr(trim((string) preg_replace('/\s+/', ' ', $sql)), 0, 220));
            $perFile[$file] = ($perFile[$file] ?? 0) + 1;
        }
    }
}

foreach ($problems as $p) {
    echo $p, "\n";
}
if ($stats) {
    arsort($perFile);
    foreach ($perFile as $f => $c) {
        printf("%5d  %s\n", $c, $f);
    }
}
printf("%d SQL statements checked in %d files, %d unanchored.\n", $checked, count($files), count($problems));
exit($problems ? 1 : 0);
