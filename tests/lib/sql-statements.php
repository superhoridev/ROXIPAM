<?php

declare(strict_types=1);

/*
 * The SQL tokeniser shared by tests/tenant-sql-lint.php and tests/sql-injection-lint.php.
 *
 * Statements are rebuilt from the tokens: string literals joined with `.` form one statement,
 * and every other operand in the expression (a variable, a call, a nested expression, an
 * interpolation inside a double-quoted string or heredoc) becomes an opaque ` __x__ `
 * placeholder. Each placeholder is also returned in `parts` with its PHP source text, so a
 * caller can see exactly what is spliced into the SQL.
 */

const SQL_LINT_DIRS = ['src', 'bin', 'public', 'database'];

const SQL_LINT_BREAK_TOKENS = [';', ',', '=', '?', ':', '{', '}'];

/** @return list<string> repository-relative paths of every PHP file under SQL_LINT_DIRS */
function sql_lint_files(string $root): array
{
    $files = [];
    foreach (SQL_LINT_DIRS as $dir) {
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/' . $dir, FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            if ($f->isFile() && $f->getExtension() === 'php') {
                $files[] = substr($f->getPathname(), strlen($root) + 1);
            }
        }
    }
    sort($files);
    return $files;
}

function sql_lint_is_break(mixed $t): bool
{
    $id = is_array($t) ? $t[0] : null;
    $text = is_array($t) ? $t[1] : $t;
    return in_array($text, SQL_LINT_BREAK_TOKENS, true)
        || in_array($id, [T_DOUBLE_ARROW, T_CONCAT_EQUAL, T_COALESCE, T_RETURN, T_ECHO, T_BOOLEAN_AND, T_BOOLEAN_OR, T_FN, T_FUNCTION], true);
}

/** The source text of the operand starting at token $i: up to the next `.` or break at the same depth. */
function sql_lint_operand(array $tokens, int $i): string
{
    $n = count($tokens);
    $depth = 0;
    $inString = false;
    $text = '';
    for (; $i < $n; $i++) {
        $t = $tokens[$i];
        $id = is_array($t) ? $t[0] : null;
        $s = is_array($t) ? $t[1] : $t;
        if ($inString) {
            $text .= $s;
            if ($s === '"' || $id === T_END_HEREDOC) {
                $inString = false;
            }
            continue;
        }
        if ($s === '"' || $id === T_START_HEREDOC) {
            $inString = true;
            $text .= $s;
            continue;
        }
        if ($depth === 0 && ($s === '.' || $s === ')' || $s === ']' || sql_lint_is_break($t))) {
            break;
        }
        if ($s === '(' || $s === '[' || $s === '{' || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
            $depth++;
        } elseif ($s === ')' || $s === ']' || $s === '}') {
            $depth--;
        }
        $text .= $s;
    }
    return trim((string) preg_replace('/\s+/', ' ', $text));
}

/**
 * Every statement in $code with its line, whether it sits inside Tenant::system(), and the PHP
 * source of every non-literal part spliced into it.
 *
 * @return list<array{line: int, sql: string, system: bool, parts: list<array{expr: string, line: int}>}>
 */
function sql_statements(string $code): array
{
    $tokens = token_get_all($code);
    $n = count($tokens);
    $out = [];
    $newFrame = static fn (bool $system): array => ['text' => '', 'line' => 0, 'hasLit' => false, 'system' => $system, 'parts' => [], 'inOperand' => false];
    // A stack of open expressions. Each frame collects the text of the current chunk.
    $stack = [$newFrame(false)];
    $pendingSystem = false;
    $inString = false;   // inside "..." or a heredoc
    $curly = 0;          // {$...} depth inside a string
    $interp = null;      // index into the top frame's parts of the interpolation being read

    $flush = static function (array &$frame) use (&$out): void {
        if ($frame['hasLit']) {
            $out[] = ['line' => $frame['line'], 'sql' => $frame['text'], 'system' => $frame['system'], 'parts' => $frame['parts']];
        }
        $frame['text'] = '';
        $frame['hasLit'] = false;
        $frame['line'] = 0;
        $frame['parts'] = [];
        $frame['inOperand'] = false;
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
    // Starts a new operand on the frame unless one is already open (until the next `.`).
    $operand = static function (array &$frame, int $i, int $line) use ($tokens, $placeholder): void {
        $placeholder($frame);
        if (!$frame['inOperand']) {
            $frame['parts'][] = ['expr' => sql_lint_operand($tokens, $i), 'line' => $line];
            $frame['inOperand'] = true;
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
                $stack[$top]['parts'][$interp]['expr'] .= $text;
                if ($curly === 0) {
                    $interp = null;
                }
                continue;
            }
            if ($id === T_ENCAPSED_AND_WHITESPACE) {
                $interp = null;
                $addText($stack[$top], $text, $line);
            } elseif ($text === '"' || $id === T_END_HEREDOC) {
                $interp = null;
                $inString = false;
            } else {
                $placeholder($stack[$top]);
                if ($interp === null) {
                    $stack[$top]['parts'][] = ['expr' => '', 'line' => $line];
                    $interp = count($stack[$top]['parts']) - 1;
                }
                $stack[$top]['parts'][$interp]['expr'] .= $text;
                if ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                    $curly = 1;
                }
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
            $stack[$top]['inOperand'] = false;
            continue;
        }
        if ($text === '(' || $text === '[' || $id === T_CURLY_OPEN) {
            $system = $stack[$top]['system'] || $pendingSystem;
            $pendingSystem = false;
            $operand($stack[$top], $i, $line);
            $stack[] = $newFrame($system);
            continue;
        }
        if (($text === ')' || $text === ']') && $top > 0) {
            $flush($stack[$top]);
            array_pop($stack);
            continue;
        }
        if ($text === '{') {
            $flush($stack[$top]);
            $stack[] = $newFrame($stack[$top]['system']);
            continue;
        }
        if ($text === '}' && $top > 0) {
            $flush($stack[$top]);
            array_pop($stack);
            continue;
        }
        if (sql_lint_is_break($t)) {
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
        $operand($stack[$top], $i, $line);
    }
    foreach ($stack as &$frame) {
        $flush($frame);
    }
    return $out;
}
