<?php

declare(strict_types=1);

/*
 * Tenant SQL lint: runs TenantGuard::unanchored() over every SQL statement written in the PHP
 * files under src/, bin/, public/ and database/, without a database.
 *
 * Statements are rebuilt from the tokens by tests/lib/sql-statements.php: string literals joined
 * with `.` form one statement, and every other operand in the expression (a variable, a call, a
 * nested expression) becomes an opaque placeholder. So the tenant anchor has to be written in the literal SQL, next to the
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
require __DIR__ . '/lib/sql-statements.php';

use App\Support\TenantGuard;

/** Files whose every statement runs inside Tenant::system(); the guard skips them at run time. */
const SYSTEM_FILES = [
    'src/Support/TenancyMigration.php' => 'schema migration; Migrator runs it inside Tenant::system()',
    'src/Support/TenantMover.php' => 'platform CLI (bin/tenant.php); apply() refuses to run outside Tenant::system()',
];

$files = sql_lint_files($root);

$stats = in_array('--stats', $argv, true);
$problems = [];
$perFile = [];
$checked = 0;
foreach ($files as $file) {
    $system = isset(SYSTEM_FILES[$file]);
    foreach (sql_statements((string) file_get_contents($root . '/' . $file)) as $st) {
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
