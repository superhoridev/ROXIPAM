<?php

declare(strict_types=1);

/*
 * SQL injection lint: proves, without a database, that nothing but reviewed code reaches the
 * text of an SQL statement in src/, bin/, public/ and database/. Values always travel as `?`
 * parameters of a prepared statement; this lint looks at everything else.
 *
 * It reuses the tokeniser of tests/tenant-sql-lint.php (tests/lib/sql-statements.php) and checks:
 *
 *  1. Every SQL-looking string (literals joined with `.`, double-quoted strings and heredocs)
 *     that splices in anything that is not a literal: each spliced part must be safe by shape
 *     (see safe_shape()) or listed in ALLOW for that file with the reason it cannot carry input.
 *  2. The SQL argument of every sink (Database::get/scalar/all/run/exec and ->query/->exec/
 *     ->prepare on a PDO handle), even when it holds no SQL keyword, under the same rule.
 *
 * Fails closed: a new interpolation that is not in ALLOW fails, an ALLOW entry that no longer
 * matches anything fails (so the list never drifts from the code), and an entry needs a reason.
 * ALLOW is keyed by file and by the exact PHP expression, so allowing `$where` in one file says
 * nothing about `$where` in another.
 *
 *   php tests/sql-injection-lint.php               exit 1 and list every finding
 *   php tests/sql-injection-lint.php --inventory   also print every spliced part with its verdict
 */

$root = dirname(__DIR__);
require __DIR__ . '/lib/sql-statements.php';

/*
 * The allowlist. Each entry: file => [PHP expression => why it cannot carry request input].
 * Expressions are written as they appear in the code, without the {} of an interpolation.
 */
const ALLOW = [
    // --- WHERE / SET builders: a string or list grown in the same method from literal fragments only,
    //     every value bound as `?`. Reviewed in the PR that added this lint (see the inventory there).
    'src/Controllers/AgentController.php' => [
        '$sets' => 'heartbeat(): literal "col = ?" fragments only',
    ],
    'src/Controllers/AuditController.php' => [
        '$where' => 'index()/export(): literal "AND col LIKE ? ESCAPE" fragments only',
    ],
    'src/Controllers/ExposureController.php' => [
        "implode(' AND ', \$where)" => 'index(): list of literal "f.col = ?" fragments',
        '$marks' => "bulk(): implode(',', array_fill(0, count(\$ids), '?')) on the line above",
    ],
    'src/Controllers/HistoryController.php' => [
        '$where' => 'recent(): literal fragments; change_type is a switch over fixed cases, each appending a literal',
        "\$client['sql']" => 'Scope::clientIps() fragment (literal SQL, alias checked against ^[a-z_][a-z0-9_]*$)',
    ],
    'src/Controllers/InventoryController.php' => [
        '$where' => 'serviceFilter()/certFilter()/hostFilter(): literal fragments only, every value bound as ?',
        '$order' => 'order(): a value of the SERVICE_SORT/SOFTWARE_SORT/CERT_SORT class constants picked by key, plus ASC or DESC from a fixed map',
        '$from' => 'filters(): one literal FROM ... WHERE with no input, on the line above',
        '$marks' => "findings(): implode(',', array_fill(0, count(\$chunk), '?')) on the line above",
    ],
    'src/Controllers/IpController.php' => [
        '$where' => 'all()/listForSubnet(): literal fragments only',
        '$placeholders' => "implode(',', array_fill(0, count(\$ids), '?')) a few lines above",
        "\$client['sql']" => 'Scope::clientIps() fragment (literal SQL, alias checked)',
    ],
    'src/Controllers/DashboardController.php' => [
        "\$client['sql']" => 'Scope::clientIps() fragment (literal SQL, alias checked)',
    ],
    'src/Controllers/SearchController.php' => [
        "\$client['sql']" => 'Scope::clientIps() fragment (literal SQL, alias checked)',
    ],
    'src/Controllers/GroupController.php' => [
        '$placeholders' => "implode(',', array_fill(0, count(\$ids), '?')) a few lines above",
    ],
    'src/Controllers/PlatformController.php' => [
        '$where' => 'users(): empty or one literal "LIKE ? ESCAPE" fragment',
    ],
    'src/Controllers/ProxmoxController.php' => [
        '$where' => 'guests()/ips(): literal "AND col = ?" fragments only',
        '$ph' => "implode(',', array_fill(0, count(\$ips), '?')) a few lines above",
    ],
    'src/Controllers/VirtualizorController.php' => [
        '$where' => 'vps()/ips(): literal "AND col = ?" fragments only',
    ],
    'src/Controllers/ScannerController.php' => [
        "implode(', ', \$sets)" => 'update(): list of literal "col = ?" fragments, one per known body key',
    ],
    'src/Controllers/TenantController.php' => [
        '$table' => 'move(): from the MOVABLE class constant, never from the request (the request picks the key)',
        '$col' => 'move(): from the MOVABLE class constant',
    ],
    'src/Deploy/Deployer.php' => [
        '$sets' => 'literal "col = ?" fragments only',
    ],
    'src/Proxmox/Sync.php' => [
        '$ph' => "implode(',', array_fill(0, count(...), '?')) a few lines above",
    ],
    'src/Virtualizor/Sync.php' => [
        '$ph' => "implode(',', array_fill(0, count(...), '?')) a few lines above",
    ],
    'src/Scanner/Exposure.php' => [
        '$assign' => 'built on the line above from the keys of $sets',
        "implode(', ', array_map(static fn (string \$k): string => \"{\$k} = ?\", array_keys(\$sets)))" => 'the keys of $sets: $fields and the literal arrays added to it in upsert(), all literal column names; values are ? parameters',
    ],
    'src/Scanner/Scanner.php' => [
        "implode(', ', \$sets)" => 'literal "col = ?" fragments only',
    ],
    'src/Scanner/Nodes.php' => [
        '$columns' => 'assignmentsOf(): callers pass literals; checked against an identifier-list pattern before use',
    ],
    'src/Support/Scoped.php' => [
        '$table' => 'checked against TenantGuard::TABLES before use',
        '$columns' => 'callers pass literals; checked against an identifier-list pattern before use',
    ],
    'src/Support/Scope.php' => [
        '$ipAlias' => 'checked against ^[a-z_][a-z0-9_]*$ before use; callers pass literals',
        "\$c['sql']" => 'clientIps() of this class: literal SQL',
    ],
    'src/Support/Notifications.php' => [
        '$rank' => 'the RANK_SQL class constant',
        'self::summarySql()' => 'builds an INSERT ... SELECT around its argument; called with literal WHERE fragments',
        '$sql' => 'onItem(): markRead()/dismiss()/delete() of this class pass literal SQL',
        '$where' => 'groups(): literal fragments; summarySql() callers pass literal fragments',
        "implode(' AND ', \$match)" => 'groups(): list of literal "col = ?" / "LIKE ? ESCAPE" fragments',
        '$in' => "implode(',', array_fill(0, count(\$chunk), '?')) on the line above",
    ],
    'src/Support/Database.php' => [
        '$sql' => 'the wrapper\'s own parameter: every caller of get/scalar/all/run/exec is checked by this lint',
        'self::tenantLiteral(Tenant::idOrNull())' => 'tenantLiteral(?int): the string NULL or an int',
        'self::tenantLiteral($id)' => 'tenantLiteral(?int): the string NULL or an int',
    ],
    'src/Support/Setup.php' => [
        '$quoted' => 'self::ident(DB_DATABASE from .env): backtick-quoted, backticks doubled; operator config, not request input',
        '$grantee' => 'self::str() of the MySQL account / DB_USERNAME: quoted, quotes escaped; shown to the operator, never executed',
        '$create' => 'literal CREATE DATABASE text with $quoted; shown to the operator, never executed',
    ],

    // --- Schema migrations and the platform CLI: run by database/migrate.php and bin/tenant.php only,
    //     never reachable from a web request. Identifiers come from the code's own tables and constants.
    'src/Support/Migrator.php' => [
        '$table' => 'table names from the Migrator class constants (COLUMNS, INDEXES, ...) and INFORMATION_SCHEMA',
        '$column' => 'column names from the Migrator class constants',
        '$definition' => 'column / index definitions from the Migrator class constants',
        '$clause' => 'constraint clauses from the Migrator class constants',
        '$statement' => 'statements of database/schema.sql, a file in the repository',
    ],
    'src/Virtualizor/Migration.php' => [
        '$table' => 'literal table names in this file',
        '$col' => 'literal column names in this file',
        '$def' => 'literal column definitions in this file',
        '$drop' => 'literal DROP clause (or empty) built in this file',
    ],
    'src/Support/TenancyMigration.php' => [
        '$table' => 'TenantGuard::TABLES and the class constants of this migration',
        "\$fk[3]" => 'a foreign key name read from INFORMATION_SCHEMA',
        "implode(', ', \$drop)" => 'literal DROP clauses built from the names above',
        "implode(', ', \$clauses)" => 'literal ADD/DROP clauses built from the class constants',
        '$position' => 'literal AFTER clause',
        '$old' => 'index / key names from the class constants',
        '$new' => 'index / key names from the class constants',
        '$name' => 'index names from the class constants',
        '$col' => 'column names from the class constants',
        '$parent' => 'table names from the class constants',
        '$onDelete' => 'CASCADE / SET NULL from the class constants',
        '$marks' => "implode(',', array_fill(0, count(...), '?'))",
        'self::quoteCols()' => 'backtick-quotes a column list; called with column lists from the class constants',
        '$cols' => 'column lists from the class constants',
        '$oldDef' => 'index definitions from the class constants',
    ],
    'src/Support/TenantGuard.php' => [
        '$table' => 'the text of a TenantScopeError message, never executed',
    ],
    'src/Support/TenantMover.php' => [
        '$table' => 'table names from the class constants of the mover',
        '$col' => 'column names from the class constants of the mover',
        '$marks' => "implode(',', array_fill(0, count(...), '?'))",
        '$extraSet' => 'literal SET fragment from the class constants',
        '$where' => 'literal fragments with %s for the marks, from the class constants',
        "sprintf(\$where, \$marks)" => 'literal fragment with the marks above',
        "vsprintf(\$sql, \$marks)" => 'literal SQL of the caller with the marks above',
        "\$fk['t']" => 'table name read from INFORMATION_SCHEMA',
        "\$fk['rt']" => 'table name read from INFORMATION_SCHEMA',
        '$sql' => 'literal SQL from an array of literal statements a few lines above',
        "\$p[0]" => 'column name read from INFORMATION_SCHEMA',
        '$notNull' => 'literal "c.`col` IS NOT NULL" built from INFORMATION_SCHEMA column names',
        '$on' => 'literal join condition built from INFORMATION_SCHEMA column names',
    ],
];

/**
 * Calls whose result is safe to splice whatever their arguments are, because they validate or
 * quote: '*' applies to every file, a file key only to that file.
 */
const SANITIZERS = [
    '*' => [
        'Sql::columns' => 'returns its argument only when it is a plain column list, else throws',
        'Scope::clientIps' => 'literal SQL; the alias is checked against ^[a-z_][a-z0-9_]*$; the group id is a ? parameter',
    ],
    'src/Controllers/InventoryController.php' => [
        'self::order' => 'returns a value of the class constant it is given, picked by key, plus ASC or DESC from a fixed map',
    ],
    'src/Support/Scope.php' => [
        'self::clientIps' => 'literal SQL; the alias is checked against ^[a-z_][a-z0-9_]*$; the group id is a ? parameter',
    ],
    'src/Support/Setup.php' => [
        'self::ident' => 'backtick-quotes an identifier, doubling backticks',
        'self::str' => 'single-quotes a string, escaping quotes and backslashes',
    ],
];

/** Calls that only reorder or merge arrays: safe when every argument is. */
const ARRAY_CALLS = ['array_keys', 'array_values', 'array_reverse', 'array_merge', 'array_slice', 'array_unique'];

/**
 * Files whose ALLOW entries are not followed back to their assignments (see builder_findings()),
 * with the reason. They run only from the command line (migrations, the tenant mover) or splice
 * text that is never executed, and reuse short variable names throughout.
 */
const NO_BUILDER_CHECK = [
    'src/Support/Migrator.php' => 'schema migration (database/migrate.php); identifiers from class constants and INFORMATION_SCHEMA',
    'src/Support/TenancyMigration.php' => 'schema migration; identifiers from class constants and INFORMATION_SCHEMA',
    'src/Virtualizor/Migration.php' => 'schema migration; identifiers are literals in the file',
    'src/Support/TenantMover.php' => 'bin/tenant.php and the super-admin move; identifiers from class constants and INFORMATION_SCHEMA, ids bound as ?',
    'src/Support/TenantGuard.php' => 'the spliced text is a TenantScopeError message, never executed',
];

/** Sink calls whose first argument is SQL text. */
const SINK_STATIC = '/^(?:\\\\?App\\\\Support\\\\)?Database$/';
const SINK_METHODS = ['get', 'scalar', 'all', 'run', 'exec'];
const PDO_RECEIVERS = ['$pdo', 'self::$pdo', 'Database::connection()', 'self::connection()'];
const PDO_METHODS = ['query', 'exec', 'prepare'];

/** Upper-case SQL words: the code writes SQL in upper case, so messages and markup rarely match. */
const SQL_WORDS = '/\b(SELECT|INSERT|UPDATE|DELETE|REPLACE|ALTER|CREATE|DROP|TRUNCATE|FROM|JOIN|WHERE|SET|VALUES|ORDER BY|GROUP BY|LIMIT|OFFSET|LIKE|HAVING|AND|OR|IN|NOT|EXISTS|ADD|INDEX|CONSTRAINT|GRANT|UNION)\b/';

/**
 * True for an expression that cannot be anything but an int, a class constant or a list of `?`.
 * Every pattern must cover the whole expression: `(int) $a . $b` is not an int.
 */
function safe_shape(string $e): bool
{
    $tokens = expr_tokens($e);
    if ($tokens !== [] && is_array($tokens[0]) && $tokens[0][0] === T_INT_CAST) {
        return single_operand(trim_tokens(array_slice($tokens, 1)));
    }
    if ($tokens !== [] && is_array($tokens[0]) && $tokens[0][0] === T_STRING && strtolower($tokens[0][1]) === 'intval') {
        $rest = trim_tokens(array_slice($tokens, 1));
        return $rest !== [] && $rest[0] === '(' && wrapped($rest);
    }
    return (bool) preg_match('/^-?\d+$/', $e)
        || (bool) preg_match('/^(?:self|static|[A-Z][A-Za-z0-9_]*(?:\\\\[A-Za-z0-9_]+)*)::[A-Z][A-Z0-9_]*$/', $e)
        || (bool) preg_match("/^implode\\(\\s*'\\s*,\\s*'\\s*,\\s*array_fill\\(\\s*0\\s*,\\s*count\\(\\s*\\$[A-Za-z_][A-Za-z0-9_]*\\s*\\)\\s*,\\s*'\\?'\\s*\\)\\s*\\)$/", $e);
}

/** True when $tokens are one operand: a variable, constant, call or property/index chain, with no operator outside brackets. */
function single_operand(array $tokens): bool
{
    if ($tokens === []) {
        return false;
    }
    $allowed = [T_VARIABLE, T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED, T_NAME_RELATIVE, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_LNUMBER, T_STATIC, T_WHITESPACE];
    $depth = 0;
    foreach ($tokens as $t) {
        if (opens($t)) {
            $depth++;
            continue;
        }
        if (closes($t)) {
            $depth--;
            continue;
        }
        if ($depth > 0) {
            continue;
        }
        if (!is_array($t) || !in_array($t[0], $allowed, true)) {
            return false;
        }
    }
    return $depth === 0;
}

/**
 * Regression cases for verdict(), checked on every run: [expression, expected verdict]. The file
 * key is a fake one, so ALLOW does not apply.
 */
const SELF_TEST = [
    ["(int) \$id", 'safe'],
    ["(int) \$row['id']", 'safe'],
    ["intval(\$x)", 'safe'],
    ["self::SELECT", 'safe'],
    ["implode(',', array_fill(0, count(\$ids), '?'))", 'safe'],
    ["\$a ? ' AND x = ?' : ''", 'safe'],
    ["(int) Http::query('n') . Http::query('tail')", 'unsafe'],
    ["(int) \$a . \$b", 'unsafe'],
    ["(int) \$a ?? \$b", 'unsafe'],
    ["intval(\$a) . \$b", 'unsafe'],
    ["\$cond ? 'x' : \$userInput", 'unsafe'],
    ["Http::query('sort')", 'unsafe'],
    ["\"x = '{\$name}'\"", 'unsafe'],
    ["implode(',', \$ids)", 'unsafe'],
    ["self::SELECT . \$x", 'unsafe'],
];

/** Tokens of one expression, whitespace kept, without the surrounding whitespace. */
function expr_tokens(string $e): array
{
    $tokens = array_slice(token_get_all('<?php ' . $e . ';'), 1);
    array_pop($tokens);
    return trim_tokens($tokens);
}

function is_ws(mixed $t): bool
{
    return is_array($t) && in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true);
}

function trim_tokens(array $tokens): array
{
    while ($tokens && is_ws($tokens[0])) {
        array_shift($tokens);
    }
    while ($tokens && is_ws($tokens[count($tokens) - 1])) {
        array_pop($tokens);
    }
    return array_values($tokens);
}

/** The exact source text of a token list. */
function tokens_src(array $tokens): string
{
    return implode('', array_map(static fn ($t) => is_array($t) ? $t[1] : $t, $tokens));
}

/** The source text with whitespace collapsed: the form ALLOW keys and messages use. */
function tokens_text(array $tokens): string
{
    return trim((string) preg_replace('/\s+/', ' ', tokens_src($tokens)));
}

function opens(mixed $t): bool
{
    $text = is_array($t) ? $t[1] : $t;
    return $text === '(' || $text === '[' || $text === '{' || (is_array($t) && in_array($t[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true));
}

function closes(mixed $t): bool
{
    return $t === ')' || $t === ']' || $t === '}';
}

/** Splits a token list at depth-0 occurrences of one of $seps (outside strings); null when none occurs. */
function split_top(array $tokens, array $seps): ?array
{
    $parts = [[]];
    $depth = 0;
    $inString = false;
    $found = false;
    foreach ($tokens as $t) {
        $text = is_array($t) ? $t[1] : $t;
        if ($inString) {
            if ($t === '"' || (is_array($t) && $t[0] === T_END_HEREDOC)) {
                $inString = false;
            }
        } elseif ($t === '"' || (is_array($t) && $t[0] === T_START_HEREDOC)) {
            $inString = true;
        } elseif (opens($t)) {
            $depth++;
        } elseif (closes($t)) {
            $depth--;
        } elseif ($depth === 0 && !is_array($t) && in_array($text, $seps, true)) {
            $found = true;
            $parts[] = [];
            continue;
        }
        $parts[count($parts) - 1][] = $t;
    }
    return $found ? array_map('trim_tokens', $parts) : null;
}

/** True when $tokens[0] opens a bracket that $tokens[last] closes. */
function wrapped(array $tokens): bool
{
    $n = count($tokens);
    if ($n < 2 || !opens($tokens[0]) || !closes($tokens[$n - 1])) {
        return false;
    }
    $depth = 0;
    foreach ($tokens as $i => $t) {
        if (opens($t)) {
            $depth++;
        } elseif (closes($t) && --$depth === 0 && $i < $n - 1) {
            return false;
        }
    }
    return true;
}

/**
 * The verdict for one spliced expression: ['safe', why] when it is safe by shape, built only from
 * literals and safe parts, or listed in ALLOW for $file; ['unsafe', the offending expression] else.
 *
 * @return array{0: string, 1: string}
 */
function verdict(string $file, string $expr, array &$used, int $depth = 0): array
{
    $tokens = expr_tokens($expr);
    // Strip the {} of an interpolation and wrapping parentheses.
    while (wrapped($tokens) && in_array(is_array($tokens[0]) ? $tokens[0][1] : $tokens[0], ['{', '('], true)) {
        $tokens = trim_tokens(array_slice($tokens, 1, -1));
    }
    $e = tokens_text($tokens);
    if ($e === '') {
        return ['safe', 'empty'];
    }
    if (isset(ALLOW[$file][$e])) {
        $used[$file][$e] = true;
        return ['safe', 'allowlist: ' . ALLOW[$file][$e]];
    }
    if (safe_shape($e)) {
        return ['safe', 'shape'];
    }
    if ($depth > 20) {
        return ['unsafe', $e];
    }
    if (count($tokens) === 1 && is_array($tokens[0]) && in_array($tokens[0][0], [T_CONSTANT_ENCAPSED_STRING, T_LNUMBER, T_DNUMBER], true)) {
        return ['safe', 'literal'];
    }
    if (count($tokens) === 1 && is_array($tokens[0]) && $tokens[0][0] === T_STRING && in_array(strtolower($tokens[0][1]), ['null', 'true', 'false'], true)) {
        return ['safe', 'literal'];
    }
    $all = static function (array $pieces) use ($file, &$used, $depth): ?array {
        foreach ($pieces as $piece) {
            [$v, $why] = verdict($file, tokens_src($piece), $used, $depth + 1);
            if ($v !== 'safe') {
                return [$v, $why];
            }
        }
        return null;
    };
    // [a, 'k' => b]: keys and values must be safe (a list of SET fragments, or of column names).
    if ($tokens[0] === '[' && wrapped($tokens)) {
        $inner = trim_tokens(array_slice($tokens, 1, -1));
        $pieces = [];
        foreach ($inner === [] ? [] : (split_top($inner, [',']) ?? [$inner]) as $element) {
            if ($element === []) {
                continue;
            }
            $kv = null;
            $depthKv = 0;
            foreach ($element as $idx => $t) {
                if (opens($t)) {
                    $depthKv++;
                } elseif (closes($t)) {
                    $depthKv--;
                } elseif ($depthKv === 0 && is_array($t) && $t[0] === T_DOUBLE_ARROW) {
                    $kv = $idx;
                    break;
                }
            }
            if ($kv === null) {
                $pieces[] = $element;
            } else {
                $pieces[] = trim_tokens(array_slice($element, 0, $kv));
                $pieces[] = trim_tokens(array_slice($element, $kv + 1));
            }
        }
        return $all($pieces) ?? ['safe', 'array of safe parts'];
    }
    // cond ? a : b, and cond ?: b. The condition is a boolean test and is never spliced.
    $q = split_top($tokens, ['?']);
    if ($q !== null && count($q) === 2) {
        $branches = split_top($q[1], [':']);
        if ($branches !== null && count($branches) === 2) {
            return $all([$branches[0] === [] ? $q[0] : $branches[0], $branches[1]]) ?? ['safe', 'ternary of safe parts'];
        }
    }
    // a . b . c
    $cat = split_top($tokens, ['.']);
    if ($cat !== null) {
        return $all($cat) ?? ['safe', 'concatenation of safe parts'];
    }
    // A double-quoted string or heredoc: each interpolation must be safe.
    if ($tokens[0] === '"' || (is_array($tokens[0]) && $tokens[0][0] === T_START_HEREDOC)) {
        foreach (sql_statements('<?php ' . tokens_src($tokens) . ';') as $st) {
            foreach ($st['parts'] as $p) {
                [$v, $why] = verdict($file, $p['expr'], $used, $depth + 1);
                if ($v !== 'safe') {
                    return [$v, $why];
                }
            }
        }
        return ['safe', 'string of safe parts'];
    }
    // ...$list: a spread inside an array literal.
    if ($tokens[0] === T_ELLIPSIS || (is_array($tokens[0]) && $tokens[0][0] === T_ELLIPSIS)) {
        return verdict($file, tokens_src(array_slice($tokens, 1)), $used, $depth + 1);
    }
    foreach ($tokens as $i => $t) {
        if ($t === '(') {
            $name = tokens_text(array_slice($tokens, 0, $i));
            if (!wrapped(array_slice($tokens, $i))) {
                break;
            }
            $why = SANITIZERS['*'][$name] ?? SANITIZERS[$file][$name] ?? null;
            if ($why !== null) {
                return ['safe', 'sanitizer: ' . $why];
            }
            if (in_array($name, ARRAY_CALLS, true)) {
                $args = trim_tokens(array_slice($tokens, $i + 1, -1));
                return ($args === [] ? null : $all(split_top($args, [',']) ?? [$args])) ?? ['safe', 'array function of safe parts'];
            }
            break;
        }
    }
    // name(args) where ALLOW lists "name()": an SQL builder, safe when every argument is.
    foreach ($tokens as $i => $t) {
        if ($t === '(') {
            $call = tokens_text(array_slice($tokens, 0, $i)) . '()';
            if (isset(ALLOW[$file][$call]) && wrapped(array_slice($tokens, $i))) {
                $used[$file][$call] = true;
                $args = trim_tokens(array_slice($tokens, $i + 1, -1));
                return ($args === [] ? null : $all(split_top($args, [',']) ?? [$args])) ?? ['safe', 'allowlist: ' . ALLOW[$file][$call]];
            }
            break;
        }
    }
    return ['unsafe', $e];
}

/**
 * The first argument of every SQL sink call in $code, with its line.
 *
 * @return list<array{line: int, expr: string, sink: string}>
 */
function sink_arguments(string $code): array
{
    $tokens = token_get_all($code);
    $n = count($tokens);
    $out = [];
    $skip = static function (int $j) use ($tokens, $n): int {
        while ($j < $n && is_array($tokens[$j]) && in_array($tokens[$j][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
            $j++;
        }
        return $j;
    };
    for ($i = 0; $i < $n; $i++) {
        $t = $tokens[$i];
        if (!is_array($t)) {
            continue;
        }
        $sink = null;
        $j = $i;
        if (in_array($t[0], [T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED], true) && preg_match(SINK_STATIC, $t[1])) {
            $j = $skip($i + 1);
            if (($tokens[$j][0] ?? null) === T_DOUBLE_COLON) {
                $j = $skip($j + 1);
                if (is_array($tokens[$j]) && $tokens[$j][0] === T_STRING && in_array($tokens[$j][1], SINK_METHODS, true)) {
                    $sink = 'Database::' . $tokens[$j][1];
                }
            }
        } elseif ($t[0] === T_OBJECT_OPERATOR) {
            $k = $skip($i + 1);
            if (is_array($tokens[$k]) && $tokens[$k][0] === T_STRING && in_array($tokens[$k][1], PDO_METHODS, true)) {
                // The receiver: the source text right before ->, up to the start of the statement.
                $recv = '';
                for ($b = $i - 1; $b >= 0; $b--) {
                    $bt = is_array($tokens[$b]) ? $tokens[$b][1] : $tokens[$b];
                    if (is_array($tokens[$b]) && $tokens[$b][0] === T_WHITESPACE) {
                        break;
                    }
                    if (in_array($bt, ['=', '(', ',', ';', '{', '>'], true) && !str_ends_with($recv, ')') || $bt === ';') {
                        if (!($bt === '(' && str_starts_with($recv, ')'))) {
                            break;
                        }
                    }
                    $recv = $bt . $recv;
                }
                foreach (PDO_RECEIVERS as $r) {
                    if (str_ends_with($recv, $r)) {
                        $sink = $r . '->' . $tokens[$k][1];
                    }
                }
                $j = $k;
            }
        }
        if ($sink === null) {
            continue;
        }
        $open = $skip($j + 1);
        if (($tokens[$open] ?? null) !== '(') {
            continue;
        }
        $depth = 0;
        $text = '';
        $inString = false;
        for ($k = $open + 1; $k < $n; $k++) {
            $s = is_array($tokens[$k]) ? $tokens[$k][1] : $tokens[$k];
            $id = is_array($tokens[$k]) ? $tokens[$k][0] : null;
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
            if ($depth === 0 && ($s === ',' || $s === ')')) {
                break;
            }
            if ($s === '(' || $s === '[' || $s === '{' || $id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                $depth++;
            } elseif ($s === ')' || $s === ']' || $s === '}') {
                $depth--;
            }
            $text .= $s;
        }
        $out[] = ['line' => $t[2], 'expr' => trim((string) preg_replace('/\s+/', ' ', $text)), 'sink' => $sink];
    }
    return $out;
}

/**
 * Every assignment to a variable an ALLOW entry of $file names ($v = ..., $v .= ..., $v[] = ...,
 * $v += ..., foreach (... as $v)) must itself be built from literals and safe parts, so an
 * allowlisted builder cannot quietly start collecting request input.
 *
 * @return list<string> findings
 */
function builder_findings(string $file, string $code, array &$used): array
{
    if (isset(NO_BUILDER_CHECK[$file])) {
        return [];
    }
    // Followed back: entries that are a variable ($v, $v['k']) or implode() of one.
    $vars = [];
    foreach (array_keys(ALLOW[$file] ?? []) as $key) {
        if (preg_match('/^(\$[A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])*$/', $key, $m)
            || preg_match("/^implode\\('[^']*', (\\$[A-Za-z_][A-Za-z0-9_]*)\\)$/", $key, $m)) {
            $vars[$m[1]] = true;
        }
    }
    if ($vars === []) {
        return [];
    }
    $tokens = token_get_all($code);
    $n = count($tokens);
    $out = [];
    $foreachSource = null;
    $foreachLine = 0;
    for ($i = 0; $i < $n; $i++) {
        $t = $tokens[$i];
        if (is_array($t) && $t[0] === T_FOREACH) {
            // foreach (SOURCE as ...): remember SOURCE until the closing parenthesis.
            $j = $i + 1;
            while ($j < $n && $tokens[$j] !== '(') {
                $j++;
            }
            $depth = 0;
            $src = [];
            for ($k = $j + 1; $k < $n; $k++) {
                if ($depth === 0 && is_array($tokens[$k]) && $tokens[$k][0] === T_AS) {
                    break;
                }
                if (opens($tokens[$k])) {
                    $depth++;
                } elseif (closes($tokens[$k])) {
                    $depth--;
                }
                $src[] = $tokens[$k];
            }
            $foreachSource = ['src' => tokens_src($src), 'end' => null, 'as' => $k];
            $foreachLine = $t[2];
            $depth = 0;
            for ($e = $k; $e < $n; $e++) {
                if ($tokens[$e] === '(') {
                    $depth++;
                } elseif ($tokens[$e] === ')') {
                    if ($depth-- === 0) {
                        break;
                    }
                }
            }
            $foreachSource['end'] = $e;
            continue;
        }
        if (!is_array($t) || $t[0] !== T_VARIABLE || !isset($vars[$t[1]])) {
            continue;
        }
        if ($foreachSource !== null && $i > $foreachSource['as'] && $i < $foreachSource['end']) {
            [$v, $why] = verdict($file, $foreachSource['src'], $used);
            if ($v !== 'safe') {
                $out[] = sprintf('%s:%d foreach (%s as ... %s): %s is not a safe source for an allowlisted variable', $file, $foreachLine, $foreachSource['src'], $t[1], $why);
            }
            continue;
        }
        // Skip an index: $v[...] or $v[].
        $j = $i + 1;
        while ($j < $n && is_ws($tokens[$j])) {
            $j++;
        }
        while ($j < $n && $tokens[$j] === '[') {
            $depth = 0;
            for (; $j < $n; $j++) {
                if ($tokens[$j] === '[') {
                    $depth++;
                } elseif ($tokens[$j] === ']' && --$depth === 0) {
                    break;
                }
            }
            $j++;
            while ($j < $n && is_ws($tokens[$j])) {
                $j++;
            }
        }
        $op = $tokens[$j] ?? null;
        if (!($op === '=' || (is_array($op) && in_array($op[0], [T_CONCAT_EQUAL, T_PLUS_EQUAL, T_COALESCE_EQUAL], true)))) {
            continue;
        }
        $depth = 0;
        $inString = false;
        $rhs = [];
        for ($k = $j + 1; $k < $n; $k++) {
            $s = $tokens[$k];
            if ($inString) {
                if ($s === '"' || (is_array($s) && $s[0] === T_END_HEREDOC)) {
                    $inString = false;
                }
            } elseif ($s === '"' || (is_array($s) && $s[0] === T_START_HEREDOC)) {
                $inString = true;
            } elseif ($depth === 0 && ($s === ';' || $s === ',' || $s === ')' || $s === ']')) {
                break;
            } elseif (opens($s)) {
                $depth++;
            } elseif (closes($s)) {
                $depth--;
            }
            $rhs[] = $s;
        }
        [$v, $why] = verdict($file, tokens_src($rhs), $used);
        if ($v !== 'safe') {
            $out[] = sprintf('%s:%d %s %s %s: %s is not safe for an allowlisted variable', $file, $t[2], $t[1], is_array($op) ? $op[1] : $op, substr(tokens_text($rhs), 0, 120), $why);
        }
    }
    return $out;
}

$inventory = in_array('--inventory', $argv, true);
$problems = [];
foreach (SELF_TEST as [$expr, $want]) {
    $none = [];
    [$got] = verdict('(self-test)', $expr, $none);
    if ($got !== $want) {
        $problems[] = "self-test: {$expr} should be {$want}, the lint says {$got}";
    }
}
$used = [];
$rows = [];
$statements = 0;
$spliced = 0;

foreach (sql_lint_files($root) as $file) {
    $code = (string) file_get_contents($root . '/' . $file);
    $seen = [];
    foreach (sql_statements($code) as $st) {
        if (!$st['parts'] || !preg_match(SQL_WORDS, $st['sql'])) {
            continue;
        }
        $statements++;
        foreach ($st['parts'] as $p) {
            $key = $p['line'] . "\0" . $p['expr'];
            if (isset($seen[$key])) {
                continue;
            }
            $seen[$key] = true;
            $spliced++;
            [$v, $why] = verdict($file, $p['expr'], $used);
            $rows[] = [$file, $p['line'], $p['expr'], $v, $why];
            if ($v !== 'safe') {
                $problems[] = sprintf('%s:%d splices %s into SQL: %s', $file, $p['line'], $why, substr(trim((string) preg_replace('/\s+/', ' ', $st['sql'])), 0, 160));
            }
        }
    }
    foreach (builder_findings($file, $code, $used) as $finding) {
        $problems[] = $finding;
    }
    foreach (sink_arguments($code) as $arg) {
        [$v, $why] = verdict($file, $arg['expr'], $used);
        if ($v !== 'safe') {
            $problems[] = sprintf('%s:%d passes %s to %s', $file, $arg['line'], $why, $arg['sink']);
        } elseif ($why !== 'literal' && !str_starts_with($why, 'string of') && !str_starts_with($why, 'concatenation of')) {
            $key = $arg['line'] . "\0" . $arg['expr'];
            if (!isset($seen[$key])) {
                $rows[] = [$file, $arg['line'], $arg['expr'], $v, $why . ' (sink argument)'];
            }
        }
    }
}

foreach (ALLOW as $file => $entries) {
    foreach ($entries as $expr => $why) {
        if (trim($why) === '') {
            $problems[] = "ALLOW[{$file}][{$expr}] has no reason";
        }
        if (empty($used[$file][$expr])) {
            $problems[] = "ALLOW[{$file}][{$expr}] matches nothing any more: remove it";
        }
    }
}

if ($inventory) {
    foreach ($rows as [$file, $line, $expr, $v, $why]) {
        printf("%s:%d\t%s\t%s\t%s\n", $file, $line, $expr, $v, $why);
    }
}
foreach ($problems as $p) {
    echo $p, "\n";
}
printf("%d SQL strings with %d spliced parts checked, %d allowlist entries, %d findings.\n", $statements, $spliced, array_sum(array_map('count', ALLOW)), count($problems));
exit($problems ? 1 : 0);
