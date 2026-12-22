<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Checks that every statement on a tenant table is tied to a tenant. Runs inside
 * Database::prepared() for every statement outside Tenant::system().
 *
 * By default (TENANT_GUARD=enforce) an unscoped statement throws TenantScopeError before it runs,
 * and the error is written to the PHP error log and to storage/logs/tenant-guard.log. The emergency
 * switch TENANT_GUARD=log only writes each unscoped statement once (per call site) to that log
 * and lets it run, the phase 1 behaviour.
 *
 * The rule: every reference to a tenant table after FROM, JOIN, UPDATE or INTO is anchored by
 * `alias.tenant_id = @tenant`, by `alias.tenant_id = other.tenant_id` where `other` is anchored,
 * or, for an unaliased table, by a bare `tenant_id = @tenant`. An INSERT into a tenant table names
 * tenant_id in its column list. Comma joins are rejected, so every join has an ON to read.
 */
final class TenantGuard
{
    public const TABLES = [
        'api_keys', 'audit_log', 'custom_ports', 'exposure_findings', 'exposure_hosts', 'exposure_ports',
        'exposure_rules', 'ip_addresses', 'ip_group_members', 'ip_groups', 'ip_history', 'ip_tags',
        'notification_groups', 'notifications', 'ping_history', 'ping_targets', 'role_permissions', 'roles',
        'scan_assignments', 'scan_jobs', 'scan_observations', 'scanner_deploys', 'scanner_ip_perspectives',
        'scanner_nodes', 'scanner_perspectives', 'subnets', 'tags', 'tenant_settings', 'virtualizor_servers',
        'virtualizor_vps', 'users', 'user_totp', 'user_recovery_codes', 'webauthn_credentials', 'email_verifications',
        'email_login_codes', 'ip_requests', 'user_sessions', 'ip_services', 'ip_service_hosts', 'notification_outbox', 'notification_deliveries', 'oidc_providers', 'user_identities',
    ];

    public const LOG_FILE = 'storage/logs/tenant-guard.log';
    private const SEEN_DIR = 'storage/cache/tenant-guard';

    private const NOT_ALIAS = [
        'where', 'join', 'inner', 'left', 'right', 'cross', 'straight_join', 'natural', 'outer', 'on', 'using',
        'set', 'group', 'order', 'limit', 'having', 'union', 'values', 'value', 'select', 'for', 'lock', 'force',
        'use', 'ignore', 'partition', 'window', 'as', 'and', 'or', 'into', 'returning', 'when', 'then', 'else',
        'end', 'with', 'procedure', 'offset',
    ];

    /** @var array<string, string> SQL => '' when anchored, else what is unanchored */
    private static array $verdicts = [];

    /** @var array<string, true> */
    private static array $logged = [];

    public static function check(string $sql): void
    {
        if (Tenant::isSystem()) {
            return;
        }
        $bad = self::$verdicts[$sql] ??= (self::unanchored($sql) ?? '');
        if ($bad === '') {
            return;
        }
        if (self::mode() === 'log') {
            self::logOnce($bad, $sql);
            return;
        }
        $site = self::callSite();
        $msg = "unscoped {$bad} at {$site}: " . substr(trim((string) preg_replace('/\s+/', ' ', $sql)), 0, 300);
        error_log('TenantScopeError: ' . $msg);
        @file_put_contents(base_path(self::LOG_FILE), '[' . gmdate('Y-m-d H:i:s') . "] TenantScopeError: {$msg}\n", FILE_APPEND | LOCK_EX);
        throw new TenantScopeError($msg);
    }

    /** `enforce` (the default) or `log`, the emergency switch back to phase 1 behaviour. */
    public static function mode(): string
    {
        return strtolower(trim((string) env('TENANT_GUARD', 'enforce'))) === 'log' ? 'log' : 'enforce';
    }

    /** The first tenant table the statement does not tie to a tenant, or null when it is anchored. */
    public static function unanchored(string $sql): ?string
    {
        $s = self::normalize($sql);
        if (!preg_match_all('/\b(from|join|update|into)\s+([a-z_][a-z0-9_$]*)(?:\.([a-z_][a-z0-9_$]*))?/', $s, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return null;
        }

        $refs = [];
        foreach ($m as $match) {
            $keyword = $match[1][0];
            $offset = $match[0][1];
            $before = rtrim(substr($s, 0, $offset));
            if ($keyword === 'update' && str_ends_with($before, ' key')) {
                continue;
            }
            $qualified = isset($match[3]) && $match[3][0] !== '';
            if ($qualified && in_array($match[2][0], ['information_schema', 'mysql', 'performance_schema', 'sys'], true)) {
                continue;
            }
            $table = $qualified ? $match[3][0] : $match[2][0];
            $rest = substr($s, $offset + strlen($match[0][0]));
            if ($keyword === 'into') {
                if (!preg_match('/\b(insert|replace|ignore)$/', $before)) {
                    continue;
                }
                if (!in_array($table, self::TABLES, true)) {
                    continue;
                }
                if (!preg_match('/^\s*\(([^)]*)\)/', $rest, $cols) || !preg_match('/(^|[\s,])tenant_id\s*(,|$)/', trim($cols[1]))) {
                    return "{$table} (INSERT without tenant_id)";
                }
                continue;
            }
            $alias = null;
            if (preg_match('/^\s+(?:as\s+)?([a-z_][a-z0-9_]*)/', $rest, $a) && !in_array($a[1], self::NOT_ALIAS, true)) {
                $alias = $a[1];
                $rest = substr($rest, strlen($a[0]));
            }
            if (in_array($keyword, ['from', 'join'], true) && preg_match('/^\s*,\s*[a-z_(]/', $rest)) {
                return "comma join after {$table}";
            }
            if (in_array($table, self::TABLES, true)) {
                $refs[] = ['table' => $table, 'name' => $alias ?? $table, 'aliased' => $alias !== null];
            }
        }
        if (!$refs) {
            return null;
        }

        $anchored = [];
        foreach ($refs as $r) {
            $n = preg_quote($r['name'], '/');
            if (preg_match("/(?<![\\w.]){$n}\\.tenant_id\\s*=\\s*@tenant\\b|@tenant\\s*=\\s*{$n}\\.tenant_id\\b/", $s)) {
                $anchored[$r['name']] = true;
            }
        }
        do {
            $grew = false;
            foreach ($refs as $r) {
                if (isset($anchored[$r['name']])) {
                    continue;
                }
                $n = preg_quote($r['name'], '/');
                if (preg_match_all("/(?<![\\w.]){$n}\\.tenant_id\\s*=\\s*([a-z_][a-z0-9_]*)\\.tenant_id\\b|(?<![\\w.])([a-z_][a-z0-9_]*)\\.tenant_id\\s*=\\s*{$n}\\.tenant_id\\b/", $s, $pairs, PREG_SET_ORDER)) {
                    foreach ($pairs as $p) {
                        $other = ($p[1] ?? '') !== '' ? $p[1] : ($p[2] ?? '');
                        if ($other !== '' && isset($anchored[$other])) {
                            $anchored[$r['name']] = true;
                            $grew = true;
                            break;
                        }
                    }
                }
            }
        } while ($grew);

        $bare = preg_match_all('/(?<![\w.])tenant_id\s*=\s*@tenant\b|@tenant\s*=\s*tenant_id\b/', $s);
        $unaliased = array_filter($refs, static fn (array $r) => !$r['aliased'] && !isset($anchored[$r['name']]));
        if ($unaliased && $bare >= count($unaliased)) {
            foreach ($unaliased as $r) {
                $anchored[$r['name']] = true;
            }
        }

        foreach ($refs as $r) {
            if (!isset($anchored[$r['name']])) {
                return $r['table'];
            }
        }
        return null;
    }

    private static function normalize(string $sql): string
    {
        $s = (string) preg_replace("/'(?:[^'\\\\]|\\\\.|'')*'/s", "''", $sql);
        $s = (string) preg_replace('/"(?:[^"\\\\]|\\\\.)*"/s', '""', $s);
        $s = (string) preg_replace('!/\*.*?\*/!s', ' ', $s);
        $s = (string) preg_replace('/(--\s|#)[^\n]*/', ' ', $s);
        $s = str_replace('`', '', $s);
        return strtolower(trim((string) preg_replace('/\s+/', ' ', $s)));
    }

    private static function logOnce(string $bad, string $sql): void
    {
        $site = self::callSite();
        $flat = trim((string) preg_replace('/\s+/', ' ', $sql));
        $shape = (string) preg_replace('/\?(\s*,\s*\?)+/', '?+', $flat);
        $key = sha1($site . "\n" . $shape);
        if (isset(self::$logged[$key])) {
            return;
        }
        self::$logged[$key] = true;
        $dir = base_path(self::SEEN_DIR);
        if (!is_dir($dir)) {
            @mkdir($dir, 0770, true);
        }
        $marker = @fopen($dir . '/' . $key, 'x');
        if ($marker === false) {
            return;
        }
        fclose($marker);
        @file_put_contents(
            base_path(self::LOG_FILE),
            '[' . gmdate('Y-m-d H:i:s') . "] {$site} unscoped {$bad}: " . substr($shape, 0, 400) . "\n",
            FILE_APPEND | LOCK_EX
        );
    }

    private static function callSite(): string
    {
        $root = base_path() . '/';
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 12) as $frame) {
            $file = $frame['file'] ?? '';
            if ($file === '' || $file === __FILE__ || str_ends_with($file, '/Support/Database.php')) {
                continue;
            }
            return (str_starts_with($file, $root) ? substr($file, strlen($root)) : $file) . ':' . ($frame['line'] ?? 0);
        }
        return 'unknown';
    }
}
