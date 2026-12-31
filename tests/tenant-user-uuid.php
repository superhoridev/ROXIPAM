<?php

declare(strict_types=1);

/*
 * The immutable UUID of every tenant and user (schema version 18), over HTTP against the real app on
 * `php -S` (TENANT_GUARD enforcing) and a fresh database at the current schema:
 *
 *   code:      Uuid::v4() makes distinct RFC 4122 version 4 UUIDs; every INSERT into tenants or users
 *              names uuid, and only the migration ever updates it;
 *   creation:  the first admin, bin/create-admin.php, bin/tenant.php, POST /api/users and
 *              POST /api/tenants each give one; a uuid in the request is ignored;
 *   exposure:  /api/auth/me, /api/users, /api/tenants, /api/platform/users and tenant.php list --json
 *              show it; no other tenant's UUID ever reaches a tenant's own users;
 *   stability: updates, renames, moves, suspension, password, email, role and super-admin changes,
 *              sign-in with and without a second step and API keys leave it alone;
 *   database:  a duplicate, a NULL and a missing UUID are refused;
 *   upgrade:   on a version 17 database with users signed in, the first request migrates: the same
 *              session, API key, password and authenticator app keep working, every other column is
 *              unchanged; a database made by the real version 17 release (from git history) upgrades the same
 *              way, and that release runs on it again after --down 17.
 *
 *   scripts/check-tenant-user-uuid.sh   (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/tenant-user-uuid.php      (DB_DATABASE and <DB_DATABASE>_v17 must be missing or empty)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)), 'SESSION_LIFETIME' => '86400'];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Support\Migrator;
use App\Support\Totp;
use App\Support\Uuid;

const V4 = '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/';
const SUPPLIED = '11111111-2222-4333-8444-555555555555';
/** The last commit on main at schema version 17. */
const V17_COMMIT = '1751800';
const PASSWORD = 'tenant-user-uuid-pass-1';

$failures = [];
$checks = 0;
$ok = static function (bool $cond, string $msg) use (&$failures, &$checks): bool {
    $checks++;
    if (!$cond) {
        $failures[] = $msg;
        fwrite(STDOUT, "  FAIL {$msg}\n");
    }
    return $cond;
};
$step = static fn (string $s) => fwrite(STDOUT, "== {$s}\n");

$dbName = (string) env('DB_DATABASE', 'roxy_ipam');
$pdo = new PDO(
    sprintf('mysql:host=%s;port=%s;charset=utf8mb4', (string) env('DB_HOST', '127.0.0.1'), (string) env('DB_PORT', '3306')),
    (string) env('DB_USERNAME', 'root'),
    (string) env('DB_PASSWORD', ''),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
);
$oldDb = $dbName . '_v17';
foreach ([$dbName, $oldDb] as $schema) {
    $existing = (int) $pdo->query('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ' . $pdo->quote($schema))->fetchColumn();
    if ($existing > 0) {
        fwrite(STDERR, "Refusing to run: database `{$schema}` already has {$existing} tables. Point DB_DATABASE at a name where it and `<name>_v17` are missing or empty.\n");
        exit(1);
    }
}
$q = static function (string $sql, array $params = []) use ($pdo, $dbName): PDOStatement {
    $pdo->exec('USE `' . $dbName . '`');
    $st = $pdo->prepare($sql);
    $st->execute($params);
    return $st;
};
$sh = static function (string $command, ?string $stdin = null) use ($root, $appEnv): array {
    $prefix = '';
    foreach ($appEnv as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open('env ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$tmp = sys_get_temp_dir() . '/roxipam-tenant-user-uuid-' . getmypid();
@mkdir($tmp);
$procs = [];
register_shutdown_function(static function () use (&$procs, $tmp): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    exec('rm -rf ' . escapeshellarg($tmp));
});
$freePort = static function (): int {
    $s = stream_socket_server('tcp://127.0.0.1:0');
    $p = (int) substr((string) strrchr((string) stream_socket_get_name($s, false), ':'), 1);
    fclose($s);
    return $p;
};

// ---------------------------------------------------------------------------------------------
$step('Generator and code');
$made = array_map(static fn (): string => Uuid::v4(), range(1, 5000));
$ok(count(preg_grep(V4, $made)) === 5000 && count(array_unique($made)) === 5000, 'Uuid::v4() makes 5000 distinct version 4 UUIDs');
$inserts = 0;
foreach (['src', 'bin', 'public', 'scripts'] as $dir) {
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$root}/{$dir}", FilesystemIterator::SKIP_DOTS)) as $file) {
        if ($file->getExtension() !== 'php' || str_contains($file->getPathname(), 'node_modules')) {
            continue;
        }
        $code = (string) file_get_contents($file->getPathname());
        $rel = substr($file->getPathname(), strlen($root) + 1);
        preg_match_all('/INSERT (?:IGNORE )?INTO `?(?:tenants|users)`? \(([^)]*)\)/i', $code, $m);
        foreach ($m[1] as $columns) {
            $inserts++;
            $ok(preg_match('/\buuid\b/', $columns) === 1, "{$rel}: an INSERT INTO tenants or users without uuid ({$columns})");
        }
        $ok($rel === 'src/Support/Migrator.php' || preg_match('/\bSET\b[^\'";]*\buuid\b\s*=/i', $code) !== 1, "{$rel} updates a uuid");
    }
}
$ok($inserts >= 6, "the INSERT statements were found ({$inserts})");

$step('Install: the first admin (super-admin, tenant A)');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && str_contains($out, 'schema version ' . Migrator::VERSION), "migrate.php exited {$code}: " . trim(substr($out, -200))) || exit(1);
[$code, $out] = $sh('bin/create-admin.php uu-root', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();

$step('The app on php -S');
$port = $freePort();
$base = "http://localhost:{$port}";
$sessDir = "{$tmp}/sessions";
@mkdir($sessDir, 0700);
$envPrefix = '';
foreach ($appEnv + ['PHP_CLI_SERVER_WORKERS' => '6', 'APP_URL' => $base] as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
}
$procs[] = proc_open('exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -d session.save_path=' . escapeshellarg($sessDir) . ' -S localhost:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']], $pa, $root);
for ($i = 0; $i < 100 && !@fsockopen('localhost', $port); $i++) {
    usleep(100_000);
}

/** One browser: its own cookie jar. $form posts urlencoded fields; $json posts JSON with the XHR header. */
$client = static function (array $baseHeaders = []) use ($base): object {
    return new class ($base, $baseHeaders) {
        public ?string $cookie = null;
        public function __construct(private string $base, private array $headers)
        {
        }
        public function req(string $method, string $path, mixed $body = null, bool $json = true): array
        {
            $h = $this->headers;
            if ($json) {
                $h[] = 'X-Requested-With: XMLHttpRequest';
            }
            if ($this->cookie !== null) {
                $h[] = 'Cookie: ' . $this->cookie;
            }
            $content = null;
            if ($body !== null) {
                $h[] = $json ? 'Content-Type: application/json' : 'Content-Type: application/x-www-form-urlencoded';
                $content = $json ? json_encode($body) : http_build_query($body);
            }
            $started = microtime(true);
            $resp = @file_get_contents($this->base . $path, false, stream_context_create(['http' => [
                'method' => $method, 'header' => implode("\r\n", $h), 'content' => $content, 'ignore_errors' => true, 'timeout' => 60, 'follow_location' => 0,
            ]]));
            $status = 0;
            $hdrs = [];
            foreach ($http_response_header ?? [] as $line) {
                if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
                    $status = (int) $m[1];
                } elseif (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $hdrs[strtolower(trim($k))] = trim($v);
                    if (strtolower(trim($k)) === 'set-cookie' && preg_match('/^([^=;]+=[^;]+)/', trim($v), $m)) {
                        $this->cookie = $m[1];
                    }
                }
            }
            return ['status' => $status, 'json' => json_decode((string) $resp, true), 'body' => (string) $resp, 'location' => $hdrs['location'] ?? null, 'secs' => microtime(true) - $started];
        }
        public function csrf(string $path = '/login'): string
        {
            $r = $this->req('GET', $path, null, false);
            return preg_match('/name="csrf" value="([^"]+)"/', $r['body'], $m) ? html_entity_decode($m[1]) : '';
        }
        /** The /login form: returns the answer to the password step. */
        public function login(string $user, string $password = PASSWORD, string $next = '/'): array
        {
            $csrf = $this->csrf('/login' . ($next !== '/' ? '?next=' . rawurlencode($next) : ''));
            return $this->req('POST', '/login', ['csrf' => $csrf, 'username' => $user, 'password' => $password] + ($next !== '/' ? ['next' => $next] : []), false);
        }
        public function code(string $code, string $field = 'code'): array
        {
            $csrf = $this->csrf('/login/2fa');
            return $this->req('POST', '/login/2fa', ['csrf' => $csrf, $field => $code], false);
        }
    };
};
$resetThrottle = static fn () => $q('DELETE FROM auth_throttle');
$as = static function (string $name, array $headers = []) use ($client, $ok, $resetThrottle): object {
    $resetThrottle();
    $c = $client($headers);
    $r = $c->login($name);
    $ok($r['status'] === 303 && $r['location'] === '/', "{$name} signs in ({$r['status']} {$r['location']})");
    return $c;
};
$get = static fn (object $c, string $path): array => $c->req('GET', $path)['json'] ?? [];
$find = static fn (array $rows, string $key, mixed $value): array => array_values(array_filter($rows, static fn ($r) => ($r[$key] ?? null) === $value))[0] ?? [];

// ---------------------------------------------------------------------------------------------
$step('Creation: every path gives a UUID, a client cannot choose one');
$root1 = $as('uu-root');
$B = $root1->req('POST', '/api/tenants', ['name' => 'Tenant B', 'slug' => 'tenant-b', 'domain' => 'b.example.net', 'uuid' => SUPPLIED]);
$ok($B['status'] === 201 && preg_match(V4, (string) $B['json']['tenant']['uuid']) === 1 && $B['json']['tenant']['uuid'] !== SUPPLIED, 'POST /api/tenants ignores a uuid in the body: ' . $B['body']) || exit(1);
$tB = (int) $B['json']['tenant']['id'];
[$code, $out] = $sh('bin/tenant.php create tenant-c ' . escapeshellarg('Tenant C'));
$ok($code === 0, 'tenant.php create: ' . trim($out));
$mk = static function (object $c, string $name, string $role, array $more = []) use ($ok): array {
    $r = $c->req('POST', '/api/users', ['username' => $name, 'password' => PASSWORD, 'role' => $role, 'uuid' => SUPPLIED] + $more);
    $ok($r['status'] === 201 && preg_match(V4, (string) ($r['json']['uuid'] ?? '')) === 1 && $r['json']['uuid'] !== SUPPLIED, "POST /api/users ignores a uuid in the body and answers the new one: {$r['body']}");
    return $r['json'];
};
$ann = $mk($root1, 'ann', 'admin');
$vera = $mk($root1, 'vera', 'viewer');
$mover = $mk($root1, 'mover', 'viewer');
$ok($root1->req('POST', '/api/tenants/switch', ['tenant_id' => $tB])['status'] === 200, 'the super-admin opens tenant B');
$bob = $mk($root1, 'bob', 'admin');
$root1->req('POST', '/api/tenants/switch', ['tenant_id' => $tA]);
[$code, $out] = $sh('bin/create-admin.php uu-second', PASSWORD . "\n");
$ok($code === 0, 'create-admin.php adds a second admin: ' . trim($out));
$uuids = static fn (): array => [
    'tenants' => $q('SELECT id, uuid FROM tenants ORDER BY id')->fetchAll(PDO::FETCH_KEY_PAIR),
    'users' => $q('SELECT id, uuid FROM users ORDER BY id')->fetchAll(PDO::FETCH_KEY_PAIR),
];
$allV4 = static function (array $u): bool {
    $all = array_merge(...array_values($u));
    return count($all) > 0 && count(array_unique($all)) === count($all) && count(preg_grep(V4, array_map('strval', $all))) === count($all);
};
$first = $uuids();
$ok(count($first['tenants']) === 3 && count($first['users']) === 6 && $allV4($first), 'three tenants and six users, each with its own version 4 UUID: ' . json_encode($first));

// ---------------------------------------------------------------------------------------------
$step('Exposure: read-only, and never another tenant\'s');
$rootId = (int) $q("SELECT id FROM users WHERE username = 'uu-root'")->fetchColumn();
$me = $get($root1, '/api/auth/me');
$ok(($me['uuid'] ?? '') === $first['users'][$rootId] && ($me['tenant']['uuid'] ?? '') === $first['tenants'][$tA], 'GET /api/auth/me carries the user\'s and the acting tenant\'s UUID: ' . json_encode($me));
$list = $get($root1, '/api/tenants')['tenants'] ?? [];
$ok(array_column($list, 'uuid', 'id') == $first['tenants'], 'GET /api/tenants carries every UUID');
$ok(array_column($get($root1, '/api/platform/users')['users'] ?? [], 'uuid', 'id') == $first['users'], 'GET /api/platform/users carries every UUID');
[, $out] = $sh('bin/tenant.php list --json');
$ok(array_column(json_decode($out, true) ?: [], 'uuid', 'id') == $first['tenants'], 'tenant.php list --json carries every UUID');
$bobC = $as('bob', ['Host: b.example.net']);
$annC = $as('ann');
$veraC = $as('vera');
$mine = static fn (int $t): array => $q('SELECT id, uuid FROM users WHERE tenant_id = ?', [$t])->fetchAll(PDO::FETCH_KEY_PAIR);
$ok(array_column($get($bobC, '/api/users'), 'uuid', 'id') == $mine($tB) && array_column($get($annC, '/api/users'), 'uuid', 'id') == $mine($tA), 'GET /api/users carries the UUIDs of that tenant\'s users');
$bMe = $get($bobC, '/api/auth/me');
$ok(($bMe['uuid'] ?? '') === $bob['uuid'] && ($bMe['tenant']['uuid'] ?? '') === $first['tenants'][$tB], 'tenant B\'s admin sees his own and his tenant\'s');
$foreign = array_diff(array_merge($first['tenants'], $first['users']), [$first['tenants'][$tB], $bob['uuid']]);
$seen = '';
foreach (['/api/auth/me', '/api/users', '/api/roles', '/api/audit', '/api/apikeys', '/api/domains', '/api/dashboard', '/api/settings', '/api/branding', '/api/tenants', '/api/platform/users', '/api/tenants/' . $tA . '/movable'] as $path) {
    $seen .= $bobC->req('GET', $path)['body'];
}
$ok(array_filter($foreign, static fn (string $u) => str_contains($seen, $u)) === [], 'no UUID of another tenant or its users reaches tenant B\'s admin');
$ok($bobC->req('GET', '/api/tenants')['status'] === 403 && $bobC->req('GET', '/api/platform/users')['status'] === 403 && $bobC->req('PUT', '/api/users/' . $ann['id'], ['role' => 'viewer'])['status'] === 404, 'the platform lists stay super-admin only and another tenant\'s user a 404');
$ok($veraC->req('GET', '/api/users')['status'] === 403 && ($get($veraC, '/api/auth/me')['uuid'] ?? '') === $vera['uuid'], 'a viewer still cannot list users, and knows its own UUID');
$anon = $client()->req('GET', '/api/auth/me');
$ok($anon['status'] === 401 && !str_contains($anon['body'], 'uuid'), 'signed out: 401, no UUID');

// ---------------------------------------------------------------------------------------------
$step('Stability: nothing changes a UUID');
$same = static function (string $what) use ($uuids, $first, $ok): void {
    $now = $uuids();
    $ok(array_intersect_key($now['users'], $first['users']) === $first['users'] && array_intersect_key($now['tenants'], $first['tenants']) === $first['tenants'], "{$what} leaves every UUID alone: " . json_encode($now));
};
$r = $annC->req('PUT', '/api/users/' . $vera['id'], ['uuid' => SUPPLIED, 'role' => 'operator', 'email' => 'vera@example.com', 'password' => PASSWORD . '-2']);
$ok($r['status'] === 200 && $q('SELECT role FROM users WHERE id = ?', [$vera['id']])->fetchColumn() === 'operator', 'PUT /api/users/{id} with a uuid changes the rest: ' . $r['body']);
$same('PUT /api/users/{id} with a uuid');
$r = $root1->req('PUT', '/api/tenants/' . $tB, ['uuid' => SUPPLIED, 'name' => 'Tenant B renamed', 'scan_any_target' => true]);
$ok($r['status'] === 200 && $r['json']['tenant']['name'] === 'Tenant B renamed' && $r['json']['tenant']['uuid'] === $first['tenants'][$tB], 'PUT /api/tenants/{id} with a uuid renames and answers the old UUID: ' . $r['body']);
$same('PUT /api/tenants/{id} with a uuid');
$ok($root1->req('POST', "/api/tenants/{$tB}/suspend", ['uuid' => SUPPLIED])['status'] === 200 && $root1->req('POST', "/api/tenants/{$tB}/resume", [])['status'] === 200, 'suspend and resume');
$same('suspending and resuming');
$r = $root1->req('POST', '/api/tenants/move', ['from' => $tA, 'to' => $tB, 'users' => [$mover['id']], 'uuid' => SUPPLIED, 'dry_run' => false]);
$ok($r['status'] === 200 && (int) $q('SELECT tenant_id FROM users WHERE id = ?', [$mover['id']])->fetchColumn() === $tB, 'a user moves to tenant B: ' . substr($r['body'], 0, 200));
$same('moving a user to another tenant');
$ok($root1->req('PUT', '/api/platform/users/' . $ann['id'] . '/super-admin', ['is_super_admin' => true, 'uuid' => SUPPLIED])['status'] === 200
    && $root1->req('PUT', '/api/platform/users/' . $ann['id'] . '/super-admin', ['is_super_admin' => false])['status'] === 200, 'promote and demote');
$same('promoting and demoting a super-admin');
$r = $annC->req('PUT', '/api/auth/password', ['currentPassword' => PASSWORD, 'newPassword' => PASSWORD . '-ann', 'uuid' => SUPPLIED]);
$ok($r['status'] === 200 && $annC->req('PUT', '/api/auth/password', ['currentPassword' => PASSWORD . '-ann', 'newPassword' => PASSWORD])['status'] === 200, 'the password changes and changes back: ' . $r['body']);
[$code, $out] = $sh('bin/create-admin.php uu-second', PASSWORD . "\n");
$ok($code === 0, 'create-admin.php resets a password: ' . trim($out));
$same('changing and resetting passwords');
$secret = (string) ($annC->req('POST', '/api/auth/totp/setup', ['password' => PASSWORD])['json']['secret'] ?? '');
$r = $annC->req('POST', '/api/auth/totp/enable', ['code' => Totp::code($secret, Totp::step())]);
$ok($r['status'] === 200, 'an authenticator app is set up: ' . $r['status']);
$codes = $r['json']['recovery_codes'] ?? [];
$second = static function () use ($client, $resetThrottle, &$codes): array {
    $resetThrottle();
    $c = $client();
    $r = $c->login('ann');
    $before = $c->req('GET', '/api/auth/me')['status'];
    return [$r['location'], $before, $c->code((string) array_shift($codes), 'recovery_code')['status'], $c->req('GET', '/api/auth/me')];
};
[$loc, $before, $st, $r] = $second();
$ok($loc === '/login/2fa' && $before === 401 && $st === 303 && ($r['json']['uuid'] ?? '') === $ann['uuid'], 'signing in with a second step works as before');
$as('mover', ['Host: b.example.net']);
$annC->req('POST', '/api/auth/logout', []);
$annC = $client();
$resetThrottle();
$annC->login('ann');
$annC->code((string) array_shift($codes), 'recovery_code');
$key = (string) ($annC->req('POST', '/api/apikeys', ['name' => 'script', 'password' => PASSWORD])['json']['key'] ?? '');
$byKey = static fn (): array => $client(['X-Api-Key: ' . $key])->req('GET', '/api/auth/me');
$ok($byKey()['status'] === 200 && $byKey()['json']['uuid'] === $ann['uuid'] && $byKey()['json']['tenant']['uuid'] === $first['tenants'][$tA], 'an API key names its user\'s and tenant\'s UUID');
$same('signing in and out, with a second step and with a key');

// ---------------------------------------------------------------------------------------------
$step('The database refuses a duplicate, a NULL and a missing UUID');
$refused = static function (string $sql, array $params) use ($q): string {
    try {
        $q($sql, $params);
        return '';
    } catch (PDOException $e) {
        return $e->getMessage();
    }
};
$userSql = 'INSERT INTO users (tenant_id, username, password_hash, uuid) VALUES (?, ?, ?, ?)';
$ok(str_contains($refused($userSql, [$tA, 'dup', 'x', $ann['uuid']]), 'uniq_users_uuid'), 'a second user with a UUID in use');
$ok(str_contains($refused("INSERT INTO tenants (slug, name, uuid) VALUES ('dup', 'Dup', ?)", [$first['tenants'][$tB]]), 'uniq_tenants_uuid'), 'a second tenant with a UUID in use');
$ok(str_contains($refused($userSql, [$tA, 'nul', 'x', null]), 'cannot be null'), 'a user with a NULL UUID');
$ok(str_contains($refused('INSERT INTO users (tenant_id, username, password_hash) VALUES (?, ?, ?)', [$tA, 'none', 'x']), "doesn't have a default value"), 'a user without a UUID');
$same('every refusal');

// ---------------------------------------------------------------------------------------------
$step('Upgrade from version 17 with users signed in: the first request migrates');
/** Every column but uuid of every row, per table; what a request or a sign-in itself writes is left out. */
$rows = static function (array $skipTables = []) use ($q, $dbName): array {
    $out = [];
    foreach ($q("SELECT TABLE_NAME AS t FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_TYPE = 'BASE TABLE'", [$dbName])->fetchAll(PDO::FETCH_COLUMN) as $t) {
        if (in_array($t, $skipTables, true)) {
            continue;
        }
        $data = array_map(static fn (array $r): array => array_diff_key($r, ['uuid' => 1, 'last_used' => 1, 'last_seen_at' => 1]), $q("SELECT * FROM `{$t}`")->fetchAll());
        sort($data);
        $out[$t] = $data;
    }
    return $out;
};
$version = static fn (): int => (int) $q("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn();
$columnsOf = static fn (string $schema): array => $q("SELECT CONCAT_WS(' ', TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, '-')) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? ORDER BY 1", [$schema])->fetchAll(PDO::FETCH_COLUMN);
$before = $rows(['schema_meta']);
[$code, $out] = $sh('database/migrate.php --down 17');
$ok($code === 0 && $version() === 17 && $rows(['schema_meta']) === $before, '--down 17 removes the UUIDs and nothing else: ' . trim($out));
$v17Columns = $columnsOf($dbName);
$r = $annC->req('GET', '/api/auth/me');
$up = $uuids();
$ok($r['status'] === 200 && $r['json']['username'] === 'ann' && $version() === Migrator::VERSION, "the open session's next request migrates and is answered ({$r['status']}, version {$version()})");
$ok($r['json']['uuid'] === $up['users'][$ann['id']] && $allV4($up), 'with a new version 4 UUID for every tenant and user');
$ok(array_keys($up['users']) === array_keys($uuids()['users']) && $rows(['schema_meta']) === $before, 'every id and every other column of every table is unchanged');
$ok($byKey()['status'] === 200 && ($byKey()['json']['uuid'] ?? '') === $up['users'][$ann['id']], 'the API key works');
$ok($get($bobC, '/api/auth/me')['username'] === 'bob', 'tenant B\'s session goes on');
[$loc, $before2, $st, $r] = $second();
$ok($loc === '/login/2fa' && $before2 === 401 && $st === 303 && $r['status'] === 200, 'the password and the second step work');
$as('mover', ['Host: b.example.net']);
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && $uuids() === $up && !str_contains($out, 'uuid') && !str_contains($out, 'a UUID'), 'migrate.php again changes no UUID');

$step('Upgrade of a database made by the real version 17 release');
$release = "{$tmp}/v17";
exec('mkdir ' . escapeshellarg($release) . ' && git -C ' . escapeshellarg($root) . ' archive ' . V17_COMMIT . ' 2>/dev/null | tar -x -C ' . escapeshellarg($release) . ' 2>/dev/null');
if (!is_file("{$release}/database/migrate.php")) {
    echo '  skip commit ' . V17_COMMIT . " is not in this checkout\n";
} else {
    exec('cp -r ' . escapeshellarg("{$root}/vendor") . ' ' . escapeshellarg($release));
    $php = static function (string $dir, string $command, string $stdin = '') use ($oldDb): array {
        exec('cd ' . escapeshellarg($dir) . ' && printf %s ' . escapeshellarg($stdin) . ' | DB_DATABASE=' . escapeshellarg($oldDb) . ' ' . escapeshellarg(PHP_BINARY) . " {$command} 2>&1", $lines, $code);
        return [$code, implode("\n", $lines)];
    };
    [$code, $out] = $php($release, 'database/migrate.php');
    $ok($code === 0 && str_contains($out, 'schema version 17'), "the version 17 release sets up its database: {$out}");
    $ok($columnsOf($oldDb) === $v17Columns, '--down 17 leaves exactly the columns version 17 has: ' . json_encode([array_values(array_diff($columnsOf($oldDb), $v17Columns)), array_values(array_diff($v17Columns, $columnsOf($oldDb)))]));
    [$code, $out] = $php($release, 'bin/create-admin.php old-root', PASSWORD . "\n");
    $ok($code === 0, "its first admin: {$out}");
    foreach (['four', 'nine'] as $slug) {
        [$code, $out] = $php($release, "bin/tenant.php create {$slug} {$slug}");
        $ok($code === 0, "its tenant {$slug}: {$out}");
    }
    $q("INSERT INTO `{$oldDb}`.users (id, tenant_id, username, password_hash) SELECT 100 + 3 * seq, (SELECT id FROM `{$oldDb}`.tenants ORDER BY id LIMIT 1), CONCAT('user', seq), SHA2(seq, 256) FROM seq_1_to_500");
    $read = static fn (string $t): array => $q("SELECT * FROM `{$oldDb}`.`{$t}` ORDER BY id")->fetchAll();
    $was = ['tenants' => $read('tenants'), 'users' => $read('users')];
    $ok(count($was['tenants']) === 3 && count($was['users']) === 501 && !isset($was['users'][0]['uuid']), 'three tenants and 501 users without a UUID');
    [$code, $out] = $php($root, 'database/migrate.php');
    $now = ['tenants' => $read('tenants'), 'users' => $read('users')];
    $strip = static fn (array $rows): array => array_map(static fn (array $r): array => array_diff_key($r, ['uuid' => 1]), $rows);
    $ok($code === 0 && array_map($strip, $now) === $was, "all keep their ids and every column (exit {$code}): " . substr($out, -200));
    $ok($allV4(array_map(static fn (array $rows): array => array_column($rows, 'uuid'), $now)), 'and each has its own version 4 UUID');
    $ok($columnsOf($oldDb) === $columnsOf($dbName), 'the result has the columns of a fresh install');
    [$code, $out] = $php($root, 'database/migrate.php --down 17');
    [$oldCode, $oldOut] = $php($release, 'bin/create-admin.php old-second', PASSWORD . "\n");
    $ok($code === 0 && $oldCode === 0 && array_slice($read('users'), 0, 501) === $was['users'], "after --down 17 the version 17 release works on it again: {$out} {$oldOut}");
    $pdo->exec("DROP DATABASE `{$oldDb}`");
}

$errors = array_filter(file("{$tmp}/app.log") ?: [], static fn ($l) => preg_match('/PHP (Fatal|Warning|Notice|Deprecated)|TenantScopeError|\[500\]/', $l));
$ok($errors === [], 'no PHP error, 500 or tenant guard error in the app log: ' . implode(' | ', array_slice($errors, 0, 3)));
fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
