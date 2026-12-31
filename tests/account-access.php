<?php

declare(strict_types=1);

/*
 * Account and access: custom roles on accounts, API keys, the per-tenant sign-in policy (required
 * two-factor sign-in, session lifetime) and the list of signed-in sessions, over HTTP against the real
 * app on `php -S` (TENANT_GUARD enforcing) and a fresh database at the current schema:
 *
 *   roles:    a custom role can be given to a user and its permissions apply at once; unknown and
 *             another tenant's roles are refused; a delegated user manager cannot give out, or manage an
 *             account of, a role that can do more than their own; the only admin cannot be demoted;
 *   keys:     created with the password, shown once, stored as a hash, listed, revoked at once, kept in
 *             the list as revoked; revoking twice is a 404; without the permission everything is a 403;
 *   policy:   off, admins, all, clients on or off, email codes counted or not, days of grace; a session
 *             that owes a second step reaches only what sets one up (403 with two_factor_setup_required
 *             on the API, a redirect on pages); an account that has one signs in again with it; one whose only
 *             factor is a passkey is refused the password alone; API keys are not affected; admins only,
 *             per tenant, checked and audited; a shorter session lifetime ends open sessions;
 *   sessions: listed with device, address and method; one or all others signed out by the user or an
 *             admin, effective at the next request and on an open live stream; a password change signs the
 *             others out; sessions from before the register are adopted, unless revoked since; nothing
 *             usable is stored or listed; other users and tenants stay out of reach.
 *
 *   scripts/check-account-access.sh   (throwaway MariaDB in Docker, MARIADB_IMAGE; also the Chromium render check)
 *   php tests/account-access.php      (DB_* must point at a missing or empty database)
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

use App\Support\Database;
use App\Support\Migrator;
use App\Support\Sessions;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Support\Totp;
use App\Support\Uuid;

const PASSWORD = 'account-access-pass-1';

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
$existing = (int) $pdo->query('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ' . $pdo->quote($dbName))->fetchColumn();
if ($existing > 0) {
    fwrite(STDERR, "Refusing to run: database `{$dbName}` already has {$existing} tables. Point DB_DATABASE at a missing or empty database.\n");
    exit(1);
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
$tmp = sys_get_temp_dir() . '/roxipam-account-access-' . getmypid();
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
$step('Install: admin (super-admin, tenant A), tenant B, users');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && str_contains($out, 'schema version ' . Migrator::VERSION), "migrate.php exited {$code}: " . trim(substr($out, -200))) || exit(1);
[$code, $out] = $sh('bin/create-admin.php aa-root', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
Tenant::system(static fn () => Database::run('INSERT INTO domains (tenant_id, domain, is_primary) VALUES (?, ?, 1)', [$tB, 'b.example.net']));
$hash = password_hash(PASSWORD, PASSWORD_BCRYPT, ['cost' => 4]);
$addUser = static fn (int $t, string $name, string $role = 'viewer') => (int) Tenant::run($t, static fn () => Database::run(
    'INSERT INTO users (uuid, tenant_id, username, password_hash, role) VALUES (?, @tenant, ?, ?, ?)', [Uuid::v4(), $name, $hash, $role]
)->lastInsertRowid);
$ids = [];
foreach (['ann' => 'admin', 'olga' => 'operator', 'vera' => 'viewer', 'carl' => 'client', 'nils' => 'viewer', 'pia' => 'viewer'] as $name => $role) {
    $ids[$name] = $addUser($tA, $name, $role);
}
$ids['bob'] = $addUser($tB, 'bob', 'admin');
$ids['ben'] = $addUser($tB, 'ben', 'viewer');
$ids['aa-root'] = (int) $q("SELECT id FROM users WHERE username = 'aa-root'")->fetchColumn();
$user = static fn (string $name) => $q('SELECT * FROM users WHERE username = ?', [$name])->fetch();
$audits = static fn (string $action, int $t) => array_map(static fn (array $r) => $r + ['json' => json_decode((string) $r['details'], true)],
    $q('SELECT * FROM audit_log WHERE action = ? AND tenant_id = ? ORDER BY id DESC', [$action, $t])->fetchAll());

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
$bHost = ['Host: b.example.net'];
/** A signed-in browser of $name; the password must be enough. */
$as = static function (string $name, array $headers = []) use ($client, $ok, $resetThrottle): object {
    $resetThrottle();
    $c = $client($headers);
    $r = $c->login($name);
    $ok($r['status'] === 303, "{$name} signs in ({$r['status']} {$r['location']})");
    return $c;
};
$me = static fn (object $c): int => $c->req('GET', '/api/auth/me')['status'];
$sessFile = static fn (object $c): string => $sessDir . '/sess_' . substr((string) $c->cookie, strpos((string) $c->cookie, '=') + 1);

// ---------------------------------------------------------------------------------------------
$step('Custom roles on accounts');
$ann = $as('ann');
$r = $ann->req('POST', '/api/acl/roles', ['label' => 'Night Shift <b>"x"</b>']);
$night = (string) ($r['json']['name'] ?? '');
$ok($r['status'] === 200 && preg_match('/^[a-z0-9_]+$/', $night) === 1, "a role with markup in its label gets a plain name: {$night}");
$r = $ann->req('PUT', '/api/users/' . $ids['nils'], ['role' => $night]);
$ok($r['status'] === 200 && $user('nils')['role'] === $night, 'an admin gives a user the custom role: ' . $r['body']);
$a = $audits('user.update', $tA)[0];
$ok(($a['json']['role'] ?? '') === $night && ($a['json']['role_from'] ?? '') === 'viewer', 'audited with the role before: ' . $a['details']);
$row = array_values(array_filter($ann->req('GET', '/api/users')['json'], static fn ($u) => $u['username'] === 'nils'))[0];
$ok($row['role'] === $night && $row['role_label'] === 'Night Shift <b>"x"</b>', 'the users list carries its label');
$nils = $as('nils');
$denied = [];
foreach (['/api/subnets', '/api/ips/all', '/api/scans', '/api/users', '/api/settings', '/api/audit', '/api/history/recent', '/api/apikeys', '/api/notifications', '/api/roles', '/api/settings/sign-in-policy'] as $p) {
    $denied[$p] = $nils->req('GET', $p)['status'];
}
$ok(array_unique(array_values($denied)) === [403], 'a new custom role can read nothing: ' . json_encode($denied));
$r = $nils->req('GET', '/api/dashboard');
$act = $nils->req('GET', '/api/dashboard/activity');
$ok($r['status'] === 200 && ($r['json']['subnet_usage'] ?? null) === [] && array_key_exists('services', $r['json']) && $r['json']['services'] === null && $r['json']['exposure'] === null && $act['status'] === 200 && $act['json'] === [], 'its dashboard opens, without the lists it may not see: ' . substr($r['body'], 0, 200));
$r = $nils->req('GET', '/', null, false);
$ok($r['status'] === 200, 'and so does the dashboard page');
$ok($nils->req('GET', '/subnets', null, false)['status'] !== 200, 'but the Subnets page does not');
$perms = $ann->req('GET', '/api/acl')['json']['matrix'][$night];
$perms['subnets']['read'] = true;
$r = $ann->req('POST', '/api/acl/save', ['role' => $night, 'permissions' => $perms]);
$a = $audits('acl.update', $tA)[0];
$ok($r['status'] === 200 && $a['json'] === ['granted' => ['subnets:read'], 'removed' => []], 'granting subnets read is audited as exactly that: ' . $a['details']);
$ok($nils->req('GET', '/api/subnets')['status'] === 200 && $nils->req('POST', '/api/subnets', ['cidr' => '198.51.100.0/24', 'name' => 'x'])['status'] === 403, 'and applies at once: read, not write');
foreach (['no-such-role', 'ADMIN', ['admin'], $night . ' '] as $bad) {
    $r = $ann->req('PUT', '/api/users/' . $ids['vera'], ['role' => $bad]);
    $ok($r['status'] === 400 && $user('vera')['role'] === 'viewer', 'role ' . json_encode($bad) . " is refused ({$r['status']})");
}
$bob = $as('bob', $bHost);
$r = $bob->req('PUT', '/api/users/' . $ids['ben'], ['role' => $night]);
$ok($r['status'] === 400 && $user('ben')['role'] === 'viewer', "another tenant's role is refused: " . $r['body']);
$r = $ann->req('DELETE', '/api/acl/roles/' . $night);
$ok($r['status'] === 400, 'a role in use cannot be deleted: ' . $r['body']);
$r = $bob->req('PUT', '/api/users/' . $ids['bob'], ['role' => 'viewer']);
$ok($r['status'] === 400 && $user('bob')['role'] === 'admin', 'the only admin of an organisation cannot be demoted: ' . $r['body']);
$r = $ann->req('POST', '/api/users', ['username' => 'nora', 'password' => PASSWORD, 'role' => $night]);
$ok($r['status'] === 201 && $user('nora')['role'] === $night, "a user can be created with it ({$r['status']})");

$step('Roles: a delegated user manager stays inside their own role');
$ann->req('POST', '/api/acl/roles', ['label' => 'Help Desk']);
$perms = $ann->req('GET', '/api/acl')['json']['matrix']['help_desk'];
$perms['users'] = ['read' => true, 'write' => true, 'execute' => false];
$perms['subnets']['read'] = true;
$ann->req('POST', '/api/acl/save', ['role' => 'help_desk', 'permissions' => $perms]);
$ids['hugo'] = $addUser($tA, 'hugo', 'help_desk');
$hugo = $as('hugo');
$roles = array_column($hugo->req('GET', '/api/roles')['json']['roles'], 'assignable', 'name');
$ok($roles[$night] === true && $roles['help_desk'] === true && $roles['admin'] === false && $roles['operator'] === false, 'GET /api/roles says what they may give out: ' . json_encode($roles));
$ok($hugo->req('PUT', '/api/users/' . $ids['nils'], ['role' => 'help_desk'])['status'] === 200, 'they can give out their own role');
$ann->req('PUT', '/api/users/' . $ids['nils'], ['role' => $night]);
foreach (['operator', 'admin'] as $role) {
    $r = $hugo->req('PUT', '/api/users/' . $ids['nils'], ['role' => $role]);
    $ok($r['status'] === 403 && $user('nils')['role'] === $night, "but not {$role}: " . $r['body']);
    $ok($hugo->req('POST', '/api/users', ['username' => "h-{$role}", 'password' => PASSWORD, 'role' => $role])['status'] === 403, "nor create one as {$role}");
}
$r = $hugo->req('PUT', '/api/users/' . $ids['olga'], ['password' => 'taken-over-1']);
$ok($r['status'] === 403 && password_verify(PASSWORD, $user('olga')['password_hash']), "nor take over an operator's account by its password: " . $r['body']);
$ok($hugo->req('DELETE', '/api/users/' . $ids['olga'])['status'] === 403 && $user('olga') !== false, 'nor delete it');
$ok($hugo->req('PUT', '/api/users/' . $ids['hugo'], ['role' => $night])['status'] === 403, 'nor change their own role');
$ok($hugo->req('GET', '/api/users/' . $ids['nils'] . '/sessions')['status'] === 403, 'nor see anyone\'s sessions: that takes an admin');

// ---------------------------------------------------------------------------------------------
$step('API keys');
$r = $ann->req('POST', '/api/apikeys', ['name' => 'no password']);
$ok($r['status'] === 403, "a key needs the password ({$r['status']})");
$resetThrottle();
$hostile = '<img src=x onerror="window.__xss=1">';
$r = $ann->req('POST', '/api/apikeys', ['name' => $hostile, 'password' => PASSWORD]);
$key = (string) ($r['json']['key'] ?? '');
$keyId = (int) ($r['json']['id'] ?? 0);
$ok($r['status'] === 201 && str_starts_with($key, 'roxy_') && $r['json']['name'] === $hostile, 'created and shown: ' . $r['status']);
$ok($q('SELECT key_hash FROM api_keys WHERE id = ?', [$keyId])->fetchColumn() === hash('sha256', $key), 'stored as SHA-256');
$list = $ann->req('GET', '/api/apikeys');
$ok(count($list['json']) === 1 && !str_contains($list['body'], $key) && !str_contains($list['body'], 'key_hash') && $list['json'][0]['last_used'] === null, 'listed without the key or its hash, never used');
foreach (['', str_repeat('n', 192), ['x'], null] as $bad) {
    $ok($ann->req('POST', '/api/apikeys', ['name' => $bad, 'password' => PASSWORD])['status'] === 400, 'a bad name is a 400: ' . substr((string) json_encode($bad), 0, 20));
}
$viaKey = $client(['X-Api-Key: ' . $key]);
$ok($viaKey->req('GET', '/api/users')['status'] === 200, 'it works as its user');
$ok($ann->req('GET', '/api/apikeys')['json'][0]['last_used'] !== null, 'and shows when it was last used');
$ok($viaKey->req('GET', '/api/auth/sessions')['status'] === 403, 'a key cannot see sessions');
$ok($nils->req('GET', '/api/apikeys')['status'] === 403 && $nils->req('POST', '/api/apikeys', ['name' => 'x', 'password' => PASSWORD])['status'] === 403 && $nils->req('DELETE', '/api/apikeys/' . $keyId)['status'] === 403, 'without the permission: 403 for list, create and revoke');
$ok($bob->req('DELETE', '/api/apikeys/' . $keyId)['status'] === 404, "another tenant's admin gets a 404");
$r = $ann->req('DELETE', '/api/apikeys/' . $keyId);
$ok($r['status'] === 200 && $viaKey->req('GET', '/api/users')['status'] === 401, 'revoked: refused at the next request');
$ok($ann->req('DELETE', '/api/apikeys/' . $keyId)['status'] === 404, 'revoking it again is a 404');
$ok($ann->req('GET', '/api/apikeys')['json'] === [], 'gone from the list');
$old = $ann->req('GET', '/api/apikeys?revoked=1')['json'];
$ok(count($old) === 1 && $old[0]['revoked_by'] === 'ann' && $old[0]['revoked_at'] !== null, 'and kept among the revoked ones with who and when');
$a = $audits('apikey.revoke', $tA)[0];
$ok($a['target'] === $hostile && ($a['json']['owner'] ?? '') === 'ann', 'audited: ' . $a['details']);

// ---------------------------------------------------------------------------------------------
$step('Sessions: the list and signing out');
$chrome = 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';
$v1 = $as('vera', [$chrome]);
$v2 = $as('vera', ['User-Agent: <script>window.__xss=1</script>' . str_repeat('A', 400)]);
$v3 = $as('vera');
$r = $v1->req('GET', '/api/auth/sessions');
$list = $r['json']['sessions'] ?? [];
$current = array_values(array_filter($list, static fn ($s) => $s['current']));
$ok(count($list) === 3 && count($current) === 1 && $current[0]['device'] === 'Chrome on Windows' && $current[0]['method'] === 'password' && in_array($current[0]['ip'], ['127.0.0.1', '::1'], true), 'three sessions, this one marked with device, address and method: ' . json_encode($current));
$rowV = $q('SELECT * FROM user_sessions WHERE id = ?', [$current[0]['id'] ?? 0])->fetch();
$sid = substr((string) $v1->cookie, strpos((string) $v1->cookie, '=') + 1);
$ok(!str_contains($r['body'], $sid) && !str_contains($r['body'], $rowV['key_hash']) && !str_contains(json_encode($rowV), $sid), 'neither the list nor the table holds the session id');
$ok(!str_contains((string) file_get_contents($sessFile($v1)), $rowV['key_hash']), 'the table holds only a hash of what the session holds');
$weird = array_values(array_filter($list, static fn ($s) => str_contains((string) $s['user_agent'], '<script>')))[0];
$ok($weird['device'] === 'Unknown device' && mb_strlen($weird['user_agent']) === 255, 'a hostile user agent is cut and named from fixed words');
$ok($v1->req('DELETE', '/api/auth/sessions/' . $current[0]['id'])['status'] === 409 && $me($v1) === 200, 'the current one is ended by signing out, not here (409)');
$ok($v1->req('DELETE', '/api/auth/sessions/' . $weird['id'])['status'] === 200 && $me($v2) === 401 && $me($v3) === 200, 'signing one out ends it at its next request, and only it');
$ok($v1->req('DELETE', '/api/auth/sessions/' . $weird['id'])['status'] === 404, 'twice is a 404');
$annId = $ann->req('GET', '/api/auth/sessions')['json']['sessions'][0]['id'];
$ok($v1->req('DELETE', '/api/auth/sessions/' . $annId)['status'] === 404 && $me($ann) === 200, "another user's session is a 404 and stays");
$r = $v1->req('DELETE', '/api/auth/sessions');
$ok($r['json']['revoked'] === 1 && $me($v3) === 401 && $me($v1) === 200, 'signing out all others keeps this one: ' . $r['body']);
$ok(count($audits('auth.session_revoked', $tA)) === 1 && ($audits('auth.sessions_revoked', $tA)[0]['json']['sessions'] ?? null) === 1, 'both audited');
$v3 = $as('vera');
$r = $v1->req('PUT', '/api/auth/password', ['currentPassword' => PASSWORD, 'newPassword' => PASSWORD . '-new']);
$ok($r['status'] === 200 && $me($v1) === 200 && $me($v3) === 401 && count($v1->req('GET', '/api/auth/sessions')['json']['sessions']) === 1, 'a password change signs the others out and clears them from the list: ' . $r['status']);
$q('UPDATE users SET password_hash = ? WHERE id = ?', [$hash, $ids['vera']]);
$v1 = $as('vera');
$n = (int) $q('SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL', [$ids['vera']])->fetchColumn();
$v1->req('POST', '/api/auth/logout', []);
$ok((int) $q('SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL', [$ids['vera']])->fetchColumn() === $n - 1, 'signing out takes the session off the list');

$step('Sessions: by an admin');
$v1 = $as('vera');
$v2 = $as('vera');
$list = $ann->req('GET', '/api/users/' . $ids['vera'] . '/sessions')['json']['sessions'];
$ok(count($list) >= 2 && array_filter($list, static fn ($s) => $s['current']) === [], 'an admin sees a user\'s sessions');
$ok($ann->req('DELETE', '/api/users/' . $ids['vera'] . '/sessions/' . $list[0]['id'])['status'] === 200 && $me($v2) === 401 && $me($v1) === 200, 'and ends one');
$ok($ann->req('DELETE', '/api/users/' . $ids['nils'] . '/sessions/' . $list[1]['id'])['status'] === 404 && $me($v1) === 200, "a session under the wrong user is a 404");
$ok($ann->req('DELETE', '/api/users/' . $ids['vera'] . '/sessions')['status'] === 200 && $me($v1) === 401, 'or all of them');
$ok($bob->req('GET', '/api/users/' . $ids['vera'] . '/sessions')['status'] === 404 && $bob->req('DELETE', '/api/users/' . $ids['vera'] . '/sessions')['status'] === 404, "another tenant's admin gets a 404");
$rootC = $as('aa-root');
$ok($ann->req('GET', '/api/users/' . $ids['aa-root'] . '/sessions')['status'] === 403 && $ann->req('DELETE', '/api/users/' . $ids['aa-root'] . '/sessions')['status'] === 403 && $me($rootC) === 200, "an admin cannot see or end a super-admin's sessions");
$r = $ann->req('DELETE', '/api/users/' . $ids['ann'] . '/sessions');
$ok($r['status'] === 200 && $me($ann) === 200, 'doing it to themselves keeps the session in use');

$step('Sessions: signed in before the register');
$strip = static function (object $c) use ($sessFile, $q): void {
    $raw = (string) file_get_contents($sessFile($c));
    preg_match('/session_key\|s:64:"([0-9a-f]{64})";/', $raw, $m);
    $q('DELETE FROM user_sessions WHERE key_hash = ?', [hash('sha256', $m[1])]);
    file_put_contents($sessFile($c), str_replace($m[0], '', $raw));
};
$old = $as('pia');
$strip($old);
$ok($me($old) === 200 && $me($old) === 200 && count($old->req('GET', '/api/auth/sessions')['json']['sessions']) === 1, 'an older session keeps working and enters the list');
$old2 = $as('pia');
$strip($old2);
$ok($ann->req('DELETE', '/api/users/' . $ids['pia'] . '/sessions')['status'] === 200 && $me($old2) === 401 && $me($old) === 401, 'unless everything was signed out since its sign-in');

$step('Sessions: an open live stream ends with its session');
$q("INSERT INTO scan_jobs (tenant_id, target, scan_type, status, progress) VALUES (?, '198.51.100.0/24', 'quick', 'running', 5)", [$tA]);
$scan = (int) $pdo->lastInsertId();
$o1 = $as('olga');
$streams = ['a revoked session' => ['Cookie: ' . $o1->cookie, static fn () => $ann->req('DELETE', '/api/users/' . $ids['olga'] . '/sessions')]];
$resetThrottle();
$k = $ann->req('POST', '/api/apikeys', ['name' => 'stream', 'password' => PASSWORD])['json'];
$streams['a revoked API key'] = ['X-Api-Key: ' . $k['key'], static fn () => $ann->req('DELETE', '/api/apikeys/' . $k['id'])];
foreach ($streams as $what => [$header, $revoke]) {
    $s = stream_socket_client("tcp://localhost:{$port}", $e, $es, 5);
    fwrite($s, "GET /api/scans/{$scan}/stream HTTP/1.0\r\nHost: localhost:{$port}\r\n{$header}\r\nSec-Fetch-Site: same-origin\r\nX-Requested-With: XMLHttpRequest\r\n\r\n");
    stream_set_timeout($s, 3);
    $first = (string) fread($s, 4096);
    usleep(300_000);
    $first .= (string) fread($s, 4096);
    $open = str_contains($first, ' 200 ') && !feof($s);
    $r = $revoke();
    $t0 = microtime(true);
    while (!feof($s) && microtime(true) - $t0 < 15) {
        fread($s, 4096);
    }
    $ok($open && $r['status'] === 200 && feof($s), "{$what}: the scan stream was open and ended (" . round(microtime(true) - $t0, 1) . ' s): ' . substr($first, -200));
    fclose($s);
}
$q('DELETE FROM scan_jobs WHERE id = ?', [$scan]);

// ---------------------------------------------------------------------------------------------
$step('Sign-in policy: who may set it, and what it accepts');
$r = $ann->req('GET', '/api/settings/sign-in-policy');
$ok($r['status'] === 200 && $r['json']['require_2fa'] === 'off' && $r['json']['require_2fa_email'] === true && $r['json']['require_2fa_clients'] === true && $r['json']['session_lifetime_hours'] === 0, 'off by default: ' . $r['body']);
$perms = $ann->req('GET', '/api/acl')['json']['matrix']['operator'];
$perms['settings'] = ['read' => true, 'write' => true, 'execute' => true];
$ann->req('POST', '/api/acl/save', ['role' => 'operator', 'permissions' => $perms]);
$olga = $as('olga');
$r = $olga->req('GET', '/api/settings/sign-in-policy');
$ok($r['status'] === 200 && $r['json']['can_edit'] === false && $olga->req('PUT', '/api/settings/sign-in-policy', ['require_2fa' => 'off'])['status'] === 403, 'settings read shows it; settings write is not enough to change it');
foreach ([['require_2fa' => 'everyone'], ['require_2fa' => true], ['require_2fa_clients' => 'yes'], ['require_2fa_email' => 1], ['require_2fa_grace_days' => 31], ['require_2fa_grace_days' => -1], ['require_2fa_grace_days' => '1.5'], ['session_lifetime_hours' => 25], ['session_lifetime_hours' => [1]]] as $bad) {
    $r = $ann->req('PUT', '/api/settings/sign-in-policy', $bad);
    $ok($r['status'] === 400, 'refused: ' . json_encode($bad) . ' ' . ($r['json']['error'] ?? ''));
}
$ok((int) $q("SELECT COUNT(*) FROM tenant_settings WHERE `key` LIKE 'require\\_2fa%'")->fetchColumn() === 0, 'and nothing was stored');
$policy = static function (array $p) use (&$ann, $ok): array {
    $r = $ann->req('PUT', '/api/settings/sign-in-policy', $p);
    $ok($r['status'] === 200, 'policy ' . json_encode($p) . ' saved: ' . $r['status'] . ' ' . ($r['json']['error'] ?? ''));
    return (array) $r['json'];
};
$setupOwed = static function (object $c): bool {
    $r = $c->req('GET', '/api/dashboard');
    return $r['status'] === 403 && ($r['json']['two_factor_setup_required'] ?? null) === true && $r['json']['setup_url'] === '/two-factor-setup';
};

$step('Sign-in policy: admins');
$vera = $as('vera');
$carl = $as('carl');
$bob = $as('bob', $bHost);
$rootC = $as('aa-root');
$resetThrottle();
$annKeyRaw = (string) $ann->req('POST', '/api/apikeys', ['name' => 'policy', 'password' => PASSWORD])['json']['key'];
$annKey = $client(['X-Api-Key: ' . $annKeyRaw]);
$p = $policy(['require_2fa' => 'admins']);
$ok($p['accounts']['admins']['missing'] === 2 && $p['since'] !== null, 'it counts the admins without a second step: ' . json_encode($p['accounts']));
$a = $audits('settings.sign_in_policy', $tA)[0];
$ok($a['json'] === ['require_2fa' => ['from' => 'off', 'to' => 'admins']] && $a['username'] === 'ann', 'audited from and to: ' . $a['details']);
$ok($setupOwed($ann) && $setupOwed($rootC), 'an open admin session owes a second step at once, the super-admin too');
$ok($me($vera) === 200 && !$setupOwed($vera) && !$setupOwed($nils), 'viewers and custom roles do not');
$ok(!$setupOwed($bob), 'nor another tenant\'s admin');
$ok($annKey->req('GET', '/api/users')['status'] === 200, 'an API key of that admin still works');
$both = $client(['X-Api-Key: ' . $annKeyRaw]);
$both->cookie = $ann->cookie;
$ok($both->req('GET', '/api/users')['status'] === 200, 'also when a session cookie that owes a second step comes with it');
$ok($both->req('GET', '/users', null, false)['status'] === 303, 'but a key opens no page for that session');
$junk = $client(['X-Api-Key: roxy_' . str_repeat('0', 48)]);
$junk->cookie = $ann->cookie;
$ok($junk->req('GET', '/api/users')['status'] === 401, 'nor does a made-up key get past it');
$r = $ann->req('GET', '/subnets?page=2', null, false);
$ok($r['status'] === 303 && $r['location'] === '/two-factor-setup?next=' . rawurlencode('/subnets?page=2'), 'a page goes to the setup page and back after: ' . $r['location']);
$leaks = [];
$router = file_get_contents($root . '/src/routes.php');
preg_match_all("/\\\$router->(get|post|put|delete)\('([^']+)'/", $router, $mm, PREG_SET_ORDER);
$allowed = ['/api/branding', '/api/auth/login', '/api/auth/logout', '/api/auth/me', '/api/auth/2fa', '/api/auth/2fa/resend', '/api/auth/totp/setup', '/api/auth/totp/enable', '/api/auth/email', '/api/auth/email/verify', '/api/auth/email-2fa/enable',
    '/api/auth/passkey/options', '/api/auth/passkey/login', '/api/auth/passkeys', '/api/auth/passkeys/options'];
$tried = 0;
foreach ($mm as [, $verb, $path]) {
    if (!str_starts_with($path, '/api/') || str_starts_with($path, '/api/agent/') || in_array($path, $allowed, true)) {
        continue;
    }
    $tried++;
    $r = $ann->req(strtoupper($verb), str_replace(['(\d+)', '([a-z0-9_]+)', '([^/]+)'], ['1', 'x', 'x'], $path), $verb === 'get' ? null : []);
    if ($r['status'] !== 403 || ($r['json']['two_factor_setup_required'] ?? null) !== true) {
        $leaks[] = "{$verb} {$path} ({$r['status']})";
    }
}
$ok($tried > 150 && $leaks === [], "every other API route ({$tried}) answers 403 to that session: " . implode(', ', array_slice($leaks, 0, 8)));
$r = $ann->req('GET', '/two-factor-setup?next=/users', null, false);
$ok($r['status'] === 200 && str_contains($r['body'], 'data-next="/users"'), 'the setup page opens and knows where to go next');
$r = $ann->req('GET', '/two-factor-setup?next=//evil.example', null, false);
$ok(str_contains($r['body'], 'data-next="/"'), 'and never off this site');

$step('Sign-in policy: setting up an authenticator app');
$r = $ann->req('POST', '/api/auth/totp/setup', []);
$ok($r['status'] === 403, 'an older session gives the password first');
$resetThrottle();
$ann = $as('ann');
$r = $ann->req('POST', '/api/auth/totp/setup', []);
$ok($r['status'] === 200, 'one that signed in just now is not asked again: ' . $r['status']);
$annSecret = (string) ($r['json']['secret'] ?? '');
$ok($setupOwed($ann), 'starting is not enough');
$r = $ann->req('POST', '/api/auth/totp/enable', ['code' => Totp::code($annSecret, Totp::step())]);
$annCodes = $r['json']['recovery_codes'] ?? [];
$ok($r['status'] === 200 && count($annCodes) > 0 && $ann->req('GET', '/api/users')['status'] === 200, 'the first code opens the app in the same session');
$r = $ann->req('GET', '/two-factor-setup?next=/users', null, false);
$ok($r['status'] === 302 && $r['location'] === '/users', 'the setup page then moves on');
$list = $q("SELECT details FROM audit_log WHERE action = 'auth.login' AND user_id = ? ORDER BY id DESC LIMIT 1", [$ids['ann']])->fetchColumn();
$ok(str_contains((string) $list, 'two_factor_setup'), 'the sign-in is audited as owing the setup: ' . $list);
$x = $client();
$r = $x->login('ann');
$ok($r['location'] === '/login/2fa' && $me($x) === 401, 'the next sign-in asks for the code');
$r = $x->code((string) $annCodes[0], 'recovery_code');
$ok($r['status'] === 303 && $x->req('GET', '/api/users')['status'] === 200, 'a recovery code satisfies the policy');
$resetThrottle();
$r = $x->req('POST', '/api/auth/totp/disable', ['password' => PASSWORD]);
$ok($r['status'] === 200 && $setupOwed($x), 'turning the last second step off leads back to the setup: ' . $r['status']);
$x->req('POST', '/api/auth/logout', []);
$ann = $as('ann');
$enrol = static function (object $c) use ($ok, $resetThrottle): string {
    $resetThrottle();
    $secret = (string) ($c->req('POST', '/api/auth/totp/setup', ['password' => PASSWORD])['json']['secret'] ?? '');
    $r = $c->req('POST', '/api/auth/totp/enable', ['code' => Totp::code($secret, Totp::step())]);
    $ok($r['status'] === 200, 'an authenticator app is set up: ' . $r['status']);
    return $secret;
};
$annSecret = $enrol($ann);

$step('Sign-in policy: everyone, with and without clients');
$policy(['require_2fa' => 'all', 'require_2fa_clients' => false]);
$ok($setupOwed($vera) && $setupOwed($nils), 'viewers and custom roles are covered');
$ok($me($carl) === 200 && !$setupOwed($carl), 'a client is not');
$policy(['require_2fa_clients' => true]);
$ok($setupOwed($carl), 'until clients are included');
$ok(!$setupOwed($bob) && $bob->req('GET', '/api/settings/sign-in-policy')['json']['require_2fa'] === 'off', 'tenant B keeps its own policy');
$list = array_column($ann->req('GET', '/api/users')['json'], null, 'username');
$ok($list['vera']['two_factor_missing'] === true && $list['ann']['two_factor_missing'] === false, 'the users list marks who has none');

$step('Sign-in policy: an account that has a second step this session did not use');
$ids['tom'] = $addUser($tA, 'tom');
$policy(['require_2fa' => 'off']);
$t1 = $as('tom');
$t2 = $as('tom');
$enrol($t2);
$policy(['require_2fa' => 'all']);
$ok($t2->req('GET', '/api/dashboard')['status'] === 200, 'the session that set it up goes on');
$ok($t1->req('GET', '/api/dashboard')['status'] === 401, 'the one opened with the password alone signs in again');
$r = $t1->req('GET', '/login', null, false);
$ok(str_contains($r['body'], 'Sign in again with your second step'), 'and is told why');

$step('Sign-in policy: a passkey is the only second step');
$ids['pam'] = $addUser($tA, 'pam');
$q("INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, user_handle, rp_id, name, public_key) VALUES (?, ?, 'cred-pam', 'handle-pam', 'localhost', 'Laptop', 'x')", [$tA, $ids['pam']]);
$x = $client();
$r = $x->login('pam');
$ok($r['status'] === 403 && str_contains($r['body'], 'sign in with your passkey') && $me($x) === 401, 'the password alone is refused with what to do');
$r = $x->req('POST', '/api/auth/login', ['username' => 'pam', 'password' => PASSWORD]);
$ok($r['status'] === 403 && $me($x) === 401, 'on the API too: ' . $r['body']);
$ok(($audits('auth.2fa_required', $tA)[0]['username'] ?? '') === 'pam', 'audited');
$r = $x->login('pam', 'wrong-password');
$ok($r['status'] === 401, 'a wrong password never reveals it');
$resetThrottle();
$policy(['require_2fa' => 'admins']);
$as('pam');
$policy(['require_2fa' => 'all']);

$step('Sign-in policy: whether email codes count');
$ids['eve'] = $addUser($tA, 'eve');
$policy(['require_2fa' => 'off']);
$eve = $as('eve');
$q("UPDATE users SET email = 'eve@example.com', email_verified_at = UTC_TIMESTAMP(), email_2fa = 1 WHERE id = ?", [$ids['eve']]);
$policy(['require_2fa' => 'all', 'require_2fa_email' => false]);
$ok($setupOwed($eve), 'email codes that do not count: a real second step is owed');
$r = $eve->req('GET', '/two-factor-setup', null, false);
$ok($r['status'] === 200 && !str_contains($r['body'], 'tfs-email"'), 'and the setup page does not offer them');
$ok($eve->req('GET', '/api/auth/2fa')['json']['policy']['email_allowed'] === false, 'nor does the API');
$policy(['require_2fa_email' => true]);
$ok($me($eve) === 401, 'counted: the account has one, so this password-only session signs in again');

$step('Sign-in policy: days of grace');
$policy(['require_2fa' => 'off']);
$ids['gus'] = $addUser($tA, 'gus');
$q('UPDATE users SET created_at = created_at - INTERVAL 90 DAY WHERE id = ?', [$ids['gus']]);
$p = $policy(['require_2fa' => 'all', 'require_2fa_grace_days' => 7]);
$gus = $as('gus');
$s = $gus->req('GET', '/api/auth/2fa')['json']['policy'];
$ok(!$setupOwed($gus) && $s['required'] === true && $s['setup_required'] === false && abs(strtotime($s['deadline'] . ' UTC') - time() - 7 * 86400) < 60, 'within the days of grace it works, with a deadline: ' . json_encode($s));
$ok(str_contains($gus->req('GET', '/', null, false)['body'], 'policy-strip') && !str_contains($ann->req('GET', '/', null, false)['body'], 'policy-strip'), 'and a reminder on every page, only for those who owe it');
$resetThrottle();
$ok($client()->login('pam')['status'] === 403, 'the days are for those without a second step: a passkey-only account is refused its password alone already');
$q("UPDATE tenant_settings SET value = ? WHERE tenant_id = ? AND `key` = 'require_2fa_since'", [(string) (time() - 8 * 86400), $tA]);
$ok($setupOwed($gus), 'after the last day it is owed');
$ids['new'] = $addUser($tA, 'newcomer');
$ok(!$setupOwed($as('newcomer')), 'a new account gets its own days');
$policy(['require_2fa' => 'admins']);
$policy(['require_2fa' => 'all']);
$ok(!$setupOwed($gus), 'widening the policy starts the days again');
$policy(['require_2fa' => 'off', 'require_2fa_grace_days' => 0]);
$ok(!$setupOwed($gus) && $me($gus) === 200, 'turned off, nobody owes anything');

$step('Sign-in policy: how long a sign-in lasts');
$gus = $as('gus');
$raw = (string) file_get_contents($sessFile($gus));
file_put_contents($sessFile($gus), (string) preg_replace('/auth_at\|i:\d+;/', 'auth_at|i:' . (time() - 7200) . ';', $raw));
$ok($me($gus) === 200, 'two hours into a sign-in it still holds');
$policy(['session_lifetime_hours' => 1]);
$ok($me($gus) === 401, 'a limit of one hour ends it');
$ok($me($as('gus')) === 200, 'a new sign-in is fine');
$policy(['session_lifetime_hours' => 0]);

$step('Second-step reset and the command line');
$t2id = $ids['tom'];
$tomOpen = $client();
$r = $ann->req('POST', "/api/users/{$t2id}/reset-2fa", []);
$ok($r['status'] === 200, 'an admin resets a user\'s second step: ' . $r['status']);
$tom = $as('tom');
[$code, $out] = $sh('bin/create-admin.php aa-root', PASSWORD . "\n");
$ok($code === 0 && $me($rootC) === 401, 'resetting a password on the command line signs that account out everywhere');

// ---------------------------------------------------------------------------------------------
$renderState = null;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--render-state=')) {
        $renderState = substr($arg, 15);
    }
}
if ($renderState !== null) {
    $step('Render check: waiting for Chromium (tests/account-access-render-check.mjs)');
    $resetThrottle();
    $ann->req('POST', '/api/apikeys', ['name' => $hostile, 'password' => PASSWORD]);
    $ann->req('POST', '/api/apikeys', ['name' => 'inventory sync', 'password' => PASSWORD]);
    $q("INSERT INTO domains (tenant_id, domain, is_primary) VALUES (?, 'localhost', 1)", [$tA]);
    $as('vera', ['User-Agent: <img src=x onerror=window.__xss=1>']);
    $as('vera', [$chrome]);
    foreach (['desk-totp', 'phone-totp', 'desk-key', 'phone-key', 'desk-gone', 'phone-gone'] as $name) {
        $addUser($tA, $name, 'viewer');
    }
    $nils = $as('nils');
    $hugo = $as('hugo');
    file_put_contents($renderState, json_encode(['base' => $base, 'admin' => $ann->cookie, 'limited' => $nils->cookie, 'helpdesk' => $hugo->cookie, 'password' => PASSWORD, 'role' => $night]));
    for ($i = 0; $i < 600 && is_file($renderState) && filesize($renderState) > 0; $i++) {
        usleep(500_000);
        clearstatcache();
    }
    clearstatcache();
    $ok(!is_file($renderState) || filesize($renderState) === 0, 'the render check finished within 5 minutes');
}

$errors = array_filter(file("{$tmp}/app.log") ?: [], static fn ($l) => preg_match('/PHP (Fatal|Warning|Notice|Deprecated)|TenantScopeError|\[500\]/', $l));
$ok($errors === [], 'no PHP error, 500 or tenant guard error in the app log: ' . implode(' | ', array_slice($errors, 0, 3)));
fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
