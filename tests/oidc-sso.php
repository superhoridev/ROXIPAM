<?php

declare(strict_types=1);

/*
 * Single sign-on (App\Sso, SsoController), against tests/stubs/oidc-provider.php (a fake identity
 * provider over TLS that also plays Google, Microsoft and GitHub; never the real ones), the real app
 * on `php -S` (TENANT_GUARD enforcing) and a fresh database with two tenants:
 *
 *   settings: the admin role only, every change with the password and audited; the client secret is
 *   sealed to its tenant, provider, issuer and client, never answered or logged; the rules between
 *   fields; issuers on loopback, private and metadata addresses are refused, a token endpoint that
 *   redirects is not followed;
 *   sign-in: PKCE, state and nonce; both client authentication methods; RS256, PS256, ES256 and key
 *   rotation; the new session id, last login and audit of a password sign-in; second factor; the
 *   tenant's sign-in policy and the provider's own switch for a second step: setting one up with and
 *   without a password, open sessions, email codes, days of grace, a passkey as the second step;
 *   hostile answers: a missing, foreign, replayed or expired state, another browser, another provider,
 *   another tenant, a replayed code, a wrong nonce, issuer, audience or authorised party, an expired
 *   or future token, `none`, HMAC, tampered and forged signatures: nobody signs in, the reason is
 *   audited, and the page says nothing about it;
 *   accounts: linking only by a verified address on both sides, never a super-admin, never an
 *   address equal only to the collation, never twice; provisioning with its role; allowed domains;
 *   unverified addresses; linking and confirming from the Security page; unlinking, disabling and
 *   deleting end sessions; suspension; single sign-on only; moving a user to another tenant.
 *
 *   scripts/check-oidc-sso.sh       (throwaway MariaDB in Docker, MARIADB_IMAGE; also the Chromium render check)
 *   php tests/oidc-sso.php          (DB_* must point at a missing or empty database)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)), 'OIDC_ALLOWED_NETWORKS' => '127.0.0.0/8'];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Sso\OidcHttp;
use App\Sso\Providers;
use App\Support\Database;
use App\Support\Migrator;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Support\Totp;
use App\Support\TwoFactor;
use App\Support\Uuid;

const PASSWORD = 'oidc-sso-pass-1';
const CLIENT = 'ipam-client';
const SECRET = 'S3cret-client-9xQ/+=&%';
const DIRECTORY = '11111111-2222-3333-4444-555555555555';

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
$tmp = sys_get_temp_dir() . '/roxipam-oidc-sso-' . getmypid();
@mkdir("{$tmp}/idp", 0700, true);
$procs = [];
$cleanCache = static fn () => array_map('unlink', glob($root . '/storage/cache/oidc-*.json') ?: []);
register_shutdown_function(static function () use (&$procs, $tmp, $cleanCache): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    $cleanCache();
    exec('rm -rf ' . escapeshellarg($tmp));
});
$freePort = static function (): int {
    $s = stream_socket_server('tcp://127.0.0.1:0');
    $p = (int) substr((string) strrchr((string) stream_socket_get_name($s, false), ':'), 1);
    fclose($s);
    return $p;
};
$waitFor = static function (int $port): void {
    for ($i = 0; $i < 100 && !($s = @fsockopen('127.0.0.1', $port)); $i++) {
        usleep(100_000);
    }
    if (!empty($s)) {
        fclose($s);
    }
};

// ---------------------------------------------------------------------------------------------
$step('Install: tenant A (super-admin root), tenant B on b.example.net, users');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && str_contains($out, 'schema version ' . Migrator::VERSION), "migrate.php exited {$code}: " . trim(substr($out, -200))) || exit(1);
[$code, $out] = $sh('bin/create-admin.php root', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
$q('INSERT INTO domains (tenant_id, domain, is_primary) VALUES (?, ?, 1)', [$tB, 'b.example.net']);
$hash = password_hash(PASSWORD, PASSWORD_BCRYPT);
$addUser = static function (int $t, string $name, string $role = 'viewer', ?string $email = null, bool $verified = true) use ($q, $pdo, $hash): int {
    $q('INSERT INTO users (uuid, tenant_id, username, password_hash, role, email, email_verified_at) VALUES (?, ?, ?, ?, ?, ?, ?)', [Uuid::v4(), $t, $name, $hash, $role, $email, $email !== null && $verified ? gmdate('Y-m-d H:i:s') : null]);
    return (int) $pdo->lastInsertId();
};
$rootId = (int) $q("SELECT id FROM users WHERE username = 'root'")->fetchColumn();
$q("UPDATE users SET email = 'root@example.com', email_verified_at = UTC_TIMESTAMP() WHERE id = ?", [$rootId]);
$adm = $addUser($tA, 'adm', 'admin', 'adm@example.com');
$alice = $addUser($tA, 'alice', 'operator', 'alice@example.com');
$carol = $addUser($tA, 'carol', 'viewer', 'carol@example.com', false);
$dave = $addUser($tA, 'dave', 'viewer', 'dave@example.com');
$uuidsBefore = $q('SELECT id, uuid FROM users')->fetchAll(PDO::FETCH_KEY_PAIR);
$addUser($tA, 'setter', 'manager');
$q("INSERT INTO roles (tenant_id, name, label) VALUES (?, 'manager', 'Manager')", [$tA]);
foreach (['read', 'write', 'execute'] as $action) {
    $q("INSERT INTO role_permissions (tenant_id, role, resource, action, allowed) VALUES (?, 'manager', 'settings', ?, 1)", [$tA, $action]);
}
$bob = $addUser($tB, 'bob', 'admin', 'bob@example.com');
$user = static fn (int $id) => $q('SELECT * FROM users WHERE id = ?', [$id])->fetch();
$userNamed = static fn (string $n) => $q('SELECT * FROM users WHERE username = ?', [$n])->fetch();

// ---------------------------------------------------------------------------------------------
$step('The fake provider and the app');
$ssl = static fn (string $args) => exec('cd ' . escapeshellarg($tmp) . ' && openssl ' . $args . ' 2>/dev/null');
$ssl('req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=ROXIPAM SSO check CA"');
$ssl('req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=localhost"');
file_put_contents("{$tmp}/ext.cnf", "subjectAltName=DNS:localhost,DNS:accounts.google.com,DNS:login.microsoftonline.com,DNS:github.com,DNS:api.github.com\n");
$ssl('x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile ext.cnf');
$idpPort = $freePort();
$idp = "{$tmp}/idp";
$ISSUER = "https://localhost:{$idpPort}/realms/main";
/** Sets what the provider answers next; anything not given goes back to normal. */
$world = static function (array $state = []) use ($idp): void {
    file_put_contents("{$idp}/state.json", (string) json_encode($state + ['client_id' => CLIENT, 'client_secret' => SECRET]));
};
$person = static fn (string $sub, ?string $email, mixed $verified = true, array $claims = []) => ['claims' => ['sub' => $sub, 'email' => $email, 'email_verified' => $verified, 'name' => 'Person ' . $sub] + $claims];
$world();
$procs[] = proc_open([PHP_BINARY, 'tests/stubs/oidc-provider.php', "--listen=127.0.0.1:{$idpPort}", "--dir={$idp}", "--cert={$tmp}/srv.pem", "--key={$tmp}/srv.key"],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/idp.log", 'a'], 2 => ['file', "{$tmp}/idp.log", 'a']], $pi, $root);
$waitFor($idpPort);
$port = $freePort();
$base = "http://localhost:{$port}";
$envPrefix = '';
foreach ($appEnv + ['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => $base, 'OIDC_STUB' => "127.0.0.1:{$idpPort}"] as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
}
$cleanCache();
$procs[] = proc_open('exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -d curl.cainfo=' . escapeshellarg("{$tmp}/ca.pem") . ' -S 127.0.0.1:' . $port . ' -t public tests/stubs/oidc-hosts.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']], $pa, $root);
$waitFor($port);

/** One browser: its own cookie jar, on the app's address or with another Host. */
$client = static function (string $host = '') use ($base, $idpPort): object {
    return new class ($base, $host, $idpPort) {
        public ?string $cookie = null;
        public function __construct(private string $base, private string $host, private int $idpPort)
        {
        }
        /** @param list<string> $extra */
        public function req(string $method, string $path, mixed $body = null, bool $json = true, array $extra = []): array
        {
            $h = $extra;
            if ($this->host !== '') {
                $h[] = 'Host: ' . $this->host;
            }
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
            $r = self::send($method, $this->base . $path, $h, $content);
            $this->cookie = $r['cookie'] ?? $this->cookie;
            return $r;
        }
        private static function send(string $method, string $url, array $headers, ?string $content): array
        {
            $ch = curl_init($url);
            $out = ['location' => null, 'cookie' => null];
            curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 60, CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
                CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$out): int {
                    if (preg_match('/^location:\s*(.*?)\s*$/i', $line, $m)) {
                        $out['location'] = $m[1];
                    } elseif (preg_match('/^set-cookie:\s*([^=;]+=[^;\s]+)/i', $line, $m)) {
                        $out['cookie'] = $m[1];
                    }
                    return strlen($line);
                }]);
            if ($content !== null) {
                curl_setopt($ch, CURLOPT_POSTFIELDS, $content);
            }
            $body = (string) curl_exec($ch);
            return ['status' => (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE), 'json' => json_decode($body, true), 'body' => $body] + $out;
        }
        public function csrf(string $path = '/login'): string
        {
            $r = $this->req('GET', $path, null, false);
            return preg_match('/name="csrf" value="([^"]+)"/', $r['body'], $m) ? html_entity_decode($m[1]) : '';
        }
        public function login(string $user, string $password = PASSWORD): array
        {
            return $this->req('POST', '/login', ['csrf' => $this->csrf(), 'username' => $user, 'password' => $password], false);
        }
        /** Signs in at the provider: from its authorize address to the path of the callback it answers with. */
        public function atProvider(string $url): string
        {
            $p = parse_url($url);
            $r = self::send('GET', "https://127.0.0.1:{$this->idpPort}{$p['path']}?{$p['query']}", ['Host: ' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '')], null);
            $back = parse_url((string) $r['location']);
            return ($back['path'] ?? '') . '?' . ($back['query'] ?? '');
        }
        /** The whole sign-in; returns the answer to the callback. */
        public function sso(string $slug, string $next = ''): array
        {
            $r = $this->req('GET', "/auth/oidc/{$slug}" . ($next !== '' ? '?next=' . rawurlencode($next) : ''), null, false);
            return str_starts_with((string) $r['location'], 'https://') ? $this->req('GET', $this->atProvider($r['location']), null, false) : $r;
        }
        /** The message on the page a failed flow lands on. */
        public function message(): string
        {
            $r = $this->req('GET', '/login', null, false);
            return preg_match('#id="login-err" role="alert">(.*?)</div>#s', $r['body'], $m) ? html_entity_decode($m[1], ENT_QUOTES) : '';
        }
        public function me(): ?string
        {
            $r = $this->req('GET', '/api/auth/me');
            return $r['status'] === 200 ? $r['json']['username'] : null;
        }
    };
};
$resetThrottle = static fn () => $q('DELETE FROM auth_throttle');
$audit = static fn (string $action, int $tenant) => $q('SELECT * FROM audit_log WHERE action = ? AND tenant_id = ? ORDER BY id DESC LIMIT 1', [$action, $tenant])->fetch() ?: ['details' => '', 'username' => '', 'target' => '', 'id' => 0];
$reason = static fn (int $tenant) => json_decode($audit('auth.sso_failed', $tenant)['details'], true)['reason'] ?? '';
$links = static fn (int $userId) => (int) $q('SELECT COUNT(*) FROM user_identities WHERE user_id = ?', [$userId])->fetchColumn();
$seen = static fn () => (string) @file_get_contents("{$idp}/requests.log");

// ---------------------------------------------------------------------------------------------
$step('Settings: who may change providers, and the password');
$rootC = $client();
$rootC->login('root');
$admC = $client();
$admC->login('adm');
$setter = $client();
$setter->login('setter');
$viewer = $client();
$viewer->login('dave');
$bobC = $client('b.example.net');
$bobC->login('bob');
$ok($rootC->me() === 'root' && $admC->me() === 'adm' && $setter->me() === 'setter' && $bobC->me() === 'bob', 'everyone is signed in');
$P = '/api/settings/sso/providers';
$form = ['type' => 'oidc', 'slug' => 'corp', 'label' => 'Corp SSO', 'issuer' => $ISSUER . '/', 'client_id' => CLIENT, 'client_secret' => SECRET, 'enabled' => true, 'password' => PASSWORD];
$anon = $client();
foreach ([['anonymous', $anon, 401], ['a viewer', $viewer, 403], ['a role with Settings write', $setter, 403]] as [$who, $c, $want]) {
    foreach ([['GET', '/api/settings/sso', null], ['PUT', '/api/settings/sso', ['password_login' => false, 'password' => PASSWORD]], ['POST', $P, $form]] as [$m, $path, $body]) {
        $r = $c->req($m, $path, $body);
        $ok($r['status'] === $want, "{$who}: {$m} {$path} is {$want} ({$r['status']})");
    }
}
$r = $admC->req('POST', $P, ['password' => 'wrong'] + $form);
$ok($r['status'] === 403 && $q('SELECT COUNT(*) FROM oidc_providers')->fetchColumn() == 0, 'a wrong password adds nothing (403)');
$r = $admC->req('POST', $P, array_diff_key($form, ['password' => 1]));
$ok($r['status'] === 403, 'no password: 403');
$r = $admC->req('POST', $P, $form, true, ['Origin: https://evil.example']);
$ok($r['status'] === 403, 'from another origin: 403');
$r = $admC->req('POST', $P, $form, false);
$ok($r['status'] === 403, 'without the XHR header: 403');
$resetThrottle();

foreach ([
    'loopback literal' => ['issuer' => 'https://[::1]/x'], 'private' => ['issuer' => 'https://10.0.0.5/x'], 'metadata' => ['issuer' => 'https://169.254.169.254/latest'], 'metadata name' => ['issuer' => 'https://metadata.google.internal'],
    'mapped loopback' => ['issuer' => 'https://[::ffff:10.0.0.1]/'], 'http' => ['issuer' => 'http://id.example.com'], 'credentials in the URL' => ['issuer' => 'https://u:p@id.example.com'], 'query' => ['issuer' => 'https://id.example.com/?a=b'],
    'javascript' => ['issuer' => 'javascript:alert(1)'], 'array issuer' => ['issuer' => ['x']], 'no openid scope' => ['scopes' => 'email'], 'line break in the label' => ['label' => "a\r\nb"], 'empty label' => ['label' => ' '],
    'admin as default role' => ['default_role' => 'admin'], 'unknown link policy' => ['link_policy' => 'always'], 'bad slug' => ['slug' => '../x'], 'wildcard domain' => ['allowed_domains' => '*.example.com'],
    'trust without domains' => ['trust_email' => true], 'unknown type' => ['type' => 'ldap'], 'no client id' => ['client_id' => ''], 'flag that is no boolean' => ['enabled' => 'maybe'],
] as $what => $change) {
    $r = $admC->req('POST', $P, $change + $form);
    $ok($r['status'] === 400 && isset($r['json']['error']), "{$what}: 400 with a reason ({$r['status']} {$r['body']})");
}
foreach ([
    ['google', ['auto_provision' => true], 'Google accounts created for anyone'], ['github', ['auto_provision' => true], 'GitHub accounts created for anyone'], ['google', ['trust_email' => true, 'allowed_domains' => 'example.com'], 'trusting Google addresses it does not vouch for'],
    ['microsoft', ['directory_id' => 'common'], 'the Microsoft common endpoint'], ['microsoft', ['directory_id' => 'organizations'], 'any Microsoft organisation'], ['google', ['client_secret' => ''], 'an enabled preset without a secret'],
] as [$type, $change, $what]) {
    $r = $admC->req('POST', $P, $change + ['type' => $type, 'directory_id' => DIRECTORY, 'slug' => ''] + $form);
    $ok($r['status'] === 400, "refused: {$what} ({$r['status']} {$r['body']})");
}
$ok($q('SELECT COUNT(*) FROM oidc_providers')->fetchColumn() == 0, 'none of those stored a provider');

$r = $admC->req('POST', $P, $form);
$corp = (int) ($r['json']['id'] ?? 0);
$ok($r['status'] === 201 && $corp > 0 && $r['json']['providers'][0]['issuer'] === $ISSUER && $r['json']['providers'][0]['has_secret'] === true, 'the admin adds a provider: ' . $r['body']) || exit(1);
$ok($r['json']['providers'][0]['redirect_uris'] === ["{$base}/auth/oidc/corp/callback"], 'its callback address: ' . json_encode($r['json']['providers'][0]['redirect_uris']));
$row = static fn (int $id) => $q('SELECT * FROM oidc_providers WHERE id = ?', [$id])->fetch();
$ok(str_starts_with((string) $row($corp)['client_secret'], 'v1:') && !str_contains($r['body'], SECRET), 'the secret is sealed and not answered');
$a = $audit('settings_sso.provider_add', $tA);
$ok($a['username'] === 'adm' && $a['target'] === 'corp' && str_contains($a['details'], '"client_secret":"(changed)"') && !str_contains($a['details'], SECRET), 'audited without the secret: ' . $a['details']);
$r = $admC->req('POST', $P, $form);
$ok($r['status'] === 400, 'the callback name is unique in the tenant');
$r = $admC->req('PUT', "{$P}/{$corp}", ['label' => 'Corp login', 'password' => PASSWORD]);
$ok($r['status'] === 200 && $r['json']['providers'][0]['label'] === 'Corp login' && Tenant::run($tA, static fn () => Providers::secret(Providers::find($corp))) === SECRET, 'a change without a secret keeps the stored one');
$r = $admC->req('PUT', "{$P}/{$corp}", ['issuer' => 'https://id.example.org', 'password' => PASSWORD]);
$ok($r['status'] === 400 && str_contains($r['body'], 'secret again') && $row($corp)['issuer'] === $ISSUER, 'another issuer needs the secret again: ' . $r['body']);
$r = $admC->req('PUT', "{$P}/{$corp}", ['client_id' => 'other', 'password' => PASSWORD]);
$ok($r['status'] === 400, 'so does another client id');

$r = $bobC->req('GET', '/api/settings/sso');
$ok($r['status'] === 200 && $r['json']['providers'] === [], "tenant B's admin sees none of A's providers");
foreach ([['PUT', "{$P}/{$corp}", ['label' => 'x', 'password' => PASSWORD]], ['DELETE', "{$P}/{$corp}", ['password' => PASSWORD]], ['POST', "{$P}/{$corp}/test", []], ['GET', "{$P}/{$corp}/links", null]] as [$m, $path, $body]) {
    $r = $bobC->req($m, $path, $body);
    $ok($r['status'] === 404, "tenant B's admin: {$m} {$path} is 404 ({$r['status']})");
}
$r = $bobC->req('POST', $P, ['allowed_domains' => 'example.com', 'auto_provision' => true] + $form);
$corpB = (int) ($r['json']['id'] ?? 0);
$ok($r['status'] === 201 && $r['json']['providers'][0]['redirect_uris'] === ['http://b.example.net/auth/oidc/corp/callback'], "tenant B adds its own provider under the same name, on its own domain: {$r['status']}");
$q('UPDATE oidc_providers SET client_secret = ? WHERE id = ?', [$row($corp)['client_secret'], $corpB]);
$ok(Tenant::run($tB, static fn () => Providers::secret(Providers::find($corpB))) === null, "A's sealed secret copied into B does not open");
$r = $bobC->req('GET', '/api/settings/sso');
$ok(is_string($r['json']['providers'][0]['secret_problem']), 'and the settings say so');
$r = $bobC->req('PUT', "{$P}/{$corpB}", ['client_secret' => SECRET, 'password' => PASSWORD]);
$ok($r['status'] === 200, 'entered again');

$r = $admC->req('POST', "{$P}/{$corp}/test", []);
$ok($r['status'] === 200 && $r['json']['ok'] === true && $r['json']['keys'] === 2, 'Test reads the discovery document and the keys: ' . $r['body']);
$world(['discovery' => ['issuer' => 'https://other.example.com']]);
$r = $admC->req('POST', "{$P}/{$corp}/test", []);
$ok($r['status'] === 502 && str_contains($r['body'], 'another issuer'), 'a discovery document for another issuer is refused: ' . $r['body']);
foreach (['http://localhost/token', 'https://169.254.169.254/token', 'https://10.0.0.1/t'] as $evil) {
    $world(['discovery' => ['token_endpoint' => $evil]]);
    $r = $admC->req('POST', "{$P}/{$corp}/test", []);
    $ok($r['status'] === 502 && str_contains($r['body'], 'token_endpoint'), "a discovery document pointing the token endpoint at {$evil} is refused");
}
$world();
$admC->req('POST', "{$P}/{$corp}/test", []);
putenv('OIDC_ALLOWED_NETWORKS=');
$_ENV['OIDC_ALLOWED_NETWORKS'] = '';
$ok(OidcHttp::urlProblem('https://localhost/x') !== null && OidcHttp::urlProblem('https://127.0.0.1/x') !== null && OidcHttp::urlProblem('https://id.example.com/x') === null, 'without OIDC_ALLOWED_NETWORKS this server itself is refused too');
putenv('OIDC_ALLOWED_NETWORKS=' . $appEnv['OIDC_ALLOWED_NETWORKS']);
$_ENV['OIDC_ALLOWED_NETWORKS'] = $appEnv['OIDC_ALLOWED_NETWORKS'];

// ---------------------------------------------------------------------------------------------
$step('The sign-in page and the request to the provider');
$x = $client();
$page = $x->req('GET', '/login?next=' . rawurlencode('/subnets'), null, false)['body'];
$ok(str_contains($page, 'href="/auth/oidc/corp?next=%2Fsubnets"') && str_contains($page, 'Corp login') && str_contains($page, 'id="login-form"') && !str_contains($page, 'super-login'), 'the sign-in page has the button and the password form');
$ok(!str_contains($client('unmapped.example.org')->req('GET', '/login', null, false)['body'], '/auth/oidc/'), 'no button under a Host nobody configured');
$r = $client('unmapped.example.org')->req('GET', '/auth/oidc/corp', null, false);
$ok($r['location'] === '/login', 'and no sign-in starts there');
$r = $x->req('GET', '/auth/oidc/corp?next=' . rawurlencode('//evil.example/'), null, false);
parse_str((string) parse_url((string) $r['location'], PHP_URL_QUERY), $sent);
$ok($r['status'] === 303 && str_starts_with((string) $r['location'], $ISSUER . '/authorize?'), 'the browser goes to the authorization endpoint: ' . $r['location']);
$ok($sent['response_type'] === 'code' && $sent['client_id'] === CLIENT && $sent['redirect_uri'] === "{$base}/auth/oidc/corp/callback" && $sent['scope'] === 'openid email profile' && $sent['code_challenge_method'] === 'S256'
    && strlen($sent['code_challenge']) === 43 && strlen($sent['state']) === 43 && strlen($sent['nonce']) === 43 && !str_contains((string) $r['location'], 'S3cret'), 'with PKCE, state and nonce, without the secret');
$r2 = $x->req('GET', '/auth/oidc/corp', null, false);
parse_str((string) parse_url((string) $r2['location'], PHP_URL_QUERY), $sent2);
$ok($sent['state'] !== $sent2['state'] && $sent['nonce'] !== $sent2['nonce'] && $sent['code_challenge'] !== $sent2['code_challenge'], 'every attempt has its own');
$world($person('alice-sub', 'alice@example.com'));
$r = $x->req('GET', $x->atProvider((string) $r['location']), null, false);
$ok($r['status'] === 303 && $r['location'] === '/', 'a next address on another site becomes / : ' . $r['location']);

// ---------------------------------------------------------------------------------------------
$step('Happy path: link by verified address, then sign in');
$ok($x->me() === 'alice' && $links($alice) === 1, 'alice is signed in and linked at her first sign-in');
$l = $q('SELECT * FROM user_identities WHERE user_id = ?', [$alice])->fetch();
$ok($l['subject'] === 'alice-sub' && $l['email'] === 'alice@example.com' && $l['name'] === 'Person alice-sub', 'the link holds the subject, address and name');
$a = $audit('auth.login', $tA);
$ok($a['username'] === 'alice' && str_contains($a['details'], '"method":"sso:corp"') && str_contains($a['details'], '"via":"sso"') && $user($alice)['last_login_at'] !== null, 'audited like any sign-in, naming the provider: ' . $a['details']);
$ok(str_contains($audit('auth.sso_linked', $tA)['details'], '"by":"email"'), 'the link is audited');
$y = $client();
$y->req('GET', '/login', null, false);
$before = $y->cookie;
$r = $y->sso('corp', '/subnets');
$ok($r['location'] === '/subnets' && $y->me() === 'alice' && $y->cookie !== $before, 'the next sign-in goes to the page asked for, with a new session id');
$old = $client();
$old->cookie = $before;
$ok($old->me() === null, 'the session id from before the sign-in opens nothing');
$world(['claims' => ['sub' => 'alice-sub', 'email' => 'renamed@example.com', 'email_verified' => true]]);
$y = $client();
$y->sso('corp');
$ok($y->me() === 'alice' && $user($alice)['email'] === 'alice@example.com', 'the subject decides, not the address: a renamed mailbox is still alice, and her account address stays');
$q("UPDATE users SET email = 'alice-new@example.com' WHERE id = ?", [$alice]);
$world($person('stranger-sub', 'alice@example.com'));
$y = $client();
$y->sso('corp');
$ok($y->me() === null && $reason($tA) === 'not_linked', "someone who now has alice's old address is not alice");
$q("UPDATE users SET email = 'alice@example.com' WHERE id = ?", [$alice]);

foreach (['client_secret_basic' => 'Basic', 'client_secret_post' => 'post'] as $method => $how) {
    $world(['auth_methods' => [$method]] + $person('alice-sub', 'alice@example.com'));
    $cleanCache();
    $y = $client();
    $y->sso('corp');
    $ok($y->me() === 'alice' && str_contains($seen(), "/realms/main/token {$how}\n"), "client authentication: {$method}");
}
foreach (['PS256', 'ES256'] as $alg) {
    $world(['sign' => $alg] + $person('alice-sub', 'alice@example.com'));
    $y = $client();
    $y->sso('corp');
    $ok($y->me() === 'alice', "a token signed with {$alg}");
}
$world(['sign' => 'rotated'] + $person('alice-sub', 'alice@example.com'));
$y = $client();
$y->sso('corp');
$ok($y->me() === null && $reason($tA) === 'token_signature', 'a key that is not published is refused');
touch("{$idp}/rotated");
array_map(static fn (string $f) => file_put_contents($f, str_replace('"at":' . json_decode((string) file_get_contents($f), true)['at'], '"at":' . (time() - 120), (string) file_get_contents($f))), glob($root . '/storage/cache/oidc-*.json'));
$y = $client();
$y->sso('corp');
$ok($y->me() === 'alice', 'once published, the new key is fetched without waiting for the cache');
$world(['userinfo' => ['sub' => 'alice-sub', 'email' => 'alice@example.com', 'email_verified' => true], 'claims' => ['sub' => 'alice-sub']]);
$y = $client();
$y->sso('corp');
$ok($y->me() === 'alice', 'an address that is only in the userinfo answer is used');
$world(['userinfo' => ['sub' => 'other-sub', 'email' => 'dave@example.com', 'email_verified' => true], 'claims' => ['sub' => 'mixed-sub']]);
$y = $client();
$y->sso('corp');
$ok($y->me() === null && $links($dave) === 0, 'a userinfo answer about someone else is ignored');

// ---------------------------------------------------------------------------------------------
$step('Hostile answers');
$resetThrottle();
$generic = 'The sign-in could not be verified. Start again, or ask an administrator.';
foreach ([
    'another nonce' => [['claims' => ['nonce' => 'other']], 'token_nonce'], 'no nonce' => [['claims' => ['nonce' => null]], 'token_nonce'],
    'another issuer' => [['claims' => ['iss' => 'https://evil.example']], 'token_issuer'], 'no issuer' => [['claims' => ['iss' => null]], 'token_issuer'],
    'another audience' => [['claims' => ['aud' => 'another-app']], 'token_audience'], 'several audiences without azp' => [['claims' => ['aud' => [CLIENT, 'x']]], 'token_audience'], 'another authorised party' => [['claims' => ['azp' => 'x']], 'token_audience'],
    'expired' => [['claims' => ['exp' => time() - 3600]], 'token_expired'], 'no expiry' => [['claims' => ['exp' => null]], 'token_expired'], 'expiry as text' => [['claims' => ['exp' => '9999999999']], 'token_expired'],
    'issued in the future' => [['claims' => ['iat' => time() + 3600]], 'token_time'], 'not valid yet' => [['claims' => ['nbf' => time() + 3600]], 'token_time'],
    'no subject' => [['claims' => ['sub' => '']], 'token_subject'], 'a numeric subject' => [['claims' => ['sub' => 5]], 'token_subject'],
    'alg none' => [['sign' => 'none'], 'token_malformed'], 'HMAC with the public key' => [['sign' => 'HS256'], 'token_algorithm'], 'claims changed after signing' => [['sign' => 'tampered'], 'token_signature'], 'signed with another key under the same id' => [['sign' => 'forged'], 'token_signature'],
] as $what => [$state, $want]) {
    $resetThrottle();
    $w = $person('alice-sub', 'alice@example.com');
    $w['claims'] = ($state['claims'] ?? []) + $w['claims'];
    $world(array_diff_key($state, ['claims' => 1]) + $w);
    $y = $client();
    $r = $y->sso('corp');
    $ok($r['location'] === '/login' && $reason($tA) === $want, "{$what}: refused as {$want} (" . $reason($tA) . ')');
    $ok($y->message() === $generic && $y->me() === null, "{$what}: nobody is signed in and the page does not say why");
}
$world($person('alice-sub', 'alice@example.com'));
$resetThrottle();

$y = $client();
$url = $y->atProvider((string) $y->req('GET', '/auth/oidc/corp', null, false)['location']);
$other = $client();
$other->req('GET', '/login', null, false);
$r = $other->req('GET', $url, null, false);
$ok($r['location'] === '/login' && $other->me() === null && $reason($tA) === 'state', "login CSRF: a callback opened in another browser is refused");
$ok(str_contains($other->message(), 'expired or was already used'), 'with a message to start again');
$r = $y->req('GET', preg_replace('/state=[^&]+/', 'state=' . str_repeat('A', 43), $url), null, false);
$ok($r['location'] === '/login' && $y->me() === null, 'a made-up state is refused');
$r = $y->req('GET', preg_replace('/state=[^&]+&/', '', $url), null, false);
$ok($r['location'] === '/login' && $y->me() === null, 'so is none');
foreach (['state[]=x&code[]=y', 'state=&code=', 'code=x', 'error[]=x', ''] as $query) {
    $r = $y->req('GET', '/auth/oidc/corp/callback?' . $query, null, false);
    $ok($r['status'] === 303 && $r['location'] === '/login', "a malformed callback ({$query}) goes back to the sign-in page ({$r['status']})");
}
$r = $y->req('GET', $url, null, false);
$ok($r['location'] === '/' && $y->me() === 'alice', 'the real answer still works after those');
$r = $y->req('GET', $url, null, false);
$ok($r['location'] === '/security#sso' && $reason($tA) === 'state', 'the same callback again is refused');
$y2 = $client();
$url2 = $y2->atProvider((string) $y2->req('GET', '/auth/oidc/corp', null, false)['location']);
parse_str((string) parse_url($url, PHP_URL_QUERY), $used);
$r = $y2->req('GET', preg_replace('/code=[^&]+/', 'code=' . $used['code'], $url2), null, false);
$ok($r['location'] === '/login' && $y2->me() === null && $reason($tA) === 'code_refused', 'a used code injected into a fresh sign-in is refused');
$y3 = $client();
$url3 = $y3->atProvider((string) $y3->req('GET', '/auth/oidc/corp', null, false)['location']);
$y4 = $client();
parse_str((string) parse_url($url3, PHP_URL_QUERY), $stolen);
$url4 = $y4->atProvider((string) $y4->req('GET', '/auth/oidc/corp', null, false)['location']);
$r = $y4->req('GET', preg_replace('/code=[^&]+/', 'code=' . $stolen['code'], $url4), null, false);
$ok($y4->me() === null && $reason($tA) === 'code_refused', "someone else's unused code is refused by PKCE");
$y = $client();
$url = $y->atProvider((string) $y->req('GET', '/auth/oidc/corp', null, false)['location']);
$r = $y->req('GET', $url . '&iss=' . rawurlencode('https://evil.example'), null, false);
$ok($y->me() === null && $reason($tA) === 'token_issuer', 'an answer naming another issuer (mix-up) is refused');
$world(['authorize_error' => 'access_denied']);
$y = $client();
$y->sso('corp');
$ok($y->message() === 'The sign-in was cancelled at the provider.', 'a cancelled sign-in says so');
$world(['authorize_error' => "<script>alert(1)</script>"]);
$y->sso('corp');
$ok(!str_contains((string) $audit('auth.sso_failed', $tA)['details'], 'script') && !str_contains($y->message(), 'script'), "the provider's error text is not repeated");
$world(['client_secret' => 'changed-at-provider'] + $person('alice-sub', 'alice@example.com'));
$y->sso('corp');
$ok($y->message() === $generic && str_contains($audit('auth.sso_failed', $tA)['details'], 'invalid_client'), 'a wrong client secret is explained in the audit log only');
$world(['redirect' => "https://localhost:{$idpPort}/stolen"] + $person('alice-sub', 'alice@example.com'));
$y->sso('corp');
$ok(!str_contains($seen(), '/stolen') && $y->me() === null, 'a redirect from the token endpoint is not followed');
$ok($q('SELECT COUNT(*) FROM audit_log WHERE details LIKE ?', ['%S3cret-client%'])->fetchColumn() == 0, 'the client secret is nowhere in the audit log');

$world($person('alice-sub', 'alice@example.com'));
$a = $client();
$url = $a->atProvider((string) $a->req('GET', '/auth/oidc/corp', null, false)['location']);
$cross = $client('b.example.net');
$cross->cookie = $a->cookie;
$r = $cross->req('GET', $url, null, false);
$ok($cross->me() === null && $reason($tB) === 'state', "a sign-in started at tenant A does not finish at tenant B's provider of the same name, even in the same session");
$q("UPDATE users SET email = 'shared@example.com' WHERE id = ?", [$dave]);
$world($person('b-person', 'shared@example.com'));
$bNew = $client('b.example.net');
$bNew->sso('corp');
$p = $userNamed('shared@example.com');
$ok($bNew->me() === 'shared@example.com' && (int) $p['tenant_id'] === $tB && $links($dave) === 0, "tenant B provisions its own account; tenant A's user with the same address is untouched");
$q("UPDATE users SET email = 'dave@example.com' WHERE id = ?", [$dave]);

$step('Throttling');
$resetThrottle();
$noise = $client();
for ($i = 0; $i < 30; $i++) {
    $noise->req('GET', '/auth/oidc/corp/callback?state=x&code=y', null, false);
}
$n = (int) $q("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.sso_failed' AND tenant_id = ? AND details LIKE '%\"state\"%' AND created_at > UTC_TIMESTAMP() - INTERVAL 1 MINUTE", [$tA])->fetchColumn();
$world($person('alice-sub', 'alice@example.com'));
$y = $client();
$y->sso('corp');
$ok($y->me() === 'alice', 'callbacks without a state, which any web page can cause, lock nobody out');
$world(['sign' => 'forged'] + $person('alice-sub', 'alice@example.com'));
for ($i = 0; $i < 20; $i++) {
    $client()->sso('corp');
}
$world($person('alice-sub', 'alice@example.com'));
$y = $client();
$r = $y->sso('corp');
$ok($y->me() === null && str_contains($y->message(), 'Too many attempts'), 'twenty answers that fail verification lock the address');
$resetThrottle();

// ---------------------------------------------------------------------------------------------
$step('Accounts: linking rules');
$cfg = static function (array $change, int $id = 0) use ($admC, $P, $corp, $resetThrottle): array {
    $resetThrottle();
    return $admC->req('PUT', "{$P}/" . ($id ?: $corp), $change + ['password' => PASSWORD]);
};
$try = static function (array $state, string $slug = 'corp') use ($world, $client): object {
    $world($state);
    $c = $client();
    $c->sso($slug);
    return $c;
};
$c = $try($person('root-sub', 'root@example.com'));
$ok($c->me() === null && $links($rootId) === 0 && $reason($tA) === 'link_first', 'a super-admin is never linked by address');
$c = $try($person('carol-sub', 'carol@example.com'));
$ok($c->me() === null && $links($carol) === 0 && str_contains($c->message(), 'link it on your Security page'), "an account whose own address is unverified is not linked: whoever typed the address may not own it");
$c = $try($person('dave-sub', 'dave@example.com', false));
$ok($c->me() === null && $reason($tA) === 'email_unverified', 'an address the provider has not verified signs nobody in');
$c = $try($person('dave-sub', 'dave@example.com', null));
$ok($c->me() === null && $reason($tA) === 'email_unverified', 'nor one it says nothing about');
$c = $try($person('dave-sub', 'dåve@example.com'));
$ok($c->me() === null && $links($dave) === 0, 'dåve@ is not dave@, whatever the collation says');
$c = $try($person('dave-sub', "dave@example.com\0x"));
$ok($c->me() === null && $links($dave) === 0, 'nor is an address with a NUL byte');
$c = $try($person('second-sub', 'alice@example.com'));
$ok($c->me() === null && $links($alice) === 1 && $reason($tA) === 'link_first', 'a second subject with her address does not get into a linked account');
$cfg(['require_verified_email' => false]);
$c = $try($person('dave-sub', 'dave@example.com', false));
$ok($c->me() === null && $links($dave) === 0, 'with verified addresses not required, an unverified one still never links');
$cfg(['require_verified_email' => true, 'link_policy' => 'off']);
$c = $try($person('dave-sub', 'dave@example.com'));
$ok($c->me() === null && $links($dave) === 0, 'linking by address off: refused');
$cfg(['link_policy' => 'any']);
$c = $try($person('carol-sub', 'carol@example.com'));
$ok($c->me() === 'carol', "with 'any', the unverified account is linked");
$cfg(['link_policy' => 'verified']);
$twin = $addUser($tA, 'dave-twin', 'viewer', 'DAVE@example.com');
$c = $try($person('dave-sub', 'dave@example.com'));
$ok($c->me() === null, 'two accounts with the address: neither is linked');
$q('DELETE FROM users WHERE id = ?', [$twin]);
$c = $try($person('DAVE-SUB', 'Dave@Example.com'));
$ok($c->me() === 'dave', 'the address compares without regard to case');
$c = $try($person('dave-sub', 'nobody@example.com'));
$ok($c->me() === null, 'the subject compares exactly');

$step('Accounts: provisioning, domains and trust');
$c = $try($person('new-1', 'new@example.com'));
$ok($c->me() === null && $c->message() === '' || $reason($tA) === 'not_linked', 'provisioning off: refused');
$cfg(['auto_provision' => true, 'default_role' => 'operator']);
$c = $try($person('new-1', 'new@example.com'));
$n1 = $userNamed('new@example.com');
$ok($c->me() === 'new@example.com' && $n1['role'] === 'operator' && $n1['email_verified_at'] !== null && (int) $n1['is_super_admin'] === 0, 'a new account with the default role and a verified address');
$ok(str_contains($audit('auth.sso_provisioned', $tA)['details'], '"role":"operator"'), 'audited');
$ok(preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', (string) $n1['uuid']) === 1, "with a version 4 UUID of its own: {$n1['uuid']}");
$ok($client()->login('new@example.com', '')['location'] !== '/' && $client()->login('new@example.com', (string) $n1['password_hash'])['location'] !== '/', 'it has no password to sign in with');
$ok(password_get_info($n1['password_hash'])['algo'] === null, 'and no password hash');
$taken = $addUser($tB, 'taken@example.com');
$c = $try($person('new-2', 'taken@example.com'));
$ok(preg_match('/^taken@example\.com-[0-9a-f]{6}$/', (string) $c->me()) === 1, 'a username taken in another tenant gets a suffix: ' . $c->me());
$cfg(['require_verified_email' => false]);
$c = $try($person('new-3', null));
$ok(preg_match('/^corp-[0-9a-f]{10}$/', (string) $c->me()) === 1, 'an identity without an address gets a generated username: ' . $c->me());
$c = $try($person('new-4', 'evil@example.org', false));
$ok($c->me() === 'evil@example.org' && $userNamed('evil@example.org')['email_verified_at'] === null, 'an unverified address stays unverified on the new account');
$r = $cfg(['require_verified_email' => false, 'allowed_domains' => 'Example.com, @example.net']);
$ok($r['json']['providers'][0]['allowed_domains'] === ['example.com', 'example.net'], 'domains are normalised');
foreach ([['x@example.org', true, 'domain_not_allowed'], ['x@sub.example.com', true, 'domain_not_allowed'], ['x@notexample.com', true, 'domain_not_allowed'], ['x@example.com.evil.org', true, 'domain_not_allowed'], ['x@example.com', false, 'email_unverified'], [null, true, 'email_unverified']] as $i => [$email, $verified, $want]) {
    $c = $try($person("domain-{$i}", $email, $verified));
    $ok($c->me() === null && $reason($tA) === $want, json_encode($email) . ($verified ? '' : ' unverified') . " with a domain list: {$want} (" . $reason($tA) . ')');
}
$c = $try($person('new-4', 'evil@example.org'));
$ok($c->me() === null, 'the list applies to linked accounts too, at their next sign-in');
$r = $cfg(['trust_email' => true]);
$c = $try($person('trusted-1', 'trusted@example.com', null));
$ok($r['status'] === 200 && $c->me() === 'trusted@example.com', 'with trusted addresses, one in the list counts as verified');
$c = $try($person('trusted-2', 'trusted@example.org', null));
$ok($c->me() === null, 'one outside it does not');
$cfg(['trust_email' => false, 'require_verified_email' => true, 'allowed_domains' => '', 'auto_provision' => false]);

// ---------------------------------------------------------------------------------------------
$step('Presets: Google, Microsoft, GitHub');
foreach ([['google', []], ['microsoft', ['directory_id' => DIRECTORY]], ['github', []]] as [$type, $extra]) {
    $resetThrottle();
    $r = $admC->req('POST', $P, $extra + ['type' => $type, 'client_id' => CLIENT, 'client_secret' => SECRET, 'enabled' => true, 'password' => PASSWORD]);
    $ok($r['status'] === 201 && end($r['json']['providers'])['slug'] === $type, "{$type} is added: {$r['status']} " . ($r['json']['error'] ?? ''));
}
$google = (int) $q("SELECT id FROM oidc_providers WHERE type = 'google' AND tenant_id = ?", [$tA])->fetchColumn();
$admC->req('POST', "{$P}/{$google}/test", []);
$ok(str_contains($seen(), 'GET accounts.google.com /.well-known/openid-configuration'), 'the presets reach the fake provider, not the real ones') || exit(1);
$page = $client()->req('GET', '/login', null, false)['body'];
$ok(str_contains($page, 'Sign in with Google') && str_contains($page, 'Sign in with Microsoft') && str_contains($page, 'Sign in with GitHub') && str_contains($page, 'Corp login'), 'a button for each');
$q('DELETE FROM user_identities WHERE user_id = ?', [$dave]);
$c = $try($person('g-1', 'dave@example.com'), 'google');
$ok($c->me() === 'dave' && str_contains($seen(), 'POST accounts.google.com /token'), 'Google signs dave in');
$q('DELETE FROM user_identities WHERE user_id = ?', [$dave]);
$c = $try($person('m-1', 'dave@example.com', true), 'microsoft');
$ok($c->me() === null && $reason($tA) === 'email_unverified', 'Microsoft: an address without xms_edov is not verified, whatever email_verified says');
$c = $try($person('m-1', 'dave@example.com', null, ['xms_edov' => '1']), 'microsoft');
$ok($c->me() === 'dave' && str_contains($seen(), '/' . DIRECTORY . '/v2.0/token'), 'Microsoft with xms_edov signs dave in, at his directory');
$c = $try($person('m-1', 'dave@example.com', null, ['xms_edov' => true, 'iss' => 'https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0']), 'microsoft');
$ok($c->me() === null && $reason($tA) === 'token_issuer', 'a token of another directory is refused');
$q('DELETE FROM user_identities WHERE user_id = ?', [$dave]);
$gh = static fn (array $emails, int $id = 4242) => ['github' => ['user' => ['id' => $id, 'login' => 'davehub', 'name' => null, 'email' => 'root@example.com'], 'emails' => $emails]];
$c = $try($gh([['email' => 'dave@example.com', 'primary' => true, 'verified' => false], ['email' => 'x@example.org', 'primary' => false, 'verified' => true]]), 'github');
$ok($c->me() === null && $links($dave) === 0, 'GitHub: an unverified address links nobody, nor does the public profile address');
$c = $try($gh([['email' => 'home@example.org', 'primary' => false, 'verified' => true], ['email' => 'dave@example.com', 'primary' => true, 'verified' => true]]), 'github');
$ok($c->me() === 'dave' && $q('SELECT subject FROM user_identities WHERE user_id = ?', [$dave])->fetchColumn() === '4242', 'GitHub: the verified primary address signs dave in, linked by his numeric id');
$c = $try($gh([]), 'github');
$ok($c->me() === null && $reason($tA) === 'email_unverified', 'GitHub without a readable address: refused');
$q('DELETE FROM user_identities WHERE user_id = ?', [$dave]);

// ---------------------------------------------------------------------------------------------
$step('Second factor');
$secret = TwoFactor::beginTotp($dave, $tA);
TwoFactor::confirmTotp($dave, $tA, Totp::code($secret, intdiv(time(), 30) - 1));
$c = $try($person('dave-2fa', 'dave@example.com'));
$ok($c->me() === null && str_contains($c->req('GET', '/login/2fa', null, false)['body'], 'authenticator app'), 'the first sign-in that links an account with an authenticator app asks for its code');
$ok($links($dave) === 0, 'nothing is linked before the code is given');
$c = $try($person('dave-2fa', 'dave@example.com'));
$ok($c->me() === null && $links($dave) === 0 && $c->req('GET', '/login/2fa', null, false)['status'] === 200, 'leaving the code step and signing in again asks for the code again');
$c->req('POST', '/login/2fa', ['csrf' => $c->csrf('/login/2fa'), 'code' => '000000'], false);
$ok($c->me() === null && $links($dave) === 0, 'a wrong code links nothing');
$cfg(['enabled' => false]);
$c->req('POST', '/login/2fa', ['csrf' => $c->csrf('/login/2fa'), 'code' => Totp::code($secret, intdiv(time(), 30))], false);
$ok($c->me() === null && $links($dave) === 0, 'nor does the right code once the provider is off');
$cfg(['enabled' => true]);
$q('UPDATE user_totp SET last_step = NULL WHERE user_id = ?', [$dave]);
$c = $try($person('dave-2fa', 'dave@example.com'));
$r = $c->req('POST', '/login/2fa', ['csrf' => $c->csrf('/login/2fa'), 'code' => Totp::code($secret, intdiv(time(), 30))], false);
$ok($r['location'] === '/' && $c->me() === 'dave' && $links($dave) === 1 && str_contains($audit('auth.login', $tA)['details'], 'sso:corp+totp'), 'the code completes it: ' . $audit('auth.login', $tA)['details']);
$c = $try($person('dave-2fa', 'dave@example.com'));
$ok($c->me() === 'dave', "later sign-ins trust the provider's own two-factor check");
$cfg(['require_2fa' => true]);
$ok($c->me() === null, 'switching "ask for a second step" on ends a session of someone who has one and did not use it');
$c = $try($person('dave-2fa', 'dave@example.com'));
$ok($c->me() === null && $c->req('GET', '/login/2fa', null, false)['status'] === 200, 'with "ask for a second factor" every sign-in needs the code');
$c = $try($person('alice-sub', 'alice@example.com'));
$r = $c->req('GET', '/', null, false);
$r2 = $c->req('GET', '/api/subnets');
$ok($r['location'] === '/two-factor-setup' && $r2['status'] === 403 && ($r2['json']['two_factor_setup_required'] ?? false) && $c->req('GET', '/security', null, false)['location'] === '/two-factor-setup?next=%2Fsecurity' && $c->req('GET', '/two-factor-setup', null, false)['status'] === 200, 'someone without a second factor reaches only the page that sets one up');
$s = $c->req('POST', '/api/auth/totp/setup', []);
$ok($s['status'] === 200, 'the sign-in moments ago stands in for the password: ' . $s['status']);
$r = $c->req('POST', '/api/auth/totp/enable', ['code' => Totp::code(str_replace(' ', '', (string) $s['json']['secret']), intdiv(time(), 30))]);
$ok($r['status'] === 200 && $c->req('GET', '/api/subnets')['status'] === 200, 'and gets on once one is set up: ' . $r['body']);
$q('DELETE FROM user_totp');
$cfg(['require_2fa' => false]);

$step('Second step: the sign-in policy, and a passkey');
$policy = static function (array $p) use ($q, $tA): void {
    $q("DELETE FROM tenant_settings WHERE tenant_id = ? AND `key` LIKE 'require\\_2fa%'", [$tA]);
    foreach ($p as $k => $v) {
        $q('INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, ?, ?)', [$tA, $k, $v]);
    }
};
$status = static fn (object $c) => $c->req('GET', '/api/auth/2fa')['json'];
$ageGrant = static function (object $c): bool {
    $file = rtrim((string) (session_save_path() ?: sys_get_temp_dir()), '/') . '/sess_' . explode('=', (string) $c->cookie)[1];
    $raw = @file_get_contents($file);
    return is_string($raw) && file_put_contents($file, (string) preg_replace_callback('/(s:(?:2:"at"|5:"until");i:)(\d+)/', static fn (array $m): string => $m[1] . ((int) $m[2] - 400), $raw), LOCK_EX) !== false;
};
$al = $try($person('alice-sub', 'alice@example.com'));
$ok($al->me() === 'alice' && $status($al)['policy']['required'] === false, 'with neither switch on, the provider is trusted');
$policy(['require_2fa' => 'admins']);
$ok($al->me() === 'alice', 'admins only: a viewer goes on');
$policy(['require_2fa' => 'all', 'require_2fa_grace_days' => '7', 'require_2fa_since' => (string) time()]);
$ok($al->req('GET', '/api/subnets')['status'] === 200 && $status($al)['policy']['deadline'] !== null, 'the policy covers her session at once, within its days of grace');
$cfg(['require_2fa' => true]);
$r = $al->req('GET', '/api/subnets');
$ok($r['status'] === 403 && ($r['json']['two_factor_setup_required'] ?? false) === true, "the provider's own switch gives no days of grace");
$x = $client();
$x->login('alice');
$ok($x->req('GET', '/api/subnets')['status'] === 200, 'and does not touch who signs in with a password');
$cfg(['require_2fa' => false]);
$policy(['require_2fa' => 'all']);
$al = $try($person('alice-sub', 'alice@example.com'));
$ok($al->req('GET', '/api/subnets')['status'] === 403 && $status($al)['password_needed'] === false && $status($al)['sso_session'] === true, 'the policy alone: single sign-on is one step');
$ok($ageGrant($al) && $status($al)['password_needed'] === true && $al->req('POST', '/api/auth/totp/setup', [])['status'] === 403, 'after five minutes the sign-in no longer stands in for the password');
$np = $try($person('new-1', 'new@example.com'));
$ok($np->me() === 'new@example.com' && $np->req('POST', '/api/auth/totp/setup', [])['status'] === 200, 'an account without a password can set a second step up too');
$ageGrant($np);
$r = $np->req('POST', '/api/auth/totp/setup', []);
$ok($r['status'] === 403 && ($r['json']['confirm'] ?? '') === 'sso', 'within the same five minutes');
$q('DELETE FROM user_totp');
$q('UPDATE users SET email_2fa = 1 WHERE id = ?', [$alice]);
$policy(['require_2fa' => 'all', 'require_2fa_email' => 'false']);
$al = $try($person('alice-sub', 'alice@example.com'));
$ok($al->req('GET', '/api/subnets')['status'] === 403 && $al->req('GET', '/', null, false)['location'] === '/two-factor-setup', 'email codes do not satisfy a policy that refuses them');
$q('UPDATE users SET email_2fa = 0 WHERE id = ?', [$alice]);

$pkey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
$b64u = static fn (string $s) => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
$addPasskey = static function (int $user, string $id) use ($q, $tA, $pkey, $b64u): void {
    $q('INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, user_handle, rp_id, name, public_key) VALUES (?, ?, ?, ?, ?, ?, ?)', [$tA, $user, $b64u($id), $b64u("handle-{$user}"), 'localhost', 'Key', openssl_pkey_get_details($pkey)['key']]);
};
$passkey = static function (object $c, string $id, bool $valid = true) use ($pkey, $b64u, $base): array {
    $o = $c->req('POST', '/api/auth/passkey/options', []);
    $cd = (string) json_encode(['type' => 'webauthn.get', 'challenge' => rtrim((string) $o['json']['publicKey']['challenge'], '='), 'origin' => $base], JSON_UNESCAPED_SLASHES);
    $ad = hash('sha256', 'localhost', true) . "\x05" . pack('N', 0);
    openssl_sign($ad . hash('sha256', $valid ? $cd : 'x', true), $sig, $pkey, OPENSSL_ALGO_SHA256);
    return $c->req('POST', '/api/auth/passkey/login', ['id' => $b64u($id), 'clientDataJSON' => $b64u($cd), 'authenticatorData' => $b64u($ad), 'signature' => $b64u($sig)]);
};
$addPasskey($alice, 'pk-alice');
$addPasskey($carol, 'pk-carol');
$policy([]);
$al = $try($person('alice-sub', 'alice@example.com'));
$ok($al->me() === 'alice', 'someone with a passkey, no switch on: the provider is trusted');
$policy(['require_2fa' => 'all']);
$ok($al->me() === null, 'the policy ends that session, which did not use the passkey');
$world($person('alice-sub', 'alice@example.com'));
$al = $client();
$r = $al->sso('corp', '/subnets');
$page = $al->req('GET', '/login/2fa', null, false)['body'];
$ok($r['location'] === '/login/2fa' && $al->me() === null && str_contains($page, 'step-passkey') && !str_contains($page, 'name="code"'), 'with a passkey as the only second step, the sign-in asks for it, and never offers to set up another');
$ok($al->req('POST', '/api/auth/totp/setup', [])['status'] === 401 && $al->req('GET', '/two-factor-setup', null, false)['location'] === '/login', 'until then nothing is open, setting one up included');
$r = $al->req('POST', '/api/auth/2fa', ['code' => '123456']);
$ok($r['status'] === 401 && $al->me() === null, 'a code does not do');
$recovery = TwoFactor::newRecoveryCodes($alice, $tA)[0];
$ok($al->req('POST', '/api/auth/2fa', ['recovery_code' => $recovery])['status'] === 401 && $al->me() === null, 'nor a recovery code left from email codes, as with a password');
$q('DELETE FROM user_recovery_codes');
$ok($passkey($al, 'pk-alice', false)['status'] === 401 && $al->me() === null, 'nor a passkey answer with a bad signature');
$r = $passkey($al, 'pk-alice');
$ok($r['status'] === 200 && $r['json']['next'] === '/subnets' && $al->me() === 'alice', 'her passkey completes it, on to the page asked for: ' . $r['body']);
$ok(str_contains($audit('auth.login', $tA)['details'], '"method":"sso:corp+passkey"') && $al->req('GET', '/api/auth/sessions')['json']['sessions'][0]['method'] === 'sso:corp+passkey', 'audited and listed as both');
$policy([]);
$cfg(['enabled' => false]);
$ok($al->me() === null, 'and it still ends with the provider');
$cfg(['enabled' => true]);
$policy(['require_2fa' => 'all']);
$al = $try($person('alice-sub', 'alice@example.com'));
$r = $passkey($al, 'pk-carol');
$ok($r['status'] === 200 && $al->me() === 'carol' && str_contains($audit('auth.login', $tA)['details'], '"method":"passkey"'), "someone else's passkey signs in as them, never as alice");
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'sso_password_login', 'false')", [$tA]);
$ok($passkey($client(), 'pk-alice')['status'] === 401, 'single sign-on only: the passkey alone is refused');
$al = $try($person('alice-sub', 'alice@example.com'));
$ok($passkey($al, 'pk-carol')['status'] === 401 && $al->me() === null, "so is someone else's in the middle of a sign-in");
$ok($passkey($al, 'pk-alice')['status'] === 200 && $al->me() === 'alice', 'but as the second step it works');
$q("DELETE FROM tenant_settings WHERE `key` = 'sso_password_login'");
$q('DELETE FROM user_identities WHERE user_id = ?', [$alice]);
$al = $try($person('alice-new', 'alice@example.com'));
$ok($links($alice) === 0 && $passkey($al, 'pk-alice')['status'] === 200 && $links($alice) === 1, 'a link by address is stored only once the passkey is given');
$q('DELETE FROM user_identities WHERE user_id = ?', [$alice]);
$q('DELETE FROM webauthn_credentials');
$policy([]);
$al = $try($person('alice-sub', 'alice@example.com'));
$ok($al->me() === 'alice', 'back to normal');

// ---------------------------------------------------------------------------------------------
$step('Linking and confirming from the Security page');
$world($person('root-own', 'root-private@example.org'));
$r = $rootC->req('POST', '/api/auth/sso/corp/link', ['password' => 'wrong']);
$ok($r['status'] === 403, 'linking needs the password');
$r = $rootC->req('GET', '/api/auth/sso/corp/link', null, false);
$ok($r['status'] === 404 || $r['status'] === 403 || $r['status'] === 405, 'and cannot be started by a link');
$r = $rootC->req('POST', '/api/auth/sso/corp/link', ['password' => PASSWORD], true, ['Origin: https://evil.example']);
$ok($r['status'] === 403, 'or from another site');
$r = $rootC->req('POST', '/api/auth/sso/corp/link', ['password' => PASSWORD]);
$url = $rootC->atProvider((string) $r['json']['url']);
$r = $admC->req('GET', $url, null, false);
$ok($links($rootId) === 0 && $links($adm) === 0, "another user's browser cannot finish the link");
$r = $rootC->req('GET', $url, null, false);
$ok($r['location'] === '/security#sso' && $links($rootId) === 1 && $rootC->me() === 'root', 'a super-admin links their own sign-in');
$c = $try($person('root-own', 'root-private@example.org'));
$ok($c->me() === 'root', 'and signs in with it');
$world($person('root-own', 'adm@example.com'));
$r = $admC->req('POST', '/api/auth/sso/corp/link', ['password' => PASSWORD]);
$admC->req('GET', $admC->atProvider((string) $r['json']['url']), null, false);
$ok($links($adm) === 0 && $reason($tA) === 'subject_taken', 'a sign-in linked to someone cannot be linked again');
$ok(str_contains((string) ($admC->req('GET', '/api/auth/sso')['json']['notice']['text'] ?? ''), 'already linked to another account'), 'and the page says so, once');
$ok($admC->req('GET', '/api/auth/sso')['json']['notice'] === null, 'only once');
$r = $rootC->req('DELETE', '/api/auth/sso/corp', ['password' => PASSWORD]);
$ok($r['status'] === 200 && $links($rootId) === 0 && $c->me() === null, 'unlinking ends the session opened through it');

$nc = $try($person('new-1', 'new@example.com'));
$ok($nc->me() === 'new@example.com', 'the provisioned account signs in');
$r = $nc->req('GET', '/api/auth/sso');
$ok($r['json']['has_password'] === false && $r['json']['confirm_with'] === 'sso' && $r['json']['confirmed'] === true, 'it has no password and is freshly confirmed');
$r = $nc->req('DELETE', '/api/auth/sso/corp', []);
$ok($r['status'] === 409, 'it cannot unlink its only way in');
$google = (int) $q("SELECT id FROM oidc_providers WHERE type = 'google' AND tenant_id = ?", [$tA])->fetchColumn();
$q("INSERT INTO user_identities (tenant_id, provider_id, user_id, subject, subject_hash) VALUES (?, ?, ?, 'x', REPEAT('b', 64))", [$tA, $google, $n1['id']]);
$q('UPDATE oidc_providers SET enabled = 0 WHERE id = ?', [$google]);
$r = $nc->req('DELETE', '/api/auth/sso/corp', []);
$ok($r['status'] === 409, 'a second link at a provider that is off does not count as another way in');
$q('UPDATE oidc_providers SET enabled = 1 WHERE id = ?', [$google]);
$r = $nc->req('DELETE', '/api/auth/sso/google', []);
$ok($r['status'] === 200, 'the spare link can go while the first one works');
$r = $nc->req('POST', '/api/auth/totp/setup', []);
$ok($r['status'] === 200, 'the recent sign-in stands in for the password it does not have');
$q("UPDATE users SET role = 'admin' WHERE username = 'new@example.com'");
$r = $nc->req('POST', '/api/apikeys', ['name' => 'sso key', 'password' => '']);
$ok($r['status'] === 201 && !empty($r['json']['key']), 'also to create an API key: ' . $r['status']);
$q("UPDATE users SET role = 'operator' WHERE username = 'new@example.com'");
$sessions = (string) ini_get('session.save_path') ?: sys_get_temp_dir();
$age = static function (object $c) use ($sessions): bool {
    $file = $sessions . '/sess_' . explode('=', (string) $c->cookie, 2)[1];
    $raw = @file_get_contents($file);
    return is_string($raw) && file_put_contents($file, preg_replace_callback('/(s:2:"at";i:)(\d+)/', static fn (array $m): string => $m[1] . ((int) $m[2] - 400), $raw)) !== false;
};
if ($ok($age($nc), 'the session file can be aged')) {
    $r = $nc->req('POST', '/api/auth/totp/setup', []);
    $ok($r['status'] === 403 && ($r['json']['confirm'] ?? '') === 'sso', 'after five minutes it asks for a confirmation: ' . $r['body']);
    $world($person('dave-2fa', 'dave@example.com'));
    $r = $nc->req('POST', '/api/auth/sso/corp/confirm', []);
    $nc->req('GET', $nc->atProvider((string) $r['json']['url']), null, false);
    $ok($nc->req('POST', '/api/auth/totp/setup', [])['status'] === 403 && $nc->me() === 'new@example.com', "someone else's sign-in confirms nothing");
    $world($person('new-1', 'new@example.com'));
    $r = $nc->req('POST', '/api/auth/sso/corp/confirm', []);
    parse_str((string) parse_url((string) $r['json']['url'], PHP_URL_QUERY), $sent);
    $r = $nc->req('GET', $nc->atProvider((string) $r['json']['url']), null, false);
    $ok(($sent['prompt'] ?? '') === 'login' && $r['location'] === '/security#sso' && $nc->req('POST', '/api/auth/totp/setup', [])['status'] === 200, 'their own does, with a fresh sign-in asked for at the provider');
}
$q('DELETE FROM user_totp');

// ---------------------------------------------------------------------------------------------
$step('Single sign-on only');
$r = $admC->req('PUT', '/api/settings/sso', ['password_login' => false, 'password' => PASSWORD]);
$ok($r['status'] === 409 && str_contains($r['body'], 'lock yourself out'), 'an admin without a linked sign-in cannot switch passwords off: ' . $r['body']);
$world($person('adm-sub', 'adm@example.com'));
$r = $admC->req('POST', '/api/auth/sso/corp/link', ['password' => PASSWORD]);
$admC->req('GET', $admC->atProvider((string) $r['json']['url']), null, false);
$r = $admC->req('PUT', '/api/settings/sso', ['password_login' => 'no', 'password' => PASSWORD]);
$ok($r['status'] === 400, 'the switch is true or false');
$r = $admC->req('PUT', '/api/settings/sso', ['password_login' => false, 'password' => PASSWORD]);
$ok($r['status'] === 200 && $r['json']['password_login_effective'] === false && str_contains($audit('settings_sso.update', $tA)['details'], '"password_login":false'), 'linked, they can; audited');
$c = $client();
$wrong = $client()->login('alice', 'wrong-password');
$right = $c->login('alice');
$strip = static fn (string $html) => preg_replace('/name="csrf" value="[^"]*"/', '', $html);
$ok($c->me() === null && $right['status'] === 401 && $strip($right['body']) === $strip($wrong['body']), "alice's right password now reads exactly like a wrong one");
$ok($audit('auth.login_sso_only', $tA)['target'] === 'alice', 'and is audited');
$r = $client()->req('POST', '/api/auth/login', ['username' => 'alice', 'password' => PASSWORD]);
$ok($r['status'] === 401, 'the JSON sign-in too');
$ok(str_contains($client()->req('GET', '/login', null, false)['body'], 'id="super-login"'), 'the sign-in page folds the password form away');
$c = $client();
$ok($c->login('root')['location'] === '/' && $c->me() === 'root', 'a super-admin still signs in with a password');
$c = $try($person('alice-sub', 'alice@example.com'));
$ok($c->me() === 'alice', 'alice signs in through the provider');
$c = $client('b.example.net');
$c->login('bob');
$ok($c->me() === 'bob', 'tenant B is not affected');
$resetThrottle();
$ids = array_map('intval', $q('SELECT id FROM oidc_providers WHERE tenant_id = ? AND id <> ?', [$tA, $corp])->fetchAll(PDO::FETCH_COLUMN));
foreach ($ids as $id) {
    $ok($admC->req('DELETE', "{$P}/{$id}", ['password' => PASSWORD])['status'] === 200, "provider {$id} deleted");
}

$step('Disabling, unlinking, suspending, moving, deleting');
$al = $try($person('alice-sub', 'alice@example.com'));
$cfg(['enabled' => false]);
$ok($al->me() === null, 'disabling the provider ends its sessions');
$c = $client();
$c->login('alice');
$ok($c->me() === 'alice', 'with no provider enabled, passwords work again, so nobody is locked out');
$r = $client()->req('GET', '/auth/oidc/corp', null, false);
$ok($r['location'] === '/login', 'and no sign-in starts');
$cfg(['enabled' => true]);
$al = $try($person('alice-sub', 'alice@example.com'));
$r = $admC->req('GET', "{$P}/{$corp}/links");
$byName = array_column($r['json']['links'], null, 'username');
$ok(isset($byName['alice'], $byName['new@example.com']) && $byName['new@example.com']['has_password'] === false && !str_contains($r['body'], 'password_hash') && !str_contains($r['body'], 'subject'), 'the admin sees who is linked');
$r = $bobC->req('DELETE', "{$P}/{$corpB}/links/{$byName['alice']['id']}");
$ok($r['status'] === 404 && $links($alice) === 1, "tenant B's admin cannot unlink alice through their own provider");
$r = $viewer->req('DELETE', "{$P}/{$corp}/links/{$byName['alice']['id']}");
$ok($r['status'] === 403, 'nor can a viewer');
$r = $admC->req('DELETE', "{$P}/{$corp}/links/{$byName['alice']['id']}");
$ok($r['status'] === 200 && $links($alice) === 0 && $al->me() === null && str_contains($audit('auth.sso_unlinked', $tA)['details'], '"by":"admin"'), 'the admin unlinks alice: her session ends, audited');

$q("UPDATE tenants SET status = 'suspended' WHERE id = ?", [$tB]);
$ok(!str_contains($client('b.example.net')->req('GET', '/login', null, false)['body'], '/auth/oidc/'), 'a suspended tenant shows no button');
$c = $client('b.example.net');
$c->req('GET', '/auth/oidc/corp', null, false);
$ok($c->message() === 'This organisation is suspended', 'and starts no sign-in');
$q("UPDATE tenants SET status = 'active' WHERE id = ?", [$tB]);
$c = $client('b.example.net');
$world($person('b-person', 'shared@example.com'));
$url = $c->atProvider((string) $c->req('GET', '/auth/oidc/corp', null, false)['location']);
$q("UPDATE tenants SET status = 'suspended' WHERE id = ?", [$tB]);
$c->req('GET', $url, null, false);
$ok($c->me() === null && $reason($tB) === 'suspended', 'a tenant suspended half way through: refused');
$q("UPDATE tenants SET status = 'active' WHERE id = ?", [$tB]);

[$code, $out] = $sh('bin/tenant.php super-admin add ' . escapeshellarg('new@example.com'));
$ok($code === 0 && $links((int) $n1['id']) === 0, "promoting someone to super-admin drops their links, which the tenant's provider controls: " . trim($out));
[$code, $out] = $sh('bin/tenant.php move-user carol --to tenant-b');
$ok($code === 0 && (int) $user($carol)['tenant_id'] === $tB && $links($carol) === 0, 'moving a user to another tenant drops the link: ' . trim(substr($out, -200)));

$world($person('adm-sub', 'adm@example.com'));
$r = $admC->req('PUT', "{$P}/{$corp}", ['client_id' => 'ipam-client-2', 'client_secret' => SECRET, 'password' => PASSWORD]);
$ok($r['status'] === 200 && $r['json']['unlinked'] > 0 && $q('SELECT COUNT(*) FROM user_identities WHERE provider_id = ?', [$corp])->fetchColumn() == 0, 'another client id removes the links of the old application: ' . ($r['json']['unlinked'] ?? $r['body']));
$r = $admC->req('DELETE', "{$P}/{$corp}", ['password' => 'wrong']);
$ok($r['status'] === 403, 'deleting needs the password');
$resetThrottle();
$r = $admC->req('DELETE', "{$P}/{$corp}", ['password' => PASSWORD]);
$ok($r['status'] === 200 && $r['json']['providers'] === [] && $r['json']['password_login_effective'] === true && $audit('settings_sso.provider_delete', $tA)['target'] === 'corp', 'deleted, audited, passwords work');
$ok($q('SELECT COUNT(*) FROM oidc_providers WHERE tenant_id = ?', [$tB])->fetchColumn() == 1, "tenant B's provider is still there");

// ---------------------------------------------------------------------------------------------
$renderState = null;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--render-state=')) {
        $renderState = substr($arg, 15);
    }
}
if ($renderState !== null) {
    $step('Render check: waiting for Chromium (tests/oidc-sso-render-check.mjs)');
    $resetThrottle();
    $admC->req('PUT', '/api/settings/sso', ['password_login' => true, 'password' => PASSWORD]);
    $evil = "Sign in with \"><img src=x onerror=window.__xss=1>'";
    foreach ([['type' => 'google', 'allowed_domains' => 'example.com, example.net', 'auto_provision' => true], ['type' => 'microsoft', 'directory_id' => DIRECTORY], ['type' => 'github'], ['type' => 'oidc', 'slug' => 'corp', 'issuer' => $ISSUER, 'label' => $evil]] as $p) {
        $r = $admC->req('POST', $P, $p + ['client_id' => CLIENT, 'client_secret' => SECRET, 'enabled' => true, 'password' => PASSWORD]);
        $ok($r['status'] === 201, "render fixture {$p['type']}: {$r['status']}");
    }
    $q("UPDATE users SET email = 'alice@example.com', email_verified_at = UTC_TIMESTAMP() WHERE id = ?", [$alice]);
    $world(['claims' => ['sub' => 'alice-sub', 'email' => 'alice@example.com', 'email_verified' => true, 'name' => '<img src=x onerror=window.__xss=1>']]);
    file_put_contents($renderState, json_encode(['base' => $base, 'admin' => $admC->cookie, 'viewer' => $viewer->cookie, 'setter' => $setter->cookie, 'label' => $evil, 'password' => PASSWORD]));
    for ($i = 0; $i < 360 && is_file($renderState) && filesize($renderState) > 0; $i++) {
        usleep(500_000);
        clearstatcache();
    }
    clearstatcache();
    $ok(!is_file($renderState) || filesize($renderState) === 0, 'the render check finished within 3 minutes');
}

$uuidsNow = $q('SELECT id, uuid FROM users')->fetchAll(PDO::FETCH_KEY_PAIR);
$ok(array_intersect_key($uuidsBefore, $uuidsNow) === array_intersect_key($uuidsNow, $uuidsBefore) && isset($uuidsNow[$alice], $uuidsNow[$dave]), 'linking, single sign-on and unlinking left every UUID as it was');

$errors = array_filter(file("{$tmp}/app.log") ?: [], static fn ($l) => preg_match('/PHP (Fatal|Warning|Notice|Deprecated)|TenantScopeError|\[500\]/', $l));
$ok($errors === [], 'no PHP error, 500 or tenant guard error in the app log: ' . implode(' | ', array_slice($errors, 0, 3)));
$idpErrors = array_filter(file("{$tmp}/idp.log") ?: [], static fn ($l) => str_contains($l, 'PHP '));
$ok($idpErrors === [], 'nor in the fake provider: ' . implode(' | ', array_slice($idpErrors, 0, 3)));
fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
