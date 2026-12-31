<?php

declare(strict_types=1);

/*
 * Email two-factor sign-in and email address verification (App\Support\EmailTwoFactor,
 * App\Support\EmailVerification), against tests/stubs/smtp-sink.php (a fake SMTP server; never a
 * real one), the real app on `php -S` (TENANT_GUARD enforcing) and a fresh database at schema 10:
 *
 *   verification: a new or changed address starts unverified and is sent a 256-bit link stored only
 *   as SHA-256; signed out the link asks to sign in and comes back; another user's or another
 *   tenant's session, a used, replaced, expired or re-addressed link all read the same and verify
 *   nothing; the GET never verifies (a mail scanner changes nothing), the POST does once; resending
 *   has a cooldown and an hourly cap; an admin-created user starts unverified and is sent a link;
 *   the users list, the platform list, the Security page and the app's banner show the state;
 *   email 2FA: turning it on is refused (server side) without a verified address, with an
 *   authenticator app on (an abandoned setup does not count), or with a passkey, and gives recovery codes; at sign-in the
 *   code is mailed, 6 digits, stored as a salted HMAC, single use, bound to that sign-in, superseded
 *   by the next one, expired after 10 minutes, burned after 5 wrong tries; wrong codes lock like
 *   authenticator codes; resend has a cooldown and a cap; a recovery code still signs in; TOTP or a
 *   passkey takes over and turns it off; turning it off, changing the address and an admin reset
 *   all switch it off; nobody without the password can make the server send a code; a wrong
 *   password reads the same for every user whatever their second factor, and an SMTP failure at
 *   send time is no 500 and no different answer to the password step.
 *
 *   scripts/check-email-auth.sh      (throwaway MariaDB in Docker, MARIADB_IMAGE; also the Chromium render check)
 *   php tests/email-auth.php         (DB_* must point at a missing or empty database)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)), 'MAIL_TIMEOUT' => '4', 'TENANT_SMTP_ALLOWED_NETWORKS' => '127.0.0.0/8,::1', 'TENANT_SMTP_ALLOWED_PORTS' => '*'];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Mail\SmtpConfig;
use App\Support\AppKey;
use App\Support\Database;
use App\Support\EmailTwoFactor;
use App\Support\Migrator;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Support\Totp;
use App\Support\Uuid;

const PASSWORD = 'email-auth-pass-1';
const RELAY_USER = 'relay@example.com';
const RELAY_PASS = 'Relay-Pass-9xQ';
const TENANT_RELAY_USER = 'noc-relay@a.example.com';
const TENANT_RELAY_PASS = 'Tenant-Relay-Pass-4kW';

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
$tmp = sys_get_temp_dir() . '/roxipam-email-auth-' . getmypid();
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
$step('Install at schema 10: admin (super-admin, tenant A), tenant B, users');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && str_contains($out, 'schema version ' . Migrator::VERSION), "migrate.php exited {$code} at schema " . Migrator::VERSION . ': ' . trim(substr($out, -200))) || exit(1);
[$code, $out] = $sh('bin/create-admin.php ea-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
Tenant::system(static fn () => Database::run('INSERT INTO domains (tenant_id, domain, is_primary) VALUES (?, ?, 1)', [$tB, 'b.example.net']));
$hash = password_hash(PASSWORD, PASSWORD_BCRYPT);
$addUser = static fn (int $t, string $name, string $role = 'viewer') => (int) Tenant::run($t, static fn () => Database::run(
    'INSERT INTO users (uuid, tenant_id, username, password_hash, role) VALUES (?, @tenant, ?, ?, ?)', [Uuid::v4(), $name, $hash, $role]
)->lastInsertRowid);
$alice = $addUser($tA, 'alice');
$carol = $addUser($tA, 'carol');
$addUser($tA, 'frank-next');
$bob = $addUser($tB, 'bob', 'admin');
$user = static fn (int $id) => $q('SELECT * FROM users WHERE id = ?', [$id])->fetch();

// ---------------------------------------------------------------------------------------------
$step('SMTP sink (STARTTLS, trusted test CA) and the relay');
$ssl = static fn (string $args) => exec('cd ' . escapeshellarg($tmp) . ' && openssl ' . $args . ' 2>/dev/null');
$ssl('req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=ROXIPAM email check CA"');
$ssl('req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=localhost"');
file_put_contents("{$tmp}/ext.cnf", "subjectAltName=DNS:localhost,IP:127.0.0.1\n");
$ssl('x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile ext.cnf');
$sinkPort = $freePort();
$sink = "{$tmp}/sink";
$procs[] = proc_open([PHP_BINARY, 'tests/stubs/smtp-sink.php', "--listen=127.0.0.1:{$sinkPort}", "--dir={$sink}", '--mode=starttls', "--cert={$tmp}/srv.pem", "--key={$tmp}/srv.key", '--user=' . RELAY_USER, '--pass=' . RELAY_PASS],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/sink.out", 'a'], 2 => ['file', "{$tmp}/sink.out", 'a']], $ps, $root);
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $sinkPort); $i++) {
    usleep(100_000);
}
SmtpConfig::save(['host' => 'localhost', 'port' => $sinkPort, 'encryption' => 'starttls', 'verify_tls' => true, 'username' => RELAY_USER, 'password' => RELAY_PASS, 'from_address' => 'ipam@example.com', 'from_name' => 'ROXIPAM']);
$behave = static fn (string $b) => file_put_contents("{$sink}/behaviour", $b);
$mails = static fn () => count(glob("{$sink}/msg-*.eml") ?: []);
/** The latest message: [to, subject, plain text part]. */
$lastMail = static function () use ($sink): array {
    $n = count(glob("{$sink}/msg-*.eml") ?: []);
    if ($n === 0) {
        return ['', '', ''];
    }
    $meta = json_decode((string) file_get_contents("{$sink}/msg-{$n}.json"), true);
    $split = static function (string $raw): array {
        $raw = str_replace("\r\n", "\n", $raw);
        [$head, $body] = array_pad(explode("\n\n", $raw, 2), 2, '');
        $headers = [];
        foreach (explode("\n", (string) preg_replace("/\n[ \t]+/", ' ', $head)) as $line) {
            if (str_contains($line, ':')) {
                [$k, $v] = explode(':', $line, 2);
                $headers[strtolower(trim($k))] = trim($v);
            }
        }
        return [$headers, $body];
    };
    $decode = static fn (string $body, string $cte) => match (strtolower($cte)) {
        'quoted-printable' => quoted_printable_decode($body),
        'base64' => (string) base64_decode($body),
        default => $body,
    };
    [$headers, $body] = $split((string) file_get_contents("{$sink}/msg-{$n}.eml"));
    $text = '';
    if (preg_match('/boundary="?([^";]+)"?/i', $headers['content-type'] ?? '', $bm)) {
        foreach (explode('--' . $bm[1], $body) as $part) {
            [$ph, $pb] = $split(ltrim($part, "\n"));
            if (str_starts_with(strtolower($ph['content-type'] ?? ''), 'text/plain')) {
                $text = $decode($pb, $ph['content-transfer-encoding'] ?? '');
            }
        }
    } else {
        $text = $decode($body, $headers['content-transfer-encoding'] ?? '');
    }
    return [(string) ($meta['rcpt'][0] ?? ''), mb_decode_mimeheader($headers['subject'] ?? ''), $text];
};
$codeIn = static fn (string $text) => preg_match('/^\s{4}(\d{6})$/m', $text, $m) ? $m[1] : null;
$linkIn = static fn (string $text) => preg_match('#(https?://\S+/verify-email\?token=([A-Za-z0-9_-]{43}))#', $text, $m) ? [$m[1], $m[2]] : [null, null];

// ---------------------------------------------------------------------------------------------
$step('The app on php -S');
$port = $freePort();
$base = "http://127.0.0.1:{$port}";
$envPrefix = '';
foreach ($appEnv + ['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => $base] as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
}
$procs[] = proc_open('exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -d openssl.cafile=' . escapeshellarg("{$tmp}/ca.pem") . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']], $pa, $root);
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) {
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
$signedIn = static fn (object $c) => $c->req('GET', '/api/auth/me')['status'] === 200;
$resetThrottle = static fn () => $q('DELETE FROM auth_throttle');
$coolCodes = static fn () => $q('UPDATE email_login_codes SET created_at = created_at - INTERVAL 2 MINUTE');
$coolLinks = static fn () => $q('UPDATE email_verifications SET created_at = created_at - INTERVAL 2 MINUTE');

// ---------------------------------------------------------------------------------------------
$step('Verification: setting an address');
$a = $client();
$r = $a->login('alice');
$ok($r['status'] === 303 && $r['location'] === '/' && $signedIn($a), 'alice signs in with her password alone (no address yet)');
$r = $a->req('PUT', '/api/auth/email', ['email' => 'alice@example.com', 'password' => 'wrong-password']);
$ok($r['status'] === 403 && $user($alice)['email'] === null, 'a wrong password changes nothing (403)');
$resetThrottle();
foreach (['not-an-address', "alice@example.com\r\nBcc: x@example.com", str_repeat('a', 190) . '@example.com', ['x']] as $bad) {
    $r = $a->req('PUT', '/api/auth/email', ['email' => $bad, 'password' => PASSWORD]);
    $ok($r['status'] === 400, 'an invalid address is a 400: ' . json_encode(is_string($bad) ? substr($bad, 0, 30) : $bad));
}
$before = $mails();
$r = $a->req('PUT', '/api/auth/email', ['email' => 'alice@example.com', 'password' => PASSWORD]);
$ok($r['status'] === 200 && ($r['json']['verification']['status'] ?? '') === 'sent' && $r['json']['email']['verified'] === false, 'saving an address sends a verification link: ' . $r['body']);
[$to, $subject, $text] = $lastMail();
[$link1, $token1] = $linkIn($text);
$ok($mails() === $before + 1 && $to === 'alice@example.com' && str_contains($subject, 'Verify your email address') && $token1 !== null, "one mail to alice with a link: {$subject}");
$ok(str_starts_with((string) $link1, $base . '/verify-email?token='), 'the link points at the host she signed in on: ' . $link1);
$row = $q('SELECT * FROM email_verifications WHERE user_id = ?', [$alice])->fetch();
$ok($row['token_hash'] === hash('sha256', (string) $token1) && !str_contains(json_encode($row), (string) $token1) && $row['address'] === 'alice@example.com', 'the token is stored only as SHA-256, bound to the address');
$ok($user($alice)['email_verified_at'] === null, 'the address is unverified');
$r = $a->req('POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]);
$ok($r['status'] === 409 && str_contains($r['json']['error'], 'Verify'), 'email 2FA cannot be turned on with an unverified address: ' . $r['body']);
$r = $a->req('GET', '/security', null, false);
$r2 = $a->req('GET', '/', null, false);
$ok(str_contains($r2['body'], 'verify-strip') && str_contains($r2['body'], 'alice@example.com'), 'the app shows a banner while the address is unverified');
$r = $a->req('GET', '/api/auth/2fa');
$ok($r['json']['email']['address'] === 'alice@example.com' && $r['json']['email']['verified'] === false && str_contains((string) $r['json']['email']['refusal'], 'Verify'), 'GET /api/auth/2fa reports the state and why email codes cannot be turned on');

$step('The return path after sign-in stays on this site');
foreach (["/\t/evil.example", "/\n/evil.example", "/ /evil.example", '//evil.example', '/\\evil.example', 'https://evil.example/', "/\x7f/evil.example"] as $evil) {
    $x = $client();
    $r = $x->login('frank-next', PASSWORD, $evil);
    $ok($r['status'] === 303 && $r['location'] === '/', 'next=' . json_encode($evil) . ' signs in to / (' . $r['location'] . ')');
}
$x = $client();
$r = $x->login('frank-next', PASSWORD, '/verify-email?token=abc');
$ok($r['status'] === 303 && $r['location'] === '/verify-email?token=abc', 'a same-site next is kept: ' . $r['location']);
$resetThrottle();

$step('Links never take their host from a Host header nobody configured');
foreach (['evil.example', 'evil.example:8443', 'www.evil.example'] as $i => $host) {
    $addUser($tA, "host-probe-{$i}");
    $x = $client(['Host: ' . $host]);
    $ok($x->login("host-probe-{$i}")['status'] === 303, "a default-tenant user signs in through Host: {$host}");
    $before = $mails();
    $r = $x->req('PUT', '/api/auth/email', ['email' => "host-probe-{$i}@example.com", 'password' => PASSWORD]);
    [, , $text] = $lastMail();
    [$link] = $linkIn($text);
    $ok($r['status'] === 200 && $mails() === $before + 1 && str_starts_with((string) $link, $base . '/verify-email?token=') && !str_contains($text, 'evil.example'),
        "Host: {$host}: the link and the mail use APP_URL's host, not the request's: " . $link);
}
$resetThrottle();

$step('Verification: who can use the link');
$anon = $client();
$r = $anon->req('GET', '/verify-email?token=' . $token1, null, false);
$ok($r['status'] === 302 && str_starts_with((string) $r['location'], '/login?next=') && str_contains(rawurldecode((string) $r['location']), $token1), 'signed out: to the sign-in page, coming back after');
$b = $client(['Host: b.example.net']);
$ok($b->login('bob')['status'] === 303, 'bob (tenant B) signs in on his host');
$r = $b->req('GET', '/verify-email?token=' . $token1, null, false);
$ok($r['status'] === 404 && str_contains($r['body'], 'does not work') && !str_contains($r['body'], 'alice'), "another tenant's user: the same 'does not work' page, naming nobody");
$b->req('PUT', '/api/auth/email', ['email' => 'bob@example.net', 'password' => PASSWORD]);
[, , $text] = $lastMail();
[, $tokBob] = $linkIn($text);
$csrfB = $b->csrf('/verify-email?token=' . $tokBob);
$ok($csrfB !== '', "bob's own link gives him a confirm page (and a CSRF token)");
$r = $b->req('POST', '/verify-email', ['csrf' => $csrfB, 'token' => $token1], false);
$ok($r['status'] === 404 && $user($alice)['email_verified_at'] === null, "bob's POST verifies nothing");
$c = $client();
$c->login('carol');
$r = $c->req('GET', '/verify-email?token=' . $token1, null, false);
$ok($r['status'] === 404 && $user($alice)['email_verified_at'] === null, 'another user of the same tenant: does not work');
$r = $a->req('GET', '/verify-email?token=' . $token1, null, false);
$ok($r['status'] === 200 && str_contains($r['body'], 'Confirm email address') && str_contains($r['body'], 'alice@example.com') && $user($alice)['email_verified_at'] === null, 'alice sees the confirm page, and the GET alone verifies nothing (a mail scanner cannot)');

$step('Verification: resend rotates, cooldown, replay, expiry, address binding');
$r = $a->req('POST', '/api/auth/email/verify', []);
$ok($r['status'] === 429 && ($r['json']['status'] ?? '') === 'cooldown' && ($r['json']['error'] ?? '') === ($r['json']['message'] ?? null), 'resending at once is refused with the wait, in the error the page shows: ' . $r['body']);
$coolLinks();
$before = $mails();
$r = $a->req('POST', '/api/auth/email/verify', []);
[, , $text] = $lastMail();
[, $token2] = $linkIn($text);
$ok($r['status'] === 200 && $mails() === $before + 1 && $token2 !== null && $token2 !== $token1, 'after the cooldown a new link is sent');
$r = $a->req('GET', '/verify-email?token=' . $token1, null, false);
$ok($r['status'] === 404, 'the earlier link no longer works (rotated)');
$csrf = $a->csrf('/verify-email?token=' . $token2);
$r = $a->req('POST', '/verify-email', ['csrf' => $csrf, 'token' => $token1], false);
$ok($r['status'] === 404 && $user($alice)['email_verified_at'] === null, 'posting the earlier token verifies nothing');
$r = $a->req('POST', '/verify-email', ['csrf' => 'bad', 'token' => $token2], false);
$ok($r['status'] === 400 && $user($alice)['email_verified_at'] === null, 'without the CSRF token nothing happens');
$r = $a->req('POST', '/verify-email', ['csrf' => $csrf, 'token' => $token2], false);
$ok($r['status'] === 200 && str_contains($r['body'], 'verified') && $user($alice)['email_verified_at'] !== null, 'the current link, posted by alice, verifies her address');
$r = $a->req('POST', '/verify-email', ['csrf' => $csrf, 'token' => $token2], false);
$ok($r['status'] === 404, 'a replay does not work');
$r = $a->req('POST', '/api/auth/email/verify', []);
$ok($r['status'] === 409 && ($r['json']['status'] ?? '') === 'verified', 'no link is sent for a verified address');
$r2 = $a->req('GET', '/', null, false);
$ok(!str_contains($r2['body'], 'verify-strip'), 'the banner is gone');
$audits = $q("SELECT action FROM audit_log WHERE user_id = ? AND action LIKE 'auth.email%' ORDER BY id", [$alice])->fetchAll(PDO::FETCH_COLUMN);
$ok(in_array('auth.email_changed', $audits, true) && in_array('auth.email_verification_sent', $audits, true) && in_array('auth.email_verified', $audits, true) && in_array('auth.email_verify_failed', $audits, true), 'changes, sends, failures and the verification are audited: ' . implode(',', array_unique($audits)));

// carol: change the address after a link was sent; expiry
$r = $c->req('PUT', '/api/auth/email', ['email' => 'carol-old@example.com', 'password' => PASSWORD]);
[, , $text] = $lastMail();
[, $tokOld] = $linkIn($text);
$r = $c->req('PUT', '/api/auth/email', ['email' => 'carol@example.com', 'password' => PASSWORD]);
$ok($r['status'] === 200, 'carol changes her address before using the link');
[, , $text] = $lastMail();
[, $tokNew] = $linkIn($text);
$csrf = $c->csrf('/verify-email?token=' . $tokNew);
$ok($csrf !== '', 'the link for her new address opens a confirm page');
$r = $c->req('POST', '/verify-email', ['csrf' => $csrf, 'token' => $tokOld], false);
$ok($r['status'] === 404 && $user($carol)['email_verified_at'] === null, 'the link for the old address does not verify the new one');
$coolLinks();
$q('UPDATE email_verifications SET expires_at = UTC_TIMESTAMP() - INTERVAL 1 SECOND WHERE user_id = ?', [$carol]);
$r = $c->req('POST', '/verify-email', ['csrf' => $csrf, 'token' => (string) $tokNew], false);
$ok($r['status'] === 404 && $user($carol)['email_verified_at'] === null, 'an expired link does not work');
$fake = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$q('INSERT INTO email_verifications (tenant_id, user_id, address, token_hash, expires_at) VALUES (?, ?, ?, ?, UTC_TIMESTAMP() + INTERVAL 1 HOUR)', [$tA, $carol, 'someone-else@example.com', hash('sha256', $fake)]);
$r = $c->req('POST', '/verify-email', ['csrf' => $csrf, 'token' => $fake], false);
$ok($r['status'] === 404 && $user($carol)['email_verified_at'] === null, 'a link bound to another address than the stored one does not work');
foreach (['', 'short', str_repeat('A', 200), "x' OR '1'='1"] as $junk) {
    $r = $c->req('GET', '/verify-email?token=' . rawurlencode($junk), null, false);
    $ok($r['status'] === 404, 'a malformed token is the same not-working page: ' . json_encode(substr($junk, 0, 12)));
}

$step('Verification: admin-set addresses, the users and platform lists');
$admin = $client();
$admin->login('ea-admin');
$before = $mails();
$r = $admin->req('POST', '/api/users', ['username' => 'dave', 'password' => PASSWORD, 'role' => 'viewer', 'email' => 'dave@example.com']);
$dave = (int) ($r['json']['id'] ?? 0);
[$to, $subject] = $lastMail();
$ok($r['status'] === 201 && $r['json']['email_verified'] === false && ($r['json']['verification']['status'] ?? '') === 'sent' && $mails() === $before + 1 && $to === 'dave@example.com', 'an admin-created user starts unverified and is sent a link: ' . $r['body']);
$r = $admin->req('POST', '/api/users', ['username' => 'eve', 'password' => PASSWORD, 'email' => 'nope']);
$ok($r['status'] === 400 && $q("SELECT COUNT(*) FROM users WHERE username = 'eve'")->fetchColumn() == 0, 'an invalid address refuses the whole create');
$r = $admin->req('GET', '/api/users');
$list = array_column($r['json'], null, 'username');
$ok($list['alice']['email_verified'] === true && $list['dave']['email_verified'] === false && $list['carol']['email'] === 'carol@example.com' && !array_key_exists('email_verified_at', $list['alice']), 'the users list carries each address and whether it is verified');
$r = $admin->req('GET', '/api/platform/users');
$pl = array_column($r['json']['users'], null, 'username');
$ok((int) $pl['alice']['email_verified'] === 1 && (int) $pl['dave']['email_verified'] === 0 && isset($pl['bob']), "the super-admin's platform list shows the state across tenants");
$r = $b->req('PUT', "/api/users/{$alice}", ['email' => 'hijack@example.com']);
$ok(in_array($r['status'], [403, 404], true) && $user($alice)['email'] === 'alice@example.com', "tenant B's admin cannot change alice's address ({$r['status']})");

// ---------------------------------------------------------------------------------------------
$step('Email 2FA: turning it on');
$r = $a->req('POST', '/api/auth/email-2fa/enable', ['password' => 'wrong']);
$ok($r['status'] === 403 && (int) $user($alice)['email_2fa'] === 0, 'a wrong password: 403, off');
$resetThrottle();
$r = $a->req('POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]);
$ok($r['status'] === 200 && count($r['json']['recovery_codes'] ?? []) === 10 && (int) $user($alice)['email_2fa'] === 1, 'on, with 10 recovery codes');
$recovery = $r['json']['recovery_codes'] ?? [];
$r = $a->req('GET', '/api/auth/2fa');
$ok($r['json']['email']['active'] === true && $r['json']['email']['recovery_left'] === 10, 'status says active');

$step('Email 2FA: sign-in');
$s1 = $client();
$before = $mails();
$r = $s1->login('alice');
$ok($r['status'] === 303 && $r['location'] === '/login/2fa' && !$signedIn($s1), 'the password opens the second step, not the session');
[$to, $subject, $text] = $lastMail();
$code1 = $codeIn($text);
$ok($mails() === $before + 1 && $to === 'alice@example.com' && $code1 !== null && str_contains($subject, (string) $code1), "a 6-digit code is mailed to alice: {$subject}");
$crow = $q('SELECT * FROM email_login_codes WHERE user_id = ?', [$alice])->fetch();
$ok($crow['code_hash'] !== $code1 && $crow['code_hash'] !== hash('sha256', (string) $code1) && !str_contains(json_encode($crow), (string) $code1) && strlen($crow['salt']) === 32, 'stored only as a salted HMAC');
$page = $s1->req('GET', '/login/2fa', null, false);
$ok(str_contains($page['body'], 'we emailed you') && str_contains($page['body'], 'a•••@example.com') && !str_contains($page['body'], 'alice@example.com') && str_contains($page['body'], 'Use a recovery code'), 'the challenge page is in email mode, with the address masked and recovery codes offered');
$wrong = $code1 === '000000' ? '111111' : '000000';
$r = $s1->code($wrong);
$ok($r['status'] === 401 && str_contains($r['body'], 'latest email') && !$signedIn($s1), 'a wrong code: 401, not signed in');
$r = $s1->code((string) $code1);
$ok($r['status'] === 303 && $r['location'] === '/' && $signedIn($s1), 'the right code signs in');
$last = $q("SELECT details FROM audit_log WHERE user_id = ? AND action = 'auth.login' ORDER BY id DESC LIMIT 1", [$alice])->fetchColumn();
$ok(str_contains((string) $last, '"method":"password+email"'), 'audited as password+email');
$resetThrottle();

$s2 = $client();
$coolCodes();
$s2->login('alice');
$r = $s2->code((string) $code1);
$ok($r['status'] === 401 && !$signedIn($s2), 'a used code does not work in a new sign-in');
[, , $text] = $lastMail();
$code2 = $codeIn($text);
$s3 = $client();
$before = $mails();
$s3->login('alice');
$ok($mails() === $before, 'a second sign-in within the cooldown sends no new mail');
$r = $s3->code((string) $code2);
$ok($r['status'] === 401 && str_contains($r['body'], 'Send a new code') && !$signedIn($s3), "another session's code does not work here (bound to its sign-in)");
$resetThrottle();
$r = $s3->req('POST', '/login/2fa/resend', ['csrf' => $s3->csrf('/login/2fa')], false);
$page = $s3->req('GET', '/login/2fa', null, false);
$ok($r['status'] === 303 && str_contains($page['body'], 'moments ago') && $mails() === $before, 'resend inside the cooldown sends nothing and says when');
$coolCodes();
$r = $s3->req('POST', '/login/2fa/resend', ['csrf' => $s3->csrf('/login/2fa')], false);
[, , $text] = $lastMail();
$code3 = $codeIn($text);
$ok($mails() === $before + 1 && $code3 !== null, 'after the cooldown resend mails a new code');
$page = $s3->req('GET', '/login/2fa', null, false);
$ok(preg_match('/data-ttl="(\d+)"/', $page['body'], $tm) === 1 && (int) $tm[1] >= EmailTwoFactor::TTL - 5, 'and the sign-in is renewed to last as long as the new code: ' . ($tm[1] ?? '?'));
$r = $s2->code((string) $code2);
$ok($r['status'] === 401 && !$signedIn($s2), 'the new code superseded the earlier one');
$resetThrottle();
$q('UPDATE email_login_codes SET expires_at = UTC_TIMESTAMP() - INTERVAL 1 SECOND WHERE user_id = ?', [$alice]);
$r = $s3->code((string) $code3);
$ok($r['status'] === 401 && str_contains($r['body'], 'expired') && !$signedIn($s3), 'an expired code does not work');
$resetThrottle();

$step('Email 2FA: wrong tries, lockout, send cap, recovery codes');
$s4 = $client();
$coolCodes();
$s4->login('alice');
[, , $text] = $lastMail();
$code4 = (string) $codeIn($text);
$wrong = $code4 === '000000' ? '111111' : '000000';
for ($i = 0; $i < 4; $i++) {
    $s4->code($wrong);
}
$resetThrottle();
$s4->code($wrong);
$resetThrottle();
$r = $s4->code($code4);
$ok($r['status'] === 401 && !$signedIn($s4), 'after 5 wrong tries the code is burned, even the right one fails');
$resetThrottle();
$coolCodes();
$s5 = $client();
$s5->login('alice');
$codes = [];
for ($i = 0; $i < 6; $i++) {
    $codes[] = $s5->code($wrong)['status'];
}
$ok(in_array(429, $codes, true), 'repeated wrong codes lock the second step (429): ' . implode(',', $codes));
$ok($q("SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND action = 'auth.2fa_locked'", [$alice])->fetchColumn() >= 1, 'the lock is audited');
$resetThrottle();
$s6 = $client();
$coolCodes();
$s6->login('alice');
$sent = 1;
for ($i = 0; $i < 6; $i++) {
    $coolCodes();
    $s6->req('POST', '/login/2fa/resend', ['csrf' => $s6->csrf('/login/2fa')], false);
}
$page = $s6->req('GET', '/login/2fa', null, false);
$ok(str_contains($page['body'], 'Too many codes were sent'), 'past five codes in 15 minutes no more are sent, and the page says so');
$resetThrottle();
$coolCodes();
$s7 = $client();
$s7->login('alice');
$csrf = $s7->csrf('/login/2fa');
$r = $s7->req('POST', '/login/2fa', ['csrf' => $csrf, 'recovery_code' => (string) $recovery[0]], false);
$ok($r['status'] === 303 && $signedIn($s7), 'a recovery code still signs in');
$ok(str_contains((string) $q("SELECT details FROM audit_log WHERE user_id = ? AND action = 'auth.login' ORDER BY id DESC LIMIT 1", [$alice])->fetchColumn(), 'password+recovery'), 'audited as password+recovery');
$resetThrottle();

$step('Email 2FA: the API flow');
$api = $client();
$coolCodes();
$r = $api->req('POST', '/api/auth/login', ['username' => 'alice', 'password' => PASSWORD]);
$ok($r['status'] === 200 && ($r['json']['two_factor_required'] ?? false) === true && $r['json']['methods'] === ['email', 'recovery_code'] && $r['json']['code_sent'] === true, 'JSON sign-in asks for the emailed code: ' . $r['body']);
[, , $text] = $lastMail();
$r = $api->req('POST', '/api/auth/2fa/resend', []);
$ok($r['status'] === 429 && isset($r['json']['retry']), 'API resend respects the cooldown');
$r = $api->req('POST', '/api/auth/2fa', ['code' => (string) $codeIn($text)]);
$ok($r['status'] === 200 && $signedIn($api), 'POST /api/auth/2fa with the code completes it');
$r = $client()->req('POST', '/api/auth/2fa/resend', []);
$ok($r['status'] === 401, 'resend without a pending sign-in: 401');
$resetThrottle();

$step('No enumeration, no sending without the password, SMTP failure at send time');
$frank = $addUser($tA, 'frank');
$probe = static function (string $user) use ($client): array {
    $x = $client();
    $r = $x->login($user, 'not-the-password');
    return [$r['status'], preg_replace('/name="csrf" value="[^"]+"|value="[^"]*" autocomplete="username/', '', $r['body'])];
};
$before = $mails();
[$s, $bodyEmail] = $probe('alice');
[$s2x, $bodyPlain] = $probe('frank');
[$s3x, $bodyNone] = $probe('nobody-here');
$ok($s === 401 && $s2x === 401 && $s3x === 401, 'a wrong password is 401 for an email-2FA user, a password-only user and an unknown name');
$ok($bodyEmail === $bodyPlain && $bodyPlain === $bodyNone, 'and the page is the same for all three (no hint of an account or its second factor)');
$ok($mails() === $before, 'and nothing is mailed');
$resetThrottle();
$behave('reject-rcpt');
$coolCodes();
$x = $client();
$r = $x->login('alice');
$page = $x->req('GET', '/login/2fa', null, false);
$ok($r['status'] === 303 && $r['location'] === '/login/2fa' && $page['status'] === 200 && str_contains($page['body'], 'could not be sent'), 'a relay refusing the code: the same 303 to the second step, and the page says the code could not be sent');
$ok($q("SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND action = 'auth.email_code_failed'", [$alice])->fetchColumn() >= 1 && $q('SELECT COUNT(*) FROM email_login_codes WHERE user_id = ?', [$alice])->fetchColumn() == 0, 'the failure is audited and no unsendable code is left valid');
[$s, $bodyFail] = $probe('alice');
$ok($s === 401 && $bodyFail === $bodyPlain, 'with the relay failing, a wrong password still reads like any other');
$behave('ok');
$resetThrottle();

$step('Email 2FA: TOTP and passkeys take over; server-side refusals');
$q("UPDATE users SET email_2fa = 0 WHERE id = ?", [$alice]);
$q('INSERT INTO user_totp (tenant_id, user_id, secret_enc) VALUES (?, ?, ?)', [$tA, $alice, AppKey::seal(Totp::generateSecret(), 'totp:' . $alice)]);
$r = $a->req('POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]);
$ok($r['status'] === 200 && (int) $user($alice)['email_2fa'] === 1, 'an authenticator setup started and abandoned does not block email codes: ' . $r['body']);
$coolCodes();
$before = $mails();
$x = $client();
$r = $x->login('alice');
$ok($r['location'] === '/login/2fa' && $mails() === $before + 1, 'and sign-in mails the code (the unfinished setup is no second factor)');
$q("UPDATE users SET email_2fa = 0 WHERE id = ?", [$alice]);
$q('UPDATE user_totp SET enabled_at = UTC_TIMESTAMP() WHERE user_id = ?', [$alice]);
$r = $a->req('POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]);
$ok($r['status'] === 409 && str_contains($r['json']['error'], 'authenticator'), 'refused while an authenticator app is on: ' . $r['body']);
$q('DELETE FROM user_totp WHERE user_id = ?', [$alice]);
$resetThrottle();
$q("INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, user_handle, rp_id, name, public_key, sign_count, created_at) VALUES (?, ?, 'cred-a', 'h', '127.0.0.1', 'key', 'pk', 0, UTC_TIMESTAMP())", [$tA, $alice]);
$r = $a->req('POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]);
$ok($r['status'] === 409 && str_contains($r['json']['error'], 'passkey'), 'refused while a passkey exists: ' . $r['body']);
$q("UPDATE users SET email_2fa = 1 WHERE id = ?", [$alice]);
$before = $mails();
$x = $client();
$r = $x->login('alice');
$ok($r['location'] === '/' && $mails() === $before, 'a flag left on beside a passkey is ignored at sign-in: no code is sent');
$q("DELETE FROM webauthn_credentials WHERE user_id = ?", [$alice]);
$r = $a->req('POST', '/api/auth/totp/setup', ['password' => PASSWORD]);
$secret = str_replace(' ', '', (string) ($r['json']['secret'] ?? ''));
$r = $a->req('POST', '/api/auth/totp/enable', ['code' => Totp::code($secret, Totp::step())]);
$ok($r['status'] === 200 && (int) $user($alice)['email_2fa'] === 0, 'setting up an authenticator app turns email codes off');
$ok($q("SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND action = 'auth.email_2fa_disabled' AND details LIKE '%superseded by an authenticator app%'", [$alice])->fetchColumn() == 1, 'and says so in the audit log');
$coolCodes();
$before = $mails();
$x = $client();
$r = $x->login('alice');
$page = $x->req('GET', '/login/2fa', null, false);
$ok($r['location'] === '/login/2fa' && $mails() === $before && str_contains($page['body'], 'authenticator app'), 'sign-in now asks for the authenticator code, and mails nothing');
$a->req('POST', '/api/auth/totp/disable', ['password' => PASSWORD]);
$resetThrottle();

$step('Email 2FA: off by the user, by an address change, by an admin reset');
$r = $a->req('POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]);
$ok($r['status'] === 200, 'on again');
$r = $a->req('POST', '/api/auth/email-2fa/disable', ['password' => PASSWORD]);
$ok($r['status'] === 200 && (int) $user($alice)['email_2fa'] === 0 && $q('SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ?', [$alice])->fetchColumn() == 0, 'turning it off removes the flag and the recovery codes');
$x = $client();
$ok($x->login('alice')['location'] === '/', 'and sign-in is password only again');
$r = $a->req('POST', '/api/auth/email-2fa/disable', ['password' => PASSWORD]);
$ok($r['status'] === 409, 'turning it off twice: 409');
$a->req('POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]);
$r = $a->req('PUT', '/api/auth/email', ['email' => 'alice2@example.com', 'password' => PASSWORD]);
$ok($r['status'] === 200 && $r['json']['email_2fa_off'] === true && (int) $user($alice)['email_2fa'] === 0 && $user($alice)['email_verified_at'] === null, 'changing the address turns it off and the new address is unverified');
$coolLinks();
$a->req('POST', '/api/auth/email/verify', []);
[, , $text] = $lastMail();
[, $tok] = $linkIn($text);
$a->req('POST', '/verify-email', ['csrf' => $a->csrf('/verify-email?token=' . $tok), 'token' => (string) $tok], false);
$a->req('POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]);
$ok((int) $user($alice)['email_2fa'] === 1, 'verified again and back on');
$r = $admin->req('POST', "/api/users/{$alice}/reset-2fa", []);
$ok($r['status'] === 200 && ($r['json']['removed']['email_codes'] ?? 0) === 1 && (int) $user($alice)['email_2fa'] === 0, "an admin's 2FA reset turns it off: " . $r['body']);
$r = $b->req('POST', "/api/users/{$alice}/reset-2fa", []);
$ok(in_array($r['status'], [403, 404], true), "tenant B's admin cannot reset alice ({$r['status']})");

$step('Signed-out send endpoints and the open-relay rule');
$anon = $client();
foreach ([['PUT', '/api/auth/email', ['email' => 'x@example.com', 'password' => PASSWORD]], ['POST', '/api/auth/email/verify', []], ['POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]]] as [$m, $p, $body]) {
    $r = $anon->req($m, $p, $body);
    $ok($r['status'] === 401, "{$m} {$p} signed out: 401 ({$r['status']})");
}
$r = $anon->req('POST', '/login/2fa/resend', ['csrf' => $anon->csrf()], false);
$ok($r['status'] === 303 && str_contains((string) $r['location'], 'expired'), 'resend without a pending sign-in goes back to the sign-in page');
$recipients = [];
foreach (glob("{$sink}/msg-*.json") ?: [] as $f) {
    $recipients[] = json_decode((string) file_get_contents($f), true)['rcpt'][0] ?? '';
}
$stored = ['host-probe-0@example.com', 'host-probe-1@example.com', 'host-probe-2@example.com', 'alice@example.com', 'alice2@example.com', 'bob@example.net', 'carol@example.com', 'carol-old@example.com', 'dave@example.com'];
$ok(array_diff(array_unique($recipients), $stored) === [], 'every message went to an address stored on a user: ' . implode(' ', array_unique($recipients)));

$step("Per-tenant SMTP: a tenant's own relay carries all its mail, the owner's too; no relay of its own falls back to the Main SMTP");
$tSinkPort = $freePort();
$tSink = "{$tmp}/sink-tenant";
$procs[] = proc_open([PHP_BINARY, 'tests/stubs/smtp-sink.php', "--listen=127.0.0.1:{$tSinkPort}", "--dir={$tSink}", '--mode=starttls', "--cert={$tmp}/srv.pem", "--key={$tmp}/srv.key", '--user=' . TENANT_RELAY_USER, '--pass=' . TENANT_RELAY_PASS],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/sink.out", 'a'], 2 => ['file', "{$tmp}/sink.out", 'a']], $pts, $root);
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $tSinkPort); $i++) {
    usleep(100_000);
}
$tMails = static fn () => count(glob("{$tSink}/msg-*.eml") ?: []);
$tMeta = static function () use ($tSink): array {
    $n = count(glob("{$tSink}/msg-*.eml") ?: []);
    return $n === 0 ? [] : (json_decode((string) file_get_contents("{$tSink}/msg-{$n}.json"), true) ?: []);
};
$tText = static function () use ($tSink): string {
    $n = count(glob("{$tSink}/msg-*.eml") ?: []);
    return $n === 0 ? '' : quoted_printable_decode(str_replace("\r\n", "\n", (string) file_get_contents("{$tSink}/msg-{$n}.eml")));
};
SmtpConfig::save(['host' => 'localhost', 'port' => $tSinkPort, 'encryption' => 'starttls', 'verify_tls' => true, 'username' => TENANT_RELAY_USER, 'password' => TENANT_RELAY_PASS, 'from_address' => 'noc@a.example.com', 'from_name' => 'Tenant A NOC'], $tA);
$ok(SmtpConfig::relayFor($tA) === $tA && SmtpConfig::relayFor($tB) === SmtpConfig::MAIN && SmtpConfig::relayFor(null) === SmtpConfig::MAIN, "relayFor: tenant A its own relay, tenant B and install-wide mail the Main SMTP");
$owner = (int) $q("SELECT MIN(id) FROM users WHERE tenant_id = ? AND role = 'admin'", [$tA])->fetchColumn();
$ok($owner === (int) $q("SELECT id FROM users WHERE username = 'ea-admin'")->fetchColumn(), "ea-admin is tenant A's owner (its first admin)");
$resetThrottle();
$o = $client();
$o->login('ea-admin');
[$mainBefore, $tBefore] = [$mails(), $tMails()];
$r = $o->req('PUT', '/api/auth/email', ['email' => 'owner@example.com', 'password' => PASSWORD]);
$meta = $tMeta();
[, $otok] = $linkIn($tText());
$ok($r['status'] === 200 && ($r['json']['verification']['status'] ?? '') === 'sent' && $tMails() === $tBefore + 1 && $mails() === $mainBefore, "the owner's verification link goes through tenant A's SMTP, not the Main SMTP: " . $r['body']);
$ok(($meta['rcpt'] ?? []) === ['owner@example.com'] && ($meta['auth'] ?? '') === TENANT_RELAY_USER && ($meta['from'] ?? '') === 'noc@a.example.com' && ($meta['tls'] ?? false) === true, "signed in to the tenant relay with its own credentials, from its own sender, over TLS: " . json_encode($meta));
$o->req('POST', '/verify-email', ['csrf' => $o->csrf('/verify-email?token=' . $otok), 'token' => (string) $otok], false);
$ok($user($owner)['email_verified_at'] !== null, 'the link from the tenant relay verifies the owner');
$r = $o->req('POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]);
$ok($r['status'] === 200, 'the owner turns email codes on: ' . $r['status']);
$resetThrottle();
[$mainBefore, $tBefore] = [$mails(), $tMails()];
$s9 = $client();
$r = $s9->login('ea-admin');
$ocode = $codeIn($tText());
$ok($r['location'] === '/login/2fa' && $tMails() === $tBefore + 1 && $mails() === $mainBefore && $ocode !== null && ($tMeta()['rcpt'] ?? []) === ['owner@example.com'], "the owner's sign-in code goes through tenant A's SMTP");
$r = $s9->code((string) $ocode);
$ok($r['status'] === 303 && $signedIn($s9), 'and that code signs the owner in');
$o->req('POST', '/api/auth/email-2fa/disable', ['password' => PASSWORD]);

$olga = $addUser($tA, 'olga');
$q('UPDATE users SET email = ?, email_verified_at = UTC_TIMESTAMP(), email_2fa = 1 WHERE id = ?', ['olga@example.com', $olga]);
$resetThrottle();
[$mainBefore, $tBefore] = [$mails(), $tMails()];
$s10 = $client();
$s10->login('olga');
$ok($tMails() === $tBefore + 1 && $mails() === $mainBefore && ($tMeta()['rcpt'] ?? []) === ['olga@example.com'], "another tenant A user's sign-in code goes through tenant A's SMTP too");

$resetThrottle();
[$mainBefore, $tBefore] = [$mails(), $tMails()];
$r = $b->req('PUT', '/api/auth/email', ['email' => 'bob2@example.net', 'password' => PASSWORD]);
[$to] = $lastMail();
$ok($r['status'] === 200 && ($r['json']['verification']['status'] ?? '') === 'sent' && $mails() === $mainBefore + 1 && $tMails() === $tBefore && $to === 'bob2@example.net', "tenant B (no SMTP of its own, its owner bob included) falls back to the Main SMTP: " . $r['body']);

$step("Per-tenant SMTP: a broken or spliced tenant relay fails; it never falls back silently");
$aRows = $q("SELECT `key`, value FROM tenant_settings WHERE tenant_id = ? AND `key` LIKE 'tenant\\_smtp\\_%'", [$tA])->fetchAll(PDO::FETCH_KEY_PAIR);
foreach ($aRows as $k => $v) {
    $q('INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)', [$tB, $k, $v]);
}
$ok(SmtpConfig::relayFor($tB) === $tB && SmtpConfig::password(SmtpConfig::load($tB)) === null && SmtpConfig::password(SmtpConfig::load($tA)) === TENANT_RELAY_PASS, "tenant A's sealed password copied into tenant B does not open there (bound to the tenant), and still opens in A");
$r = $b->req('GET', '/api/settings/mail');
$ok($r['status'] === 200 && is_string($r['json']['password_problem'] ?? null) && !str_contains($r['body'], TENANT_RELAY_PASS), "tenant B's Mail settings say the stored password does not open: " . ($r['json']['password_problem'] ?? $r['body']));
$resetThrottle();
$coolLinks();
[$mainBefore, $tBefore] = [$mails(), $tMails()];
$r = $b->req('POST', '/api/auth/email/verify', []);
$ok($r['status'] === 502 && ($r['json']['status'] ?? '') === 'failed' && $mails() === $mainBefore && $tMails() === $tBefore, "bob's link then fails with the reason and goes nowhere, not through the Main SMTP: " . $r['body']);
$q("DELETE FROM tenant_settings WHERE tenant_id = ? AND `key` LIKE 'tenant\\_smtp\\_%'", [$tB]);
$q("UPDATE tenant_settings SET value = ? WHERE tenant_id = ? AND `key` = 'tenant_smtp_port'", [(string) $freePort(), $tA]);
$resetThrottle();
$coolCodes();
[$mainBefore, $tBefore] = [$mails(), $tMails()];
$s11 = $client();
$r = $s11->login('olga');
$ok($r['location'] === '/login/2fa' && $mails() === $mainBefore && $tMails() === $tBefore, "tenant A's relay down: olga's code is not sent through the Main SMTP instead");
$fail = (string) $q("SELECT details FROM audit_log WHERE user_id = ? AND action = 'auth.email_code_failed' ORDER BY id DESC LIMIT 1", [$olga])->fetchColumn();
$ok(str_contains($fail, '"category":"connect"') && !str_contains($fail, TENANT_RELAY_PASS), 'the failure is audited in the tenant, scrubbed: ' . $fail);
$r = $admin->req('DELETE', '/api/settings/mail');
$ok($r['status'] === 200 && ($r['json']['in_use'] ?? '') === 'main' && $q("SELECT COUNT(*) FROM tenant_settings WHERE `key` LIKE 'tenant\\_smtp\\_%'")->fetchColumn() == 0, "removing tenant A's SMTP: " . $r['body']);
$resetThrottle();
$coolCodes();
[$mainBefore, $tBefore] = [$mails(), $tMails()];
$s12 = $client();
$s12->login('olga');
$ok($mails() === $mainBefore + 1 && $tMails() === $tBefore && $lastMail()[0] === 'olga@example.com', "with it removed, tenant A's mail falls back to the Main SMTP");
$q('UPDATE users SET email_2fa = 0 WHERE id = ?', [$olga]);
$resetThrottle();

// ---------------------------------------------------------------------------------------------
$renderState = null;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--render-state=')) {
        $renderState = substr($arg, 15);
    }
}
if ($renderState !== null) {
    $step('Render check: waiting for Chromium (tests/email-auth-render-check.mjs)');
    $resetThrottle();
    $a->req('POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD]);
    $q('DELETE FROM email_login_codes');
    $coolLinks();
    $c->req('POST', '/api/auth/email/verify', []);
    [, , $text] = $lastMail();
    [, $tok] = $linkIn($text);
    $q('UPDATE users SET email = ? WHERE id = ?', ["o'x\"><img src=x onerror=window.__xss=1>'onmouseover='window.__xss=1'@example.com", $dave]);
    file_put_contents($renderState, json_encode(['base' => $base, 'admin' => $admin->cookie, 'cookie' => $a->cookie, 'carol' => $c->cookie, 'token' => $tok, 'email' => (string) $user($alice)['email'], 'user' => 'alice', 'password' => PASSWORD, 'sink' => $sink]));
    for ($i = 0; $i < 360 && is_file($renderState) && filesize($renderState) > 0; $i++) {
        usleep(500_000);
        clearstatcache();
    }
    clearstatcache();
    $ok(!is_file($renderState) || filesize($renderState) === 0, 'the render check finished within 3 minutes');
}

$errors = array_filter(file("{$tmp}/app.log") ?: [], static fn ($l) => preg_match('/PHP (Fatal|Warning|Notice|Deprecated)|TenantScopeError|\[500\]/', $l));
$ok($errors === [], 'no PHP error, 500 or tenant guard error in the app log: ' . implode(' | ', array_slice($errors, 0, 3)));
fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
