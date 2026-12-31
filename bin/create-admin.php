<?php

declare(strict_types=1);

/*
 * Creates or resets an admin account from the command line (install.sh uses it).
 *
 *   printf '%s\n' "$password" | php bin/create-admin.php <username> [<email>] [--org=<organisation name>]
 *
 * The password comes on stdin (8 characters or more). On a new install, with no admin yet,
 * this is the first admin: Setup::createFirstAdmin() creates the default tenant, its
 * defaults and the `local` scanner node in the same transaction. An existing account with
 * that username gets the new password and the admin role back. Otherwise a new admin is
 * added to the default tenant. A leftover `admin` account still using the password `admin`
 * gets a random password nobody knows. The schema must exist: run database/migrate.php first.
 */

require dirname(__DIR__) . '/bootstrap.php';

use App\Support\Database;
use App\Support\Migrator;
use App\Support\Setup;
use App\Support\Sessions;
use App\Support\Tenant;
use App\Support\Uuid;

$orgName = 'Default';
$positional = [];
foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--org=')) {
        $orgName = trim(substr($arg, 6));
    } else {
        $positional[] = $arg;
    }
}
$username = (string) ($positional[0] ?? '');
$email = (string) ($positional[1] ?? '');
if ($orgName === '' || mb_strlen($orgName) > 191) {
    fwrite(STDERR, "--org: 1-191 characters\n");
    exit(1);
}
if ($username === '' || in_array($username, ['-h', '--help'], true)) {
    fwrite(STDERR, "usage: printf '%s\\n' \"\$password\" | php bin/create-admin.php <username> [<email>] [--org=<organisation name>]\n");
    exit(2);
}
if (!preg_match('/^[A-Za-z0-9_.@-]{1,64}$/', $username)) {
    fwrite(STDERR, "username: 1-64 letters, digits or _ . @ -\n");
    exit(1);
}
if ($email !== '' && (strlen($email) > 191 || filter_var($email, FILTER_VALIDATE_EMAIL) === false)) {
    fwrite(STDERR, "that email address is not valid\n");
    exit(1);
}
$password = rtrim((string) stream_get_contents(STDIN), "\r\n");
if (strlen($password) < 8) {
    fwrite(STDERR, "password too short (8 characters or more)\n");
    exit(1);
}
if (strlen($password) > 1024) {
    fwrite(STDERR, "password too long\n");
    exit(1);
}
$hash = password_hash($password, PASSWORD_BCRYPT);
$email = $email !== '' ? $email : null;

try {
    if (Migrator::storedVersion() < 2 && !Database::tableExists('tenants')) {
        fwrite(STDERR, "the database schema is missing or older than this release; run php database/migrate.php first\n");
        exit(1);
    }

    $existing = Tenant::system(static fn () => Database::get('SELECT id, tenant_id FROM users WHERE username = ?', [$username]));
    if ($existing) {
        Tenant::system(static fn () => Database::run(
            "UPDATE users SET password_hash = ?, role = 'admin', is_super_admin = 1, email = COALESCE(?, email) WHERE id = ?",
            [$hash, $email, $existing['id']]
        ));
        if (Database::tableExists('user_sessions')) {
            Sessions::revokeOthers((int) $existing['id'], (int) $existing['tenant_id']);
        }
        echo "reset the password of '{$username}' and made it an admin\n";
    } else {
        $user = Setup::createFirstAdmin($username, $hash, $email, $orgName);
        if ($user === null) {
            Tenant::run(Tenant::defaultId(), static fn () => Database::run(
                "INSERT INTO users (tenant_id, username, password_hash, role, email, is_super_admin, uuid) VALUES (@tenant, ?, ?, 'admin', ?, 1, ?)",
                [$username, $hash, $email, Uuid::v4()]
            ));
            echo "added admin '{$username}' to the default tenant\n";
        } elseif (isset($user['taken'])) {
            fwrite(STDERR, "username '{$username}' was taken while this ran; run it again\n");
            exit(1);
        } else {
            echo "created the first admin '{$username}' and the default tenant\n";
        }
    }

    if ($username !== 'admin') {
        $seed = Tenant::system(static fn () => Database::get("SELECT id, password_hash FROM users WHERE username = 'admin'"));
        if ($seed && password_verify('admin', (string) $seed['password_hash'])) {
            $lock = password_hash(bin2hex(random_bytes(32)), PASSWORD_BCRYPT);
            Tenant::system(static fn () => Database::run('UPDATE users SET password_hash = ? WHERE id = ?', [$lock, $seed['id']]));
            echo "locked the default 'admin' account\n";
        }
    }
} catch (Throwable $e) {
    fwrite(STDERR, 'create-admin failed: ' . $e->getMessage() . "\n");
    exit(1);
}
echo "ok\n";
