<?php

declare(strict_types=1);

namespace App\Support;

use PDO;
use PDOException;
use Throwable;

/**
 * Automatic setup: creates the database when allowed, brings the schema up to
 * Migrator::VERSION under a MySQL named lock, and sends visitors to /setup
 * until the first admin exists. When everything is current it costs one query.
 */
final class Setup
{
    private const WEB_WAIT = 10;
    private const CLI_WAIT = 300;

    private const ADMIN_GATE_EXEMPT = ['/setup', '/logo.png', '/favicon.ico', '/api/branding', '/manifest.webmanifest', '/sw.js', '/offline',
        '/pwa/icon-192.png', '/pwa/icon-512.png', '/pwa/maskable-512.png', '/apple-touch-icon.png', '/apple-touch-icon-precomposed.png'];

    /** Front controller hook: returns when the request may be routed, otherwise responds and exits. */
    public static function web(string $path): void
    {
        $api = str_starts_with($path, '/api/');
        try {
            $state = self::state();
            if ($state['version'] < Migrator::VERSION) {
                $state = self::upgrade(self::WEB_WAIT, 'web');
                if ($state === null) {
                    self::respondBusy($api);
                }
            }
        } catch (SetupError $e) {
            self::respondError($e, $api);
        } catch (Throwable $e) {
            self::log('web setup failed: ' . $e->getMessage());
            error_log('ROXIPAM setup failed: ' . $e->getMessage());
            $detail = 'The database could not be prepared. The error is logged in storage/logs/schema.log; '
                . 'run `php database/migrate.php` on the server to see it.';
            if (env('APP_DEBUG', false) === true) {
                $detail .= ' ' . $e->getMessage();
            }
            self::respondError(new SetupError('Database setup failed', $detail), $api);
        }

        self::enterDefaultTenant($api);

        if (!$state['admin'] && !in_array($path, self::ADMIN_GATE_EXEMPT, true) && !str_starts_with($path, '/api/agent/')) {
            if ($api) {
                Http::json(['error' => 'Setup required: create the first admin account at /setup', 'setup' => '/setup'], 503);
            }
            header('Location: /setup', true, 302);
            exit;
        }
    }

    /** Daemon / CLI hook: brings the database up to date (waiting for another process if needed) or exits 1. */
    public static function cli(string $who): void
    {
        try {
            $state = self::state();
            if ($state['version'] < Migrator::VERSION && self::upgrade(self::CLI_WAIT, $who) === null) {
                throw new SetupError('Database upgrade still running', 'gave up after ' . self::CLI_WAIT . 's waiting for another process to finish it');
            }
            Tenant::enterDefault();
        } catch (Throwable $e) {
            self::cliFail($who, $e);
        }
    }

    /** True once a deploy has replaced the code under a running daemon with a newer schema version. */
    public static function codeChanged(): bool
    {
        return Migrator::diskVersion() > Migrator::VERSION;
    }

    /** Explicit migration (database/migrate.php): always runs every step, under the same lock. */
    public static function migrateCli(bool $seed): int
    {
        try {
            self::state();
            $lock = self::lockName('schema');
            if ((int) Database::scalar('SELECT GET_LOCK(?, ?)', [$lock, self::CLI_WAIT]) !== 1) {
                throw new SetupError('Database upgrade still running', 'another process held the schema lock for ' . self::CLI_WAIT . 's');
            }
            try {
                self::log('cli pid ' . getmypid() . ': migrate.php' . ($seed ? '' : ' --schema-only'));
                Migrator::run(static fn (string $line) => fwrite(STDOUT, $line . "\n"), $seed);
            } finally {
                self::release($lock);
            }
        } catch (Throwable $e) {
            self::cliFail('migrate', $e);
        }
        return 0;
    }

    /** Explicit reversal (database/migrate.php --down N), under the same lock. */
    public static function migrateDownCli(int $target): int
    {
        try {
            self::state();
            $lock = self::lockName('schema');
            if ((int) Database::scalar('SELECT GET_LOCK(?, ?)', [$lock, self::CLI_WAIT]) !== 1) {
                throw new SetupError('Database upgrade still running', 'another process held the schema lock for ' . self::CLI_WAIT . 's');
            }
            try {
                self::log('cli pid ' . getmypid() . ": migrate.php --down {$target}");
                Migrator::down(static fn (string $line) => fwrite(STDOUT, $line . "\n"), $target);
            } finally {
                self::release($lock);
            }
        } catch (Throwable $e) {
            self::cliFail('migrate', $e);
        }
        return 0;
    }

    /**
     * Whether the install has its first admin, so /setup stays locked: a super-admin or an admin
     * exists. An admin alone keeps it locked too, so losing every super-admin never reopens setup.
     */
    public static function adminExists(): bool
    {
        return (bool) Tenant::system(static fn () => Database::scalar("SELECT EXISTS(SELECT 1 FROM users WHERE is_super_admin = 1 OR role = 'admin')"));
    }

    /**
     * The first admin of a new install, in one transaction: the default tenant (unless the
     * upgrade already made one), its defaults and the `local` node via Tenants::bootstrap(), and
     * the user as admin and super-admin. Returns the user row and leaves the request in that
     * tenant; null when an admin exists already; ['taken' => true] when the username is in use.
     */
    public static function createFirstAdmin(string $username, string $hash, ?string $email, string $orgName = 'Default'): ?array
    {
        $result = self::withLock('setup', 10, static fn (): ?array => Tenant::system(static function () use ($username, $hash, $email, $orgName): ?array {
            if (self::adminExists()) {
                return null;
            }
            if (Database::get('SELECT id FROM users WHERE username = ?', [$username])) {
                return ['taken' => true];
            }
            return Database::transaction(static function () use ($username, $hash, $email, $orgName): array {
                $tenantId = Tenant::defaultIdOrNull() ?? Tenants::create($orgName, true, true);
                Tenants::bootstrap($tenantId, true);
                return Tenant::run($tenantId, static function () use ($username, $hash, $email): array {
                    $id = Database::run(
                        "INSERT INTO users (tenant_id, username, password_hash, role, email, is_super_admin, uuid) VALUES (@tenant, ?, ?, 'admin', ?, 1, ?)",
                        [$username, $hash, $email !== null && $email !== '' ? $email : null, Uuid::v4()]
                    )->lastInsertRowid;
                    return Database::get('SELECT * FROM users WHERE id = ? AND tenant_id = @tenant', [$id]) ?? [];
                });
            });
        }));
        if (isset($result['tenant_id'])) {
            Tenant::set((int) $result['tenant_id']);
        }
        return $result;
    }

    /** Phase 1: every request runs as the default tenant once it exists (none before the first admin). */
    private static function enterDefaultTenant(bool $api): void
    {
        try {
            Tenant::enterDefault();
        } catch (Throwable $e) {
            self::log('web: entering the default tenant failed: ' . $e->getMessage());
            self::respondError(new SetupError('Database setup failed', 'The default tenant could not be loaded; see storage/logs/schema.log.'), $api);
        }
    }

    /**
     * Run $fn while holding a MySQL named lock scoped to this database.
     *
     * @template T
     * @param callable(): T $fn
     * @return T|null null when the lock was not acquired within $wait seconds
     */
    public static function withLock(string $purpose, int $wait, callable $fn): mixed
    {
        $lock = self::lockName($purpose);
        if ((int) Database::scalar('SELECT GET_LOCK(?, ?)', [$lock, $wait]) !== 1) {
            return null;
        }
        try {
            return $fn();
        } finally {
            self::release($lock);
        }
    }

    /** @return array{version: int, admin: bool} */
    private static function state(): array
    {
        self::connect();
        try {
            $version = (int) Tenant::system(static fn () => Database::connection()->query(
                "SELECT value FROM schema_meta WHERE name = 'version'"
            )->fetchColumn());
            $admin = Tenant::system(static fn () => Database::connection()->query(
                $version >= 2
                    ? "SELECT EXISTS(SELECT 1 FROM users WHERE is_super_admin = 1 OR role = 'admin')"
                    : "SELECT EXISTS(SELECT 1 FROM users WHERE role = 'admin')"
            )->fetchColumn());
            return ['version' => $version, 'admin' => (bool) $admin];
        } catch (PDOException $e) {
            if ((int) ($e->errorInfo[1] ?? 0) === 1146) {
                return ['version' => 0, 'admin' => false];
            }
            throw $e;
        }
    }

    /** @return array{version: int, admin: bool}|null null when another process kept the lock past $wait */
    private static function upgrade(int $wait, string $who): ?array
    {
        $lock = self::lockName('schema');
        if ((int) Database::scalar('SELECT GET_LOCK(?, ?)', [$lock, $wait]) !== 1) {
            return null;
        }
        try {
            $state = self::state();
            if ($state['version'] >= Migrator::VERSION) {
                self::log("{$who} pid " . getmypid() . ": waited for the schema lock; another process already upgraded to v{$state['version']}");
                return $state;
            }
            ignore_user_abort(true);
            @set_time_limit(0);
            $started = microtime(true);
            self::log("{$who} pid " . getmypid() . ": migrating schema v{$state['version']} -> v" . Migrator::VERSION);
            try {
                Migrator::run(static fn (string $line) => self::log('  ' . $line));
            } catch (Throwable $e) {
                self::log("{$who} pid " . getmypid() . ': migration FAILED: ' . $e->getMessage());
                throw $e;
            }
            self::log(sprintf('%s pid %d: migration done in %.2fs', $who, getmypid(), microtime(true) - $started));
            return self::state();
        } finally {
            self::release($lock);
        }
    }

    private static function release(string $lock): void
    {
        try {
            Database::scalar('SELECT RELEASE_LOCK(?)', [$lock]);
        } catch (Throwable) {
        }
    }

    private static function lockName(string $purpose): string
    {
        $scope = (string) env('DB_HOST', '127.0.0.1') . '/' . (string) env('DB_DATABASE', 'roxy_ipam');
        return 'roxipam:' . $purpose . ':' . substr(sha1($scope), 0, 24);
    }

    /** Opens the shared connection, creating the database first when it is missing and the user may. */
    private static function connect(): void
    {
        try {
            Database::connection();
            return;
        } catch (Throwable $e) {
            $code = self::errorCode($e);
            if ($code !== 1049) {
                throw self::connectError($code, $e->getMessage());
            }
        }
        self::createDatabase();
        Database::disconnect();
        try {
            Database::connection();
        } catch (Throwable $e) {
            throw self::connectError(self::errorCode($e), $e->getMessage());
        }
    }

    private static function createDatabase(): void
    {
        $name = (string) env('DB_DATABASE', 'roxy_ipam');
        $dsn = sprintf('mysql:host=%s;port=%s;charset=utf8mb4', (string) env('DB_HOST', '127.0.0.1'), (string) env('DB_PORT', '3306'));
        try {
            $pdo = new PDO($dsn, (string) env('DB_USERNAME', 'root'), (string) env('DB_PASSWORD', ''), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        } catch (PDOException $e) {
            throw self::connectError(self::errorCode($e), $e->getMessage());
        }
        $quoted = self::ident($name);
        try {
            $pdo->exec("CREATE DATABASE IF NOT EXISTS {$quoted} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            self::log("created database {$name}");
        } catch (PDOException $e) {
            $account = (string) $pdo->query('SELECT CURRENT_USER()')->fetchColumn();
            $at = strrpos($account, '@');
            $grantee = $at === false
                ? self::str($account)
                : self::str(substr($account, 0, $at)) . '@' . self::str(substr($account, $at + 1));
            throw new SetupError(
                'The database does not exist',
                "Database {$name} is missing and the MySQL user in .env is not allowed to create it. "
                . 'Run this as the MySQL root user, then reload:',
                "CREATE DATABASE IF NOT EXISTS {$quoted} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"
                . "GRANT ALL PRIVILEGES ON {$quoted}.* TO {$grantee};"
            );
        }
    }

    private static function connectError(int $code, string $message): SetupError
    {
        $name = (string) env('DB_DATABASE', 'roxy_ipam');
        $user = (string) env('DB_USERNAME', 'root');
        $server = (string) env('DB_HOST', '127.0.0.1') . ':' . (string) env('DB_PORT', '3306');
        $quoted = self::ident($name);
        $host = preg_match("/for user '[^']*'@'([^']*)'/", $message, $m) ? $m[1] : 'localhost';
        $grantee = self::str($user) . '@' . self::str($host);
        $create = "CREATE DATABASE IF NOT EXISTS {$quoted} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n";
        return match ($code) {
            1045 => new SetupError(
                'The database rejected the login',
                "MySQL at {$server} refused user {$user} with the password in .env. "
                . 'Create the user (or reset its password to DB_PASSWORD from .env) as the MySQL root user:',
                "CREATE USER IF NOT EXISTS {$grantee} IDENTIFIED BY '<DB_PASSWORD from .env>';\n"
                . "ALTER USER {$grantee} IDENTIFIED BY '<DB_PASSWORD from .env>';\n"
                . $create
                . "GRANT ALL PRIVILEGES ON {$quoted}.* TO {$grantee};"
            ),
            1044 => new SetupError(
                'No access to the database',
                "User {$user} may not use database {$name} (it may not exist yet). Run this as the MySQL root user, then reload:",
                $create . "GRANT ALL PRIVILEGES ON {$quoted}.* TO {$grantee};"
            ),
            default => new SetupError(
                'Cannot reach the database',
                "Connecting to MySQL at {$server} failed: " . self::clean($message)
                . '. Check that MySQL/MariaDB is running and the DB_HOST / DB_PORT values in .env.'
            ),
        };
    }

    private static function errorCode(Throwable $e): int
    {
        for ($x = $e; $x !== null; $x = $x->getPrevious()) {
            if ($x instanceof PDOException && isset($x->errorInfo[1])) {
                return (int) $x->errorInfo[1];
            }
        }
        return preg_match('/\[(\d{4})\]/', $e->getMessage(), $m) ? (int) $m[1] : 0;
    }

    private static function clean(string $message): string
    {
        $message = (string) preg_replace('/^Database connection failed:\s*/', '', $message);
        $password = (string) env('DB_PASSWORD', '');
        return $password !== '' ? str_replace($password, '***', $message) : $message;
    }

    private static function ident(string $name): string
    {
        return '`' . str_replace('`', '``', $name) . '`';
    }

    private static function str(string $value): string
    {
        return "'" . str_replace(['\\', "'"], ['\\\\', "\\'"], $value) . "'";
    }

    private static function log(string $line): void
    {
        @file_put_contents(
            base_path('storage/logs/schema.log'),
            '[' . gmdate('Y-m-d H:i:s') . '] ' . $line . "\n",
            FILE_APPEND | LOCK_EX
        );
    }

    private static function cliFail(string $who, Throwable $e): never
    {
        if ($e instanceof SetupError) {
            fwrite(STDERR, "[{$who}] {$e->title}: {$e->detail}\n");
            if ($e->sql !== null) {
                fwrite(STDERR, "\n" . $e->sql . "\n\n");
            }
        } else {
            fwrite(STDERR, "[{$who}] database setup failed: " . self::clean($e->getMessage()) . "\n");
        }
        exit(1);
    }

    private static function respondBusy(bool $api): never
    {
        header('Retry-After: 5');
        if ($api) {
            Http::json(['error' => 'The database is being upgraded; retry in a few seconds', 'upgrading' => true], 503);
        }
        http_response_code(503);
        header('Content-Type: text/html; charset=utf-8');
        echo render('setup/status', [
            'title' => 'Upgrading',
            'detail' => 'The database is being upgraded to the new version. This page reloads by itself.',
            'sql' => null,
            'refresh' => 5,
        ]);
        exit;
    }

    private static function respondError(SetupError $e, bool $api): never
    {
        if ($api) {
            Http::json(array_filter(['error' => $e->title . ': ' . $e->detail, 'sql' => $e->sql]), 503);
        }
        http_response_code(503);
        header('Content-Type: text/html; charset=utf-8');
        echo render('setup/status', ['title' => $e->title, 'detail' => $e->detail, 'sql' => $e->sql, 'refresh' => null]);
        exit;
    }
}
