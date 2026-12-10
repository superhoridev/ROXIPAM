<?php

namespace App\Support;

use PDO;
use PDOException;
use PDOStatement;
use RuntimeException;

final class Database
{
    private static ?PDO $pdo = null;

    private function __construct() {}

    public static function connection(): PDO
    {
        if (self::$pdo instanceof PDO) {
            return self::$pdo;
        }

        $host    = (string) env('DB_HOST', '127.0.0.1');
        $port    = (string) env('DB_PORT', '3306');
        $name    = (string) env('DB_DATABASE', 'roxy_ipam');
        $charset = (string) env('DB_CHARSET', 'utf8mb4');

        $dsn = "mysql:host={$host};port={$port};dbname={$name};charset={$charset}";

        try {
            self::$pdo = new PDO(
                $dsn,
                (string) env('DB_USERNAME', 'root'),
                (string) env('DB_PASSWORD', ''),
                [
                    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES   => false,
                    PDO::ATTR_STRINGIFY_FETCHES  => false,
                ]
            );

            self::$pdo->exec("SET time_zone = '+00:00'");
            self::$pdo->exec('SET @tenant = ' . self::tenantLiteral(Tenant::idOrNull()));
        } catch (PDOException $e) {
            throw new RuntimeException('Database connection failed: ' . $e->getMessage(), (int) $e->getCode());
        }

        return self::$pdo;
    }

    public static function disconnect(): void
    {
        self::$pdo = null;
    }

    /** Mirrors the tenant context into @tenant on the open connection; new connections set it themselves. */
    public static function applyTenant(?int $id): void
    {
        if (self::$pdo instanceof PDO) {
            self::$pdo->exec('SET @tenant = ' . self::tenantLiteral($id));
        }
    }

    private static function tenantLiteral(?int $id): string
    {
        return $id === null ? 'NULL' : (string) $id;
    }

    private static function isGoneAway(PDOException $e): bool
    {
        $code = $e->errorInfo[1] ?? null;
        return in_array($code, [2006, 2013], true)
            || str_contains($e->getMessage(), 'server has gone away')
            || str_contains($e->getMessage(), 'Lost connection');
    }

    private static function prepared(string $sql, array $params): PDOStatement
    {
        TenantGuard::check($sql);
        try {
            $stmt = self::connection()->prepare($sql);
            $stmt->execute($params);
            return $stmt;
        } catch (PDOException $e) {
            $inTransaction = self::$pdo instanceof PDO && self::$pdo->inTransaction();
            if (self::isGoneAway($e) && !$inTransaction) {
                self::$pdo = null;
                $stmt = self::connection()->prepare($sql);
                $stmt->execute($params);
                return $stmt;
            }
            throw $e;
        }
    }

    public static function get(string $sql, array $params = []): ?array
    {
        $row = self::prepared($sql, $params)->fetch();
        return $row === false ? null : $row;
    }

    public static function scalar(string $sql, array $params = [], mixed $default = null): mixed
    {
        $value = self::prepared($sql, $params)->fetchColumn();
        return $value === false ? $default : $value;
    }

    public static function all(string $sql, array $params = []): array
    {
        return self::prepared($sql, $params)->fetchAll();
    }

    public static function run(string $sql, array $params = []): RunResult
    {
        $stmt = self::prepared($sql, $params);
        return new RunResult(
            (int) $stmt->rowCount(),
            (int) self::connection()->lastInsertId()
        );
    }

    public static function exec(string $sql): void
    {
        self::connection()->exec($sql);
    }

    public static function tableExists(string $table): bool
    {
        $row = self::get(
            'SELECT 1 AS ok FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?',
            [$table]
        );
        return $row !== null;
    }

    public static function transaction(callable $fn): mixed
    {
        $pdo = self::connection();
        $pdo->beginTransaction();
        try {
            $result = $fn();
            $pdo->commit();
            return $result;
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }
    }
}
