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
        $name    = (string) env('DB_DATABASE', 'acme_ipam');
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
        } catch (PDOException $e) {
            throw new RuntimeException('Database connection failed: ' . $e->getMessage(), (int) $e->getCode());
        }

        return self::$pdo;
    }

    private static function prepared(string $sql, array $params): PDOStatement
    {

        $stmt = self::connection()->prepare($sql);
        $stmt->execute($params);
        return $stmt;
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
