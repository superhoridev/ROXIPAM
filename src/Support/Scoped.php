<?php

declare(strict_types=1);

namespace App\Support;

/** Row lookups by id inside the current tenant. Another tenant's row behaves exactly like a missing one. */
final class Scoped
{
    public static function find(string $table, int|string $id, string $columns = '*'): ?array
    {
        self::assertTable($table);
        if (!is_int($id) && !ctype_digit($id)) {
            return null;
        }
        $columns = Sql::columns($columns);
        return Database::get("SELECT {$columns} FROM `{$table}` WHERE id = ? AND tenant_id = @tenant", [$id]);
    }

    public static function findOr404(string $table, int|string $id, string $what, string $columns = '*'): array
    {
        return self::find($table, $id, $columns) ?? Http::error("{$what} not found", 404);
    }

    public static function exists(string $table, int|string $id): bool
    {
        self::assertTable($table);
        if (!is_int($id) && !ctype_digit($id)) {
            return false;
        }
        return Database::scalar("SELECT 1 FROM `{$table}` WHERE id = ? AND tenant_id = @tenant", [$id]) !== null;
    }

    private static function assertTable(string $table): void
    {
        if (!in_array($table, TenantGuard::TABLES, true)) {
            throw new \InvalidArgumentException("Not a tenant table: {$table}");
        }
    }
}
