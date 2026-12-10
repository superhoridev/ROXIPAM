<?php

declare(strict_types=1);

namespace App\Support;

/**
 * The tenant the current request or job runs in. Database::connection() mirrors it into the
 * @tenant session variable, which every tenant-table INSERT writes and every query filters on.
 * Web requests run in the logged-in user's tenant (or the API key's), the default tenant when
 * anonymous; daemons enter each job's or each tenant's context with run().
 */
final class Tenant
{
    private static ?int $id = null;
    private static bool $system = false;

    public static function id(): int
    {
        return self::$id ?? throw new TenantScopeError('No tenant in context');
    }

    public static function idOrNull(): ?int
    {
        return self::$system ? null : self::$id;
    }

    public static function isSystem(): bool
    {
        return self::$system;
    }

    public static function set(int $id): void
    {
        self::$id = $id;
        self::$system = false;
        Database::applyTenant($id);
    }

    /** Leaves every tenant: @tenant becomes NULL, so tenant reads match nothing and tenant inserts fail. */
    public static function clear(): void
    {
        self::$id = null;
        self::$system = false;
        Database::applyTenant(null);
    }

    /**
     * Run $fn inside one tenant, then restore the previous context.
     *
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    public static function run(int $id, callable $fn): mixed
    {
        [$prevId, $prevSystem] = [self::$id, self::$system];
        self::set($id);
        try {
            return $fn();
        } finally {
            self::restore($prevId, $prevSystem);
        }
    }

    /**
     * Cross-tenant code (migrations, queue claims, the tenant list). The guard skips these blocks.
     *
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    public static function system(callable $fn): mixed
    {
        [$prevId, $prevSystem] = [self::$id, self::$system];
        self::$system = true;
        Database::applyTenant(null);
        try {
            return $fn();
        } finally {
            self::restore($prevId, $prevSystem);
        }
    }

    /** The default tenant's id, or null before one exists (a fresh install before /setup, or schema v1). */
    public static function defaultIdOrNull(): ?int
    {
        $id = self::system(static fn () => Database::scalar('SELECT id FROM tenants WHERE is_default = 1 ORDER BY id LIMIT 1'));
        return $id === null ? null : (int) $id;
    }

    public static function defaultId(): int
    {
        return self::defaultIdOrNull() ?? throw new TenantScopeError('No default tenant exists yet');
    }

    /**
     * Phase 1 entry point for web requests and daemons (schema v2 or later): enter the default tenant
     * when one exists. Returns false, staying tenantless, until the first admin has created it.
     */
    public static function enterDefault(): bool
    {
        if (self::$id !== null && !self::$system) {
            return true;
        }
        $id = self::defaultIdOrNull();
        if ($id === null) {
            return false;
        }
        self::set($id);
        return true;
    }

    /**
     * Ids of the active tenants, for daemons that do per-tenant work.
     *
     * @return list<int>
     */
    public static function activeIds(): array
    {
        return array_map('intval', array_column(
            self::system(static fn () => Database::all("SELECT id FROM tenants WHERE status = 'active' ORDER BY id")),
            'id'
        ));
    }

    private static function restore(?int $id, bool $system): void
    {
        self::$id = $id;
        self::$system = $system;
        Database::applyTenant($system ? null : $id);
    }
}
