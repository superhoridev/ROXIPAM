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
    private static ?int $hostId = null;
    private static bool $hostMapped = false;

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
     * Web requests: the tenant the request host points at (domains.domain), else the default
     * tenant for unmapped hosts (the bare IP, localhost, tailnet names). The request enters it, so
     * anonymous pages and the login form carry that tenant's branding. Returns null before the
     * first admin has created a tenant.
     */
    public static function boot(string $host): ?int
    {
        $domain = Branding::normalizeDomain($host);
        $mapped = $domain === '' ? null : self::system(static fn () => Database::scalar('SELECT tenant_id FROM domains WHERE domain = ?', [$domain]));
        self::$hostMapped = $mapped !== null;
        self::$hostId = $mapped !== null ? (int) $mapped : self::defaultIdOrNull();
        if (self::$hostId !== null) {
            self::set(self::$hostId);
        }
        return self::$hostId;
    }

    /** The host tenant that boot() resolved, or null outside a web request. */
    public static function hostId(): ?int
    {
        return self::$hostId;
    }

    /** Whether the request host is a mapped domain (false for unmapped hosts that fall back to the default tenant). */
    public static function hostMapped(): bool
    {
        return self::$hostMapped;
    }

    /** @return array{id: int, slug: string, name: string, status: string, is_default: int}|null */
    public static function find(int $id): ?array
    {
        $row = self::system(static fn () => Database::get('SELECT id, slug, name, status, is_default FROM tenants WHERE id = ?', [$id]));
        return $row === null ? null : ['id' => (int) $row['id'], 'slug' => (string) $row['slug'], 'name' => (string) $row['name'], 'status' => (string) $row['status'], 'is_default' => (int) $row['is_default']];
    }

    /** @return array{id: int, slug: string, name: string, status: string, is_default: int}|null */
    public static function findBySlug(string $slug): ?array
    {
        $id = self::system(static fn () => Database::scalar('SELECT id FROM tenants WHERE slug = ?', [$slug]));
        return $id === null ? null : self::find((int) $id);
    }

    public static function isSuspended(int $id): bool
    {
        return (self::find($id)['status'] ?? 'active') === 'suspended';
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
