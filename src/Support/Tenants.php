<?php

declare(strict_types=1);

namespace App\Support;

use App\Scanner\ExposurePolicy;

/** Creating and seeding tenants. */
final class Tenants
{
    public const DEFAULT_TAGS = [
        ['production', '#ef4444'], ['staging', '#f59e0b'], ['development', '#22c55e'],
        ['game-server', '#8b5cf6'], ['web-server', '#3b82f6'], ['database', '#06b6d4'],
        ['backup', '#64748b'], ['monitoring', '#ec4899'],
    ];

    /** Inserts a tenant row (tenants is a global table) and returns its id. The slug defaults to one derived from the name. */
    public static function create(string $name, bool $isDefault, bool $scanAnyTarget, ?int $createdBy = null, ?string $slug = null): int
    {
        return Tenant::system(static fn () => Database::run(
            'INSERT INTO tenants (slug, name, is_default, scan_any_target, created_by, uuid) VALUES (?, ?, ?, ?, ?, ?)',
            [$slug ?? self::slugFor($name), $name, $isDefault ? 1 : 0, $scanAnyTarget ? 1 : 0, $createdBy, Uuid::v4()]
        )->lastInsertRowid);
    }

    public static function validSlug(string $slug): bool
    {
        return (bool) preg_match('/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/', $slug);
    }

    public static function slugFor(string $name): string
    {
        $slug = trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower($name)), '-');
        return $slug === '' ? 'default' : substr($slug, 0, 64);
    }

    /**
     * Everything a new tenant starts with: the default tenant settings, tags and sensitive-port
     * rules, plus the built-in `local` scanner node when $localNode (the default tenant only).
     */
    public static function bootstrap(int $tenantId, bool $localNode): void
    {
        Tenant::run($tenantId, static function () use ($localNode): void {
            self::seed();
            if ($localNode) {
                self::ensureLocalNode();
            }
        });
    }

    /**
     * Idempotent seeding of the current tenant: missing default settings and tags, and the
     * default rules once (exposure_policy_seeded). Re-running inserts nothing that exists.
     *
     * @return array{settings: int, tags: int, rules: int}
     */
    public static function seed(): array
    {
        $settings = 0;
        foreach (Settings::TENANT_DEFAULTS as $k => $v) {
            $settings += Database::run(
                'INSERT IGNORE INTO tenant_settings (tenant_id, `key`, value) VALUES (@tenant, ?, ?)',
                [$k, $v]
            )->changes;
        }
        $tags = 0;
        foreach (self::DEFAULT_TAGS as [$name, $color]) {
            $tags += Database::run(
                'INSERT INTO tags (tenant_id, name, color) SELECT @tenant, ?, ? FROM DUAL
                 WHERE NOT EXISTS (SELECT 1 FROM tags WHERE tenant_id = @tenant AND name = ?)',
                [$name, $color, $name]
            )->changes;
        }
        $rules = 0;
        if (Settings::get('exposure_policy_seeded') === null) {
            $rules = ExposurePolicy::seedDefaults();
            Settings::set('exposure_policy_seeded', gmdate('Y-m-d H:i:s'));
        }
        return ['settings' => $settings, 'tags' => $tags, 'rules' => $rules];
    }

    /** The built-in node that is this server, owned by the current tenant. */
    public static function ensureLocalNode(): bool
    {
        return Database::run(
            "INSERT INTO scanner_nodes (tenant_id, name, is_local, kind) SELECT @tenant, 'local', 1, 'internal' FROM DUAL
             WHERE NOT EXISTS (SELECT 1 FROM scanner_nodes WHERE tenant_id = @tenant AND name = 'local')"
        )->changes > 0;
    }
}
