<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Provisioner;
use App\Support\Sql;
use App\Support\SystemSettings;
use App\Support\Tenant;

/** Super-admin: every tenant's domains, who is a super-admin, and the install-wide settings. */
final class PlatformController
{
    /** System keys with their allowed range. */
    private const SYSTEM_LIMITS = [
        'max_concurrent_scans' => [1, 50],
        'scan_timeout' => [1, 1440],
    ];

    /** GET /api/platform/domains: every mapped domain with its tenant. */
    public function domains(): void
    {
        Auth::requireSuperAdmin();
        Http::json([
            'domains' => Tenant::system(static fn () => Database::all(
                'SELECT d.id, d.domain, d.is_primary, d.created_at, d.tenant_id, t.slug AS tenant_slug, t.name AS tenant_name, t.is_default AS tenant_default
                 FROM domains d JOIN tenants t ON t.id = d.tenant_id ORDER BY t.is_default DESC, t.name, d.is_primary DESC, d.domain'
            )),
            'default_tenant_id' => Tenant::defaultIdOrNull(),
            'provision_enabled' => Provisioner::enabled(),
        ]);
    }

    /** GET /api/platform/users?q=: users of every tenant, super-admins first. */
    public function users(): void
    {
        Auth::requireSuperAdmin();
        $q = trim((string) Http::query('q', ''));
        $where = $q === '' ? '' : "WHERE u.username LIKE ? ESCAPE '!' OR t.name LIKE ? ESCAPE '!' OR t.slug LIKE ? ESCAPE '!'";
        $like = Sql::contains($q);
        Http::json([
            'users' => Tenant::system(static fn () => Database::all(
                "SELECT u.id, u.uuid, u.username, u.role, u.is_super_admin, u.last_login_at, u.tenant_id, t.slug AS tenant_slug, t.name AS tenant_name,
                        u.email, (u.email IS NOT NULL AND u.email <> '' AND u.email_verified_at IS NOT NULL) AS email_verified
                 FROM users u JOIN tenants t ON t.id = u.tenant_id {$where}
                 ORDER BY u.is_super_admin DESC, t.is_default DESC, t.name, u.username LIMIT 200",
                $q === '' ? [] : [$like, $like, $like]
            )),
            'super_admins' => (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM users WHERE is_super_admin = 1')),
            'me' => Auth::id(),
        ]);
    }

    /** PUT /api/platform/users/{id}/super-admin {is_super_admin}: promote or demote; never the last one. */
    public function setSuperAdmin(string $id): void
    {
        Auth::requireSuperAdmin();
        $user = Tenant::system(static fn () => Database::get('SELECT id, username, is_super_admin FROM users WHERE id = ?', [(int) $id]));
        if ($user === null) {
            Http::error('User not found', 404);
        }
        $on = filter_var(Http::input('is_super_admin'), FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
        if ($on === null) {
            Http::error('is_super_admin is true or false', 400);
        }
        if (!$on && (int) $user['is_super_admin'] === 1 && (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM users WHERE is_super_admin = 1')) <= 1) {
            Http::error("'{$user['username']}' is the last super-admin; promote another user first", 400);
        }
        TenantController::plan(['steps' => [['op' => $on ? 'super-admin-add' : 'super-admin-remove', 'username' => $user['username']]]], false, 400);
        Http::json(['ok' => true, 'id' => (int) $user['id'], 'is_super_admin' => $on]);
    }

    /** GET /api/system/settings: the install-wide keys, apart from every tenant's settings. */
    public function systemSettings(): void
    {
        Auth::requireSuperAdmin();
        Http::json(self::systemValues());
    }

    public function updateSystemSettings(): void
    {
        Auth::requireSuperAdmin();
        $body = Http::body();
        $changes = [];
        foreach ($body as $key => $value) {
            if (!isset(self::SYSTEM_LIMITS[$key])) {
                Http::error("'{$key}' is not a system setting", 400);
            }
            [$min, $max] = self::SYSTEM_LIMITS[$key];
            $n = filter_var($value, FILTER_VALIDATE_INT);
            if ($n === false || $n < $min || $n > $max) {
                Http::error("{$key} must be a whole number from {$min} to {$max}", 400);
            }
            $changes[$key] = (string) $n;
        }
        if ($changes) {
            Tenant::system(static function () use ($changes): void {
                Database::transaction(static function () use ($changes): void {
                    foreach ($changes as $k => $v) {
                        SystemSettings::set($k, $v);
                    }
                });
                Audit::log(Auth::id(), Auth::username(), 'system_settings.update', 'System settings', $changes);
            });
        }
        Http::json(self::systemValues());
    }

    /** @return array{settings: array<string, string>, defaults: array<string, string>, limits: array<string, array{0: int, 1: int}>} */
    private static function systemValues(): array
    {
        $stored = Tenant::system(static fn () => SystemSettings::all());
        $out = [];
        foreach (SystemSettings::DEFAULTS as $k => $default) {
            $out[$k] = (string) ($stored[$k] ?? $default);
        }
        return ['settings' => $out, 'defaults' => SystemSettings::DEFAULTS, 'limits' => self::SYSTEM_LIMITS];
    }
}
