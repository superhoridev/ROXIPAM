<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Tenant;

/** Super-admin: list the tenants and switch the tenant the session acts in. */
final class TenantController
{
    public function index(): void
    {
        Auth::requireSuperAdmin();
        $rows = Tenant::system(static fn () => Database::all(
            "SELECT t.id, t.slug, t.name, t.is_default, t.status,
                    (SELECT COUNT(*) FROM users u WHERE u.tenant_id = t.id) AS users,
                    (SELECT COUNT(*) FROM subnets s WHERE s.tenant_id = t.id) AS subnets,
                    (SELECT COUNT(*) FROM ip_addresses ia WHERE ia.tenant_id = t.id) AS ips,
                    (SELECT COUNT(*) FROM scanner_nodes n WHERE n.tenant_id = t.id AND n.deleted_at IS NULL) AS nodes,
                    (SELECT GROUP_CONCAT(d.domain ORDER BY d.is_primary DESC, d.domain SEPARATOR ',') FROM domains d WHERE d.tenant_id = t.id) AS domains
             FROM tenants t ORDER BY t.is_default DESC, t.name"
        ));
        $tenants = array_map(static fn (array $r): array => [
            'id' => (int) $r['id'], 'slug' => $r['slug'], 'name' => $r['name'], 'is_default' => (int) $r['is_default'] === 1,
            'status' => $r['status'], 'users' => (int) $r['users'], 'subnets' => (int) $r['subnets'], 'ips' => (int) $r['ips'],
            'nodes' => (int) $r['nodes'], 'domains' => $r['domains'] !== null ? explode(',', (string) $r['domains']) : [],
        ], $rows);
        Http::json(['tenants' => $tenants, 'acting_tenant_id' => Tenant::id(), 'home_tenant_id' => Auth::homeTenantId(), 'host_tenant_id' => Tenant::hostId()]);
    }

    public function switch(): void
    {
        Auth::requireSuperAdmin();
        if (Auth::viaApiKey()) {
            Http::error('API keys choose their tenant with the X-Tenant header', 400);
        }
        $ref = Http::input('tenant_id') ?? Http::input('slug');
        $target = is_numeric($ref) ? Tenant::find((int) $ref) : (is_string($ref) && $ref !== '' ? Tenant::findBySlug($ref) : null);
        if ($target === null) {
            Http::error('Tenant not found', 404);
        }
        $from = Tenant::id();
        $details = ['from' => $from, 'to' => $target['id'], 'slug' => $target['slug'], 'super_admin' => true];
        Tenant::system(static fn () => Audit::log(Auth::id(), Auth::username(), 'tenant.switch', $target['slug'], $details));
        Auth::switchTenant($target['id']);
        Audit::log(Auth::id(), Auth::username(), 'tenant.switch', $target['slug'], $details);
        Http::json(['ok' => true, 'tenant' => ['id' => $target['id'], 'slug' => $target['slug'], 'name' => $target['name'], 'status' => $target['status']]]);
    }
}
