<?php

declare(strict_types=1);

namespace App\Virtualizor;

use App\Hypervisor\Sealer;
use App\Hypervisor\ServerRegistry;
use App\Support\Database;
use App\Support\Tenant;

/**
 * The server registry, per tenant. `.env` slots (VIRTUALIZOR_{1..10}_*) belong to the default tenant,
 * or to the tenant whose slug VIRTUALIZOR_{n}_TENANT names, and are mirrored into virtualizor_servers
 * as read-only rows so every server has a stable id that IPs and VPS records point at; their
 * credentials are never stored, they are read from the environment at use. Servers added in the
 * UI store their API key/pass sealed with XChaCha20-Poly1305 under DEPLOY_SECRET_KEY, bound to
 * the row id and host, so a ciphertext copied to another row or re-pointed at another host does
 * not open.
 */
final class Servers implements ServerRegistry
{
    /** @var array<int, true> tenants whose .env slots this process has mirrored */
    private static array $envSynced = [];

    public static function provider(): string
    {
        return 'virtualizor';
    }

    public static function manageProblem(): ?string
    {
        return Sealer::problem();
    }

    /** Strips scheme, path and the :4085 port; returns null when what is left is not a hostname or IP. */
    public static function normalizeHost(string $input): ?string
    {
        $h = strtolower(trim($input));
        $h = (string) preg_replace('#^[a-z][a-z0-9+.-]*://#', '', $h);
        $h = (string) preg_replace('#[/?\#].*$#', '', $h);
        if (str_starts_with($h, '[')) {
            $h = (string) preg_replace('#^\[([^\]]+)\](:\d+)?$#', '$1', $h);
        } elseif (substr_count($h, ':') === 1) {
            $h = explode(':', $h)[0];
        }
        if ($h === '') {
            return null;
        }
        if (filter_var($h, FILTER_VALIDATE_IP) !== false) {
            return $h;
        }
        if (strlen($h) <= 253 && preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/', $h)) {
            return $h;
        }
        return null;
    }

    /** Host part of a stored virtualizor_link, normalised the same way as server hosts. */
    public static function linkHost(?string $link): ?string
    {
        if ($link === null || $link === '') {
            return null;
        }
        $host = parse_url($link, PHP_URL_HOST);
        return is_string($host) ? self::normalizeHost($host) : null;
    }

    /** @return array<int, array{slot:int,name:string,host:?string,key:string,pass:string,tenant:?int}> */
    public static function envSlots(): array
    {
        $out = [];
        $default = null;
        for ($i = 1; $i <= 10; $i++) {
            $ip = env("VIRTUALIZOR_{$i}_IP");
            $key = env("VIRTUALIZOR_{$i}_KEY");
            $pass = env("VIRTUALIZOR_{$i}_PASS");
            if ($ip && $key && $pass) {
                $out[$i] = [
                    'slot' => $i,
                    'name' => mb_substr((string) env("VIRTUALIZOR_{$i}_NAME", "SERVER{$i}"), 0, 191),
                    'host' => self::normalizeHost((string) $ip),
                    'key'  => (string) $key,
                    'pass' => (string) $pass,
                    'tenant' => self::slotTenant($i, $default),
                ];
            }
        }
        return $out;
    }

    /** The tenant owning slot $i: the one VIRTUALIZOR_{i}_TENANT names (null when no tenant has that slug), else the default. */
    private static function slotTenant(int $i, ?int &$default): ?int
    {
        $slug = trim((string) env("VIRTUALIZOR_{$i}_TENANT", ''));
        if ($slug === '') {
            return $default ??= Tenant::defaultIdOrNull();
        }
        $id = Database::scalar('SELECT id FROM tenants WHERE slug = ?', [$slug]);
        return $id === null ? null : (int) $id;
    }

    /** Mirrors the current tenant's .env slots into the table once per process and tenant. */
    public static function syncEnv(bool $force = false): void
    {
        $tenant = Tenant::id();
        if (isset(self::$envSynced[$tenant]) && !$force) {
            return;
        }
        self::$envSynced[$tenant] = true;
        $slots = array_filter(self::envSlots(), static fn ($s) => $s['host'] !== null && $s['tenant'] === $tenant);
        $rows = Database::all("SELECT id, env_slot, name, host FROM virtualizor_servers WHERE tenant_id = @tenant AND source = 'env'");
        $kept = [];
        foreach ($rows as $row) {
            $slot = (int) $row['env_slot'];
            if (isset($slots[$slot]) && $slots[$slot]['host'] === $row['host'] && !isset($kept[$slot])) {
                $kept[$slot] = (int) $row['id'];
                if ($row['name'] !== $slots[$slot]['name']) {
                    Database::run('UPDATE virtualizor_servers SET name = ? WHERE id = ? AND tenant_id = @tenant', [$slots[$slot]['name'], $row['id']]);
                }
                continue;
            }
            self::remove((int) $row['id']);
        }
        foreach ($slots as $slot => $s) {
            if (!isset($kept[$slot])) {
                self::releaseSlot($slot, $tenant);
                Database::run(
                    "INSERT INTO virtualizor_servers (tenant_id, source, env_slot, name, host) VALUES (@tenant, 'env', ?, ?, ?)",
                    [$slot, $s['name'], $s['host']]
                );
            }
        }
    }

    /**
     * env_slot is unique across tenants: when VIRTUALIZOR_{n}_TENANT moved a slot, its row in the
     * previous tenant is removed (as that tenant's own sync would) before this tenant takes it.
     */
    private static function releaseSlot(int $slot, int $tenant): void
    {
        $row = Tenant::system(static fn () => Database::get('SELECT id, tenant_id FROM virtualizor_servers WHERE env_slot = ?', [$slot]));
        if ($row && (int) $row['tenant_id'] !== $tenant) {
            Tenant::run((int) $row['tenant_id'], static fn () => self::remove((int) $row['id']));
        }
    }

    /** Rows (no credentials), .env servers first. */
    public static function rows(): array
    {
        self::syncEnv();
        return Database::all(
            "SELECT * FROM virtualizor_servers WHERE tenant_id = @tenant AND provider = 'virtualizor' ORDER BY source = 'env' DESC, env_slot, name, id"
        );
    }

    public static function row(int $id): ?array
    {
        self::syncEnv();
        return Database::get("SELECT * FROM virtualizor_servers WHERE id = ? AND tenant_id = @tenant AND provider = 'virtualizor'", [$id]);
    }

    /** A row with `key`/`pass` attached, or `credential_problem` set when they cannot be had. */
    public static function withCredentials(array $row): array
    {
        $row['key'] = '';
        $row['pass'] = '';
        if ($row['source'] === 'env') {
            $slot = self::envSlots()[(int) $row['env_slot']] ?? null;
            if ($slot === null || $slot['tenant'] !== (int) $row['tenant_id']) {
                $row['credential_problem'] = 'the .env slot is no longer configured';
                return $row;
            }
            $row['key'] = $slot['key'];
            $row['pass'] = $slot['pass'];
            return $row;
        }
        $creds = self::open((int) $row['id'], (string) $row['host'], $row['credentials'] ?? null);
        unset($row['credentials']);
        if ($creds === null) {
            $row['credential_problem'] = 'stored credentials cannot be decrypted (DEPLOY_SECRET_KEY missing or changed); edit the server and enter them again';
            return $row;
        }
        $row['key'] = $creds['key'];
        $row['pass'] = $creds['pass'];
        return $row;
    }

    public static function runtimeAll(): array
    {
        return array_map([self::class, 'withCredentials'], self::rows());
    }

    public static function runtime(int $id): ?array
    {
        $row = self::row($id);
        return $row ? self::withCredentials($row) : null;
    }

    private static function ad(int $id, string $host): string
    {
        return Sealer::ad('virtualizor', $id, $host);
    }

    public static function seal(int $id, string $host, string $key, string $pass): string
    {
        return Sealer::seal(self::ad($id, $host), ['key' => $key, 'pass' => $pass]);
    }

    /** @return array{key:string,pass:string}|null */
    public static function open(int $id, string $host, ?string $sealed): ?array
    {
        $creds = Sealer::open(self::ad($id, $host), $sealed, ['key', 'pass']);
        return $creds === null ? null : ['key' => $creds['key'], 'pass' => $creds['pass']];
    }

    public static function nameTaken(string $name, int $exceptId = 0): bool
    {
        return (bool) Database::get('SELECT id FROM virtualizor_servers WHERE tenant_id = @tenant AND LOWER(name) = LOWER(?) AND id != ?', [$name, $exceptId]);
    }

    public static function hostTaken(string $host, int $exceptId = 0): bool
    {
        return (bool) Database::get("SELECT id FROM virtualizor_servers WHERE tenant_id = @tenant AND provider = 'virtualizor' AND host = ? AND id != ?", [$host, $exceptId]);
    }

    public static function create(string $name, string $host, string $key, string $pass, ?int $userId): int
    {
        return (int) Database::transaction(static function () use ($name, $host, $key, $pass, $userId) {
            $id = Database::run(
                "INSERT INTO virtualizor_servers (tenant_id, source, name, host, created_by) VALUES (@tenant, 'ui', ?, ?, ?)",
                [$name, $host, $userId]
            )->lastInsertRowid;
            Database::run('UPDATE virtualizor_servers SET credentials = ? WHERE id = ? AND tenant_id = @tenant', [self::seal($id, $host, $key, $pass), $id]);
            return $id;
        });
    }

    /**
     * Saved credentials only open for the host they were sealed with, so a host change needs
     * both key and pass again; a name-only edit keeps them.
     */
    public static function update(array $row, string $name, string $host, ?string $key, ?string $pass): void
    {
        $id = (int) $row['id'];
        if ($key === null || $pass === null) {
            if ($host !== $row['host']) {
                throw new \InvalidArgumentException('Changing the host needs the API key and password again');
            }
            $creds = self::open($id, $host, $row['credentials'] ?? null);
            if ($creds === null) {
                throw new \InvalidArgumentException('The stored credentials cannot be decrypted; enter the API key and password again');
            }
            $key ??= $creds['key'];
            $pass ??= $creds['pass'];
        }
        Database::run(
            'UPDATE virtualizor_servers SET name = ?, host = ?, credentials = ?, updated_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant',
            [$name, $host, self::seal($id, $host, $key, $pass), $id]
        );
        if ($name !== $row['name']) {
            Database::run('UPDATE ip_addresses SET vserver = ? WHERE tenant_id = @tenant AND virt_server_id = ?', [$name, $id]);
        }
    }

    /** Deletes a server and its VPS records; linked IPs keep their vmid/vname/vserver text but lose the server id. */
    public static function remove(int $id): void
    {
        Database::transaction(static function () use ($id) {
            Database::run('UPDATE ip_addresses SET virt_server_id = NULL WHERE tenant_id = @tenant AND virt_server_id = ?', [$id]);
            Database::run('DELETE FROM virtualizor_vps WHERE tenant_id = @tenant AND server_id = ?', [$id]);
            Database::run('DELETE FROM virtualizor_servers WHERE id = ? AND tenant_id = @tenant', [$id]);
        });
    }

    /**
     * Gives linked IPs without a server id one, by exact match only: the stored link's host equal
     * to a server host first, then the vserver label equal to a server name (when that name is
     * unique). Returns how many rows were assigned.
     */
    public static function backfillLinks(): int
    {
        $servers = self::rows();
        if (!$servers) {
            return 0;
        }
        $byHost = [];
        $byName = [];
        $nameCount = [];
        foreach ($servers as $s) {
            $byHost[$s['host']] = (int) $s['id'];
            $n = mb_strtolower((string) $s['name']);
            $nameCount[$n] = ($nameCount[$n] ?? 0) + 1;
            $byName[$n] = (int) $s['id'];
        }
        $assigned = 0;
        $rows = Database::all(
            "SELECT id, vserver, virtualizor_link FROM ip_addresses
             WHERE tenant_id = @tenant AND virt_server_id IS NULL AND vmid IS NOT NULL AND vmid != ''"
        );
        foreach ($rows as $r) {
            $sid = null;
            $host = self::linkHost($r['virtualizor_link']);
            if ($host !== null && isset($byHost[$host])) {
                $sid = $byHost[$host];
            } else {
                $n = mb_strtolower(trim((string) $r['vserver']));
                if ($n !== '' && ($nameCount[$n] ?? 0) === 1) {
                    $sid = $byName[$n];
                }
            }
            if ($sid !== null) {
                Database::run('UPDATE ip_addresses SET virt_server_id = ? WHERE id = ? AND tenant_id = @tenant AND virt_server_id IS NULL', [$sid, $r['id']]);
                $assigned++;
            }
        }
        return $assigned;
    }
}
