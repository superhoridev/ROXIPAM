<?php

declare(strict_types=1);

namespace App\Proxmox;

use App\Hypervisor\Sealer;
use App\Hypervisor\ServerRegistry;
use App\Support\Database;
use App\Virtualizor\Servers as VirtualizorServers;

/**
 * Proxmox VE servers of the current tenant: virtualizor_servers rows with provider = 'proxmox',
 * always added in the UI (source = 'ui'). The API token ID and secret are sealed together with
 * Hypervisor\Sealer, bound to the row id and host; `token_name` keeps the token ID in clear for
 * display only. Names are unique per tenant across every provider, hosts per provider (a
 * Virtualizor panel may run on a Proxmox node; the Proxmox sync never takes over an IP a
 * Virtualizor VPS holds).
 */
final class Servers implements ServerRegistry
{
    public static function provider(): string
    {
        return 'proxmox';
    }

    public static function manageProblem(): ?string
    {
        return Sealer::problem();
    }

    /**
     * Host and port from what an operator typed: "pve.example.com", "192.0.2.10:8006",
     * "https://pve.example.com:8006/", "[2001:db8::10]:8443". Null when the host is not a hostname
     * or IP, or the port is out of range.
     *
     * @return array{0: string, 1: ?int}|null
     */
    public static function parseHost(string $input): ?array
    {
        $raw = strtolower(trim($input));
        $raw = (string) preg_replace('#^[a-z][a-z0-9+.-]*://#', '', $raw);
        $raw = (string) preg_replace('#[/?\#].*$#', '', $raw);
        $port = null;
        if (preg_match('#^\[([^\]]+)\](?::(\d+))?$#', $raw, $m)) {
            $port = isset($m[2]) ? (int) $m[2] : null;
        } elseif (substr_count($raw, ':') === 1 && preg_match('#:(\d*)$#', $raw, $m)) {
            if ($m[1] === '') {
                return null;
            }
            $port = (int) $m[1];
        }
        if ($port !== null && ($port < 1 || $port > 65535)) {
            return null;
        }
        $host = VirtualizorServers::normalizeHost($raw);
        if ($host === null) {
            return null;
        }
        return [$host, $port === Client::DEFAULT_PORT ? null : $port];
    }

    public static function rows(): array
    {
        return Database::all("SELECT * FROM virtualizor_servers WHERE tenant_id = @tenant AND provider = 'proxmox' ORDER BY name, id");
    }

    public static function row(int $id): ?array
    {
        return Database::get("SELECT * FROM virtualizor_servers WHERE id = ? AND tenant_id = @tenant AND provider = 'proxmox'", [$id]);
    }

    private static function ad(int $id, string $host): string
    {
        return Sealer::ad('proxmox', $id, $host);
    }

    public static function seal(int $id, string $host, string $tokenId, string $secret): string
    {
        return Sealer::seal(self::ad($id, $host), ['token_id' => $tokenId, 'secret' => $secret]);
    }

    /** @return array{token_id: string, secret: string}|null */
    public static function open(int $id, string $host, ?string $sealed): ?array
    {
        $c = Sealer::open(self::ad($id, $host), $sealed, ['token_id', 'secret']);
        return $c === null ? null : ['token_id' => $c['token_id'], 'secret' => $c['secret']];
    }

    /** A row with token_id/secret attached (credentials column removed), or `credential_problem` set. */
    public static function withCredentials(array $row): array
    {
        $creds = self::open((int) $row['id'], (string) $row['host'], $row['credentials'] ?? null);
        unset($row['credentials']);
        $row['token_id'] = $creds['token_id'] ?? '';
        $row['secret'] = $creds['secret'] ?? '';
        if ($creds === null) {
            $row['credential_problem'] = 'the stored API token cannot be decrypted (DEPLOY_SECRET_KEY missing or changed); edit the server and enter the token again';
        }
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

    public static function nameTaken(string $name, int $exceptId = 0): bool
    {
        return VirtualizorServers::nameTaken($name, $exceptId);
    }

    public static function hostTaken(string $host, int $exceptId = 0): bool
    {
        return (bool) Database::get("SELECT id FROM virtualizor_servers WHERE tenant_id = @tenant AND provider = 'proxmox' AND host = ? AND id != ?", [$host, $exceptId]);
    }

    public static function create(string $name, string $host, ?int $port, bool $verifyTls, string $tokenId, string $secret, ?int $userId): int
    {
        return (int) Database::transaction(static function () use ($name, $host, $port, $verifyTls, $tokenId, $secret, $userId) {
            $id = Database::run(
                "INSERT INTO virtualizor_servers (tenant_id, source, provider, name, host, api_port, token_name, verify_tls, created_by)
                 VALUES (@tenant, 'ui', 'proxmox', ?, ?, ?, ?, ?, ?)",
                [$name, $host, $port, $tokenId, $verifyTls ? 1 : 0, $userId]
            )->lastInsertRowid;
            Database::run('UPDATE virtualizor_servers SET credentials = ? WHERE id = ? AND tenant_id = @tenant', [self::seal($id, $host, $tokenId, $secret), $id]);
            return $id;
        });
    }

    /**
     * A blank secret keeps the saved token, which only opens for the host it was sealed with, so a
     * host or token ID change needs the secret again.
     */
    public static function update(array $row, string $name, string $host, ?int $port, bool $verifyTls, string $tokenId, ?string $secret): void
    {
        $id = (int) $row['id'];
        if ($secret === null) {
            if ($host !== $row['host'] || $tokenId !== (string) $row['token_name']) {
                throw new \InvalidArgumentException('Changing the host or the token ID needs the token secret again');
            }
            $creds = self::open($id, $host, $row['credentials'] ?? null);
            if ($creds === null) {
                throw new \InvalidArgumentException('The stored token cannot be decrypted; enter the token secret again');
            }
            $secret = $creds['secret'];
        }
        Database::run(
            'UPDATE virtualizor_servers SET name = ?, host = ?, api_port = ?, verify_tls = ?, token_name = ?, credentials = ?, updated_at = UTC_TIMESTAMP()
             WHERE id = ? AND tenant_id = @tenant AND provider = \'proxmox\'',
            [$name, $host, $port, $verifyTls ? 1 : 0, $tokenId, self::seal($id, $host, $tokenId, $secret), $id]
        );
        if ($name !== $row['name']) {
            Database::run('UPDATE ip_addresses SET vserver = ? WHERE tenant_id = @tenant AND virt_server_id = ?', [$name, $id]);
        }
    }

    /**
     * Deletes a server and its guest records. Its IPs keep their status but lose the link entirely
     * (unlike Virtualizor's, which keep the text), so a stale Proxmox vmid never looks like a
     * Virtualizor link a later Virtualizor sync could adopt.
     */
    public static function remove(int $id): void
    {
        Database::transaction(static function () use ($id) {
            Database::run(
                'UPDATE ip_addresses SET vmid = NULL, vname = NULL, vserver = NULL, virtualizor_link = NULL, virt_server_id = NULL, virt_orphaned_at = NULL
                 WHERE tenant_id = @tenant AND virt_server_id = ?',
                [$id]
            );
            Database::run('DELETE FROM virtualizor_vps WHERE tenant_id = @tenant AND server_id = ?', [$id]);
            Database::run("DELETE FROM virtualizor_servers WHERE id = ? AND tenant_id = @tenant AND provider = 'proxmox'", [$id]);
        });
    }
}
