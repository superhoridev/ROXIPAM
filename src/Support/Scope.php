<?php

declare(strict_types=1);

namespace App\Support;

/**
 * The client role's narrowing, in one place. A client user sees only the IPs in its own group
 * (users.group_id -> ip_group_members), on top of the tenant scope every query already has.
 */
final class Scope
{
    /**
     * The ACL resources (Acl::RESOURCES) a client may be granted: those whose controllers apply the
     * client narrowing. The ACL refuses client grants on any other. The dashboard and notifications
     * narrow client results too, but they are not ACL resources, so they are not listed here.
     */
    public const CLIENT_RESOURCES = ['ips'];

    public static function isClient(): bool
    {
        return Auth::role() === 'client';
    }

    /**
     * An SQL fragment narrowing the IP rows aliased $ipAlias to the client's group, starting with
     * AND, or an empty fragment for everyone else. A client without a group sees nothing.
     *
     * @return array{sql: string, params: list<int>}
     */
    public static function clientIps(string $ipAlias): array
    {
        if (!self::isClient()) {
            return ['sql' => '', 'params' => []];
        }
        if (!preg_match('/^[a-z_][a-z0-9_]*$/i', $ipAlias)) {
            throw new \InvalidArgumentException("Bad alias: {$ipAlias}");
        }
        $groupId = Auth::groupId();
        if (!$groupId) {
            return ['sql' => ' AND 1 = 0', 'params' => []];
        }
        return [
            'sql' => " AND EXISTS (SELECT 1 FROM ip_group_members m WHERE m.ip_id = {$ipAlias}.id AND m.tenant_id = @tenant AND m.group_id = ?)",
            'params' => [$groupId],
        ];
    }

    /** True when the current user may see the IP (always for non-clients, group members only for clients). */
    public static function clientMayAccessIp(int $ipId): bool
    {
        $c = self::clientIps('ia');
        if ($c['sql'] === '') {
            return true;
        }
        return Database::scalar(
            'SELECT 1 FROM ip_addresses ia WHERE ia.id = ? AND ia.tenant_id = @tenant' . $c['sql'],
            [$ipId, ...$c['params']]
        ) !== null;
    }
}
