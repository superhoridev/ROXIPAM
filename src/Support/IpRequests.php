<?php

declare(strict_types=1);

namespace App\Support;

use App\Hypervisor\HeldAddresses;

/**
 * Address requests of client users: a client asks for an address in a subnet staff opened for
 * requests, staff approve (the lowest free address is reserved and joins the client's IP group) or
 * reject with a reason. Off unless the tenant turns it on.
 */
final class IpRequests
{
    public const DEFAULTS = [
        'ip_requests_enabled' => 'false',
        'ip_request_max_pending' => '3',
    ];
    public const STATUSES = ['pending', 'approved', 'rejected', 'cancelled'];
    public const MAX_PENDING = 50;
    /** Requests one user may file in 24 hours, whatever became of them. */
    public const DAILY = 20;
    public const MAX_NOTE = 1000;
    public const MAX_REASON = 500;

    public static function enabled(): bool
    {
        return Settings::bool('ip_requests_enabled');
    }

    public static function maxPending(): int
    {
        return max(1, min(self::MAX_PENDING, (int) Settings::get('ip_request_max_pending', self::DEFAULTS['ip_request_max_pending'])));
    }

    /** Why a settings value is refused, or null when it is fine (or not one of these settings). */
    public static function settingProblem(string $key, mixed $value): ?string
    {
        if ($key === 'ip_requests_enabled' && !is_bool($value) && !in_array($value, ['true', 'false'], true)) {
            return "{$key} must be true or false";
        }
        if ($key === 'ip_request_max_pending') {
            $n = is_scalar($value) && !is_bool($value) ? filter_var($value, FILTER_VALIDATE_INT) : false;
            if ($n === false || $n < 1 || $n > self::MAX_PENDING) {
                return "{$key} must be a whole number from 1 to " . self::MAX_PENDING;
            }
        }
        return null;
    }

    public static function pendingCount(): int
    {
        return (int) Database::scalar("SELECT COUNT(*) FROM ip_requests WHERE tenant_id = @tenant AND status = 'pending'", [], 0);
    }

    /**
     * Runs $fn while holding the tenant's request lock, so limits are counted and addresses picked
     * one at a time.
     *
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    public static function locked(callable $fn): mixed
    {
        $lock = 'roxipam:ip-requests:' . Tenant::id();
        if ((int) Database::scalar('SELECT GET_LOCK(?, 10)', [$lock], 0) !== 1) {
            throw new IpRequestError('Another request is being handled right now. Try again in a moment.', 503);
        }
        try {
            return $fn();
        } finally {
            Database::scalar('SELECT RELEASE_LOCK(?)', [$lock]);
        }
    }

    /** Files a request for $userId, already known to be a client allowed to ask. */
    public static function create(int $userId, array $subnet, string $hostname, string $note): int
    {
        return self::locked(static function () use ($userId, $subnet, $hostname, $note): int {
            $max = self::maxPending();
            if ((int) Database::scalar("SELECT COUNT(*) FROM ip_requests WHERE tenant_id = @tenant AND user_id = ? AND status = 'pending'", [$userId], 0) >= $max) {
                throw new IpRequestError("You already have {$max} open request" . ($max === 1 ? '' : 's') . '. Wait for a decision or cancel one first.', 409);
            }
            if ((int) Database::scalar('SELECT COUNT(*) FROM ip_requests WHERE tenant_id = @tenant AND user_id = ? AND created_at > UTC_TIMESTAMP() - INTERVAL 1 DAY', [$userId], 0) >= self::DAILY) {
                throw new IpRequestError('You can send ' . self::DAILY . ' requests a day. Try again tomorrow.', 429);
            }
            return Database::run(
                'INSERT INTO ip_requests (tenant_id, user_id, subnet_id, hostname, note, created_at) VALUES (@tenant, ?, ?, ?, ?, UTC_TIMESTAMP())',
                [$userId, $subnet['id'], $hostname, $note]
            )->lastInsertRowid;
        });
    }

    /**
     * Reserves an address for a pending request and gives the requester's group access to it. The
     * address takes the request's hostname and note: what staff had noted on it before is not the
     * client's to read, so it moves to the audit entry.
     *
     * @return array{ip_id: int, ip: string}
     */
    public static function approve(int $id, ?string $wanted, ?string $until, string $actor): array
    {
        return self::locked(static fn (): array => Database::transaction(static function () use ($id, $wanted, $until, $actor): array {
            $req = Database::get('SELECT * FROM ip_requests WHERE id = ? AND tenant_id = @tenant FOR UPDATE', [$id]);
            if ($req === null || $req['status'] !== 'pending') {
                throw new IpRequestError('This request was already decided or cancelled. Reload the page.', 409);
            }
            $user = Database::get('SELECT username, role, group_id FROM users WHERE id = ? AND tenant_id = @tenant', [$req['user_id']]);
            if ($user === null || $user['role'] !== 'client' || $user['group_id'] === null) {
                throw new IpRequestError('The requester is no longer a client user with an IP group, so there is nobody to give the address to. Set their group first, or reject the request.', 409);
            }
            $row = self::pick((int) $req['subnet_id'], $wanted);
            if ($row === null) {
                throw new IpRequestError($wanted !== null ? "{$wanted} is not available in this subnet: it must be free, in no IP group and not used by a guest." : 'No address is available in this subnet: every one is in use, reserved, in an IP group or used by a guest.', 409);
            }
            $saved = Database::run(
                "UPDATE ip_addresses SET status = 'reserved', hostname = ?, notes = ?, reserved_until = ?, reservation_notice = NULL
                 WHERE id = ? AND tenant_id = @tenant AND status = 'free' AND (vmid IS NULL OR vmid = '')",
                [(string) $req['hostname'], (string) $req['note'], $until, $row['id']]
            );
            if ($saved->changes !== 1) {
                throw new IpRequestError("{$row['ip']} changed while it was being reserved. Try again.", 409);
            }
            Database::run(
                'INSERT IGNORE INTO ip_group_members (tenant_id, group_id, ip_id) SELECT @tenant, g.id, ? FROM ip_groups g WHERE g.id = ? AND g.tenant_id = @tenant',
                [$row['id'], $user['group_id']]
            );
            Database::run(
                "UPDATE ip_requests SET status = 'approved', ip = ?, decided_by = ?, decided_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant",
                [$row['ip'], $actor, $id]
            );
            Audit::logIpChange((int) $row['id'], 'free', 'reserved', null, null, $actor, "Address request #{$id} of {$user['username']} approved");
            Audit::log(Auth::id(), $actor, 'ip_request.approve', (string) $row['ip'], [
                'request' => $id, 'user' => $user['username'], 'reserved_until' => $until, 'old_hostname' => $row['hostname'], 'old_notes' => $row['notes'],
            ]);
            return ['ip_id' => (int) $row['id'], 'ip' => (string) $row['ip']];
        }));
    }

    /** Closes a pending request; false when it is not pending any more. */
    public static function close(int $id, string $status, ?string $actor, ?string $reason): bool
    {
        return Database::run(
            "UPDATE ip_requests SET status = ?, decided_by = ?, decided_at = UTC_TIMESTAMP(), decision_reason = ? WHERE id = ? AND tenant_id = @tenant AND status = 'pending'",
            [$status, $actor, $reason, $id]
        )->changes === 1;
    }

    /**
     * Takes an address handed out by an approved request out of its requesters' groups again, once
     * its reservation has ended. Memberships staff made by hand in other groups stay.
     */
    public static function revokeAccess(array $ip): int
    {
        return Database::run(
            "DELETE FROM ip_group_members WHERE tenant_id = @tenant AND ip_id = ? AND group_id IN (
                SELECT u.group_id FROM ip_requests r JOIN users u ON u.id = r.user_id AND u.tenant_id = r.tenant_id
                WHERE r.tenant_id = @tenant AND r.subnet_id = ? AND r.ip = ? AND r.status = 'approved' AND u.group_id IS NOT NULL)",
            [$ip['id'], $ip['subnet_id'], $ip['ip']]
        )->changes;
    }

    /** The lowest address of the subnet that is really available ($wanted alone when given), locked. */
    private static function pick(int $subnetId, ?string $wanted): ?array
    {
        $candidates = Database::all(
            "SELECT ia.id, ia.ip FROM ip_addresses ia
             WHERE ia.tenant_id = @tenant AND ia.subnet_id = ? AND ia.status = 'free' AND (ia.vmid IS NULL OR ia.vmid = '')"
            . ($wanted !== null ? ' AND ia.ip = ?' : '') . "
               AND NOT EXISTS (SELECT 1 FROM ip_group_members m WHERE m.tenant_id = @tenant AND m.ip_id = ia.id)
               AND NOT EXISTS (SELECT 1 FROM ip_addresses o WHERE o.tenant_id = @tenant AND o.ip = ia.ip AND o.id <> ia.id AND (o.status <> 'free' OR o.vmid <> ''))
             ORDER BY INET_ATON(ia.ip), ia.id",
            [$subnetId, ...($wanted !== null ? [$wanted] : [])]
        );
        $held = $candidates ? HeldAddresses::listed(array_column($candidates, 'ip')) : [];
        foreach ($candidates as $c) {
            if (isset($held[$c['ip']])) {
                continue;
            }
            $row = Database::get('SELECT * FROM ip_addresses WHERE id = ? AND tenant_id = @tenant FOR UPDATE', [$c['id']]);
            if ($row !== null && $row['status'] === 'free' && (string) $row['vmid'] === '') {
                return $row;
            }
        }
        return null;
    }
}
