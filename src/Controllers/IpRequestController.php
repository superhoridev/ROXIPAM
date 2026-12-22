<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Scanner\ServiceDetails;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpRequestError;
use App\Support\IpRequests;
use App\Support\IpUtils;
use App\Support\Reservations;
use App\Support\Scope;
use App\Support\Scoped;
use App\Support\Sql;

/**
 * /api/ip-requests: a client files and cancels its own requests and sees nothing else; staff with
 * ips write see the tenant's queue and decide. See App\Support\IpRequests.
 */
final class IpRequestController
{
    private const OWN_LIMIT = 100;

    public function index(): void
    {
        if (Scope::isClient()) {
            Acl::require('ips', 'read');
            Http::json([
                'enabled' => IpRequests::enabled(),
                'has_group' => (bool) Auth::groupId(),
                'max_pending' => IpRequests::maxPending(),
                'subnets' => IpRequests::enabled() ? Database::all('SELECT id, name FROM subnets WHERE tenant_id = @tenant AND client_requests = 1 ORDER BY name') : [],
                'requests' => Database::all(
                    'SELECT r.id, r.status, r.hostname, r.note, r.ip, r.decision_reason, r.decided_at, r.created_at, s.name AS subnet_name
                     FROM ip_requests r JOIN subnets s ON s.id = r.subnet_id AND s.tenant_id = r.tenant_id
                     WHERE r.tenant_id = @tenant AND r.user_id = ? ORDER BY r.id DESC LIMIT ' . self::OWN_LIMIT,
                    [Auth::id()]
                ),
            ]);
        }
        Acl::require('ips', 'write');
        $page = Sql::page(Http::query('page'));
        $limit = Sql::limit(Http::query('limit'), 50, 200);
        $status = Http::query('status');
        $status = in_array($status, IpRequests::STATUSES, true) ? $status : null;
        $total = (int) Database::scalar('SELECT COUNT(*) FROM ip_requests WHERE tenant_id = @tenant AND status = COALESCE(?, status)', [$status], 0);
        Http::json([
            'enabled' => IpRequests::enabled(),
            'open_subnets' => (int) Database::scalar('SELECT COUNT(*) FROM subnets WHERE tenant_id = @tenant AND client_requests = 1', [], 0),
            'default_until' => Reservations::defaultUntil(),
            'pending' => IpRequests::pendingCount(),
            'requests' => Database::all(
                "SELECT r.*, s.name AS subnet_name, s.cidr AS subnet_cidr, u.username, g.name AS group_name
                 FROM ip_requests r
                 JOIN subnets s ON s.id = r.subnet_id AND s.tenant_id = r.tenant_id
                 JOIN users u ON u.id = r.user_id AND u.tenant_id = r.tenant_id
                 LEFT JOIN ip_groups g ON g.id = u.group_id AND g.tenant_id = u.tenant_id
                 WHERE r.tenant_id = @tenant AND r.status = COALESCE(?, r.status)
                 ORDER BY (r.status = 'pending') DESC, IF(r.status = 'pending', r.id, NULL), r.id DESC LIMIT ? OFFSET ?",
                [$status, $limit, ($page - 1) * $limit]
            ),
            'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / $limit)],
        ]);
    }

    public function store(): void
    {
        $this->requireClient();
        if (!IpRequests::enabled()) {
            Http::error('Address requests are turned off', 403);
        }
        if (!Auth::groupId()) {
            Http::error('Your account has no IP group yet, so an address could not be given to you. Ask your provider.', 409);
        }
        $subnetId = Http::input('subnet_id');
        $subnet = is_int($subnetId) || (is_string($subnetId) && ctype_digit($subnetId)) ? Scoped::find('subnets', $subnetId) : null;
        if ($subnet === null || (int) $subnet['client_requests'] !== 1) {
            Http::error('Subnet not found', 404);
        }
        $hostname = ServiceDetails::clean(Http::input('hostname', ''), 253);
        if ($hostname !== '' && !preg_match('/^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$/iD', $hostname)) {
            Http::error('hostname must be a host name like web-01.example.com', 422);
        }
        $note = ServiceDetails::clean(Http::input('note', ''), IpRequests::MAX_NOTE, true);
        $id = $this->attempt(static fn (): int => IpRequests::create((int) Auth::id(), $subnet, $hostname, $note));
        Audit::log(Auth::id(), Auth::username(), 'ip_request.create', $subnet['name'], ['request' => $id, 'hostname' => $hostname]);
        Audit::notify(
            'ip_request',
            'Address request from ' . Auth::username(),
            "Request #{$id} for an address in {$subnet['name']}" . ($hostname !== '' ? " ({$hostname})" : '') . ($note !== '' ? ":\n{$note}" : '.'),
            'info',
            '/ip-requests',
            'ip_request:queue'
        );
        Http::json(['ok' => true, 'id' => $id], 201);
    }

    public function cancel(string $id): void
    {
        $this->requireClient();
        $req = Database::get('SELECT id, status FROM ip_requests WHERE id = ? AND tenant_id = @tenant AND user_id = ?', [$id, Auth::id()]);
        if ($req === null) {
            Http::error('Request not found', 404);
        }
        if (!IpRequests::close((int) $id, 'cancelled', null, null)) {
            Http::error('This request was already decided or cancelled', 409);
        }
        Audit::log(Auth::id(), Auth::username(), 'ip_request.cancel', "#{$id}");
        Audit::notify('ip_request', 'Address request of ' . Auth::username() . ' cancelled', "Request #{$id} was cancelled by its requester.", 'info', '/ip-requests', 'ip_request:queue');
        Http::json(['ok' => true]);
    }

    public function approve(string $id): void
    {
        $req = $this->decidable($id);
        $wanted = Http::input('ip');
        $wanted = $wanted === '' ? null : $wanted;
        if ($wanted !== null && (!is_string($wanted) || !IpUtils::isValidIPv4($wanted))) {
            Http::error('ip must be an IPv4 address of the subnet, or empty for the lowest free one', 422);
        }
        $until = Reservations::untilFromBody(Http::body(), null);
        $got = $this->attempt(static fn (): array => IpRequests::approve((int) $id, $wanted, $until, (string) Auth::username()));
        Audit::notify('ip_request', "Address request of {$req['username']} approved", "Request #{$id}: {$got['ip']} is reserved for {$req['username']}" . ($until !== null ? " until {$until}" : '') . ', approved by ' . Auth::username() . '.', 'success', "/ip/detail?id={$got['ip_id']}", 'ip_request:queue');
        Http::json(['ok' => true, 'reserved_until' => $until] + $got);
    }

    public function reject(string $id): void
    {
        $req = $this->decidable($id);
        $reason = ServiceDetails::clean(Http::input('reason', ''), IpRequests::MAX_REASON, true);
        if ($reason === '') {
            Http::error('Give a reason: the requester sees it', 422);
        }
        if (!IpRequests::close((int) $id, 'rejected', Auth::username(), $reason)) {
            Http::error('This request was already decided or cancelled. Reload the page.', 409);
        }
        Audit::log(Auth::id(), Auth::username(), 'ip_request.reject', "#{$id}", ['user' => $req['username'], 'reason' => $reason]);
        Audit::notify('ip_request', "Address request of {$req['username']} rejected", "Request #{$id} was rejected by " . Auth::username() . ": {$reason}", 'info', '/ip-requests', 'ip_request:queue');
        Http::json(['ok' => true]);
    }

    private function requireClient(): void
    {
        Auth::requireAuth();
        if (!Scope::isClient()) {
            Http::error('Only client users request addresses; reserve one directly instead', 403);
        }
        Acl::require('ips', 'read');
    }

    /** A request staff may decide on, with its requester's name. */
    private function decidable(string $id): array
    {
        Auth::requireAuth();
        if (Scope::isClient()) {
            Http::error('Access denied', 403);
        }
        Acl::require('ips', 'write');
        return Database::get(
            'SELECT r.id, u.username FROM ip_requests r JOIN users u ON u.id = r.user_id AND u.tenant_id = r.tenant_id WHERE r.id = ? AND r.tenant_id = @tenant',
            [$id]
        ) ?? Http::error('Request not found', 404);
    }

    private function attempt(callable $fn): mixed
    {
        try {
            return $fn();
        } catch (IpRequestError $e) {
            Http::error($e->getMessage(), $e->getCode());
        }
    }
}
