<?php

declare(strict_types=1);

namespace App\Hypervisor;

use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;

/**
 * The review action for an IP a sync flagged orphaned, shared by every provider: `free` releases
 * the IP once FreeGuard confirms the guest is gone (a guest that still exists keeps the address:
 * running refuses, stopped marks it offline), `unlink` keeps its status and drops the link. Reserved IPs are never changed, and the
 * update only applies to the exact row the reviewer saw, so a sync that relinked it in between wins.
 */
final class Orphans
{
    /**
     * $label names the provider in messages and history ("Virtualizor", "Proxmox"). An orphan whose
     * server row belongs to another provider is refused, so each provider's write permission only
     * reaches its own links; a link with no server row (pre-v3 data) counts as Virtualizor's.
     */
    public static function resolve(int $ipId, string $action, string $actor, string $label, string $provider): array
    {
        $row = Database::get('SELECT id, ip, status, os, vmid, vname, vserver, virt_server_id, virt_orphaned_at FROM ip_addresses WHERE id = ? AND tenant_id = @tenant', [$ipId]);
        if (!$row) {
            return ['ok' => false, 'error' => 'IP not found'];
        }
        if ($row['virt_orphaned_at'] === null) {
            return ['ok' => false, 'error' => 'This IP is not flagged orphaned'];
        }
        $owner = $row['virt_server_id'] === null ? null
            : Database::scalar('SELECT provider FROM virtualizor_servers WHERE id = ? AND tenant_id = @tenant', [$row['virt_server_id']]);
        if ($owner !== $provider && !($owner === null && $provider === 'virtualizor')) {
            return ['ok' => false, 'error' => "This IP is not linked to a {$label} server"];
        }
        if ($row['status'] === 'reserved') {
            return ['ok' => false, 'error' => "Reserved IPs are never changed by the {$label} integration"];
        }
        $what = self::describe($row['vmid'], $row['vname'], $row['vserver'], $label === 'Virtualizor' ? 'VPS' : 'guest');
        if ($action === 'free') {
            $check = FreeGuard::decide([$row], Auth::id(), $actor)[$ipId];
            if ($check['outcome'] === FreeGuard::BLOCKED) {
                return ['ok' => false, 'error' => $check['reason'], 'code' => $check['code'], 'free_check' => $check];
            }
            if ($check['outcome'] === FreeGuard::OFFLINE) {
                if (!FreeGuard::apply($row, $check, $actor, "{$label}: orphan review")) {
                    return ['ok' => false, 'error' => 'This IP changed while you were reviewing it (a sync may have relinked it); reload and check again'];
                }
                return ['ok' => true, 'ip' => $row['ip'], 'status' => 'free', 'outcome' => FreeGuard::OFFLINE, 'message' => $check['reason'], 'from' => $what, 'free_check' => $check];
            }
        }
        $newStatus = $action === 'free' ? 'free' : $row['status'];
        $changed = Database::run(
            "UPDATE ip_addresses SET status = ?, vmid = NULL, vname = NULL, vserver = NULL, virtualizor_link = NULL,
                virt_server_id = NULL, virt_orphaned_at = NULL
             WHERE id = ? AND tenant_id = @tenant AND virt_orphaned_at = ? AND status = ? AND status != 'reserved' AND vmid <=> ? AND virt_server_id <=> ?",
            [$newStatus, $ipId, $row['virt_orphaned_at'], $row['status'], $row['vmid'], $row['virt_server_id']]
        )->changes;
        if ($changed !== 1) {
            return ['ok' => false, 'error' => 'This IP changed while you were reviewing it (a sync may have relinked it); reload and check again'];
        }
        Audit::logIpChange($ipId, $row['status'], $newStatus, $row['os'], $row['os'], $actor, "{$label}: orphan reviewed, unlinked from {$what}" . ($action === 'free' ? ' and freed' : ''));
        return ['ok' => true, 'ip' => $row['ip'], 'status' => $newStatus, 'outcome' => $action === 'free' ? FreeGuard::FREE : 'unlinked', 'from' => $what, 'free_check' => $check ?? null];
    }

    public static function describe(?string $vmid, ?string $vname, ?string $server, string $noun = 'VPS'): string
    {
        $s = $noun . ' ' . ($vmid ?? '?');
        if ($vname !== null && $vname !== '') {
            $s .= " ({$vname})";
        }
        return $s . ' on ' . (($server ?? '') !== '' ? $server : 'an unknown server');
    }
}
