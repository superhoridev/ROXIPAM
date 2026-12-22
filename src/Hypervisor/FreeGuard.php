<?php

declare(strict_types=1);

namespace App\Hypervisor;

use App\Proxmox\Client as ProxmoxClient;
use App\Proxmox\Servers as ProxmoxServers;
use App\Support\Audit;
use App\Support\Database;
use App\Virtualizor\Client as VirtualizorClient;
use App\Virtualizor\Parser as VirtualizorParser;
use App\Virtualizor\Servers as VirtualizorServers;

/**
 * What setting an IP to free means when a hypervisor guest may still hold it. Every path that lets
 * a person or a client write status `free` (the IP edit, the bulk update, the orphan review) asks
 * here first, and the owning server is asked live, with the hypervisor client's own allowlist,
 * egress policy, TLS settings and a per-user rate limit:
 *
 *   no guest link                  free, no hypervisor call
 *   link to a server no longer     free and the leftover link dropped: there is no hypervisor left
 *   configured in ROXIPAM          to ask (a removed Proxmox server already drops its links)
 *   guest gone (confirmed live)    free and the dead link dropped
 *   guest running                  blocked (409): nothing changes
 *   guest stopped or suspended     offline: the link stays (the address is still the guest's), the
 *                                  status is recorded as not answering, and the guest-alert hold is
 *                                  set to expected offline without raising anything
 *   anything else                  blocked: the server could not be reached, refused the token, or
 *                                  answered a state that is neither running nor stopped
 *
 * When the live read fails, the last sync's state is used only when GuestState still trusts it
 * (fresh, server not failing); the decision then says `source: sync`. A fallback never frees: a
 * stale or missing state blocks. "In use" is decided on the guest, never on whether the address is
 * in the guest's discovered address list, which ignored ranges (ZOR-1051) and missing guest-agent
 * rights can legitimately shorten.
 */
final class FreeGuard
{
    public const FREE = 'free';
    public const OFFLINE = 'offline';
    public const BLOCKED = 'blocked';

    /** Seconds all hypervisor requests of one check may take together. */
    public const BUDGET = 20;

    /** Most linked IPs one check asks about (a bulk update over more is refused before any request). */
    public const MAX_LINKED = 200;

    /**
     * Decides, for IP rows of the current tenant (each with at least id, ip, status, vmid,
     * virt_server_id), what setting them free would do. Nothing is written except the audit entry of
     * each hypervisor answer. Returns one decision per row, keyed by IP id:
     *   id, ip, outcome (free|offline|blocked), code, reason, unlink, source (none|live|sync),
     *   server, provider, guest {vmid, name, state}, error.
     *
     * @param list<array<string, mixed>> $rows
     * @return array<int, array<string, mixed>>
     */
    public static function decide(array $rows, ?int $userId, ?string $actor): array
    {
        $out = [];
        $linked = [];
        foreach ($rows as $r) {
            $id = (int) $r['id'];
            if (($r['vmid'] ?? null) === null || (string) $r['vmid'] === '') {
                $out[$id] = self::decision($r, self::FREE, 'no_guest', 'No hypervisor guest holds this address.', 'none');
                continue;
            }
            $linked[] = $id;
        }
        if (!$linked) {
            return $out;
        }
        if (count($linked) > self::MAX_LINKED) {
            foreach ($rows as $r) {
                if (in_array((int) $r['id'], $linked, true)) {
                    $out[(int) $r['id']] = self::decision($r, self::BLOCKED, 'too_many', 'More than ' . self::MAX_LINKED . ' of the selected addresses belong to hypervisor guests; free them in smaller batches.', 'none');
                }
            }
            return $out;
        }

        $state = [];
        foreach (Database::all(
            'SELECT ia.id, ia.ip, ia.status, ia.vmid, ia.vname, ia.vserver, ia.virt_server_id, ia.virt_orphaned_at, ia.guest_alert, gv.node AS fg_node, gv.virt AS fg_virt, '
            . GuestState::COLUMNS . ' FROM ip_addresses ia' . GuestState::JOINS . ' WHERE ia.tenant_id = @tenant AND ia.id IN (' . implode(',', array_fill(0, count($linked), '?')) . ')',
            $linked
        ) as $row) {
            $state[(int) $row['id']] = ['node' => $row['fg_node'], 'virt' => $row['fg_virt']] + GuestState::decorate(array_diff_key($row, ['fg_node' => 1, 'fg_virt' => 1]));
        }

        $byServer = [];
        foreach ($linked as $id) {
            $s = $state[$id] ?? null;
            if ($s === null) {
                continue;
            }
            $sid = $s['virt_server_id'] === null ? null : (int) $s['virt_server_id'];
            $provider = $s['guest']['provider'] ?? null;
            $srv = $sid === null ? null : match ($provider) {
                'proxmox' => ProxmoxServers::runtime($sid),
                'virtualizor' => VirtualizorServers::runtime($sid),
                default => null,
            };
            if ($srv === null) {
                $out[$id] = self::decision($s, self::FREE, 'no_server', 'The link points at a hypervisor server that is no longer configured in ROXIPAM, so nobody can be asked; the leftover link is dropped.', 'none', true);
                continue;
            }
            $byServer[$sid] ??= ['srv' => $srv, 'provider' => $provider, 'ids' => []];
            $byServer[$sid]['ids'][] = $id;
        }
        if (!$byServer) {
            return $out;
        }

        if (($limited = ActionLimit::check()) !== null) {
            foreach ($byServer as $b) {
                foreach ($b['ids'] as $id) {
                    $out[$id] = self::decision($state[$id], self::BLOCKED, 'rate_limited', $limited, 'none');
                }
            }
            return $out;
        }

        Transport::withBudget(self::BUDGET, static function () use ($byServer, $state, &$out): void {
            foreach ($byServer as $b) {
                $guests = [];
                foreach ($b['ids'] as $id) {
                    $guests[(string) $state[$id]['vmid']] = ['node' => $state[$id]['node'], 'virt' => $state[$id]['virt']];
                }
                $answers = $b['provider'] === 'proxmox' ? self::askProxmox($b['srv'], $guests) : self::askVirtualizor($b['srv'], array_keys($guests));
                foreach ($b['ids'] as $id) {
                    $out[$id] = self::fromAnswer($state[$id], $b['srv'], $answers[(string) $state[$id]['vmid']] ?? ['error' => 'state_unknown', 'message' => 'no answer for this guest']);
                }
            }
        });

        foreach ($out as $d) {
            if ($d['source'] !== 'none') {
                Audit::log($userId, $actor, 'ip.free_check', (string) $d['ip'], [
                    'outcome' => $d['outcome'], 'code' => $d['code'], 'source' => $d['source'], 'server' => $d['server'], 'provider' => $d['provider'],
                    'vmid' => $d['guest']['vmid'] ?? null, 'guest' => $d['guest']['name'] ?? null, 'answer' => $d['answer'], 'error' => $d['error'],
                ]);
            }
        }
        return $out;
    }

    /**
     * Writes one free or offline decision, only onto the row the decision was made about (same
     * status, link and server), so a sync or another edit in between wins. Returns false when the
     * row changed; the caller rolls back. Blocked decisions are never applied.
     */
    public static function apply(array $row, array $d, string $actor, string $via): bool
    {
        if ($d['outcome'] === self::BLOCKED) {
            return false;
        }
        $unlink = $d['outcome'] === self::FREE && $d['unlink'];
        $res = Database::run(
            "UPDATE ip_addresses SET status = 'free', reserved_until = NULL, reservation_notice = NULL"
            . ($unlink ? ', vmid = NULL, vname = NULL, vserver = NULL, virtualizor_link = NULL, virt_server_id = NULL, virt_orphaned_at = NULL, guest_alert = NULL' : '')
            . ' WHERE id = ? AND tenant_id = @tenant AND status = ? AND vmid <=> ? AND virt_server_id <=> ?',
            [$row['id'], $row['status'], $row['vmid'], $row['virt_server_id']]
        );
        if ($res->changes !== 1 && !($res->changes === 0 && $row['status'] === 'free' && !$unlink && self::unchanged($row))) {
            return false;
        }
        if ($d['outcome'] === self::OFFLINE) {
            GuestAlerts::holdExpected((int) $row['id']);
        }
        $what = $d['guest'] === null ? '' : ' ' . GuestState::label(['name' => $d['guest']['name'], 'vmid' => $d['guest']['vmid'], 'server' => $d['server']]);
        $detail = match (true) {
            $d['outcome'] === self::OFFLINE => "{$via}: set free refused,{$what} is {$d['guest']['state']}; kept allocated and recorded offline" . ($d['source'] === 'sync' ? ' (last sync, the live check failed)' : ''),
            $unlink => "{$via}: freed; " . lcfirst(rtrim($d['reason'], '.')),
            default => "{$via}: freed",
        };
        if ($row['status'] !== 'free' || $unlink || $d['outcome'] === self::OFFLINE) {
            Audit::logIpChange((int) $row['id'], $row['status'], 'free', null, null, $actor, $detail);
        }
        return true;
    }

    /** One plain sentence per decision for a message or a toast. */
    public static function sentence(array $d): string
    {
        return "{$d['ip']}: {$d['reason']}" . ($d['source'] === 'sync' ? ' (from the last sync: the live check failed: ' . $d['error'] . ')' : '');
    }

    private static function unchanged(array $row): bool
    {
        return (bool) Database::get(
            "SELECT id FROM ip_addresses WHERE id = ? AND tenant_id = @tenant AND status = 'free' AND vmid <=> ? AND virt_server_id <=> ?",
            [$row['id'], $row['vmid'], $row['virt_server_id']]
        );
    }

    private static function decision(array $row, string $outcome, string $code, string $reason, string $source, bool $unlink = false, ?array $guest = null, ?string $server = null, ?string $provider = null, ?string $error = null, ?string $answer = null): array
    {
        return [
            'id' => (int) $row['id'], 'ip' => (string) $row['ip'], 'outcome' => $outcome, 'code' => $code, 'reason' => $reason,
            'unlink' => $unlink, 'source' => $source, 'server' => $server, 'provider' => $provider, 'guest' => $guest, 'error' => $error, 'answer' => $answer,
        ];
    }

    /** Maps one guest's answer (or the failure to get one) to a decision, falling back on a fresh sync state. */
    private static function fromAnswer(array $s, array $srv, array $a): array
    {
        $server = (string) $srv['name'];
        $provider = (string) ($s['guest']['provider'] ?? '');
        $guest = ['vmid' => (string) $s['vmid'], 'name' => $s['guest']['name'] ?? null, 'state' => null];
        $label = static fn (array $g): string => GuestState::label(['name' => $g['name'], 'vmid' => $g['vmid'], 'server' => $server]);

        if (isset($a['gone'])) {
            return self::decision($s, self::FREE, 'guest_gone', ucfirst($label($guest)) . ' no longer exists, so the address is freed and the dead link dropped.', 'live', true, $guest, $server, $provider, null, $a['answer']);
        }
        if (isset($a['state'])) {
            $guest['state'] = $a['state'];
            $guest['name'] = $a['name'] ?? $guest['name'];
            $power = GuestState::normalize($a['state']);
            if ($power === GuestState::RUNNING) {
                return self::decision($s, self::BLOCKED, 'guest_running', ucfirst($label($guest)) . ' is running and holds this address. Stop or remove the guest, or take the address off it, before freeing it.', 'live', false, $guest, $server, $provider, null, $a['answer']);
            }
            if ($power === GuestState::STOPPED) {
                return self::decision($s, self::OFFLINE, 'guest_stopped', ucfirst($label($guest)) . " is {$a['state']}, not gone: the address stays allocated to it and is marked offline instead of free.", 'live', false, $guest, $server, $provider, null, $a['answer']);
            }
            return self::decision($s, self::BLOCKED, 'state_unknown', ucfirst($label($guest)) . " is in the state \"{$a['state']}\", which is neither running nor stopped, so ROXIPAM cannot tell whether the address is in use. Nothing was changed.", 'live', false, $guest, $server, $provider, null, $a['answer']);
        }

        $error = (string) ($a['message'] ?? 'no answer');
        $code = (string) ($a['error'] ?? 'unreachable');
        if (in_array($s['power'], [GuestState::RUNNING, GuestState::STOPPED], true)) {
            $guest['state'] = (string) ($s['guest']['state'] ?? $s['power']);
            $fallback = self::fromAnswer($s, $srv, ['state' => $guest['state'], 'name' => $guest['name'], 'answer' => 'last sync ' . ($s['guest']['synced_at'] ?? '?') . ': ' . $guest['state']]);
            return ['source' => 'sync', 'error' => $error] + $fallback;
        }
        $why = match ($code) {
            'permission_refused' => "{$server} refused the request",
            'state_unknown' => "{$server} did not say whether " . $label($guest) . ' still exists',
            default => "{$server} could not be reached",
        };
        $stored = match ($s['guest']['unknown_reason'] ?? null) {
            'stale' => 'the last sync is too old to stand in',
            'sync-failing' => "the server's last sync failed too",
            'removed' => 'the last sync no longer saw the guest, which only a live answer may confirm',
            'orphaned' => 'the link is flagged orphaned, which only a live answer may confirm',
            default => 'there is no usable sync state to stand in',
        };
        return self::decision($s, self::BLOCKED, $code, "{$why} ({$error}), and {$stored}. ROXIPAM never frees an address on an unknown. Nothing was changed.", 'live', false, $guest, $server, $provider, $error, null);
    }

    /**
     * Proxmox: one GET /cluster/resources?type=vm lists every guest the token sees (node, type and
     * status); a running QEMU guest is then read with GET status/current, because a paused (suspended)
     * guest is still "running" in the list. A guest missing from the list is gone only when the token
     * audits every guest (VM.Audit on / or /vms with Propagate, or on that guest): Proxmox hides what a
     * token may not see instead of refusing.
     *
     * @param array<string, array{node: ?string, virt: ?string}> $guests
     * @return array<string, array<string, mixed>>
     */
    private static function askProxmox(array $srv, array $guests): array
    {
        $fail = static fn (string $code, string $message) => array_fill_keys(array_map('strval', array_keys($guests)), ['error' => $code, 'message' => $message]);
        if (isset($srv['credential_problem'])) {
            return $fail('permission_refused', (string) $srv['credential_problem']);
        }
        $res = ProxmoxClient::request($srv, 'GET', '/cluster/resources?type=vm', [], null, min(10, ProxmoxClient::timeout()));
        if (!$res['ok']) {
            return $fail(self::proxmoxCode($res), mb_substr((string) $res['error'], 0, 300));
        }
        if (!is_array($res['data']) || !array_is_list($res['data'])) {
            return $fail('state_unknown', 'the guest list (/cluster/resources) is not a list');
        }
        $seen = [];
        foreach ($res['data'] as $g) {
            if (is_array($g) && in_array($g['type'] ?? null, ['qemu', 'lxc'], true) && isset($g['vmid']) && is_scalar($g['vmid'])) {
                $seen[(string) $g['vmid']] = $g;
            }
        }
        $acl = null;
        $out = [];
        foreach ($guests as $vmid => $_) {
            $vmid = (string) $vmid;
            $g = $seen[$vmid] ?? null;
            if ($g === null) {
                $acl ??= ProxmoxClient::permissions($srv);
                if (!$acl['ok']) {
                    $out[$vmid] = ['error' => 'state_unknown', 'message' => 'guest not in the list, and the token\'s permissions could not be read to tell gone from hidden: ' . mb_substr((string) $acl['error'], 0, 200)];
                } elseif (self::auditsEvery($acl['acl'], $vmid)) {
                    $out[$vmid] = ['gone' => true, 'answer' => "guest {$vmid} absent from /cluster/resources; the token audits every guest"];
                } else {
                    $out[$vmid] = ['error' => 'permission_refused', 'message' => "guest {$vmid} is not in the list, but the token {$srv['token_id']} lacks VM.Audit on / or /vms with Propagate, so it may only be hidden"];
                }
                continue;
            }
            $status = is_string($g['status'] ?? null) && in_array($g['status'], ['running', 'stopped'], true) ? $g['status'] : 'unknown';
            $answer = "{$g['type']}/{$vmid} on " . (is_string($g['node'] ?? null) ? $g['node'] : '?') . ": status {$status}";
            if ($status === 'running' && is_string($g['node'] ?? null) && ($path = ProxmoxClient::guestPath($g['node'], (string) $g['type'], $vmid)) !== null) {
                $st = ProxmoxClient::request($srv, 'GET', "{$path}/status/current", [], false, 5);
                if ($st['ok'] && is_array($st['data']) && ($st['data']['qmpstatus'] ?? null) === 'paused') {
                    $status = 'suspended';
                    $answer .= ', qmpstatus paused';
                }
            }
            $out[$vmid] = ['state' => $status, 'name' => is_string($g['name'] ?? null) ? mb_substr($g['name'], 0, 64) : null, 'answer' => $answer];
        }
        return $out;
    }

    /** VM.Audit that reaches this guest wherever it is: on / or /vms with Propagate, or on the guest itself. */
    private static function auditsEvery(array $acl, string $vmid): bool
    {
        foreach (['/', '/vms'] as $p) {
            if (($acl[$p]['VM.Audit'] ?? false) === true) {
                return true;
            }
        }
        return array_key_exists('VM.Audit', $acl['/vms/' . $vmid] ?? []);
    }

    private static function proxmoxCode(array $res): string
    {
        return match ($res['kind'] ?? '') {
            'permission', 'auth' => 'permission_refused',
            'refused' => 'state_unknown',
            default => 'unreachable',
        };
    }

    /**
     * Virtualizor: act=vs&vs_status=<ids> gives each VPS's power state. A VPS without a usable entry
     * is looked up in the full act=vs list: absent from a complete list it is gone, present it takes
     * the list's state (a suspension flag), and an incomplete list proves nothing.
     *
     * @param list<string|int> $vmids
     * @return array<string, array<string, mixed>>
     */
    private static function askVirtualizor(array $srv, array $vmids): array
    {
        $out = [];
        $ids = [];
        foreach ($vmids as $id) {
            $id = (string) $id;
            if (preg_match('/^[1-9][0-9]{0,9}$/', $id)) {
                $ids[] = $id;
            } else {
                $out[$id] = ['error' => 'state_unknown', 'message' => 'the stored VPS id is not a Virtualizor id'];
            }
        }
        if (!$ids) {
            return $out;
        }
        if (isset($srv['credential_problem'])) {
            return $out + array_fill_keys($ids, ['error' => 'permission_refused', 'message' => (string) $srv['credential_problem']]);
        }
        $p = VirtualizorClient::fetchPower($srv, $ids);
        $missing = [];
        foreach ($ids as $id) {
            $e = $p['entries'][$id] ?? null;
            if ($e !== null && $e['power'] !== null) {
                $state = VirtualizorParser::state([], $e);
                $out[$id] = ['state' => $state, 'answer' => "vs_status {$id}: status {$e['power']} ({$state})"];
            } else {
                $missing[] = $id;
            }
        }
        if (!$missing) {
            return $out;
        }
        if ($p['known'] === 0 && str_starts_with((string) $p['error'], 'connection failed')) {
            return $out + array_fill_keys($missing, ['error' => 'unreachable', 'message' => mb_substr((string) $p['error'], 0, 300)]);
        }
        $list = VirtualizorClient::fetchAll($srv, false);
        foreach ($missing as $id) {
            if ($list['status'] === 'failed') {
                $out[$id] = ['error' => self::virtualizorCode((string) $list['error']), 'message' => mb_substr((string) $list['error'], 0, 300)];
            } elseif (isset($list['vps'][$id])) {
                $v = $list['vps'][$id];
                $out[$id] = ['state' => (string) $v['state'], 'name' => $v['vps_name'] ?? null, 'answer' => "VPS {$id} listed, no power state in vs_status" . ($p['error'] !== null ? " ({$p['error']})" : '') . ", list state {$v['state']}"];
            } elseif ($list['status'] === 'ok') {
                $out[$id] = ['gone' => true, 'answer' => "VPS {$id} absent from the complete act=vs list ({$list['pages']} pages) and from vs_status"];
            } else {
                $out[$id] = ['error' => 'state_unknown', 'message' => 'VPS not in an incomplete list: ' . mb_substr((string) $list['error'], 0, 200)];
            }
        }
        return $out;
    }

    private static function virtualizorCode(string $error): string
    {
        return match (true) {
            str_starts_with($error, 'API error'), str_starts_with($error, 'HTTP 401'), str_starts_with($error, 'HTTP 403'),
            str_starts_with($error, 'no API credentials'), str_contains($error, 'check the Admin API key') => 'permission_refused',
            default => 'unreachable',
        };
    }
}
