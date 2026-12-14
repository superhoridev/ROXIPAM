<?php

declare(strict_types=1);

namespace App\Proxmox;

use App\Support\IgnoredAddresses;

/**
 * Reads one Proxmox VE server (a node or a whole cluster) completely: the nodes, every QEMU VM
 * and LXC container from /cluster/resources, and each guest's addresses (Discovery), minus the
 * tenant's ignored address ranges.
 *
 * status: ok (every guest and its addresses read), partial (the guest list is complete but some
 * guests could not be read, a node is offline, or the PROXMOX_MAX_GUESTS cap was hit), failed
 * (no usable guest list: unreachable, refused, timed out, garbage, or a token not allowed to see
 * guests). Sync only reconciles stale links of servers that came back ok.
 *
 * Proxmox filters /cluster/resources by the token's ACL and answers 200 with what is left, so a
 * token without VM.Audit gets an empty list that looks exactly like an empty cluster. An empty list
 * (no guest and no template) is therefore checked against /access/permissions: VM.Audit reaching
 * no guest at all (not on / or /vms with propagation, nor on any pool or guest) is a permission
 * failure (`problem` names the privilege and the fix); VM.Audit reaching guests somewhere means
 * the cluster, or the part the token may see, is empty (`empty` = 'confirmed'); a check that
 * cannot be made leaves `empty` = 'unchecked' with the reason in `empty_error`. Node figures
 * missing because Sys.Audit reaches no node become a warning naming it.
 */
final class Inventory
{
    /**
     * @param ?IgnoredAddresses $ignore the run's filter; the tenant's setting when omitted, so one
     *        sync can hand the same snapshot to discovery and to reconciliation.
     * @return array{status: string, error: ?string, guests: array<string, array>, nodes: list<array>, warnings: list<string>, requests: int, templates: int, empty: ?string, empty_error: ?string, problem: ?array}
     */
    public static function fetch(array $server, ?IgnoredAddresses $ignore = null): array
    {
        $ignore ??= IgnoredAddresses::fromSettings();
        $requests = 0;
        $call = static function (string $path, ?bool $retry = null) use ($server, &$requests): array {
            $r = Client::request($server, 'GET', $path, [], $retry);
            $requests += $r['attempts'] ?? 1;
            return $r;
        };
        $fail = static fn (string $error, ?array $problem = null) => ['status' => 'failed', 'error' => $error, 'guests' => [], 'nodes' => [], 'warnings' => [], 'requests' => $requests, 'templates' => 0, 'empty' => null, 'empty_error' => null, 'problem' => $problem];

        $res = $call('/cluster/resources?type=vm');
        if (!$res['ok']) {
            return $fail($res['error']);
        }
        if (!is_array($res['data']) || !array_is_list($res['data'])) {
            return $fail('the guest list (/cluster/resources) is not a list');
        }
        $raw = [];
        $templates = 0;
        foreach ($res['data'] as $g) {
            if (!is_array($g) || !in_array($g['type'] ?? null, ['qemu', 'lxc'], true)) {
                if (is_array($g) && isset($g['type']) && !in_array($g['type'], ['qemu', 'lxc'], true)) {
                    continue;
                }
                return $fail('the guest list (/cluster/resources) has malformed entries');
            }
            if (!isset($g['vmid']) || !is_scalar($g['vmid']) || !is_string($g['node'] ?? null) || Client::guestPath($g['node'], (string) $g['type'], (string) $g['vmid']) === null) {
                return $fail('the guest list (/cluster/resources) has malformed entries');
            }
            if (!empty($g['template'])) {
                $templates++;
                continue;
            }
            $raw[(string) $g['vmid']] = $g;
        }
        ksort($raw, SORT_NUMERIC);

        $empty = null;
        $emptyError = null;
        $acl = null;
        $permissions = static function () use ($server, &$requests, &$acl): array {
            if ($acl === null) {
                $acl = Client::permissions($server);
                $requests += $acl['attempts'];
            }
            return $acl;
        };
        if (!$raw && $templates > 0) {
            $empty = 'confirmed';
        } elseif (!$raw) {
            $p = $permissions();
            if ($p['ok'] && !Client::seesGuests($p['acl'])) {
                $token = (string) ($server['token_id'] ?? 'the token');
                $fix = Client::grantHint($server, 'VM.Audit', '/vms');
                return $fail(
                    Client::scrub("The API token {$token} lacks VM.Audit on /vms and on every pool and guest, so Proxmox hid them all (empty list, HTTP 200): a permission problem, not an empty cluster. Nothing was reconciled; stored guests are kept.", $server),
                    ['kind' => 'permission', 'privilege' => 'VM.Audit', 'path' => '/vms', 'fix' => $fix]
                );
            }
            $empty = $p['ok'] ? 'confirmed' : 'unchecked';
            $emptyError = $p['ok'] ? null : Client::scrub((string) $p['error'], $server);
        }

        $warnings = [];
        $nodes = [];
        $offline = [];
        $nr = $call('/nodes');
        if ($nr['ok'] && is_array($nr['data'])) {
            foreach ($nr['data'] as $n) {
                if (!is_array($n) || !is_string($n['node'] ?? null)) {
                    continue;
                }
                $online = ($n['status'] ?? 'online') === 'online';
                if (!$online) {
                    $offline[$n['node']] = true;
                }
                $nodes[] = [
                    'node' => mb_substr($n['node'], 0, 64), 'status' => $online ? 'online' : (($n['status'] ?? null) === 'offline' ? 'offline' : 'unknown'),
                    'cpu' => isset($n['cpu']) && is_numeric($n['cpu']) ? round((float) $n['cpu'] * 100, 1) : null,
                    'maxcpu' => isset($n['maxcpu']) && is_numeric($n['maxcpu']) ? (int) $n['maxcpu'] : null,
                    'mem_mb' => isset($n['mem']) && is_numeric($n['mem']) ? (int) round((float) $n['mem'] / 1048576) : null,
                    'maxmem_mb' => isset($n['maxmem']) && is_numeric($n['maxmem']) ? (int) round((float) $n['maxmem'] / 1048576) : null,
                    'uptime' => isset($n['uptime']) && is_numeric($n['uptime']) ? (int) $n['uptime'] : null,
                ];
            }
            usort($nodes, static fn ($a, $b) => strcmp($a['node'], $b['node']));
            $blind = array_filter($nodes, static fn ($n) => $n['cpu'] === null && $n['mem_mb'] === null && $n['uptime'] === null);
            if (!$nodes || count($blind) === count($nodes)) {
                $p = $permissions();
                if ($p['ok'] && !Client::reaches($p['acl'], 'Sys.Audit', ['/nodes'])) {
                    $warnings[] = 'node figures: the API token ' . ($server['token_id'] ?? '') . ' lacks Sys.Audit on /nodes, so Proxmox hides node CPU, memory and uptime'
                        . ($nodes ? '' : ' and the node list') . '. ' . Client::grantHint($server, 'Sys.Audit', '/nodes', true);
                }
            }
        } elseif (!$nr['ok']) {
            $warnings[] = 'node list: ' . $nr['error'];
        }

        $status = 'ok';
        $error = null;
        $cap = Client::maxGuests();
        if (count($raw) > $cap) {
            $raw = array_slice($raw, 0, $cap, true);
            $status = 'partial';
            $error = "stopped after {$cap} guests (PROXMOX_MAX_GUESTS); the list may be incomplete";
        }

        $guests = [];
        $unread = [];
        $agentDenied = null;
        foreach ($raw as $vmid => $g) {
            $guest = self::normalize($g);
            $node = (string) $g['node'];
            $base = (string) Client::guestPath($node, (string) $g['type'], (string) $vmid);
            if (isset($offline[$node]) || ($g['status'] ?? '') === 'unknown') {
                $guest['error'] = "node {$node} is offline or not answering";
                $unread[] = $guest['error'];
                $guests[(string) $vmid] = $guest;
                continue;
            }
            $cfg = $call($base . '/config');
            if (!$cfg['ok'] || !is_array($cfg['data'])) {
                $guest['error'] = 'config: ' . ($cfg['ok'] ? 'not an object' : $cfg['error']);
                $unread[] = "guest {$vmid}: " . $guest['error'];
                $guests[(string) $vmid] = $guest;
                continue;
            }
            $config = $cfg['data'];
            $guest['config_ok'] = true;
            $guest['os_name'] = is_string($config['ostype'] ?? null) ? mb_substr($config['ostype'], 0, 128) : null;
            if (is_string($config['hostname'] ?? null) && $config['hostname'] !== '') {
                $guest['hostname'] = mb_substr($config['hostname'], 0, 255);
            }
            // A candidate is an answer: the source replied this run, even when it reported no
            // address at all. A source that did not answer contributes none, so the guest keeps its
            // cached set (AddressCache) instead of being emptied by an unreadable run.
            $candidates = [];
            $complete = true;
            if ($g['type'] === 'lxc') {
                $lc = Discovery::lxcConfig($config);
                $guest['mac'] = $lc['mac'];
                $addrs = $lc['addrs'];
                $source = $addrs ? 'lxc-config' : 'none';
                if ($lc['dynamic']) {
                    $complete = false;
                }
                if ($lc['dynamic'] && $guest['state'] === 'running') {
                    $ifs = $call($base . '/interfaces', false);
                    if ($ifs['ok']) {
                        $complete = true;
                        $addrs = array_merge($addrs, Discovery::lxcInterfaces($ifs['data']));
                        $source = 'lxc-interfaces';
                    } else {
                        $warnings[] = "guest {$vmid}: interfaces: " . $ifs['error'];
                    }
                }
                if ($source !== 'none') {
                    $candidates[] = [$source, $addrs];
                }
            } else {
                $qc = Discovery::qemuConfig($config);
                $guest['mac'] = $qc['mac'];
                if ($guest['state'] === 'running') {
                    $st = $call($base . '/status/current', false);
                    if ($st['ok'] && is_array($st['data']) && in_array($st['data']['qmpstatus'] ?? '', ['paused', 'suspended', 'prelaunch'], true)) {
                        $guest['state'] = 'suspended';
                        $guest['suspend_reason'] = (string) $st['data']['qmpstatus'];
                    }
                }
                if ($qc['agent']) {
                    $complete = false;
                }
                if ($qc['agent'] && $guest['state'] === 'running') {
                    $ag = $call($base . '/agent/network-get-interfaces', false);
                    $list = $ag['ok'] ? Discovery::agentInterfaces($ag['data']) : null;
                    if ($list !== null) {
                        // A working agent's answer is authoritative, including an explicit empty list.
                        $candidates[] = ['agent', $list];
                        $complete = true;
                    } elseif (!$ag['ok'] && ($ag['kind'] ?? '') === 'permission') {
                        $agentDenied ??= $ag['error'];
                    }
                }
                if ($qc['addrs']) {
                    $candidates[] = ['cloud-init', $qc['addrs']];
                }
            }

            // The first answer whose addresses survive the tenant's ignored ranges wins. When no
            // answer survives, the set is the first answer's (empty, or 'ignored' when it reported
            // addresses that were all filtered), and only no answer at all means 'none' (keep the
            // cache).
            $split = ['ipv4' => [], 'ipv6' => []];
            $source = 'none';
            $first = null;
            foreach ($candidates as [$candidateSource, $candidateAddrs]) {
                $found = Discovery::split($candidateAddrs);
                $kept = $ignore->partition($found['ipv4'], $found['ipv6']);
                if ($kept['ipv4'] || $kept['ipv6']) {
                    $split = ['ipv4' => $kept['ipv4'], 'ipv6' => $kept['ipv6']];
                    $source = $candidateSource;
                    break;
                }
                $first ??= [$candidateSource, (bool) ($found['ipv4'] || $found['ipv6'])];
            }
            if ($source === 'none' && $first !== null) {
                $source = $first[1] ? 'ignored' : $first[0];
            }
            if (count($split['ipv4']) + count($split['ipv6']) > Discovery::MAX_ADDRESSES) {
                $split = ['ipv4' => array_slice($split['ipv4'], 0, Discovery::MAX_ADDRESSES), 'ipv6' => array_slice($split['ipv6'], 0, max(0, Discovery::MAX_ADDRESSES - count($split['ipv4'])))];
                $complete = false;
                $guest['error'] = 'reports more than ' . Discovery::MAX_ADDRESSES . ' addresses; only the first ' . Discovery::MAX_ADDRESSES . ' are kept';
                $unread[] = "guest {$vmid}: " . $guest['error'];
            }
            $guest['ipv4'] = $split['ipv4'];
            $guest['ipv6'] = $split['ipv6'];
            $guest['ip_source'] = $source;
            $guest['ip_known'] = $guest['ip_source'] !== 'none';
            $guest['ip_complete'] = $guest['ip_known'] && $complete;
            $guests[(string) $vmid] = $guest;
        }
        if ($agentDenied !== null) {
            $warnings[] = 'guest agent: ' . $agentDenied;
        }
        if ($empty === 'unchecked') {
            $warnings[] = 'the guest list came back empty and the token\'s permissions could not be checked (' . $emptyError . '), so this run cannot tell an empty cluster from a token without VM.Audit on /vms';
        }
        if ($unread) {
            $status = 'partial';
            $error = count($unread) . ' guest(s) could not be read, so stale links are not reconciled: ' . $unread[0] . ($error !== null ? "; {$error}" : '');
        }
        return [
            'status' => $status, 'error' => $error === null ? null : Client::scrub($error, $server), 'guests' => $guests, 'nodes' => $nodes,
            'warnings' => array_slice(array_map(static fn ($w) => Client::scrub($w, $server, 700), $warnings), 0, 10), 'requests' => $requests, 'templates' => $templates,
            'empty' => $empty, 'empty_error' => $emptyError, 'problem' => null,
        ];
    }

    /** A guest record from its /cluster/resources entry, before its config is read. */
    private static function normalize(array $g): array
    {
        $state = match ((string) ($g['status'] ?? '')) {
            'running' => 'running',
            'stopped' => 'stopped',
            default => 'unknown',
        };
        $reason = null;
        if (in_array($g['lock'] ?? '', ['suspended', 'suspending'], true)) {
            $state = 'suspended';
            $reason = 'hibernated';
        }
        $running = $state === 'running';
        $tags = array_values(array_filter(array_map('trim', preg_split('/[;,\s]+/', (string) ($g['tags'] ?? '')) ?: []), static fn ($t) => $t !== ''));
        $num = static fn ($v) => is_numeric($v) ? (float) $v : null;
        $maxdisk = $num($g['maxdisk'] ?? null);
        $disk = $num($g['disk'] ?? null);
        $name = is_string($g['name'] ?? null) ? mb_substr($g['name'], 0, 64) : null;
        return [
            'vpsid' => (string) $g['vmid'],
            'vps_name' => $name,
            'hostname' => $name,
            'virt' => (string) $g['type'],
            'node' => mb_substr((string) $g['node'], 0, 64),
            'state' => $state,
            'suspend_reason' => $reason,
            'tags' => $tags ? mb_substr(implode(',', $tags), 0, 255) : null,
            'pool' => is_string($g['pool'] ?? null) && $g['pool'] !== '' ? mb_substr($g['pool'], 0, 64) : null,
            'cores' => isset($g['maxcpu']) && is_numeric($g['maxcpu']) ? (int) $g['maxcpu'] : null,
            'ram_mb' => ($m = $num($g['maxmem'] ?? null)) !== null ? (int) round($m / 1048576) : null,
            'disk_gb' => $maxdisk !== null ? round($maxdisk / 1073741824, 2) : null,
            'cpu_percent' => $running && ($c = $num($g['cpu'] ?? null)) !== null ? round($c * 100, 2) : null,
            'ram_used_mb' => $running && ($m = $num($g['mem'] ?? null)) !== null ? (int) round($m / 1048576) : null,
            'disk_used_gb' => $disk !== null && $disk > 0 ? round($disk / 1073741824, 2) : null,
            'net_in' => $running && isset($g['netin']) && is_numeric($g['netin']) ? (int) $g['netin'] : null,
            'net_out' => $running && isset($g['netout']) && is_numeric($g['netout']) ? (int) $g['netout'] : null,
            'os_name' => null,
            'mac' => null,
            'ipv4' => [],
            'ipv6' => [],
            'ip_source' => 'none',
            'ip_known' => false,
            'ip_complete' => false,
            'config_ok' => false,
            'error' => null,
        ];
    }
}
