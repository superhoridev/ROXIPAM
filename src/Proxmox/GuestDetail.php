<?php

declare(strict_types=1);

namespace App\Proxmox;

use App\Hypervisor\GuestFeatures;

/**
 * Live figures, history and notes of one Proxmox guest, read on demand with at most three
 * requests (status/current, rrddata, config; GuestFeatures::MAX_CALLS caps it). Each part fails
 * on its own: a 403 says which privilege is missing, and the live figures fall back to the last
 * sync's values, marked as such. Every number is checked for type and range, every string capped.
 */
final class GuestDetail
{
    private const RRD_TIMEFRAME = ['hour' => 'hour', 'day' => 'day', 'week' => 'week'];

    /** @return array<string, mixed> */
    public static function read(#[\SensitiveParameter] array $server, array $guest, string $timeframe): array
    {
        $base = Client::guestPath((string) $guest['node'], (string) $guest['virt'], (string) $guest['vpsid']);
        $out = [
            'timeframe' => $timeframe, 'fetched_at' => gmdate('Y-m-d\TH:i:s\Z'), 'source' => 'live', 'calls' => 0,
            'state' => null, 'uptime' => null, 'cpu' => null, 'ram' => null, 'disk' => null, 'net' => null,
            'unavailable' => [], 'history' => null, 'history_reason' => null,
            'notes' => null, 'notes_truncated' => false, 'tags' => null, 'config_reason' => null,
        ];
        if ($base === null) {
            $out['source'] = 'sync';
            $out['unavailable']['live'] = 'This guest record has an invalid node, type or VM ID; run a sync.';
            return self::fallback($out, $guest);
        }
        $calls = 0;
        $get = static function (string $path) use ($server, &$calls): array {
            if ($calls >= GuestFeatures::MAX_CALLS) {
                return ['ok' => false, 'kind' => 'budget', 'error' => 'request budget of this read used up'];
            }
            $calls++;
            return Client::request($server, 'GET', $path, [], false, min(10, Client::timeout()));
        };

        $st = $get("{$base}/status/current");
        if ($st['ok'] && is_array($st['data'])) {
            $d = $st['data'];
            $out['state'] = in_array($d['status'] ?? null, ['running', 'stopped'], true) ? (($d['qmpstatus'] ?? null) === 'paused' ? 'suspended' : $d['status']) : 'unknown';
            $out['uptime'] = ($u = GuestFeatures::num($d['uptime'] ?? null, 3.2e9)) === null ? null : (int) $u;
            $cpu = GuestFeatures::num($d['cpu'] ?? null, 4096);
            $cores = GuestFeatures::num($d['cpus'] ?? $d['maxcpu'] ?? null, 4096);
            $out['cpu'] = $cpu === null ? null : ['percent' => round($cpu * 100, 1), 'cores' => $cores === null ? null : (int) $cores];
            $mem = GuestFeatures::num($d['mem'] ?? null);
            $maxmem = GuestFeatures::num($d['maxmem'] ?? null);
            $out['ram'] = $mem === null && $maxmem === null ? null : ['used' => $mem, 'total' => $maxmem];
            $disk = GuestFeatures::num($d['disk'] ?? null);
            $maxdisk = GuestFeatures::num($d['maxdisk'] ?? null);
            if ($guest['virt'] === 'qemu' && !$disk) {
                $out['disk'] = ['used' => null, 'total' => $maxdisk];
                $out['unavailable']['disk_used'] = 'Proxmox does not see how full a VM\'s disks are (it reports 0 for QEMU guests); only the allocated size is known. Check inside the guest.';
            } else {
                $out['disk'] = $disk === null && $maxdisk === null ? null : ['used' => $disk, 'total' => $maxdisk];
            }
            $in = GuestFeatures::num($d['netin'] ?? null);
            $outB = GuestFeatures::num($d['netout'] ?? null);
            $out['net'] = ['in_total' => $in, 'out_total' => $outB, 'in_rate' => null, 'out_rate' => null];
            foreach (['cpu' => 'CPU', 'ram' => 'memory'] as $k => $label) {
                if ($out[$k] === null) {
                    $out['unavailable'][$k] = "Proxmox did not report {$label} use for this guest.";
                }
            }
            if ($out['state'] === 'stopped') {
                $out['unavailable']['live_usage'] = 'The guest is stopped: no CPU, memory or network use.';
            }
        } else {
            $out['source'] = 'sync';
            $out['unavailable']['live'] = self::why($st, 'live figures');
            $out = self::fallback($out, $guest);
        }

        $rrd = $get("{$base}/rrddata?timeframe=" . self::RRD_TIMEFRAME[$timeframe] . '&cf=AVERAGE');
        if ($rrd['ok'] && is_array($rrd['data']) && array_is_list($rrd['data'])) {
            $points = [];
            foreach (array_slice($rrd['data'], -2000) as $p) {
                if (!is_array($p) || ($t = GuestFeatures::num($p['time'] ?? null, 4.1e9)) === null) {
                    continue;
                }
                $cpu = GuestFeatures::num($p['cpu'] ?? null, 4096);
                $points[] = [
                    (int) $t,
                    $cpu === null ? null : round($cpu * 100, 2),
                    GuestFeatures::num($p['mem'] ?? null),
                    GuestFeatures::num($p['maxmem'] ?? null),
                    GuestFeatures::num($p['netin'] ?? null),
                    GuestFeatures::num($p['netout'] ?? null),
                ];
            }
            usort($points, static fn ($a, $b) => $a[0] <=> $b[0]);
            $out['history'] = ['columns' => ['time', 'cpu_percent', 'mem_used', 'mem_total', 'net_in_rate', 'net_out_rate'], 'points' => GuestFeatures::thin($points)];
            if (!$points) {
                $out['history_reason'] = 'Proxmox has no usage history for this guest yet.';
            }
            for ($i = count($points) - 1; $i >= 0 && $out['net'] !== null; $i--) {
                if ($points[$i][4] !== null || $points[$i][5] !== null) {
                    $out['net']['in_rate'] = $points[$i][4];
                    $out['net']['out_rate'] = $points[$i][5];
                    break;
                }
            }
        } else {
            $out['history_reason'] = $rrd['ok'] ? 'The usage history (rrddata) is not a list.' : self::why($rrd, 'usage history');
        }

        $cfg = $get("{$base}/config");
        if ($cfg['ok'] && is_array($cfg['data'])) {
            $c = $cfg['data'];
            $desc = $c['description'] ?? '';
            if (!is_string($desc)) {
                $out['config_reason'] = 'The guest description is not text.';
            } else {
                $desc = mb_check_encoding($desc, 'UTF-8') ? $desc : mb_convert_encoding($desc, 'UTF-8', 'UTF-8');
                $out['notes_truncated'] = strlen($desc) > GuestFeatures::NOTES_MAX_BYTES;
                $out['notes'] = mb_strcut($desc, 0, GuestFeatures::NOTES_MAX_BYTES, 'UTF-8');
            }
            $tags = $c['tags'] ?? '';
            if (is_string($tags)) {
                $list = array_values(array_filter(preg_split('/[;,\s]+/', mb_substr($tags, 0, 2048)) ?: [], static fn ($t) => $t !== ''));
                $out['tags'] = array_map(static fn ($t) => mb_substr($t, 0, 64), array_slice($list, 0, 64));
            }
            $out['digest'] = is_string($c['digest'] ?? null) && preg_match('/^[0-9a-f]{40,64}$/', $c['digest']) ? $c['digest'] : null;
        } else {
            $out['config_reason'] = $cfg['ok'] ? 'The guest config is not a map.' : self::why($cfg, 'notes and tags');
        }
        $out['calls'] = $calls;
        return $out;
    }

    /** Why a part could not be read, naming the missing privilege on a 403. */
    private static function why(array $r, string $what): string
    {
        if (($r['kind'] ?? '') === 'permission' && !empty($r['privilege'])) {
            return "No {$what}: " . $r['error'];
        }
        return "No {$what}: " . ($r['error'] ?? 'unknown error');
    }

    /** The detail without asking Proxmox (no usable token, a removed guest): the last sync's figures and why. */
    public static function offline(array $guest, string $timeframe, string $reason): array
    {
        $out = [
            'timeframe' => $timeframe, 'fetched_at' => gmdate('Y-m-d\TH:i:s\Z'), 'source' => 'sync', 'calls' => 0,
            'state' => null, 'uptime' => null, 'cpu' => null, 'ram' => null, 'disk' => null, 'net' => null,
            'unavailable' => ['live' => $reason], 'history' => null, 'history_reason' => $reason,
            'notes' => $guest['notes'] ?? null, 'notes_truncated' => false, 'tags' => null, 'config_reason' => $reason,
        ];
        return self::fallback($out, $guest);
    }

    /** The last sync's figures, for when the live read fails. */
    private static function fallback(array $out, array $guest): array
    {
        $mb = static fn ($v) => $v === null ? null : (float) $v * 1048576;
        $gb = static fn ($v) => $v === null ? null : (float) $v * 1073741824;
        $out['state'] = $guest['state'] ?? 'unknown';
        $out['cpu'] = $guest['cpu_percent'] === null ? null : ['percent' => (float) $guest['cpu_percent'], 'cores' => $guest['cores'] === null ? null : (int) $guest['cores']];
        $out['ram'] = ['used' => $mb($guest['ram_used_mb']), 'total' => $mb($guest['ram_mb'])];
        $out['disk'] = ['used' => $gb($guest['disk_used_gb']), 'total' => $gb($guest['disk_gb'])];
        $out['net'] = ['in_total' => $guest['net_in'] === null ? null : (float) $guest['net_in'], 'out_total' => $guest['net_out'] === null ? null : (float) $guest['net_out'], 'in_rate' => null, 'out_rate' => null];
        $out['synced_at'] = $guest['usage_at'] ?? $guest['last_synced_at'] ?? null;
        return $out;
    }
}
