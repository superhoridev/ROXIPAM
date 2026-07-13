<?php

namespace App\Support;

final class Virtualizor
{

    private static function vpsAct(): string
    {
        $act = trim((string) env('VIRTUALIZOR_VPS_ACT', 'managevps'));
        return preg_match('/^[a-z_]+$/', $act) ? $act : 'managevps';
    }

    public static function detectOs(string $rawOsName): string
    {
        $raw = strtolower($rawOsName);
        $map = ['freebsd', 'windows', 'ubuntu', 'debian', 'centos', 'almalinux', 'rocky', 'fedora', 'alpine', 'arch', 'proxmox', 'linux'];
        foreach ($map as $needle) {
            if (str_contains($raw, $needle)) {
                return $needle;
            }
        }
        return 'virtualizor';
    }

    public static function servers(): array
    {
        $servers = [];
        for ($i = 1; $i <= 10; $i++) {
            $ip = env("VIRTUALIZOR_{$i}_IP");
            $key = env("VIRTUALIZOR_{$i}_KEY");
            $pass = env("VIRTUALIZOR_{$i}_PASS");
            if ($ip && $key && $pass) {
                $servers[] = [
                    'name' => (string) env("VIRTUALIZOR_{$i}_NAME", "SERVER{$i}"),
                    'ip'   => (string) $ip,
                    'key'  => (string) $key,
                    'pass' => (string) $pass,
                    'slot' => $i,
                ];
            }
        }
        return $servers;
    }

    public static function serverList(): array
    {
        $out = [];
        foreach (self::servers() as $s) {
            $out[] = [
                'slot' => $s['slot'],
                'name' => $s['name'],
                'ip'   => $s['ip'],
                'panel_url' => "https://{$s['ip']}:4085/",
                'linked_ips' => (int) Database::scalar(
                    "SELECT COUNT(*) FROM ip_addresses WHERE vmid IS NOT NULL AND vmid != '' AND virtualizor_link LIKE ?",
                    ['%' . $s['ip'] . '%'],
                    0
                ),
            ];
        }
        return $out;
    }

    public static function testServer(int $slot): array
    {
        foreach (self::servers() as $s) {
            if ($s['slot'] === $slot) {
                $vps = self::fetchServerVps($s);
                return ['ok' => true, 'reachable' => true, 'vps_count' => count($vps)];
            }
        }
        return ['ok' => false, 'error' => 'Server not found'];
    }

    public static function serverVps(int $slot): array
    {
        foreach (self::servers() as $s) {
            if ($s['slot'] === $slot) {
                $rows = [];
                foreach (self::fetchServerVps($s) as $vps) {
                    $rows[] = [
                        'vpsid'    => $vps['vpsid'] ?? null,
                        'hostname' => $vps['hostname'] ?? '',
                        'os_name'  => $vps['os_name'] ?? '',
                        'status'   => (int) ($vps['status'] ?? 0),
                        'ips'      => $vps['ips'] ?? [],
                        'link'     => "https://{$s['ip']}:4085/index.php?act=" . self::vpsAct() . "&vpsid=" . ($vps['vpsid'] ?? ''),
                    ];
                }
                return ['ok' => true, 'vps' => $rows];
            }
        }
        return ['ok' => false, 'error' => 'Server not found'];
    }

    public static function syncedIps(): array
    {
        return Database::all(
            "SELECT ia.id, ia.ip, ia.hostname, ia.vname, ia.vmid, ia.vserver, ia.os, ia.status, ia.virtualizor_link, s.name AS subnet_name
             FROM ip_addresses ia LEFT JOIN subnets s ON s.id = ia.subnet_id
             WHERE ia.vmid IS NOT NULL AND ia.vmid != '' ORDER BY ia.vserver, ia.vname, ia.ip"
        );
    }

    private static function serverForIp(array $ip): ?array
    {
        $servers = self::servers();
        $vserver = (string) ($ip['vserver'] ?? '');
        if ($vserver !== '') {
            foreach ($servers as $s) {
                if (strcasecmp($s['name'], $vserver) === 0) {
                    return $s;
                }
            }
        }
        $link = (string) ($ip['virtualizor_link'] ?? '');
        if ($link !== '') {
            foreach ($servers as $s) {
                if (str_contains($link, $s['ip'])) {
                    return $s;
                }
            }
        }
        return null;
    }

    public static function ssoForIp(int $ipId): array
    {
        $ip = Database::get('SELECT id, ip, vmid, vname, vserver, virtualizor_link FROM ip_addresses WHERE id = ?', [$ipId]);
        if (!$ip) {
            return ['ok' => false, 'error' => 'IP not found'];
        }
        $vmid = (string) ($ip['vmid'] ?? '');
        if ($vmid === '') {
            return ['ok' => false, 'error' => 'This IP is not linked to a Virtualizor VPS'];
        }
        $server = self::serverForIp($ip);
        if ($server === null) {
            return ['ok' => false, 'error' => 'No configured Virtualizor server matches this IP (check VIRTUALIZOR_* in .env)'];
        }

        $host = $server['ip'];
        $key = rawurlencode($server['key']);
        $pass = rawurlencode($server['pass']);
        $manage = "https://{$host}:4085/index.php?act=" . self::vpsAct() . "&vpsid=" . rawurlencode($vmid);

        $url = "https://{$host}:4085/index.php?act=sso&api=json&adminapikey={$key}&adminapipass={$pass}&apikey={$key}&apipass={$pass}";
        $ch = curl_init($url);
        $verify = env('VIRTUALIZOR_VERIFY_TLS', true) !== false;
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT        => 20,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => $verify,
            CURLOPT_SSL_VERIFYHOST => $verify ? 2 : 0,
        ]);
        $body = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($body !== false && $status < 400) {
            $trimmed = trim((string) $body);
            $ssoUrl = null;
            if (str_starts_with($trimmed, 'http')) {
                $ssoUrl = $trimmed;
            } else {
                $json = json_decode($trimmed, true);
                if (is_array($json)) {
                    foreach (['sso', 'url', 'link', 'sso_url'] as $k) {
                        if (!empty($json[$k]) && is_string($json[$k]) && str_starts_with($json[$k], 'http')) {
                            $ssoUrl = $json[$k];
                            break;
                        }
                    }
                    if ($ssoUrl === null && !empty($json['token_key']) && !empty($json['sid'])) {
                        $tokenKey = rawurlencode((string) $json['token_key']);
                        $sid = rawurlencode((string) $json['sid']);
                        return ['ok' => true, 'url' => "https://{$host}:4085/{$tokenKey}/index.php?as={$sid}", 'sso' => true];
                    }
                }
            }
            if ($ssoUrl !== null) {
                return ['ok' => true, 'url' => $ssoUrl, 'sso' => true];
            }
        }

        return ['ok' => true, 'url' => $manage, 'sso' => false];
    }

    private static function fetchServerVps(array $server): array
    {
        $host = $server['ip'];
        $key = rawurlencode($server['key']);
        $pass = rawurlencode($server['pass']);
        $url = "https://{$host}:4085/index.php?adminapikey={$key}&adminapipass={$pass}&act=vs&api=json&apikey={$key}&apipass={$pass}";

        $ch = curl_init($url);
        $verify = env('VIRTUALIZOR_VERIFY_TLS', true) !== false;
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_TIMEOUT        => 25,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => $verify,
            CURLOPT_SSL_VERIFYHOST => $verify ? 2 : 0,
        ]);
        $body = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $curlErr = curl_error($ch);
        curl_close($ch);

        if ($body === false || $status >= 400) {
            error_log("[Virtualizor] {$server['name']} ({$host}) request failed: status {$status} {$curlErr}");
            return [];
        }

        $json = json_decode((string) $body, true);
        if (!is_array($json)) {
            error_log("[Virtualizor] {$server['name']} ({$host}) returned non-JSON (check Admin API key/pass).");
            return [];
        }

        $list = null;
        if (isset($json['vs']) && is_array($json['vs'])) {
            $list = $json['vs'];
        } else {
            $list = [];
            foreach ($json as $k => $v) {
                if (is_array($v) && (isset($v['vpsid']) || isset($v['vps_name']) || isset($v['hostname']))) {
                    $list[$k] = $v;
                }
            }
        }

        return self::normalizeVpsList($list);
    }

    private static function normalizeVpsList(array $list): array
    {
        $out = [];
        foreach ($list as $vpsid => $vps) {
            if (!is_array($vps)) {
                continue;
            }
            $ips = [];
            if (isset($vps['ips'])) {
                if (is_array($vps['ips'])) {
                    foreach ($vps['ips'] as $v) {
                        foreach (explode(',', (string) $v) as $part) {
                            $clean = trim($part);
                            if ($clean !== '') {
                                $ips[] = $clean;
                            }
                        }
                    }
                } elseif (is_string($vps['ips'])) {
                    foreach (explode(',', $vps['ips']) as $part) {
                        $clean = trim($part);
                        if ($clean !== '') {
                            $ips[] = $clean;
                        }
                    }
                }
            }
            $out[] = [
                'vpsid'    => $vps['vpsid'] ?? $vpsid,
                'hostname' => $vps['hostname'] ?? ($vps['vps_name'] ?? ''),
                'os_name'  => $vps['os_distro'] ?? ($vps['os_name'] ?? ''),
                'status'   => isset($vps['suspended']) ? ((int) $vps['suspended'] === 0 ? 1 : 0) : (int) ($vps['status'] ?? 1),
                'ips'      => array_values(array_unique($ips)),
            ];
        }
        return $out;
    }

    public static function sync(): array
    {
        $servers = self::servers();
        if (empty($servers)) {
            return ['success' => false, 'error' => 'No Virtualizor servers configured (set VIRTUALIZOR_* in .env)'];
        }

        $updated = 0;
        $added = 0;
        $skipped = 0;
        try {
            $existing = [];
            foreach (Database::all('SELECT ip FROM ip_addresses') as $r) {
                $existing[$r['ip']] = true;
            }

            $subnets = [];
            foreach (Database::all('SELECT id, cidr FROM subnets') as $s) {
                if (!str_starts_with($s['cidr'], 'custom:')) {
                    $subnets[] = ['id' => (int) $s['id'], 'cidr' => $s['cidr']];
                }
            }

            foreach ($servers as $srv) {
                foreach (self::fetchServerVps($srv) as $vps) {
                    if (empty($vps['ips']) || !is_array($vps['ips'])) {
                        continue;
                    }
                    $osName = self::detectOs((string) ($vps['os_name'] ?? ''));
                    $vname = (string) ($vps['hostname'] ?? '');
                    $vmid = (string) ($vps['vpsid'] ?? '');
                    $vserver = (string) $srv['name'];
                    $link = "https://{$srv['ip']}:4085/index.php?act=" . self::vpsAct() . "&vpsid=" . $vmid;

                    foreach ($vps['ips'] as $ipStr) {
                        {
                            $cleanIp = trim((string) $ipStr);
                            if ($cleanIp === '' || !IpUtils::isValidIPv4($cleanIp)) {
                                continue;
                            }

                            if (isset($existing[$cleanIp])) {
                                Database::run(
                                    "UPDATE ip_addresses SET status = 'in_use', os = ?, virtualizor_link = ?, vmid = ?, vname = ?, vserver = ? WHERE ip = ?",
                                    [$osName, $link, $vmid, $vname, $vserver, $cleanIp]
                                );
                                $updated++;
                                continue;
                            }

                            $subnetId = null;
                            foreach ($subnets as $subnet) {
                                if (IpUtils::ipInSubnet($cleanIp, $subnet['cidr'])) {
                                    $subnetId = $subnet['id'];
                                    break;
                                }
                            }
                            if ($subnetId === null) {
                                $skipped++;
                                continue;
                            }

                            Database::run(
                                "INSERT INTO ip_addresses (subnet_id, ip, status, hostname, os, scan_reason, virtualizor_link, vmid, vname, vserver)
                                 VALUES (?, ?, 'in_use', '', ?, 'virtualizor-sync', ?, ?, ?, ?)
                                 ON DUPLICATE KEY UPDATE status = 'in_use', os = VALUES(os),
                                     virtualizor_link = VALUES(virtualizor_link), vmid = VALUES(vmid), vname = VALUES(vname), vserver = VALUES(vserver)",
                                [$subnetId, $cleanIp, $osName, $link, $vmid, $vname, $vserver]
                            );
                            $existing[$cleanIp] = true;
                            $added++;
                        }
                    }
                }
            }

            Settings::set('virtualizor_last_sync', gmdate('c'));
            return ['success' => true, 'count' => $updated + $added, 'updated' => $updated, 'added' => $added, 'skipped' => $skipped];
        } catch (\Throwable $e) {
            return ['success' => false, 'error' => $e->getMessage()];
        }
    }
}
