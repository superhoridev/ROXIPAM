<?php

namespace App\Support;

final class Virtualizor
{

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
                ];
            }
        }
        return $servers;
    }

    private static function fetchServerVps(array $server): array
    {
        $time = time();
        $rand = substr(bin2hex(random_bytes(3)), 0, 3);
        $apik = $server['key'] . $time . $rand;
        $apip = hash_hmac('sha256', $apik, $server['pass']);

        $url = "https://{$server['ip']}:4085/index.php?act=vs&api=json&apikey={$apik}&apipass={$apip}";

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 15,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
        ]);
        $body = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($body === false || $status >= 300) {
            error_log("[Virtualizor] {$server['name']} returned status {$status}. Check auth.");
            return [];
        }
        $json = json_decode((string) $body, true);
        if (is_array($json) && isset($json['vs']) && is_array($json['vs'])) {
            return array_values($json['vs']);
        }
        return [];
    }

    public static function sync(): array
    {
        $servers = self::servers();
        if (empty($servers)) {
            return ['success' => false, 'error' => 'No Virtualizor servers configured (set VIRTUALIZOR_* in .env)'];
        }

        $synced = 0;
        try {
            $existing = [];
            foreach (Database::all('SELECT ip FROM ip_addresses') as $r) {
                $existing[$r['ip']] = true;
            }

            foreach ($servers as $srv) {
                foreach (self::fetchServerVps($srv) as $vps) {
                    if (empty($vps['ips']) || !is_array($vps['ips'])) {
                        continue;
                    }
                    $osName = 'virtualizor';
                    $rawOs = strtolower((string) ($vps['os_name'] ?? ''));
                    foreach (['windows', 'ubuntu', 'debian', 'centos'] as $needle) {
                        if (str_contains($rawOs, $needle)) {
                            $osName = $needle;
                            break;
                        }
                    }

                    foreach (array_keys($vps['ips']) as $ipKey) {
                        foreach (explode(',', (string) $ipKey) as $ipStr) {
                            $cleanIp = trim($ipStr);
                            if (isset($existing[$cleanIp])) {
                                $link = "https://{$srv['ip']}:4085/index.php?act=vpsmanage&vpsid=" . ($vps['vpsid'] ?? '');
                                Database::run(
                                    "UPDATE ip_addresses SET status = 'in_use', hostname = ?, os = ?, scan_reason = 'virtualizor-sync', virtualizor_link = ? WHERE ip = ?",
                                    [$vps['hostname'] ?? '', $osName, $link, $cleanIp]
                                );
                                $synced++;
                            }
                        }
                    }
                }
            }

            Settings::set('virtualizor_last_sync', gmdate('c'));
            return ['success' => true, 'count' => $synced];
        } catch (\Throwable $e) {
            return ['success' => false, 'error' => $e->getMessage()];
        }
    }
}
