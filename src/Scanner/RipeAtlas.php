<?php

namespace App\Scanner;

use App\Support\Settings;

final class RipeAtlas
{
    private const API = 'https://atlas.ripe.net/api/v2';

    public static function settings(): array
    {
        $s = Settings::all();
        return [
            'enabled'         => ($s['ripe_atlas_enabled'] ?? '') === 'true',
            'apiKey'          => $s['ripe_atlas_api_key'] ?? '',
            'probeCount'      => (int) ($s['ripe_atlas_probe_count'] ?? 5),
            'minConfirm'      => (int) ($s['ripe_atlas_min_confirm'] ?? 3),
            'useForAmbiguous' => ($s['ripe_atlas_use_for_ambiguous'] ?? '') !== 'false',
        ];
    }

    public static function isAvailable(): bool
    {
        if (!function_exists('curl_init')) {
            return false;
        }
        $s = self::settings();
        return $s['enabled'] && strlen($s['apiKey']) > 10;
    }

    private static function createMeasurement(string $ip, ?int $probeCount = null): ?int
    {
        $s = self::settings();
        if (!$s['enabled'] || !$s['apiKey']) {
            return null;
        }
        $count = $probeCount ?? $s['probeCount'];
        $body = json_encode([
            'definitions' => [[
                'target' => $ip, 'description' => "IPAM verify {$ip}",
                'type' => 'ping', 'af' => 4, 'is_oneoff' => true, 'packets' => 3, 'size' => 48,
            ]],
            'probes' => [['requested' => $count, 'type' => 'area', 'value' => 'WW']],
        ]);

        [$status, $resp] = self::http('POST', self::API . '/measurements/', $body, $s['apiKey']);
        if ($status < 200 || $status >= 300) {
            error_log("[RIPE Atlas] Create measurement failed ({$status})");
            return null;
        }
        $data = json_decode($resp, true);
        return $data['measurements'][0] ?? null;
    }

    private static function waitForResults(int $msmId, int $timeoutMs = 60000): array
    {
        $start = microtime(true);
        while ((microtime(true) - $start) * 1000 < $timeoutMs) {
            [$status, $resp] = self::http('GET', self::API . "/measurements/{$msmId}/results/");
            if ($status >= 200 && $status < 300) {
                $results = json_decode($resp, true);
                if (is_array($results) && count($results) > 0) {
                    return $results;
                }
            }
            sleep(5);
        }
        return [];
    }

    private static function score(array $probeResults, int $minConfirm): array
    {
        $probesUp = 0;
        $totalRtt = 0;
        $rttCount = 0;
        foreach ($probeResults as $probe) {
            if (!empty($probe['result']) && is_array($probe['result'])) {
                $hasReply = false;
                foreach ($probe['result'] as $r) {
                    if (isset($r['rtt']) && $r['rtt'] > 0) {
                        $hasReply = true;
                        $totalRtt += $r['rtt'];
                        $rttCount++;
                    }
                }
                if ($hasReply) {
                    $probesUp++;
                }
            }
        }
        $avgRtt = $rttCount > 0 ? (int) round($totalRtt / $rttCount) : null;
        $s = 0;
        if ($probesUp >= $minConfirm) {
            $s = 50;
        } elseif ($probesUp >= 2) {
            $s = 30;
        }
        return [
            'confirmed' => $probesUp >= $minConfirm,
            'probesUp' => $probesUp,
            'probesTotal' => count($probeResults),
            'avgRtt' => $avgRtt,
            'score' => $s,
        ];
    }

    public static function batchVerify(array $ips): array
    {
        if (empty($ips) || !self::isAvailable()) {
            return [];
        }
        $settings = self::settings();
        $results = [];
        $batchSize = 10;

        for ($i = 0; $i < count($ips); $i += $batchSize) {
            $batch = array_slice($ips, $i, $batchSize);

            $measurements = [];
            foreach ($batch as $ip) {
                $measurements[$ip] = self::createMeasurement($ip);
            }

            sleep(35);

            foreach ($measurements as $ip => $msmId) {
                if (!$msmId) {
                    $results[$ip] = ['confirmed' => false, 'probesUp' => 0, 'probesTotal' => 0, 'avgRtt' => null, 'score' => 0];
                    continue;
                }
                $probeResults = self::waitForResults($msmId, 30000);
                $results[$ip] = self::score($probeResults, $settings['minConfirm']);
                echo "[RIPE Atlas] {$ip}: {$results[$ip]['probesUp']}/{$results[$ip]['probesTotal']} probes (score +{$results[$ip]['score']})\n";
            }
        }
        return $results;
    }

    private static function http(string $method, string $url, ?string $body = null, ?string $apiKey = null): array
    {
        $ch = curl_init($url);
        $headers = ['Accept: application/json'];
        if ($apiKey) {
            $headers[] = "Authorization: Key {$apiKey}";
        }
        if ($body !== null) {
            $headers[] = 'Content-Type: application/json';
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_TIMEOUT        => 40,
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $resp = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        return [$status, $resp === false ? '' : (string) $resp];
    }
}
