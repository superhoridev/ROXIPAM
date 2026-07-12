<?php

namespace App\Scanner;

final class UdpScanner
{
    private static function payloads(): array
    {
        $source = pack('C*', 0xFF, 0xFF, 0xFF, 0xFF, 0x54, 0x53, 0x6F, 0x75, 0x72, 0x63, 0x65, 0x20, 0x45, 0x6E, 0x67, 0x69, 0x6E, 0x65, 0x20, 0x51, 0x75, 0x65, 0x72, 0x79, 0x00);
        $bedrock = pack('C*', 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78);

        return [
            27015 => ['service' => 'source-engine', 'product' => 'CS:GO / GMod / Rust', 'payload' => $source],
            19132 => ['service' => 'minecraft-bedrock', 'product' => 'Minecraft Bedrock', 'payload' => $bedrock],
            30120 => ['service' => 'fivem', 'product' => 'FiveM / GTA V', 'payload' => $source],
            7777  => ['service' => 'game-server', 'product' => 'Ark / SA:MP', 'payload' => $source],
        ];
    }

    public static function scan(array $ips, int $timeoutMs = 1500): array
    {
        $results = [];
        foreach ($ips as $ip) {
            $results[$ip] = [];
        }
        if (empty($ips) || !\function_exists('socket_create')) {
            return $results;
        }

        $targets = self::payloads();
        $sock = @socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
        if ($sock === false) {
            return $results;
        }
        socket_set_nonblock($sock);

        foreach ($ips as $ip) {
            foreach ($targets as $port => $spec) {
                @socket_sendto($sock, $spec['payload'], strlen($spec['payload']), 0, $ip, $port);
            }
        }

        $deadline = microtime(true) + ($timeoutMs / 1000);
        while (microtime(true) < $deadline) {
            $buf = '';
            $from = '';
            $fromPort = 0;
            $bytes = @socket_recvfrom($sock, $buf, 2048, 0, $from, $fromPort);
            if ($bytes !== false && $bytes > 0) {
                if (isset($results[$from], $targets[$fromPort])) {
                    $already = false;
                    foreach ($results[$from] as $p) {
                        if ($p['port'] === $fromPort) {
                            $already = true;
                            break;
                        }
                    }
                    if (!$already) {
                        $results[$from][] = [
                            'port' => $fromPort,
                            'proto' => 'udp',
                            'service' => $targets[$fromPort]['service'],
                            'product' => $targets[$fromPort]['product'],
                            'version' => '',
                            'extrainfo' => '',
                        ];
                    }
                }
            } else {
                usleep(20_000);
            }
        }

        socket_close($sock);
        return $results;
    }
}
