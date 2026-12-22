<?php

namespace App\Scanner;

/**
 * Lightweight UDP probes: one small, standard request per port (the query a normal client sends),
 * and a port counts as open only when the host answers it. What the answer says (a DNS server's
 * version.bind, an NTP stratum, a NetBIOS name, a UPnP server string, QUIC versions) is kept as
 * the port's info, cleaned like every other remote string.
 */
final class UdpScanner
{
    private static function payloads(): array
    {
        $source = pack('C*', 0xFF, 0xFF, 0xFF, 0xFF, 0x54, 0x53, 0x6F, 0x75, 0x72, 0x63, 0x65, 0x20, 0x45, 0x6E, 0x67, 0x69, 0x6E, 0x65, 0x20, 0x51, 0x75, 0x65, 0x72, 0x79, 0x00);
        $bedrock = pack('C*', 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78);
        // DNS: a CHAOS-class TXT query for version.bind (what `dig CH TXT version.bind` sends).
        $dns = pack('n6', 0x5258, 0x0100, 1, 0, 0, 0) . "\x07version\x04bind\x00" . pack('n2', 16, 3);
        // NTP: a version 4 client request (mode 3), 48 bytes; never the mode 6/7 control queries.
        $ntp = "\x23" . str_repeat("\x00", 47);
        // NetBIOS name service: a node status (NBSTAT) query for the wildcard name "*".
        $nbstat = pack('n6', 0x5259, 0x0000, 1, 0, 0, 0) . "\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00" . pack('n2', 0x21, 1);
        // SSDP: a unicast M-SEARCH for the root device.
        $ssdp = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n";
        // mDNS: a one-shot unicast query for the DNS-SD service list.
        $mdns = pack('n6', 0, 0, 1, 0, 0, 0) . "\x09_services\x07_dns-sd\x04_udp\x05local\x00" . pack('n2', 12, 0x8001);
        // QUIC: an Initial-sized packet with a reserved version, which a QUIC server answers with
        // its Version Negotiation list (RFC 9000 section 6) and nothing else.
        $quic = "\xC0" . pack('N', 0x1A2A3A4A) . "\x08" . "roxipam0" . "\x00" . str_repeat("\x00", 1200 - 15);

        return [
            27015 => ['service' => 'source-engine', 'product' => 'CS:GO / GMod / Rust', 'payload' => $source],
            19132 => ['service' => 'minecraft-bedrock', 'product' => 'Minecraft Bedrock', 'payload' => $bedrock],
            30120 => ['service' => 'fivem', 'product' => 'FiveM / GTA V', 'payload' => $source],
            7777  => ['service' => 'game-server', 'product' => 'Ark / SA:MP', 'payload' => $source],
            27016 => ['service' => 'source-engine', 'product' => 'Source engine (alt port)', 'payload' => $source],
            53    => ['service' => 'domain', 'product' => 'DNS server', 'payload' => $dns],
            123   => ['service' => 'ntp', 'product' => 'NTP server', 'payload' => $ntp],
            137   => ['service' => 'netbios-ns', 'product' => 'NetBIOS name service', 'payload' => $nbstat],
            1900  => ['service' => 'upnp', 'product' => 'UPnP SSDP', 'payload' => $ssdp],
            5353  => ['service' => 'mdns', 'product' => 'mDNS / DNS-SD', 'payload' => $mdns],
            443   => ['service' => 'quic', 'product' => 'QUIC (HTTP/3)', 'payload' => $quic],
        ];
    }

    /** The ports every scan probes over UDP. @return list<int> */
    public static function ports(): array
    {
        return array_keys(self::payloads());
    }

    /** The product name the probe of $port reports whatever answers. */
    public static function product(int $port): ?string
    {
        return self::payloads()[$port]['product'] ?? null;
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
            $bytes = @socket_recvfrom($sock, $buf, 4096, 0, $from, $fromPort);
            if ($bytes !== false && $bytes > 0) {
                if (isset($results[$from], $targets[$fromPort])) {
                    $already = false;
                    foreach ($results[$from] as $p) {
                        if ($p['port'] === $fromPort) {
                            $already = true;
                            break;
                        }
                    }
                    if (!$already && self::plausible($fromPort, (string) $buf)) {
                        $entry = [
                            'port' => $fromPort,
                            'proto' => 'udp',
                            'service' => $targets[$fromPort]['service'],
                            'product' => $targets[$fromPort]['product'],
                            'version' => '',
                            'extrainfo' => '',
                        ];
                        $info = ServiceDetails::normalizePort(['info' => self::describe($fromPort, (string) $buf)])['info'] ?? [];
                        if ($info !== []) {
                            $entry['info'] = $info;
                        }
                        $results[$from][] = $entry;
                    }
                }
            } else {
                usleep(20_000);
            }
        }

        socket_close($sock);
        return $results;
    }

    /** Whether an answer on $port is the protocol that was asked (not any datagram from that port). */
    public static function plausible(int $port, string $buf): bool
    {
        return match ($port) {
            53 => strlen($buf) >= 12 && substr($buf, 0, 2) === "\x52\x58",
            137 => strlen($buf) >= 12 && substr($buf, 0, 2) === "\x52\x59",
            123 => strlen($buf) >= 48 && (ord($buf[0]) & 0x07) === 4,
            1900 => str_starts_with($buf, 'HTTP/1.1 200') || stripos($buf, 'ssdp') !== false,
            443 => strlen($buf) >= 7 && (ord($buf[0]) & 0x80) !== 0 && substr($buf, 1, 4) === "\x00\x00\x00\x00",
            default => true,
        };
    }

    /** What an answer says, as short strings (cleaned by ServiceDetails::normalizePort). */
    public static function describe(int $port, string $buf): array
    {
        switch ($port) {
            case 53:
                $txt = self::dnsTxt($buf);
                return $txt !== null ? ['dns_version' => $txt] : [];
            case 123:
                $vn = (ord($buf[0]) >> 3) & 0x07;
                $stratum = ord($buf[1]);
                $info = ['ntp' => "NTPv{$vn}, stratum {$stratum}"];
                if ($stratum === 1) {
                    $ref = rtrim(substr($buf, 12, 4), "\x00");
                    if (preg_match('/^[A-Z0-9.]{1,4}$/', $ref)) {
                        $info['ntp'] .= " ({$ref})";
                    }
                }
                return $info;
            case 137:
                // Header, then the echoed question name (34 bytes), type, class, TTL, length, count.
                $off = 12 + 34 + 2 + 2 + 4 + 2;
                if (strlen($buf) > $off + 1 && ord($buf[$off]) > 0) {
                    return ['netbios_name' => trim(substr($buf, $off + 1, 15))];
                }
                return [];
            case 1900:
                return preg_match('/^SERVER:\s*(.+)$/mi', $buf, $m) ? ['upnp_server' => trim($m[1])] : [];
            case 443:
                $dcid = ord($buf[5] ?? "\x00");
                $scidAt = 6 + $dcid;
                $scid = ord($buf[$scidAt] ?? "\x00");
                $versions = [];
                for ($i = $scidAt + 1 + $scid; $i + 4 <= strlen($buf) && count($versions) < 8; $i += 4) {
                    $v = unpack('N', substr($buf, $i, 4))[1];
                    $versions[] = $v === 1 ? 'v1' : ($v === 0x6b3343cf ? 'v2' : sprintf('0x%08x', $v));
                }
                return $versions ? ['quic_versions' => implode(', ', $versions)] : [];
        }
        return [];
    }

    /** The first TXT string of the first answer of a DNS response, or null. */
    private static function dnsTxt(string $buf): ?string
    {
        if (strlen($buf) < 12 || unpack('n', substr($buf, 6, 2))[1] < 1) {
            return null;
        }
        $i = 12;
        $skipName = static function (string $b, int $i): int {
            for ($n = 0; $n < 64 && $i < strlen($b); $n++) {
                $len = ord($b[$i]);
                if ($len === 0) {
                    return $i + 1;
                }
                if (($len & 0xC0) === 0xC0) {
                    return $i + 2;
                }
                $i += 1 + $len;
            }
            return strlen($b);
        };
        $i = $skipName($buf, $i) + 4;
        $i = $skipName($buf, $i);
        if ($i + 10 > strlen($buf)) {
            return null;
        }
        $type = unpack('n', substr($buf, $i, 2))[1];
        $rdlen = unpack('n', substr($buf, $i + 8, 2))[1];
        $i += 10;
        if ($type !== 16 || $rdlen < 1 || $i + $rdlen > strlen($buf)) {
            return null;
        }
        $len = ord($buf[$i]);
        return substr($buf, $i + 1, min($len, $rdlen - 1));
    }
}
