<?php

namespace App\Scanner;

/**
 * What a scan learns about a host and its services beyond port, service, product and version: the
 * service CPEs, TLS tunnel and detection method, a short banner, the output of a fixed list of
 * read-only NSE scripts, and host facts (OS matches with accuracy, MAC and vendor, uptime).
 *
 * Everything here comes from the scanned host and is hostile input: every string is cleaned to
 * printable UTF-8 and bounded, every key is checked against a fixed shape, and the per-host total
 * is kept under the TEXT columns it is stored in. The pages print these values only through esc().
 */
final class ServiceDetails
{
    /**
     * The NSE scripts a Standard or Deep scan runs on the ports it finds open. Fixed here and never
     * taken from a request, the server or the scan profile: each is in nmap's "safe" category
     * (no brute force, no exploits, no denial of service, no authentication attempts), only reads
     * what the service announces, and ships with nmap 7.80 to 7.95. Scripts missing from the local
     * nmap are left out at run time.
     */
    public const TCP_SCRIPTS = [
        'http-title', 'http-server-header', 'http-generator', 'http-headers',
        'ssl-cert', 'tls-alpn', 'ssh-hostkey',
        'smb-os-discovery', 'rdp-ntlm-info', 'vnc-info',
        'mysql-info', 'redis-info', 'memcached-info', 'mongodb-info',
        'smtp-commands', 'pop3-capabilities', 'imap-capabilities', 'ftp-syst',
        'rpcinfo', 'dns-nsid',
    ];

    /** Added when a Deep scan also scans UDP (privileged nodes only). */
    public const UDP_SCRIPTS = ['ntp-info', 'upnp-info', 'nbstat', 'snmp-info'];

    /** Per-script time limit, so one slow service cannot hold the chunk. */
    public const SCRIPT_TIMEOUT = '30s';

    /** nmap's own --top-ports 1000 TCP set (nmap-services 7.94), fixed so every node covers the same ports. */
    public const TOP_1000_TCP = '1,3-4,6-7,9,13,17,19-26,30,32-33,37,42-43,49,53,70,79-85,88-90,99-100,106,109-111,113,119,125,135,139,143-144,146,161,163,179,199,211-212,222,254-256,259,264,280,301,306,311,340,366,389,406-407,416-417,425,427,443-445,458,464-465,481,497,500,512-515,524,541,543-545,548,554-555,563,587,593,616-617,625,631,636,646,648,666-668,683,687,691,700,705,711,714,720,722,726,749,765,777,783,787,800-801,808,843,873,880,888,898,900-903,911-912,981,987,990,992-993,995,999-1002,1007,1009-1011,1021-1100,1102,1104-1108,1110-1114,1117,1119,1121-1124,1126,1130-1132,1137-1138,1141,1145,1147-1149,1151-1152,1154,1163-1166,1169,1174-1175,1183,1185-1187,1192,1198-1199,1201,1213,1216-1218,1233-1234,1236,1244,1247-1248,1259,1271-1272,1277,1287,1296,1300-1301,1309-1311,1322,1328,1334,1352,1417,1433-1434,1443,1455,1461,1494,1500-1501,1503,1521,1524,1533,1556,1580,1583,1594,1600,1641,1658,1666,1687-1688,1700,1717-1721,1723,1755,1761,1782-1783,1801,1805,1812,1839-1840,1862-1864,1875,1900,1914,1935,1947,1971-1972,1974,1984,1998-2010,2013,2020-2022,2030,2033-2035,2038,2040-2043,2045-2049,2065,2068,2099-2100,2103,2105-2107,2111,2119,2121,2126,2135,2144,2160-2161,2170,2179,2190-2191,2196,2200,2222,2251,2260,2288,2301,2323,2366,2381-2383,2393-2394,2399,2401,2492,2500,2522,2525,2557,2601-2602,2604-2605,2607-2608,2638,2701-2702,2710,2717-2718,2725,2800,2809,2811,2869,2875,2909-2910,2920,2967-2968,2998,3000-3001,3003,3005-3007,3011,3013,3017,3030-3031,3052,3071,3077,3128,3168,3211,3221,3260-3261,3268-3269,3283,3300-3301,3306,3322-3325,3333,3351,3367,3369-3372,3389-3390,3404,3476,3493,3517,3527,3546,3551,3580,3659,3689-3690,3703,3737,3766,3784,3800-3801,3809,3814,3826-3828,3851,3869,3871,3878,3880,3889,3905,3914,3918,3920,3945,3971,3986,3995,3998,4000-4006,4045,4111,4125-4126,4129,4224,4242,4279,4321,4343,4443-4446,4449,4550,4567,4662,4848,4899-4900,4998,5000-5004,5009,5030,5033,5050-5051,5054,5060-5061,5080,5087,5100-5102,5120,5190,5200,5214,5221-5222,5225-5226,5269,5280,5298,5357,5405,5414,5431-5432,5440,5500,5510,5544,5550,5555,5560,5566,5631,5633,5666,5678-5679,5718,5730,5800-5802,5810-5811,5815,5822,5825,5850,5859,5862,5877,5900-5904,5906-5907,5910-5911,5915,5922,5925,5950,5952,5959-5963,5987-5989,5998-6007,6009,6025,6059,6100-6101,6106,6112,6123,6129,6156,6346,6389,6502,6510,6543,6547,6565-6567,6580,6646,6666-6669,6689,6692,6699,6779,6788-6789,6792,6839,6881,6901,6969,7000-7002,7004,7007,7019,7025,7070,7100,7103,7106,7200-7201,7402,7435,7443,7496,7512,7625,7627,7676,7741,7777-7778,7800,7911,7920-7921,7937-7938,7999-8002,8007-8011,8021-8022,8031,8042,8045,8080-8090,8093,8099-8100,8180-8181,8192-8194,8200,8222,8254,8290-8292,8300,8333,8383,8400,8402,8443,8500,8600,8649,8651-8652,8654,8701,8800,8873,8888,8899,8994,9000-9003,9009-9011,9040,9050,9071,9080-9081,9090-9091,9099-9103,9110-9111,9200,9207,9220,9290,9415,9418,9485,9500,9502-9503,9535,9575,9593-9595,9618,9666,9876-9878,9898,9900,9917,9929,9943-9944,9968,9998-10004,10009-10010,10012,10024-10025,10082,10180,10215,10243,10566,10616-10617,10621,10626,10628-10629,10778,11110-11111,11967,12000,12174,12265,12345,13456,13722,13782-13783,14000,14238,14441-14442,15000,15002-15004,15660,15742,16000-16001,16012,16016,16018,16080,16113,16992-16993,17877,17988,18040,18101,18988,19101,19283,19315,19350,19780,19801,19842,20000,20005,20031,20221-20222,20828,21571,22939,23502,24444,24800,25734-25735,26214,27000,27352-27353,27355-27356,27715,28201,30000,30718,30951,31038,31337,32768-32785,33354,33899,34571-34573,35500,38292,40193,40911,41511,42510,44176,44442-44443,44501,45100,48080,49152-49161,49163,49165,49167,49175-49176,49400,49999-50003,50006,50300,50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,54045,54328,55055-55056,55555,55600,56737-56738,57294,57797,58080,60020,60443,61532,61900,62078,63331,64623,64680,65000,65129,65389';

    /** The UDP ports a privileged Deep scan covers: nmap's top 20 UDP ports plus mDNS and SIP. */
    public const DEEP_UDP_PORTS = '53,67-69,123,135,137-139,161-162,445,500,514,520,631,1434,1900,4500,5060,5353,49152';

    public const MAX_SCRIPTS = 16;
    public const MAX_SCRIPT_OUTPUT = 1024;
    public const MAX_INFO = 24;
    public const MAX_INFO_VALUE = 512;
    public const MAX_CPE = 6;
    public const MAX_BANNER = 256;
    /** Bytes of JSON per host kept in open_ports / scan_observations.ports and in host_details (TEXT holds 65,535). */
    public const PORTS_BUDGET = 56000;
    public const HOST_BUDGET = 16000;

    private static ?array $scriptsDir = null;

    /** Printable UTF-8 only (newlines kept when asked), at most $max characters. */
    public static function clean(mixed $value, int $max, bool $multiline = false): string
    {
        if (!is_scalar($value)) {
            return '';
        }
        $s = (string) $value;
        if (strlen($s) > $max * 4 + 16) {
            $s = substr($s, 0, $max * 4 + 16);
        }
        $s = mb_scrub($s, 'UTF-8');
        $s = str_replace(["\r\n", "\r", "\t"], ["\n", "\n", ' '], $s);
        $s = (string) preg_replace($multiline ? '/[^\P{C}\n]/u' : '/\p{C}/u', $multiline ? '' : ' ', $s);
        if ($multiline) {
            $s = (string) preg_replace("/\n{3,}/", "\n\n", $s);
        } else {
            $s = (string) preg_replace('/ {2,}/', ' ', $s);
        }
        $s = trim($s);
        return mb_strlen($s) > $max ? rtrim(mb_substr($s, 0, $max - 1)) . '…' : $s;
    }

    /** A banner read off a socket: raw bytes as printable text (other bytes as '.'), one paragraph. */
    public static function banner(string $raw): string
    {
        $raw = substr($raw, 0, self::MAX_BANNER * 2);
        if (!mb_check_encoding($raw, 'UTF-8')) {
            $raw = (string) preg_replace('/[^\x20-\x7E\n]/', '.', $raw);
        }
        $s = self::clean($raw, self::MAX_BANNER, true);
        $printable = (int) preg_match_all('/[A-Za-z0-9]/', $s);
        return $printable >= 3 ? $s : '';
    }

    /** The allowlisted scripts this nmap has (a missing one would make nmap refuse to start). */
    public static function scripts(bool $udp): array
    {
        $dir = self::scriptsDir();
        if ($dir === null) {
            return [];
        }
        $want = $udp ? [...self::TCP_SCRIPTS, ...self::UDP_SCRIPTS] : self::TCP_SCRIPTS;
        return array_values(array_filter($want, static fn (string $s): bool => is_file("{$dir}/{$s}.nse")));
    }

    /** The nmap arguments that run the allowlist, or none. */
    public static function scriptArgs(bool $udp): array
    {
        $scripts = self::scripts($udp);
        return $scripts === [] ? [] : ['--script', implode(',', $scripts), '--script-timeout', self::SCRIPT_TIMEOUT];
    }

    private static function scriptsDir(): ?string
    {
        if (self::$scriptsDir !== null) {
            return self::$scriptsDir[0];
        }
        $nmap = (string) env('NMAP_PATH', '/usr/bin/nmap');
        $candidates = array_filter([
            (string) env('NMAP_SCRIPTS_DIR', ''),
            dirname($nmap, 2) . '/share/nmap/scripts',
            '/usr/share/nmap/scripts',
            '/usr/local/share/nmap/scripts',
        ]);
        foreach ($candidates as $dir) {
            if (is_dir($dir) && is_file($dir . '/script.db')) {
                return (self::$scriptsDir = [$dir])[0];
            }
        }
        self::$scriptsDir = [null];
        return null;
    }

    /** For tests: forget the cached scripts directory. */
    public static function reset(): void
    {
        self::$scriptsDir = null;
    }

    /** True when nmap refused to start because of the --script list. */
    public static function nseFailed(string $stderr): bool
    {
        $lc = strtolower($stderr);
        return str_contains($lc, 'nse: failed') || str_contains($lc, 'did not match a category, filename, or directory')
            || str_contains($lc, 'script engine') && str_contains($lc, 'error');
    }

    /**
     * The extra fields of one <port>: cpe, tunnel, conf, detect, ostype, devicetype, info and scripts
     * (only the keys that have a value).
     */
    public static function fromNmapPort(\SimpleXMLElement $p): array
    {
        $out = [];
        $svc = $p->service ?? null;
        if ($svc !== null && $svc->getName() === 'service') {
            $cpes = [];
            foreach ($svc->cpe ?? [] as $c) {
                $cpes[] = (string) $c;
            }
            $out['cpe'] = $cpes;
            $out['tunnel'] = (string) ($svc['tunnel'] ?? '');
            $out['conf'] = isset($svc['conf']) ? (int) $svc['conf'] : null;
            $out['detect'] = (string) ($svc['method'] ?? '');
            $out['ostype'] = (string) ($svc['ostype'] ?? '');
            $out['devicetype'] = (string) ($svc['devicetype'] ?? '');
        }
        $scripts = [];
        foreach ($p->script ?? [] as $s) {
            $scripts[(string) $s['id']] = self::unindent((string) $s['output']);
        }
        $out['scripts'] = $scripts;
        $out['info'] = self::infoFromScripts($scripts);
        return self::normalizePort($out);
    }

    /** Host facts from one <host>: OS matches, MAC, uptime, distance and the host scripts. */
    public static function fromNmapHost(\SimpleXMLElement $host): array
    {
        $out = ['os_matches' => []];
        foreach ($host->address ?? [] as $addr) {
            if ((string) $addr['addrtype'] === 'mac') {
                $out['mac'] = (string) $addr['addr'];
                $out['mac_vendor'] = (string) ($addr['vendor'] ?? '');
            }
        }
        foreach ($host->os->osmatch ?? [] as $m) {
            $classes = [];
            $cpes = [];
            foreach ($m->osclass ?? [] as $c) {
                $vendor = (string) $c['vendor'];
                $family = (string) $c['osfamily'];
                $name = implode(' ', array_filter([strcasecmp($vendor, $family) === 0 ? '' : $vendor, $family, (string) $c['osgen']]));
                $classes[] = trim($name . ((string) $c['type'] !== '' ? ' (' . $c['type'] . ')' : ''));
                foreach ($c->cpe ?? [] as $cpe) {
                    $cpes[] = (string) $cpe;
                }
            }
            $out['os_matches'][] = [
                'name' => (string) $m['name'],
                'accuracy' => (int) $m['accuracy'],
                'classes' => array_values(array_unique($classes)),
                'cpe' => array_values(array_unique($cpes)),
            ];
        }
        if (isset($host->uptime['seconds'])) {
            $out['uptime'] = (int) $host->uptime['seconds'];
            $out['last_boot'] = (string) ($host->uptime['lastboot'] ?? '');
        }
        if (isset($host->distance['value'])) {
            $out['distance'] = (int) $host->distance['value'];
        }
        $scripts = [];
        foreach ($host->hostscript->script ?? [] as $s) {
            $scripts[(string) $s['id']] = self::unindent((string) $s['output']);
        }
        $out['scripts'] = $scripts;
        $out['info'] = self::infoFromScripts($scripts);
        return self::normalizeHost($out);
    }

    /** nmap indents every line after the first of a script's output by two spaces. */
    private static function unindent(string $out): string
    {
        return trim((string) preg_replace('/\n  /', "\n", str_replace("\r\n", "\n", $out)));
    }

    /** The few facts worth a field of their own, read from the scripts' text output. */
    public static function infoFromScripts(array $scripts): array
    {
        $info = [];
        $lines = static fn (string $out): array => array_values(array_filter(array_map('trim', explode("\n", $out)), static fn ($l) => $l !== ''));
        $kv = static function (string $out) use ($lines): array {
            $pairs = [];
            foreach ($lines($out) as $l) {
                if (preg_match('/^([A-Za-z][A-Za-z0-9 _\-()]{0,40}?)\s*:\s*(.+)$/', $l, $m)) {
                    $pairs[strtolower(trim($m[1]))] ??= trim($m[2]);
                }
            }
            return $pairs;
        };
        if (isset($scripts['http-title'])) {
            $first = $lines($scripts['http-title'])[0] ?? '';
            if ($first !== '' && !preg_match("/^(Site doesn't have a title|Did not follow redirect)/i", $first)) {
                $info['title'] = $first;
            }
            if (preg_match('/Requested resource was (\S+)/', $scripts['http-title'], $m)) {
                $info['redirect'] = $m[1];
            }
        }
        if (isset($scripts['http-server-header'])) {
            $info['server'] = implode(', ', $lines($scripts['http-server-header']));
        }
        if (isset($scripts['http-generator'])) {
            $info['generator'] = $lines($scripts['http-generator'])[0] ?? '';
        }
        if (isset($scripts['ssl-cert'])) {
            $c = $kv($scripts['ssl-cert']);
            $info['tls_subject'] = $c['subject'] ?? '';
            $info['tls_issuer'] = $c['issuer'] ?? '';
            $info['tls_san'] = $c['subject alternative name'] ?? '';
            $info['tls_not_before'] = $c['not valid before'] ?? '';
            $info['tls_not_after'] = $c['not valid after'] ?? '';
            $info['tls_key'] = trim(($c['public key type'] ?? '') . ' ' . ($c['public key bits'] ?? ''));
            $info['tls_sig'] = $c['signature algorithm'] ?? '';
            $info['tls_fingerprint'] = isset($c['sha-256']) ? 'SHA-256 ' . $c['sha-256'] : (isset($c['sha-1']) ? 'SHA-1 ' . $c['sha-1'] : '');
        }
        if (isset($scripts['tls-alpn'])) {
            $info['alpn'] = implode(', ', $lines($scripts['tls-alpn']));
        }
        if (isset($scripts['ssh-hostkey'])) {
            $keys = array_filter($lines($scripts['ssh-hostkey']), static fn ($l) => (bool) preg_match('/^\d+\s+\S+/', $l));
            $info['ssh_hostkeys'] = implode("\n", $keys);
        }
        if (isset($scripts['smb-os-discovery'])) {
            $c = $kv($scripts['smb-os-discovery']);
            $info['smb_os'] = $c['os'] ?? '';
            $info['smb_computer'] = $c['computer name'] ?? ($c['netbios computer name'] ?? '');
            $info['smb_domain'] = $c['domain name'] ?? ($c['workgroup'] ?? '');
            $info['smb_fqdn'] = $c['fqdn'] ?? '';
        }
        if (isset($scripts['rdp-ntlm-info'])) {
            $c = $kv($scripts['rdp-ntlm-info']);
            $info['ntlm_computer'] = $c['dns_computer_name'] ?? ($c['netbios_computer_name'] ?? '');
            $info['ntlm_domain'] = $c['dns_domain_name'] ?? ($c['netbios_domain_name'] ?? '');
            $info['windows_version'] = $c['product_version'] ?? '';
        }
        if (isset($scripts['nbstat']) && preg_match('/NetBIOS name:\s*([^,\n]+)/', $scripts['nbstat'], $m)) {
            $info['netbios_name'] = trim($m[1]);
        }
        foreach (['mysql-info' => 'version', 'redis-info' => 'version', 'mongodb-info' => 'version', 'vnc-info' => 'protocol version', 'ntp-info' => 'version'] as $id => $key) {
            if (isset($scripts[$id])) {
                $v = $kv($scripts[$id])[$key] ?? '';
                if ($v !== '') {
                    $info[str_replace('-', '_', $id)] = $v;
                }
            }
        }
        if (isset($scripts['upnp-info']) && preg_match('/Server:\s*(.+)/', $scripts['upnp-info'], $m)) {
            $info['upnp_server'] = trim($m[1]);
        }
        if (isset($scripts['ftp-syst']) && preg_match('/SYST:\s*(.+)/', $scripts['ftp-syst'], $m)) {
            $info['ftp_system'] = trim($m[1]);
        }
        return array_filter($info, static fn ($v) => $v !== '');
    }

    private static function cleanMap(mixed $map, int $maxEntries, int $maxValue, string $keyPattern, bool $multiline): array
    {
        if (!is_array($map)) {
            return [];
        }
        $out = [];
        foreach ($map as $k => $v) {
            if (count($out) >= $maxEntries) {
                break;
            }
            if (!is_string($k) || !preg_match($keyPattern, $k) || !is_scalar($v)) {
                continue;
            }
            $v = self::clean($v, $maxValue, $multiline);
            if ($v !== '') {
                $out[$k] = $v;
            }
        }
        return $out;
    }

    private static function cleanCpes(mixed $list): array
    {
        $out = [];
        foreach (is_array($list) ? $list : [] as $c) {
            if (is_string($c) && preg_match('#^cpe:/[aho]:[A-Za-z0-9._\-~%:+!]{1,200}$#', $c) && !in_array($c, $out, true)) {
                $out[] = $c;
            }
            if (count($out) >= self::MAX_CPE) {
                break;
            }
        }
        return $out;
    }

    /**
     * Only the known extra keys of a port, each of its type and size (whatever sent it). Keys a port
     * already has (port, proto, service, product, version, extrainfo, ...) are not touched here.
     */
    public static function normalizePort(array $p): array
    {
        $out = [];
        $cpe = self::cleanCpes($p['cpe'] ?? []);
        if ($cpe !== []) {
            $out['cpe'] = $cpe;
        }
        if (isset($p['tunnel']) && $p['tunnel'] === 'ssl') {
            $out['tunnel'] = 'ssl';
        }
        if (isset($p['conf']) && is_int($p['conf']) && $p['conf'] >= 0 && $p['conf'] <= 10) {
            $out['conf'] = $p['conf'];
        }
        if (isset($p['detect']) && in_array($p['detect'], ['probed', 'table'], true)) {
            $out['detect'] = $p['detect'];
        }
        foreach (['ostype', 'devicetype'] as $k) {
            $v = self::clean($p[$k] ?? '', 64);
            if ($v !== '') {
                $out[$k] = $v;
            }
        }
        $info = self::cleanMap($p['info'] ?? [], self::MAX_INFO, self::MAX_INFO_VALUE, '/^[a-z][a-z0-9_]{0,31}$/', true);
        if ($info !== []) {
            $out['info'] = $info;
        }
        $scripts = self::cleanMap($p['scripts'] ?? [], self::MAX_SCRIPTS, self::MAX_SCRIPT_OUTPUT, '/^[a-z0-9][a-z0-9.\-]{0,47}$/', true);
        if ($scripts !== []) {
            $out['scripts'] = $scripts;
        }
        return $out;
    }

    /** Host facts of the known shape only. */
    public static function normalizeHost(mixed $h): array
    {
        if (!is_array($h)) {
            return [];
        }
        $out = [];
        $matches = [];
        foreach (array_slice(is_array($h['os_matches'] ?? null) ? array_values($h['os_matches']) : [], 0, 4) as $m) {
            if (!is_array($m)) {
                continue;
            }
            $name = self::clean($m['name'] ?? '', 160);
            if ($name === '') {
                continue;
            }
            $classes = [];
            foreach (array_slice(is_array($m['classes'] ?? null) ? array_values($m['classes']) : [], 0, 4) as $c) {
                $c = self::clean($c, 120);
                if ($c !== '') {
                    $classes[] = $c;
                }
            }
            $matches[] = [
                'name' => $name,
                'accuracy' => max(0, min(100, is_int($m['accuracy'] ?? null) ? $m['accuracy'] : 0)),
                'classes' => $classes,
                'cpe' => self::cleanCpes($m['cpe'] ?? []),
            ];
        }
        if ($matches !== []) {
            $out['os_matches'] = $matches;
        }
        $mac = is_string($h['mac'] ?? null) ? strtoupper($h['mac']) : '';
        if (preg_match('/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/', $mac)) {
            $out['mac'] = $mac;
            $vendor = self::clean($h['mac_vendor'] ?? '', 120);
            if ($vendor !== '') {
                $out['mac_vendor'] = $vendor;
            }
        }
        if (is_int($h['uptime'] ?? null) && $h['uptime'] > 0 && $h['uptime'] < 50 * 365 * 86400) {
            $out['uptime'] = $h['uptime'];
            $boot = self::clean($h['last_boot'] ?? '', 64);
            if ($boot !== '') {
                $out['last_boot'] = $boot;
            }
        }
        if (is_int($h['distance'] ?? null) && $h['distance'] >= 0 && $h['distance'] <= 255) {
            $out['distance'] = $h['distance'];
        }
        $info = self::cleanMap($h['info'] ?? [], self::MAX_INFO, self::MAX_INFO_VALUE, '/^[a-z][a-z0-9_]{0,31}$/', true);
        if ($info !== []) {
            $out['info'] = $info;
        }
        $scripts = self::cleanMap($h['scripts'] ?? [], self::MAX_SCRIPTS, self::MAX_SCRIPT_OUTPUT, '/^[a-z0-9][a-z0-9.\-]{0,47}$/', true);
        if ($scripts !== []) {
            $out['scripts'] = $scripts;
        }
        return self::fitHost($out);
    }

    /**
     * Ports whose JSON fits PORTS_BUDGET: raw script output goes first, then the other extras, then
     * product details. Only a list that still does not fit loses ports; callers then mark the
     * observation's ports incomplete, so the missing ones never count as closed.
     */
    public static function fitPorts(array $ports): array
    {
        $size = static fn (array $x): int => strlen((string) json_encode($x, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE));
        if ($size($ports) <= self::PORTS_BUDGET) {
            return $ports;
        }
        foreach ([['scripts'], ['info_long'], ['cpe', 'ostype', 'devicetype'], ['info']] as $drop) {
            foreach ($ports as &$p) {
                foreach ($drop as $k) {
                    if ($k === 'info_long' && isset($p['info'])) {
                        $p['info'] = array_map(static fn (string $v): string => mb_strlen($v) > 120 ? mb_substr($v, 0, 119) . '…' : $v, $p['info']);
                    } else {
                        unset($p[$k]);
                    }
                }
            }
            unset($p);
            if ($size($ports) <= self::PORTS_BUDGET) {
                return $ports;
            }
        }
        foreach ([['port', 'proto', 'service', 'product', 'version', 'extrainfo', 'seen_by', 'nodes', 'method', 'wrapped', 'banner'], ['port', 'proto', 'service', 'seen_by', 'nodes', 'wrapped']] as $keep) {
            $ports = array_map(static fn (array $p): array => array_intersect_key($p, array_flip($keep)), $ports);
            if ($size($ports) <= self::PORTS_BUDGET) {
                return $ports;
            }
        }
        $kept = [];
        $total = 2;
        foreach ($ports as $p) {
            $total += $size($p) + 1;
            if ($total > self::PORTS_BUDGET) {
                break;
            }
            $kept[] = $p;
        }
        return $kept;
    }

    private static function fitHost(array $h): array
    {
        $size = static fn (array $x): int => strlen((string) json_encode($x, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE));
        foreach (['scripts', 'info'] as $k) {
            if ($size($h) <= self::HOST_BUDGET) {
                break;
            }
            unset($h[$k]);
        }
        return $h;
    }

    /** The OS keys a host's own reports point at, most reliable first (see Scanner::detectOs). */
    public static function osHints(array $ports, array $host): array
    {
        $hints = [];
        foreach ($ports as $p) {
            foreach ($p['cpe'] ?? [] as $c) {
                if (str_starts_with($c, 'cpe:/o:')) {
                    $hints[] = $c;
                }
            }
            if (!empty($p['ostype'])) {
                $hints[] = $p['ostype'];
            }
            $hints[] = trim(($p['product'] ?? '') . ' ' . ($p['version'] ?? '') . ' ' . ($p['extrainfo'] ?? ''));
            foreach (['server', 'smb_os', 'upnp_server', 'ftp_system'] as $k) {
                if (!empty($p['info'][$k])) {
                    $hints[] = $p['info'][$k];
                }
            }
            if (!empty($p['info']['windows_version'])) {
                $hints[] = 'windows';
            }
        }
        foreach (['smb_os', 'upnp_server'] as $k) {
            if (!empty($host['info'][$k])) {
                $hints[] = $host['info'][$k];
            }
        }
        return $hints;
    }
}
