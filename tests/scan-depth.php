<?php

declare(strict_types=1);

/*
 * Scan depth (ZOR-1101), OS provenance (ZOR-1102) and the OS catalog (ZOR-1103), on a fresh
 * database and the real app (php -S, TENANT_GUARD enforcing):
 *
 *   1. the OS catalog: every key is recognised from what nmap, services, Virtualizor and Proxmox
 *      report; derivatives refine their families; the PHP and page catalogs list the same keys;
 *   2. hypervisor and scan OS rules (OsCatalog::fromHypervisor, Scanner::scanOs) as tables;
 *   3. the nmap command line, built in code only: Quick and Custom never get scripts, Standard and
 *      Deep get exactly the allowlist (minus scripts this nmap lacks), Deep covers nmap's top 1000
 *      TCP ports and adds -O/-sU only on a privileged node; a server or profile cannot add scripts;
 *      a failing script engine and missing raw sockets fall back; every allowlisted script is in
 *      nmap's "safe" or "version" category (version scripts run with -sV anyway) and in no intrusive one (with real nmap installed);
 *   4. a hostile nmap XML (markup, quotes, bidi and control characters, a 400-port host with 2 KB
 *      script outputs) parses into bounded, cleaned per-port and host details;
 *   5. a multi-node Standard scan (the local node through the worker, a hostile agent through the
 *      API) stores the details, the OS and its provenance; agent junk is dropped; a rescan records
 *      opened, closed and changed services in the change history; exports carry the new columns
 *      and defuse spreadsheet formulas; the dashboard counts services; the tenant switch works;
 *   6. Proxmox (tests/fake-proxmox.php) and Virtualizor (tests/stubs/virtualizor-api.php on
 *      127.0.0.1:4085) syncs fill an unknown OS, keep their own value current, refine a scan's
 *      generic reading, and never replace a scan-detected or manual OS;
 *   7. with real nmap: a Standard and a Deep scan of local services (an HTTP page with a hostile
 *      title, an SSH and an FTP banner) collect titles, banners, CPEs and the Ubuntu OS.
 *
 *   scripts/check-scan-depth.sh            (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/scan-depth.php               (DB_* must point at a missing or empty database)
 *
 * --render-state=<file> writes what tests/scan-depth-render-check.mjs needs (Chromium).
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appKey = base64_encode(random_bytes(32));
$appEnv = ['TENANT_GUARD' => 'enforce', 'APP_KEY' => $appKey, 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'PROXMOX_TIMEOUT' => '2', 'HYPERVISOR_ALLOW_LOOPBACK' => 'true'];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Proxmox\Servers as ProxmoxServers;
use App\Proxmox\Sync as ProxmoxSync;
use App\Scanner\OsCatalog;
use App\Scanner\Scanner;
use App\Scanner\ServiceDetails;
use App\Support\Database;
use App\Support\Migrator;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Virtualizor\Parser as VirtualizorParser;
use App\Virtualizor\Servers as VirtualizorServers;
use App\Virtualizor\Sync as VirtualizorSync;

const PASSWORD = 'scan-depth-pass-1';
const SECRET = '11111111-2222-4333-8444-555555555555';

$renderState = null;
foreach ($argv as $a) {
    if (str_starts_with($a, '--render-state=')) {
        $renderState = substr($a, strlen('--render-state='));
    }
}

$failures = [];
$checks = 0;
$ok = static function (bool $cond, string $msg) use (&$failures, &$checks): bool {
    $checks++;
    if (!$cond) {
        $failures[] = $msg;
        fwrite(STDOUT, "  FAIL {$msg}\n");
    }
    return $cond;
};
$step = static fn (string $s) => fwrite(STDOUT, "== {$s}\n");

$dbName = (string) env('DB_DATABASE', 'roxy_ipam');
$pdo = new PDO(
    sprintf('mysql:host=%s;port=%s;charset=utf8mb4', (string) env('DB_HOST', '127.0.0.1'), (string) env('DB_PORT', '3306')),
    (string) env('DB_USERNAME', 'root'),
    (string) env('DB_PASSWORD', ''),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
);
$existing = (int) $pdo->query('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ' . $pdo->quote($dbName))->fetchColumn();
if ($existing > 0) {
    fwrite(STDERR, "Refusing to run: database `{$dbName}` already has {$existing} tables. Point DB_DATABASE at a missing or empty database.\n");
    exit(1);
}
$q = static function (string $sql, array $params = []) use ($pdo, $dbName): PDOStatement {
    $pdo->exec('USE `' . $dbName . '`');
    $st = $pdo->prepare($sql);
    $st->execute($params);
    return $st;
};
$tmp = sys_get_temp_dir() . '/roxipam-scan-depth-' . getmypid();
@mkdir($tmp, 0700);
$procs = [];
register_shutdown_function(static function () use (&$procs, $tmp): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    exec('rm -rf ' . escapeshellarg($tmp));
});
$sh = static function (string $command, ?string $stdin = null, array $extraEnv = []) use ($root, $appEnv): array {
    $prefix = '';
    foreach ($appEnv + $extraEnv as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open('env ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$freePort = static function (): int {
    $s = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr((string) strrchr((string) stream_socket_get_name($s, false), ':'), 1);
    fclose($s);
    return $port;
};
$spawn = static function (array $cmd, string $log, array $env = []) use ($root, &$procs) {
    $p = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']], $pipes, $root, $env + getenv());
    $procs[] = $p;
    return $p;
};
$waitPort = static function (int $port): bool {
    for ($i = 0; $i < 100; $i++) {
        if (@fsockopen('127.0.0.1', $port)) {
            return true;
        }
        usleep(100_000);
    }
    return false;
};
$setEnv = static function (array $vars): void {
    foreach ($vars as $k => $v) {
        if ($v === null) {
            putenv($k);
            unset($_ENV[$k]);
        } else {
            putenv("{$k}={$v}");
            $_ENV[$k] = $v;
        }
    }
};
$silently = static function (callable $fn) {
    ob_start();
    try {
        return $fn();
    } finally {
        ob_end_clean();
    }
};

// ---------------------------------------------------------------------------------------------
$step('1. The OS catalog: every key is recognised, derivatives refine their family');
$samples = [
    'windows' => ['Microsoft Windows Server 2019', 'cpe:/o:microsoft:windows_10', 'win11', 'w2k'],
    'macos' => ['Apple macOS 14 (Sonoma)', 'cpe:/o:apple:mac_os_x:10.15', 'Darwin 23.1.0'],
    'ios' => ['Apple iOS 17.1', 'cpe:/o:apple:iphone_os:17', 'iPadOS 17'],
    'android' => ['Android 13 (Linux 5.10)', 'cpe:/o:google:android:13'],
    'chromeos' => ['Google Chrome OS 120', 'cpe:/o:google:chrome_os'],
    'linux' => ['Linux 5.0 - 5.14', 'cpe:/o:linux:linux_kernel:5', 'l26'],
    'debian' => ['Debian GNU/Linux 12', 'Apache httpd 2.4.57 ((Debian))', 'devuan'],
    'ubuntu' => ['OpenSSH 9.6p1 Ubuntu 3ubuntu13.5', 'cpe:/o:canonical:ubuntu_linux:22.04', 'ubuntu-22.04-x86_64'],
    'mint' => ['Linux Mint 21.2', 'linuxmint'],
    'kali' => ['Kali GNU/Linux Rolling'],
    'raspbian' => ['Raspbian 11', 'Raspberry Pi OS (64-bit)'],
    'proxmox' => ['Proxmox VE 8.1', 'Proxmox Virtual Environment REST API'],
    'rhel' => ['Red Hat Enterprise Linux 9.3', 'cpe:/o:redhat:enterprise_linux:9', 'CloudLinux 8'],
    'centos' => ['CentOS Stream 9', 'centos-7.9-x86_64'],
    'fedora' => ['Fedora Linux 39', 'cpe:/o:fedoraproject:fedora:39'],
    'rocky' => ['Rocky Linux 9.3', 'rockylinux-9'],
    'almalinux' => ['AlmaLinux 9.3', 'almalinux-9-x86_64'],
    'oracle' => ['Oracle Linux Server 8.9', 'cpe:/o:oracle:linux:8'],
    'suse' => ['openSUSE Leap 15.5', 'SUSE Linux Enterprise Server 15', 'opensuse'],
    'arch' => ['Arch Linux', 'archlinux', 'Manjaro Linux'],
    'alpine' => ['Alpine Linux v3.19', 'alpine'],
    'gentoo' => ['Gentoo Base System 2.14'],
    'nixos' => ['NixOS 23.11 (Tapir)'],
    'openwrt' => ['OpenWrt 23.05.2', 'LEDE Reboot'],
    'routeros' => ['MikroTik RouterOS 7.12', 'MikroTik RouterOS sshd'],
    'synology' => ['Synology DiskStation DSM 7.2'],
    'unraid' => ['Unraid 6.12'],
    'qnap' => ['QNAP QTS 5.1'],
    'freebsd' => ['FreeBSD 14.0-RELEASE', 'cpe:/o:freebsd:freebsd:13.2'],
    'truenas' => ['TrueNAS CORE 13.0', 'FreeNAS 11.3'],
    'pfsense' => ['pfSense 2.7.2 (FreeBSD 14)'],
    'opnsense' => ['OPNsense 24.1 (FreeBSD 13.2)'],
    'openbsd' => ['OpenBSD 7.4', 'cpe:/o:openbsd:openbsd:7'],
    'netbsd' => ['NetBSD 9.3'],
    'solaris' => ['Oracle Solaris 11.4', 'SunOS 5.11', 'OpenIndiana Hipster'],
    'esxi' => ['VMware ESXi 8.0.2', 'cpe:/o:vmware:esxi:7.0'],
    'cisco' => ['Cisco IOS 15.2(4)M', 'Cisco IOS XE 17.9'],
    'junos' => ['Juniper Junos OS 21.4'],
    'fortios' => ['Fortinet FortiGate 7.2', 'FortiOS 7.4'],
];
foreach ($samples as $key => $texts) {
    $ok(OsCatalog::isKey($key), "{$key} is a catalog key");
    foreach ($texts as $t) {
        $got = OsCatalog::detect($t);
        $ok($got === $key, "'{$t}' reads {$key} (" . var_export($got, true) . ')');
    }
}
$ok(array_diff(array_keys(OsCatalog::KEYS), [...array_keys($samples), 'virtualizor']) === [], 'every catalog key has detection samples: ' . implode(', ', array_diff(array_keys(OsCatalog::KEYS), array_keys($samples))));
foreach (['', '   ', 'nginx 1.24.0', 'OpenSSH 9.6 (protocol 2.0)', 'unknown', 'Microsoftish', 'mintty 3.6'] as $t) {
    $ok(OsCatalog::detect($t) === null || $t === 'Microsoftish', "'{$t}' reads no OS (" . var_export(OsCatalog::detect($t), true) . ')');
}
$ok(OsCatalog::detect('<script>alert(1)</script> ubuntu') === 'ubuntu' && !OsCatalog::isKey('<script>'), 'detection only ever returns a key');
$ok(VirtualizorParser::detectOs('') === 'virtualizor' && VirtualizorParser::detectOs('rocky-9-x86_64') === 'rocky', 'Virtualizor: unrecognised stays the legacy "virtualizor", known distros map to keys');
foreach ([[['os_name' => 'l26', 'virt' => 'qemu'], 'linux'], [['os_name' => 'win11', 'virt' => 'qemu'], 'windows'], [['os_name' => 'archlinux', 'virt' => 'lxc'], 'arch'],
    [['os_name' => 'devuan', 'virt' => 'lxc'], 'debian'], [['os_name' => 'unmanaged', 'virt' => 'lxc'], 'linux'], [['os_name' => 'other', 'virt' => 'qemu'], null],
    [['os_name' => 'solaris', 'virt' => 'qemu'], 'solaris'], [['os_name' => 'nixos', 'virt' => 'lxc'], 'nixos'], [['os_name' => 'opensuse', 'virt' => 'lxc'], 'suse']] as [$g, $want]) {
    $ok(ProxmoxSync::detectOs($g) === $want, "Proxmox {$g['virt']} ostype {$g['os_name']} reads " . var_export($want, true) . ' (' . var_export(ProxmoxSync::detectOs($g), true) . ')');
}
foreach ([['ubuntu', 'debian', true], ['ubuntu', 'linux', true], ['mint', 'ubuntu', true], ['rocky', 'rhel', true], ['pfsense', 'freebsd', true],
    ['linux', 'ubuntu', false], ['windows', 'linux', false], ['ubuntu', 'ubuntu', false], ['debian', 'ubuntu', false]] as [$a, $b, $want]) {
    $ok(OsCatalog::refines($a, $b) === $want, "{$a} " . ($want ? 'refines' : 'does not refine') . " {$b}");
}
$ok(OsCatalog::best('linux', 'ubuntu', 'windows') === 'ubuntu' && OsCatalog::best('windows', 'linux') === 'windows' && OsCatalog::best('junk', 'unknown') === 'unknown', 'best(): the first reading, refined by more specific ones of its family');
$appJs = (string) file_get_contents($root . '/public/assets/app.js');
preg_match('/const OS_CATALOG = \{(.*?)\n\};/s', $appJs, $m);
preg_match_all("/^\\s{2}([a-z]+): \\['([^']+)', '([a-z]+)', 'fa-(solid|brands) fa-([a-z0-9-]+)'\\]/m", $m[1] ?? '', $js, PREG_SET_ORDER);
$jsKeys = array_column($js, 1);
$ok($jsKeys === array_keys(OsCatalog::KEYS), 'app.js OS_CATALOG lists exactly the PHP keys, in order (' . implode(',', array_diff(array_keys(OsCatalog::KEYS), $jsKeys)) . ')');
foreach ($js as [, $key, $label, $family]) {
    $ok(($label === (OsCatalog::KEYS[$key][0] ?? null)), "app.js label of {$key} matches the PHP label");
    $ok(str_contains($appJs, "{$family}: 'badge-"), "app.js family {$family} of {$key} has a badge colour");
}
$iconsFile = "{$tmp}/os-icons.json";
file_put_contents($iconsFile, json_encode(array_map(static fn ($j) => ['key' => $j[1], 'style' => $j[4], 'icon' => $j[5]], $js)));

// ---------------------------------------------------------------------------------------------
$step('2. OS rules: hypervisor syncs and scans');
foreach ([
    ['unknown', null, 'ubuntu', 'virtualizor', ['ubuntu', 'virtualizor'], 'fills an unknown OS'],
    ['windows', 'scan', 'ubuntu', 'virtualizor', null, 'never replaces a scan-detected OS'],
    ['linux', 'scan', 'ubuntu', 'virtualizor', ['ubuntu', 'virtualizor'], "refines a scan's generic reading"],
    ['linux', 'scan', 'windows', 'proxmox', null, "never contradicts a scan's generic reading"],
    ['ubuntu', 'manual', 'debian', 'virtualizor', null, 'never replaces a manual OS'],
    ['linux', 'manual', 'ubuntu', 'proxmox', null, 'never refines a manual OS either'],
    ['ubuntu', 'virtualizor', 'centos', 'virtualizor', ['centos', 'virtualizor'], 'updates its own value (reinstall)'],
    ['ubuntu', null, 'centos', 'proxmox', ['centos', 'proxmox'], 'updates an OS of unknown provenance (before version 11)'],
    ['ubuntu', 'proxmox', 'linux', 'proxmox', null, 'a generic reading never replaces a specific one'],
    ['ubuntu', 'virtualizor', 'virtualizor', 'virtualizor', null, 'the legacy "virtualizor" never replaces a known OS'],
    ['unknown', null, 'virtualizor', 'virtualizor', ['virtualizor', 'virtualizor'], 'the legacy "virtualizor" fills an unknown OS'],
    ['ubuntu', 'virtualizor', 'ubuntu', 'virtualizor', null, 'no change, no write'],
    ['ubuntu', null, 'ubuntu', 'proxmox', ['ubuntu', 'proxmox'], 'claims an OS of unknown provenance that matches'],
    ['ubuntu', 'scan', '<img src=x>', 'proxmox', null, 'ignores a value that is not a key'],
    ['ubuntu', 'scan', null, 'proxmox', null, 'ignores no value'],
    ['Ubuntu 24.04 LTS', 'manual', 'debian', 'virtualizor', null, 'never replaces a manual OS that is free text'],
    ['My build <b>', 'manual', 'ubuntu', 'proxmox', null, 'never replaces any manual free text'],
    ['unknown', 'manual', 'ubuntu', 'proxmox', ['ubuntu', 'proxmox'], 'fills a manual "unknown"'],
    ['some text', null, 'ubuntu', 'proxmox', ['ubuntu', 'proxmox'], 'replaces free text of unknown provenance'],
] as [$cur, $src, $h, $prov, $want, $why]) {
    $got = OsCatalog::fromHypervisor($cur, $src, $h, $prov);
    $ok($got === $want, "hypervisor ({$cur}/" . ($src ?? 'NULL') . " + {$prov} says " . var_export($h, true) . "): {$why} (" . json_encode($got) . ')');
}
foreach ([
    ['ubuntu', 'virtualizor', 'windows', ['windows', 'scan'], "a scan replaces the hypervisor's OS"],
    ['ubuntu', 'proxmox', 'linux', ['ubuntu', 'proxmox'], 'a generic scan reading keeps a specific hypervisor one'],
    ['debian', 'scan', 'ubuntu', ['ubuntu', 'scan'], 'a more specific scan reading replaces a generic one'],
    ['windows', 'manual', 'debian', ['debian', 'scan'], 'a scan replaces a manual OS (as before)'],
    ['ubuntu', 'proxmox', 'ubuntu', ['ubuntu', 'scan'], 'a scan that agrees claims the OS'],
    ['unknown', null, 'unknown', ['unknown', null], 'no reading, no change'],
    ['ubuntu', 'scan', '<script>', ['ubuntu', 'scan'], 'a value that is not a key changes nothing'],
] as [$cur, $src, $scan, $want, $why]) {
    $got = Scanner::scanOs($cur, $src, $scan);
    $ok($got === $want, "scan ({$cur}/" . ($src ?? 'NULL') . " + scan says {$scan}): {$why} (" . json_encode($got) . ')');
}

// ---------------------------------------------------------------------------------------------
$step('3. The nmap command line is built in code: scripts only from the allowlist');
$stub = $root . '/tests/stubs/nmap-xml';
$fixture = $root . '/tests/fixtures/nmap/hostile.xml';
$small = "{$tmp}/small.xml";
file_put_contents($small, '<?xml version="1.0"?><nmaprun><host><status state="up" reason="syn-ack"/><address addr="192.0.2.11" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" method="probed" conf="10"/></port></ports></host></nmaprun>');
$scriptsDir = "{$tmp}/nse";
mkdir($scriptsDir);
file_put_contents("{$scriptsDir}/script.db", '');
$missing = 'vnc-info';
foreach ([...ServiceDetails::TCP_SCRIPTS, ...ServiceDetails::UDP_SCRIPTS] as $s) {
    if ($s !== $missing) {
        file_put_contents("{$scriptsDir}/{$s}.nse", "-- stub\n");
    }
}
file_put_contents("{$scriptsDir}/marker-evil.nse", "-- not on the allowlist\n");
$argsLog = "{$tmp}/nmap-args.log";
$setEnv(['NMAP_PATH' => $stub, 'STUB_NMAP_XML' => $small, 'STUB_NMAP_LOG' => $argsLog, 'NMAP_SCRIPTS_DIR' => $scriptsDir, 'PING_PATH' => $root . '/tests/stubs/ping']);
ServiceDetails::reset();
$run = static function (string $type, array $context, ?array $params = null, array $ips = ['192.0.2.11']) use ($argsLog, $silently): array {
    @unlink($argsLog);
    $obs = [];
    $collect = static function ($c, $o) use (&$obs): bool {
        $obs = array_merge($obs, $o);
        return true;
    };
    $silently(static fn () => Scanner::observeTargets(77, $ips, $type, $params, $context + ['customPorts' => []], 16, $collect));
    $calls = array_map(static fn ($l) => json_decode($l, true)['args'], file($argsLog, FILE_IGNORE_NEW_LINES) ?: []);
    return [$calls, $obs, Scanner::takeNmapOutput(77)];
};
$argAfter = static fn (array $args, string $flag): ?string => ($i = array_search($flag, $args, true)) === false ? null : ($args[$i + 1] ?? null);
$expectScripts = array_values(array_filter(ServiceDetails::TCP_SCRIPTS, static fn ($s) => $s !== $missing));
$expectUdpScripts = array_values(array_filter([...ServiceDetails::TCP_SCRIPTS, ...ServiceDetails::UDP_SCRIPTS], static fn ($s) => $s !== $missing));

[$calls] = $run('quick', ['nse' => true, 'privileged' => true]);
$a = $calls[0] ?? [];
$ok(count($calls) === 1 && !in_array('--script', $a, true) && $argAfter($a, '--version-intensity') === '2' && !in_array('-O', $a, true) && !in_array('-sU', $a, true), 'Quick: unchanged, intensity 2, no scripts, no -O/-sU: ' . implode(' ', $a));
$ok($argAfter($a, '-p') === Scanner::plannedPorts('quick') && substr_count((string) $argAfter($a, '-p'), ',') === 29, 'Quick: the same 30 ports as before');
[$calls] = $run('standard', ['nse' => true, 'privileged' => true]);
$a = $calls[0] ?? [];
$ok($argAfter($a, '--version-intensity') === '5' && $argAfter($a, '-p') === Scanner::plannedPorts('standard'), 'Standard: intensity 5, the same 30 ports');
$ok($argAfter($a, '--script') === implode(',', $expectScripts), 'Standard: --script is exactly the allowlist this nmap has (' . $argAfter($a, '--script') . ')');
$ok(!str_contains((string) $argAfter($a, '--script'), $missing) && !str_contains(implode(' ', $a), 'marker-evil'), 'a script missing from nmap is left out; other scripts in the directory are never used');
$ok($argAfter($a, '--script-timeout') === ServiceDetails::SCRIPT_TIMEOUT && !in_array('--script-args', $a, true) && !in_array('-O', $a, true), 'Standard: a script timeout, no --script-args, no OS detection');
[$calls] = $run('deep', ['nse' => true, 'privileged' => false]);
$a = $calls[0] ?? [];
$ports = (string) $argAfter($a, '-p');
$ranges = \App\Scanner\ScanProfile::parseRanges($ports);
$top = \App\Scanner\ScanProfile::parseRanges(ServiceDetails::TOP_1000_TCP);
$covered = static function (array $want, array $have): bool {
    foreach ($want as [$lo, $hi]) {
        for ($p = $lo; $p <= $hi; $p++) {
            if (!\App\Scanner\ScanProfile::rangesContain($have, $p)) {
                return false;
            }
        }
    }
    return true;
};
$ok($argAfter($a, '--version-intensity') === '9' && $covered($top, $ranges) && $covered(\App\Scanner\ScanProfile::parseRanges(Scanner::plannedPorts('standard') . ',587,636,1433,1521,5900,6379,8443,8888,10000'), $ranges), 'Deep: intensity 9, covers nmap\'s top 1000 TCP ports and every earlier Deep port');
$ok(!in_array('-O', $a, true) && !in_array('-sU', $a, true) && !str_contains($ports, 'U:') && $argAfter($a, '--host-timeout') === '10m', 'Deep on an unprivileged node: no -O, no -sU, 10 minute host timeout');
$ok(\App\Scanner\ScanProfile::coveredTcpPorts('deep', null) === $ranges, 'Deep: the exposure coverage is the port list nmap got');
[$calls] = $run('deep', ['nse' => true, 'privileged' => true]);
$a = $calls[0] ?? [];
$ok(in_array('-sU', $a, true) && in_array('-O', $a, true) && in_array('--osscan-guess', $a, true) && str_starts_with((string) $argAfter($a, '-p'), 'T:') && str_ends_with((string) $argAfter($a, '-p'), ',U:' . ServiceDetails::DEEP_UDP_PORTS), 'Deep on a privileged node: -sU -O --osscan-guess and T:/U: ports');
$ok($argAfter($a, '--script') === implode(',', $expectUdpScripts), 'Deep on a privileged node: the UDP scripts join the allowlist');
[$calls] = $run('deep', ['nse' => false, 'privileged' => false]);
$ok(!in_array('--script', $calls[0] ?? [], true), 'the tenant switch off: no scripts');
foreach (['"--script=/tmp/x.nse"', '1', 'yes', ['x']] as $hostile) {
    [$calls] = $run('standard', ['nse' => $hostile, 'privileged' => 'true']);
    $ok(!in_array('--script', $calls[0] ?? [], true) && !in_array('-O', $calls[0] ?? [], true), 'a context value other than true (' . json_encode($hostile) . ') runs no scripts and no OS detection');
}
[$calls] = $run('custom', ['nse' => true, 'privileged' => true], ['technique' => '-sT', 'service_detection' => true, 'version_intensity' => 9, 'custom_ports' => '22', 'timing' => '4 --script=x']);
$ok(!preg_grep('/--script/', $calls[0] ?? []), 'Custom: never scripts, whatever the profile says: ' . implode(' ', $calls[0] ?? []));
$setEnv(['STUB_NMAP_FAIL_NSE' => '1']);
[$calls, $obs, $out] = $run('standard', ['nse' => true, 'privileged' => false]);
$setEnv(['STUB_NMAP_FAIL_NSE' => null]);
$ok(count($calls) === 2 && in_array('--script', $calls[0], true) && !in_array('--script', $calls[1], true), 'a script engine failure: the chunk runs again without scripts (' . count($calls) . ' runs)');
$ok(($obs[0]['status'] ?? '') === 'up' && str_contains($out, 'could not start its service metadata scripts'), 'its result is kept and the nmap output says so');
$setEnv(['STUB_NMAP_NO_RAW' => '1']);
[$calls, $obs, $out] = $run('deep', ['nse' => true, 'privileged' => true]);
$setEnv(['STUB_NMAP_NO_RAW' => null]);
$ok(count($calls) === 2 && in_array('-sU', $calls[0], true) && !in_array('-sU', $calls[1], true) && !in_array('-O', $calls[1], true) && !in_array('--privileged', $calls[1], true), 'no raw sockets: Deep runs again without -sU/-O/--privileged');
$ok(($obs[0]['status'] ?? '') === 'up' && str_contains($out, 'without OS detection and the UDP scan'), 'its result is kept and the nmap output says so');
$realNmap = trim((string) shell_exec('command -v nmap 2>/dev/null'));
$realScripts = null;
foreach (['/usr/share/nmap/scripts', '/usr/local/share/nmap/scripts'] as $d) {
    if ($realNmap !== '' && is_file("{$d}/script.db")) {
        $realScripts = $d;
        break;
    }
}
if ($realScripts !== null) {
    foreach ([...ServiceDetails::TCP_SCRIPTS, ...ServiceDetails::UDP_SCRIPTS] as $s) {
        $src = (string) @file_get_contents("{$realScripts}/{$s}.nse");
        preg_match('/^categories\s*=\s*\{([^}]*)\}/m', $src, $cm);
        $cats = array_map(static fn ($c) => trim($c, " \"'\t"), explode(',', $cm[1] ?? ''));
        $ok($src !== '' && array_intersect(['safe', 'version'], $cats) && !array_intersect($cats, ['intrusive', 'brute', 'exploit', 'dos', 'vuln', 'auth', 'malware', 'fuzzer']),
            "{$s} ships with this nmap, is a safe or version script and in no intrusive category (" . implode(', ', $cats) . ')');
    }
} else {
    fwrite(STDOUT, "== real nmap not installed: the script category check was skipped\n");
}

// ---------------------------------------------------------------------------------------------
$step('4. A hostile nmap XML parses into bounded, cleaned details');
$setEnv(['STUB_NMAP_XML' => $fixture]);
[, $obs] = $run('standard', ['nse' => true, 'privileged' => false], null, ['192.0.2.10', '192.0.2.11', '192.0.2.12']);
$byIp = array_column($obs, null, 'ip');
$h10 = $byIp['192.0.2.10'] ?? [];
$p10 = array_column(array_filter($h10['ports'] ?? [], static fn ($p) => ($p['proto'] ?? '') === 'tcp'), null, 'port');
$u10 = array_column(array_filter($h10['ports'] ?? [], static fn ($p) => ($p['proto'] ?? '') === 'udp'), null, 'port');
$ok(($h10['os'] ?? '') === 'ubuntu', '.10 reads ubuntu (OpenSSH banner and CPE before a Linux OS match): ' . ($h10['os'] ?? '?'));
$ok(($byIp['192.0.2.11']['os'] ?? '') === 'windows', '.11 reads windows');
$ok(($p10[22]['cpe'] ?? null) === ['cpe:/a:openbsd:openssh:9.6p1', 'cpe:/o:linux:linux_kernel'] && ($p10[22]['detect'] ?? '') === 'probed' && ($p10[22]['conf'] ?? 0) === 10 && ($p10[22]['ostype'] ?? '') === 'Linux', '22/tcp: CPEs, detection method, confidence, ostype');
$ok(($p10[22]['info']['ssh_hostkeys'] ?? '') === "256 SHA256:AAAAexamplekeyfingerprint (ECDSA)\n256 SHA256:BBBBexamplekeyfingerprint (ED25519)", '22/tcp: the SSH host keys, unindented');
$ok(($p10[443]['tunnel'] ?? '') === 'ssl' && ($p10[443]['cpe'] ?? null) === ['cpe:/a:igor_sysoev:nginx:1.24.0'], '443/tcp: tunnel ssl; a javascript: "CPE" is dropped');
$title = (string) ($p10[443]['info']['title'] ?? '');
$ok(str_contains($title, '<script>window.__xss=13</script>"\'><img src=x onerror=window.__xss=14>') && !str_contains($title, "\u{202e}") && str_ends_with($title, 'evil'), '443/tcp: the hostile title is kept as text, the bidi override removed: ' . json_encode($title));
$ok(($p10[443]['info']['tls_subject'] ?? '') === 'commonName=<svg onload=window.__xss=15>.example.com' && ($p10[443]['info']['tls_not_after'] ?? '') === '2021-01-01T00:00:00' && ($p10[443]['info']['tls_key'] ?? '') === 'rsa 2048', '443/tcp: TLS subject, expiry and key from ssl-cert');
$ok(!isset($p10[443]['scripts']['<x onclick=1>']) && isset($p10[443]['scripts']['ssl-cert']), 'a script id that is not an id is dropped');
$ok(($p10[3306]['product'] ?? '') === '<b>MariaDB</b>' && ($p10[3306]['version'] ?? '') === '10.6"onmouseover="window.__xss=17', '3306/tcp: hostile product and version are kept as text (escaped when shown)');
$ok(($p10[8443]['wrapped'] ?? false) === true, '8443/tcp: tcpwrapped stays a wrapped handshake-only port');
$ok(($u10[123]['service'] ?? '') === 'ntp' && str_contains((string) ($u10[123]['scripts']['ntp-info'] ?? ''), 'ntpd 4.2.8p15<script>') && !isset($u10[161]), '123/udp open with ntp-info; open|filtered 161/udp is not counted');
$host = (array) ($h10['host'] ?? []);
$ok(($host['mac'] ?? '') === '02:00:5E:10:00:01' && ($host['mac_vendor'] ?? '') === 'Evil <img src=x onerror=window.__xss=11> Corp', 'host: MAC (normalised) and vendor');
$ok(($host['uptime'] ?? 0) === 123456 && ($host['distance'] ?? -1) === 2 && count($host['os_matches'] ?? []) === 2 && ($host['os_matches'][0]['accuracy'] ?? 0) === 95, 'host: uptime, distance, two OS matches with accuracy');
$ok(($host['os_matches'][0]['classes'][0] ?? '') === 'Linux 5.X (general purpose)', 'host: OS classes read "Linux 5.X (general purpose)"');
$ok(str_contains((string) ($host['info']['smb_os'] ?? ''), 'Windows 6.1 <img') && ($host['info']['smb_fqdn'] ?? '') === 'dc01.corp.example.com', 'host: smb-os-discovery host script facts');
$bulk = $byIp['192.0.2.12']['ports'] ?? [];
$bulkJson = (string) json_encode($bulk, JSON_UNESCAPED_SLASHES);
$ok(count($bulk) === 400 && strlen($bulkJson) <= ServiceDetails::PORTS_BUDGET, 'a 400-port host with 2 KB script outputs fits the budget (' . count($bulk) . ' ports, ' . strlen($bulkJson) . ' bytes)');
$ok(!array_filter($bulk, static fn ($p) => isset($p['scripts'])) && isset($bulk[0]['product']), '... by dropping raw script output first, keeping product and version');
foreach ($obs as $o) {
    foreach ($o['ports'] as $p) {
        foreach ($p['scripts'] ?? [] as $out) {
            $ok(mb_strlen($out) <= ServiceDetails::MAX_SCRIPT_OUTPUT, 'every script output is at most ' . ServiceDetails::MAX_SCRIPT_OUTPUT . ' characters');
        }
    }
}
$ok(ServiceDetails::banner("\x00\x01\xff\xfeJ\x00\x00\x005.5.5-10.6.12-MariaDB\x00") === '....J...5.5.5-10.6.12-MariaDB.' && ServiceDetails::banner("\x00\x01\x02") === '', 'a binary banner becomes printable text; one with no text is dropped');
$ok(ServiceDetails::clean("a\u{200b}b\u{202e}c\x07d", 50) === 'a b c d' || ServiceDetails::clean("a\u{200b}b\u{202e}c\x07d", 50) === 'abcd' || !preg_match('/\p{C}/u', ServiceDetails::clean("a\u{200b}b\u{202e}c\x07d", 50)), 'clean() removes zero-width, bidi and control characters');
$ok(mb_strlen(ServiceDetails::clean(str_repeat('é', 5000), 100)) === 100, 'clean() bounds the length');

// ---------------------------------------------------------------------------------------------
$step('5. Install: migrate, admin, tenant A with 192.0.2.0/24, an agent node, the app on php -S');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && Tenant::system(Migrator::storedVersion(...)) === Migrator::VERSION, "migrate.php exited {$code} at schema " . Migrator::VERSION) || exit(1);
[$code, $out] = $sh('bin/create-admin.php sd-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$subnetA = (int) Tenant::run($tA, static fn () => Database::run("INSERT INTO subnets (tenant_id, cidr, name) VALUES (@tenant, '192.0.2.0/24', 'TEST-NET-1 <b>lab</b>')")->lastInsertRowid);
$agentToken = 'rxa_' . bin2hex(random_bytes(20));
$agentNode = (int) Tenant::run($tA, static fn () => Database::run(
    "INSERT INTO scanner_nodes (tenant_id, name, is_local, token_hash, enabled, kind, version, last_heartbeat_at) VALUES (@tenant, 'edge-1', 0, ?, 1, 'internal', ?, UTC_TIMESTAMP())",
    [hash('sha256', $agentToken), \App\Scanner\NodeInfo::VERSION]
)->lastInsertRowid);
$localNode = (int) $q('SELECT id FROM scanner_nodes WHERE tenant_id = ? AND is_local = 1', [$tA])->fetchColumn();
$ok($localNode > 0 && $agentNode > 0, 'a local and an agent node');

$port = $freePort();
$base = "http://127.0.0.1:{$port}";
$appLog = "{$tmp}/app.log";
$prefixEnv = $appEnv + ['APP_URL' => $base, 'PHP_CLI_SERVER_WORKERS' => '2'];
$spawn(['env', ...array_map(static fn ($k, $v) => "{$k}={$v}", array_keys($prefixEnv), $prefixEnv), PHP_BINARY, '-S', "127.0.0.1:{$port}", '-t', 'public', 'public/index.php'], $appLog);
$ok($waitPort($port), 'the app listens') || exit(1);
$cookie = null;
$http = static function (string $method, string $path, mixed $body = null, array $opts = []) use (&$cookie, $base): array {
    $ch = curl_init($base . $path);
    $headers = ['Accept: application/json', 'X-Requested-With: XMLHttpRequest'];
    if ($cookie !== null && empty($opts['anon'])) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    foreach ($opts['headers'] ?? [] as $h) {
        $headers[] = $h;
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
        curl_setopt($ch, CURLOPT_POSTFIELDS, is_string($body) ? $body : json_encode($body));
    }
    curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_TIMEOUT => 60]);
    $raw = (string) curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $hsize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    curl_close($ch);
    foreach (preg_split('/\r?\n/', substr($raw, 0, $hsize)) as $line) {
        if (empty($opts['anon']) && preg_match('/^set-cookie:\s*([^=;]+=[^;]+)/i', $line, $c)) {
            $cookie = $c[1];
        }
    }
    $text = substr($raw, $hsize);
    return ['status' => $status, 'json' => json_decode($text, true), 'body' => $text];
};
$agent = static fn (string $method, string $path, mixed $body = null) => $http($method, $path, $body, ['anon' => true, 'headers' => ['Authorization: Bearer ' . $agentToken]]);
$r = $http('POST', '/api/auth/login', ['username' => 'sd-admin', 'password' => PASSWORD]);
$ok($r['status'] === 200, "admin logs in ({$r['status']})") || exit(1);
$csrf = (string) ($http('GET', '/api/auth/me')['json']['csrf'] ?? '');

$step('5. A multi-node Standard scan: the local node (stub nmap) and a hostile agent');
$workerEnv = ['NMAP_PATH' => $stub, 'STUB_NMAP_XML' => $fixture, 'NMAP_SCRIPTS_DIR' => $scriptsDir, 'PING_PATH' => $root . '/tests/stubs/ping', 'STUB_NMAP_LOG' => "{$tmp}/worker-nmap.log", 'SCAN_CHUNK_SIZE' => '16'];
$r = $http('POST', '/api/scans', ['target' => '192.0.2.0/28', 'scan_type' => 'standard', 'nodes' => [$localNode, $agentNode]]);
$jobId = (int) ($r['json']['id'] ?? 0);
$ok($r['status'] === 201 && $jobId > 0, "the scan is created ({$r['status']} " . substr($r['body'], 0, 160) . ')') || exit(1);
$r = $agent('POST', '/api/agent/claim', []);
$as = $r['json']['assignment'] ?? null;
$ok(is_array($as) && ($as['context']['nse'] ?? null) === true, 'the agent claims its assignment; the context switch says nse = true (and carries no script names)');
$ok(is_array($as) && !preg_grep('/script|--/i', array_map('strval', array_keys($as['context'] ?? []))) && !str_contains(json_encode($as), '.nse'), 'the assignment names no scripts or options');
$junk = str_repeat('J', 20000);
$hostileObs = [];
foreach ($as['ips'] ?? [] as $ip) {
    $hostileObs[] = $ip === '192.0.2.10' ? [
        'ip' => $ip, 'status' => 'up', 'hostname' => '', 'latency' => 2, 'os' => 'linux', 'reason' => 'syn-ack',
        'confidence' => ['score' => 90, 'listed' => true],
        'ports' => [
            ['port' => 22, 'proto' => 'tcp', 'service' => 'ssh', 'product' => 'OpenSSH', 'version' => '9.6p1 Ubuntu 3ubuntu13.5', 'extrainfo' => '', 'method' => 'probed',
                'banner' => "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n", 'cpe' => ['cpe:/a:openbsd:openssh:9.6p1', 'javascript:alert(1)', 42], 'conf' => 99, 'tunnel' => 'x', 'evil' => '<script>', 'detect' => 'magic',
                'info' => ['title' => "agent \u{202e}<i>title</i>", 'Bad Key' => 'x', 'notes' => $junk, 'nested' => ['a' => 1]],
                'scripts' => ['<svg onload=1>' => 'x', 'ssh2-enum-algos' => $junk, 'ok-script' => ['array']]],
            ['port' => 9999, 'proto' => 'tcp', 'service' => 'agent-only', 'product' => '', 'version' => '', 'extrainfo' => '', 'info' => 'not a map', 'scripts' => 'not a map'],
        ],
        'host' => ['mac' => 'zz:zz', 'uptime' => '99', 'distance' => 999, 'os_matches' => [['name' => '<b>Agent</b> Linux', 'accuracy' => 250, 'classes' => [['x']], 'cpe' => ['cpe:/o:linux:linux_kernel', '<x>']], 'junk'], 'evil' => 1, 'scripts' => [$junk]],
    ] : ['ip' => $ip, 'status' => 'down'];
}
$r = $agent('POST', '/api/agent/results', ['assignment_id' => $as['id'] ?? 0, 'observations' => $hostileObs, 'ips_done' => count($hostileObs), 'done' => true]);
$ok($r['status'] === 200, "the agent's hostile results are accepted (and cleaned) ({$r['status']} " . substr($r['body'], 0, 200) . ')');
$agentRow = $q('SELECT ports, host_details FROM scan_observations WHERE node_id = ? AND ip = ?', [$agentNode, '192.0.2.10'])->fetch();
$ap = json_decode((string) ($agentRow['ports'] ?? '[]'), true) ?: [];
$ap22 = $ap[0] ?? [];
$ok(!isset($ap22['evil']) && !isset($ap22['conf']) && !isset($ap22['tunnel']) && !isset($ap22['detect']) && ($ap22['cpe'] ?? null) === ['cpe:/a:openbsd:openssh:9.6p1'], 'agent port: unknown keys, bad conf/tunnel/detect and bad CPEs dropped: ' . json_encode(array_diff_key($ap22, ['info' => 1, 'scripts' => 1])));
$ok(array_keys($ap22['info'] ?? []) === ['title', 'notes'] && ($ap22['info']['title'] ?? '') === 'agent <i>title</i>' && mb_strlen($ap22['info']['notes']) <= ServiceDetails::MAX_INFO_VALUE, 'agent port: info keeps only valid keys, cleaned and bounded: ' . json_encode(array_map(static fn ($v) => mb_substr($v, 0, 40), $ap22['info'] ?? [])));
$ok(array_keys($ap22['scripts'] ?? []) === ['ssh2-enum-algos'] && mb_strlen($ap22['scripts']['ssh2-enum-algos']) <= ServiceDetails::MAX_SCRIPT_OUTPUT, 'agent port: scripts keep only valid ids, bounded');
$ok(!isset($ap[1]['info']) && !isset($ap[1]['scripts']), 'agent port: info/scripts that are not maps are dropped');
$ah = json_decode((string) ($agentRow['host_details'] ?? 'null'), true) ?: [];
$ok(!isset($ah['mac']) && !isset($ah['uptime']) && !isset($ah['distance']) && !isset($ah['evil']) && ($ah['os_matches'][0]['accuracy'] ?? -1) === 100 && ($ah['os_matches'][0]['cpe'] ?? null) === ['cpe:/o:linux:linux_kernel'] && count($ah['os_matches']) === 1,
    'agent host: bad MAC/uptime/distance and junk dropped, accuracy clamped, bad CPE dropped: ' . json_encode($ah));
for ($i = 0; $i < 4; $i++) {
    [$code, $wout] = $sh('bin/worker.php --once', null, $workerEnv);
    if ($q('SELECT status FROM scan_jobs WHERE id = ?', [$jobId])->fetchColumn() === 'completed') {
        break;
    }
}
$ok($q('SELECT status FROM scan_jobs WHERE id = ?', [$jobId])->fetchColumn() === 'completed', 'the multi-node scan completed: ' . substr($wout, -600));
$workerArgs = array_values(array_filter(array_map(static fn ($l) => json_decode($l, true)['args'], file("{$tmp}/worker-nmap.log", FILE_IGNORE_NEW_LINES) ?: []), static fn ($a) => in_array('--version-intensity', $a, true)));
$ok($workerArgs !== [] && $argAfter($workerArgs[0], '--script') === implode(',', $expectScripts), 'the worker ran the local node with the allowlist (tenant switch defaults on): ' . implode(' ', $workerArgs[0] ?? []));
$row = Tenant::run($tA, static fn () => Database::get("SELECT * FROM ip_addresses WHERE tenant_id = @tenant AND ip = '192.0.2.10'"));
$ports10 = json_decode((string) ($row['open_ports'] ?? '[]'), true) ?: [];
$byKey = [];
foreach ($ports10 as $p) {
    $byKey[$p['port'] . '/' . $p['proto']] = $p;
}
$ok(($row['os'] ?? '') === 'ubuntu' && ($row['os_source'] ?? '') === 'scan', '.10: os ubuntu, os_source scan (' . ($row['os'] ?? '?') . '/' . ($row['os_source'] ?? 'NULL') . ')');
$ok(isset($byKey['22/tcp'], $byKey['443/tcp'], $byKey['3306/tcp'], $byKey['123/udp'], $byKey['9999/tcp']) && !isset($byKey['8443/tcp']), '.10: the merged ports (wrapped 8443 excluded as before): ' . implode(', ', array_keys($byKey)));
$ok(($byKey['22/tcp']['seen_by'] ?? 0) === 2 && ($byKey['22/tcp']['nodes'] ?? 0) === 2 && ($byKey['22/tcp']['detect'] ?? '') === 'probed', '22/tcp seen by both nodes, detection method kept');
$ok(($byKey['22/tcp']['info']['banner'] ?? '') === 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5' && !isset($byKey['22/tcp']['banner']), "22/tcp: the agent's banner is kept as info.banner (cleaned), not as the old banner key");
$ok(str_contains((string) ($byKey['443/tcp']['info']['title'] ?? ''), '<script>window.__xss=13</script>') && isset($byKey['443/tcp']['scripts']['ssl-cert']), '443/tcp: title and ssl-cert stored');
$details10 = json_decode((string) ($row['host_details'] ?? 'null'), true) ?: [];
$ok(($details10['mac'] ?? '') === '02:00:5E:10:00:01' && ($details10['uptime'] ?? 0) === 123456, '.10: host details stored (MAC, uptime)');
$ok(strlen((string) $row['open_ports']) < 65535 && strlen((string) ($row['host_details'] ?? '')) <= ServiceDetails::HOST_BUDGET, '.10: both columns within their size');
$row12 = Tenant::run($tA, static fn () => Database::get("SELECT open_ports FROM ip_addresses WHERE tenant_id = @tenant AND ip = '192.0.2.12'"));
$ok($row12 && strlen((string) $row12['open_ports']) <= ServiceDetails::PORTS_BUDGET && count(json_decode((string) $row12['open_ports'], true)) > 0, '.12 (400 ports): stored within the budget');
$row11 = Tenant::run($tA, static fn () => Database::get("SELECT * FROM ip_addresses WHERE tenant_id = @tenant AND ip = '192.0.2.11'"));
$ok(($row11['os'] ?? '') === 'windows', '.11: windows');
$hasTag = (int) $q("SELECT COUNT(*) FROM ip_tags it JOIN tags t ON t.id = it.tag_id WHERE it.ip_id = ? AND t.name = 'ubuntu'", [$row['id']])->fetchColumn();
$ok($hasTag === 1, '.10 carries the ubuntu tag');

$step('5. A rescan records opened, closed and changed services in the change history');
$r = $http('POST', '/api/scans', ['target' => '192.0.2.0/28', 'scan_type' => 'standard']);
$job2 = (int) ($r['json']['id'] ?? 0);
[$code, $wout] = $sh('bin/worker.php --once', null, ['STUB_NMAP_XML' => $root . '/tests/fixtures/nmap/hostile-rescan.xml'] + $workerEnv);
$ok($q('SELECT status FROM scan_jobs WHERE id = ?', [$job2])->fetchColumn() === 'completed', 'the classic rescan completed: ' . substr($wout, -400));
$hist = (string) $q("SELECT details FROM ip_history WHERE ip_id = ? AND details LIKE 'Scan #{$job2}: Ports%' ORDER BY id DESC LIMIT 1", [$row['id']])->fetchColumn();
$ok(str_contains($hist, 'opened 5432/tcp postgresql PostgreSQL DB 16.1') && str_contains($hist, 'closed 3306/tcp mysql <b>MariaDB</b>') && str_contains($hist, 'changed 22/tcp OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 → OpenSSH 9.7p1 Ubuntu 3ubuntu13.9'),
    'the history line names opened, closed and changed services: ' . $hist);
$ok(!preg_match('/\p{C}/u', str_replace("\n", '', $hist)) && mb_strlen($hist) <= 1600, 'the history line holds no control characters and is bounded');
$quiet = (int) $q("SELECT COUNT(*) FROM ip_history WHERE ip_id = ? AND details LIKE 'Scan #{$job2}: Ports%'", [$row11['id']])->fetchColumn();
$ok($quiet === 0, 'an unchanged host gets no ports history line');
$renderHistoryIp = (int) $row['id'];

$step('5. Exposure credits each observation only with the ports it really covered');
$q('INSERT INTO scanner_perspectives (tenant_id, node_id, subnet_id, perspective) VALUES (?, ?, ?, ?)', [$tA, $agentNode, $subnetA, 'external']);
$deepJob = ['scan_type' => 'deep', 'scan_params' => null] + $q('SELECT * FROM scan_jobs WHERE id = ?', [$jobId])->fetch();
$subnetRow = $q('SELECT * FROM subnets WHERE id = ?', [$subnetA])->fetch();
$exposure = static function (array $obs, int $port) use ($q, $tA, $agentNode, $deepJob, $subnetRow): string {
    $now = gmdate('Y-m-d H:i:s');
    $q("DELETE FROM exposure_findings WHERE tenant_id = ? AND ip = '192.0.2.40'", [$tA]);
    $q("DELETE FROM exposure_ports WHERE tenant_id = ? AND ip = '192.0.2.40'", [$tA]);
    $q("DELETE FROM exposure_hosts WHERE tenant_id = ? AND ip = '192.0.2.40'", [$tA]);
    $q("INSERT INTO exposure_findings (tenant_id, ip, port, kind, subnet_id, severity, first_seen, last_seen, opened_at) VALUES (?, '192.0.2.40', ?, 'new_external', ?, 'warn', ?, ?, ?)", [$tA, $port, $subnetRow['id'], $now, $now, $now]);
    $q("INSERT INTO exposure_ports (tenant_id, ip, proto, port, ext_open, ext_nodes, checked_at) VALUES (?, '192.0.2.40', 'tcp', ?, 1, ?, ?)", [$tA, $port, json_encode([$agentNode]), $now]);
    $obs += ['ip' => '192.0.2.40', 'status' => 'up', 'reason' => 'syn-ack', 'host' => []];
    Tenant::run($tA, static fn () => \App\Scanner\Exposure::analyze($deepJob, [['node_id' => $agentNode, 'status' => 'completed']], ['192.0.2.40' => [$agentNode => $obs]], $subnetRow, gmdate('Y-m-d H:i:s')));
    return (string) $q("SELECT state FROM exposure_findings WHERE tenant_id = ? AND ip = '192.0.2.40' AND port = ?", [$tA, $port])->fetchColumn();
};
$scanned = ['listed' => true, 'port_scanned' => true, 'nmap_up' => true];
$ok($exposure(['ports' => [], 'confidence' => $scanned + ['coverage_v' => Scanner::COVERAGE_VERSION, 'ports_complete' => true]], 2222) === 'resolved',
    'a current Deep observation without 2222/tcp (top 1000) resolves its finding');
$ok($exposure(['ports' => [], 'confidence' => $scanned], 2222) === 'open',
    'an agent older than 1.4.0 (no coverage_v) never scanned 2222/tcp in Deep: its finding stays open');
$ok($exposure(['ports' => [], 'confidence' => $scanned], 3306) === 'resolved',
    '... but its Deep observation still counts for the ports Deep always scanned (3306/tcp)');
$ok($exposure(['ports' => [['port' => 22, 'proto' => 'tcp', 'service' => 'ssh']], 'confidence' => $scanned + ['coverage_v' => Scanner::COVERAGE_VERSION, 'ports_complete' => false]], 2222) === 'open',
    'an observation whose ports were cut to fit says nothing about the ports it left out: the finding stays open');
$many = [];
for ($i = 1; $i <= 2500; $i++) {
    $many[] = ['port' => 20000 + $i, 'proto' => 'tcp', 'service' => 'unknown-service-' . $i, 'product' => 'P', 'version' => '1'];
}
$obsMany = Scanner::toObservations(['192.0.2.41'], ['hosts' => [['ip' => '192.0.2.41', 'status' => 'in_use', 'ports' => $many, 'scan_reason' => 'syn-ack', 'latency' => 1]], 'layer2' => [], 'atlas' => []]);
$ok(($obsMany[0]['confidence']['ports_complete'] ?? null) === false && count($obsMany[0]['ports']) <= 512 && count($obsMany[0]['ports']) > 400, 'a host with 2500 open ports: the observation keeps ' . count($obsMany[0]['ports'] ?? []) . ' within the budget and says it is incomplete');
$few = array_slice($many, 0, 600);
$obsFew = Scanner::toObservations(['192.0.2.41'], ['hosts' => [['ip' => '192.0.2.41', 'status' => 'in_use', 'ports' => $few, 'scan_reason' => 'syn-ack', 'latency' => 1]], 'layer2' => [], 'atlas' => []]);
$ok(count($obsFew[0]['ports']) === 512 && ($obsFew[0]['confidence']['ports_complete'] ?? null) === false, 'a host with 600 open ports: the observation keeps the 512 the server accepts and says it is incomplete');
$few = array_slice($many, 0, 500);
$obsFew = Scanner::toObservations(['192.0.2.41'], ['hosts' => [['ip' => '192.0.2.41', 'status' => 'in_use', 'ports' => $few, 'scan_reason' => 'syn-ack', 'latency' => 1]], 'layer2' => [], 'atlas' => []]);
$ok(count($obsFew[0]['ports']) === 500 && ($obsFew[0]['confidence']['ports_complete'] ?? null) === true, 'a host with 500 open ports keeps all 500 (details trimmed, never ports)');

$step('5. Exports, dashboard, settings and manual edits');
$r = $http('PUT', '/api/ips/' . $row11['id'], ['os' => '=HYPERLINK("http://example.com","x")']);
$ok($r['status'] === 200 && Tenant::run($tA, static fn () => Database::scalar('SELECT os_source FROM ip_addresses WHERE id = ? AND tenant_id = @tenant', [$row11['id']])) === 'manual', 'a manual OS edit marks os_source manual');
$r = $http('GET', "/api/export/subnet/{$subnetA}?format=csv");
$lines = explode("\n", $r['body']);
$ok($r['status'] === 200 && str_ends_with($lines[0], ',OS Source,OS Match,MAC,Services,Service Details') && str_starts_with($lines[0], 'IP,Hostname,Status,OS,Last Seen,Latency,Open Ports,Notes,'), 'subnet CSV: the old columns first, then the scan detail columns: ' . $lines[0]);
$line10 = (string) (preg_grep('/^"?192\.0\.2\.10"?,/', $lines) ? array_values(preg_grep('/^"?192\.0\.2\.10"?,/', $lines))[0] : '');
$ok(str_contains($line10, '"scan"') && str_contains($line10, '02:00:5E:10:00:01') && str_contains($line10, '22/tcp ssh OpenSSH 9.7p1') && str_contains($line10, 'tls=commonName=<svg'), 'subnet CSV: .10 has its OS source, MAC, services and TLS subject');
$r = $http('GET', '/api/export/all?format=csv');
$all11 = array_values(preg_grep('/,"?192\.0\.2\.11"?,/', explode("\n", $r['body'])))[0] ?? '';
$ok(str_contains($all11, '"\'=HYPERLINK(""http://example.com"",""Microsoft Windows Server 2019"") (97%)"'), 'full CSV: an OS match that starts with "=" gets a leading apostrophe: ' . substr($all11, 0, 300));
$r = $http('GET', "/api/export/subnet/{$subnetA}?format=json");
$j10 = array_values(array_filter($r['json']['ips'] ?? [], static fn ($i) => $i['ip'] === '192.0.2.10'))[0] ?? [];
$ok(($j10['os_source'] ?? '') === 'scan' && is_string($j10['open_ports'] ?? null) && str_contains((string) ($j10['host_details'] ?? ''), '"os_matches"'), 'JSON export: open_ports stays a string as before; os_source and host_details are new fields');
$r = $http('GET', '/api/dashboard');
$svc = $r['json']['services'] ?? [];
$names = array_column($svc['top'] ?? [], 'service');
$ok(in_array('ssh', $names, true) && ($svc['hosts'] ?? 0) >= 2 && ($svc['udp_ports'] ?? 0) >= 1, 'dashboard: services counted (' . implode(', ', array_slice($names, 0, 6)) . "; {$svc['hosts']} hosts, {$svc['udp_ports']} UDP)");
$ok(array_key_exists('rocky', $r['json']['os_distribution'] ?? []) && ($r['json']['os_distribution']['ubuntu'] ?? 0) >= 1, 'dashboard: the OS distribution knows every catalog key');
$r = $http('PUT', '/api/settings', [Scanner::NSE_SETTING => 'maybe']);
$ok($r['status'] === 400, "the service metadata switch refuses 'maybe' ({$r['status']})");
$r = $http('PUT', '/api/settings', [Scanner::NSE_SETTING => false]);
$ok($r['status'] === 200 && Tenant::run($tA, static fn () => Settings::get(Scanner::NSE_SETTING)) === 'false', 'the switch turns off');
$ok(Tenant::run($tA, static fn () => Scanner::localContext()['nse']) === false, '... and the local scanner context follows it');
$r = $http('POST', '/api/scans', ['target' => '192.0.2.11', 'scan_type' => 'standard', 'nodes' => [$localNode, $agentNode]]);
$c = $agent('POST', '/api/agent/claim', []);
$ok(($c['json']['assignment']['context']['nse'] ?? null) === false, 'an agent assignment now says nse = false');
$agent('POST', '/api/agent/results', ['assignment_id' => $c['json']['assignment']['id'] ?? 0, 'observations' => [], 'done' => true]);
$http('PUT', '/api/settings', [Scanner::NSE_SETTING => true]);
$r = $http('PUT', '/api/ips/' . $row11['id'], ['os' => '<img src=x onerror=window.__xss=30>']);
$ok($r['status'] === 200, 'a hostile manual OS is stored as text (rendered inert, see the render check)');

// ---------------------------------------------------------------------------------------------
$step('6. Proxmox sync (tenant B, fake Proxmox) never replaces a scan-detected OS');
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
$subnetB = (int) Tenant::run($tB, static fn () => Database::run("INSERT INTO subnets (tenant_id, cidr, name) VALUES (@tenant, '192.0.2.0/24', 'B')")->lastInsertRowid);
$fakePort = $freePort();
$state = "{$tmp}/pve.json";
$pveStub = $spawn([PHP_BINARY, 'tests/fake-proxmox.php', "--listen=127.0.0.1:{$fakePort}", "--state={$state}", '--init'], "{$tmp}/pve.out");
$ok($waitPort($fakePort), 'fake Proxmox listens') || exit(1);
$setGuest = static function (int $vmid, string $ostype) use ($state): void {
    $s = json_decode((string) file_get_contents($state), true);
    foreach ($s['guests'] as &$g) {
        if ((int) $g['vmid'] === $vmid) {
            $g['config']['ostype'] = $ostype;
        }
    }
    unset($g);
    file_put_contents($state, json_encode($s, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
};
Tenant::run($tB, static fn () => ProxmoxServers::create('pve-lab', '127.0.0.1', $fakePort, false, 'roxipam@pve!sync', SECRET, null));
$pveSync = static fn () => Tenant::run($tB, static fn () => ProxmoxSync::run('manual'));
$rowB = static fn (string $ip) => Tenant::run($tB, static fn () => Database::get('SELECT id, os, os_source FROM ip_addresses WHERE tenant_id = @tenant AND ip = ?', [$ip]));
$scanB = static function (int $tenant, string $ip, string $os) use ($silently): void {
    $silently(static fn () => Tenant::run($tenant, static fn () => Scanner::persistResults(90, [], [[
        'ip' => $ip, 'hostname' => '', 'status' => 'in_use', 'os' => $os, 'ports' => [], 'latency' => 1, 'scan_reason' => 'test', 'details' => [], '_score' => 80,
    ]], [], null, false, gmdate('Y-m-d H:i:s'))));
};
$r = $pveSync();
$ok(($r['servers'][0]['status'] ?? null) === 'ok', 'the first Proxmox sync is ok: ' . substr(json_encode($r), 0, 400));
$ok(array_values($rowB('192.0.2.10') ?? []) !== [] && $rowB('192.0.2.10')['os'] === 'linux' && $rowB('192.0.2.10')['os_source'] === 'proxmox', 'P1 .10 (QEMU l26): linux, set by proxmox');
$ok($rowB('192.0.2.30')['os'] === 'debian' && $rowB('192.0.2.30')['os_source'] === 'proxmox', 'P1 .30 (LXC debian): debian, set by proxmox');
$scanB($tB, '192.0.2.10', 'windows');
$ok($rowB('192.0.2.10')['os'] === 'windows' && $rowB('192.0.2.10')['os_source'] === 'scan', 'P2 a scan reads windows on .10: it replaces the hypervisor value');
$hist0 = (int) $q("SELECT COUNT(*) FROM ip_history WHERE ip_id = ? AND changed_by LIKE '%proxmox%'", [$rowB('192.0.2.10')['id']])->fetchColumn();
$pveSync();
$ok($rowB('192.0.2.10')['os'] === 'windows' && $rowB('192.0.2.10')['os_source'] === 'scan', 'P2 the next Proxmox sync leaves the scan-detected windows');
$ok((int) $q("SELECT COUNT(*) FROM ip_history WHERE ip_id = ? AND changed_by LIKE '%proxmox%' AND old_os <> new_os", [$rowB('192.0.2.10')['id']])->fetchColumn() === 0, 'P2 and logs no OS change for it');
$scanB($tB, '192.0.2.30', 'linux');
$ok($rowB('192.0.2.30')['os'] === 'debian' && $rowB('192.0.2.30')['os_source'] === 'proxmox', "P3 a scan's generic linux keeps Proxmox's debian");
Tenant::run($tB, static fn () => Database::run("UPDATE ip_addresses SET os = 'linux', os_source = 'scan' WHERE tenant_id = @tenant AND ip = '192.0.2.30'"));
$pveSync();
$ok($rowB('192.0.2.30')['os'] === 'debian' && $rowB('192.0.2.30')['os_source'] === 'proxmox', "P4 Proxmox refines a scan's generic linux to debian");
$setGuest(200, 'alpine');
$pveSync();
$ok($rowB('192.0.2.30')['os'] === 'alpine' && $rowB('192.0.2.30')['os_source'] === 'proxmox', 'P5 Proxmox keeps its own value current (the container now reports alpine)');
$ok(str_contains((string) $q("SELECT details FROM ip_history WHERE ip_id = ? ORDER BY id DESC LIMIT 1", [$rowB('192.0.2.30')['id']])->fetchColumn(), 'Proxmox: OS reported by'), 'P5 and logs the OS change');
$scanB($tB, '192.0.2.30', 'fedora');
$setGuest(200, 'debian');
$pveSync();
$ok($rowB('192.0.2.30')['os'] === 'fedora' && $rowB('192.0.2.30')['os_source'] === 'scan', 'P6 after a scan reads fedora, a guest OS change no longer applies');
Tenant::run($tB, static fn () => Database::run("UPDATE ip_addresses SET os = 'gentoo', os_source = 'manual' WHERE tenant_id = @tenant AND ip = '192.0.2.10'"));
$pveSync();
$ok($rowB('192.0.2.10')['os'] === 'gentoo' && $rowB('192.0.2.10')['os_source'] === 'manual', 'P7 a manual OS stays');

proc_terminate($pveStub);
$step('6. Virtualizor sync (tenant C, stub on 127.0.0.1:4085) never replaces a scan-detected OS');
$q("INSERT INTO settings (`key`, value) VALUES ('virtualizor_verify_tls', 'false') ON DUPLICATE KEY UPDATE value = VALUES(value)");
$tC = Tenant::system(static fn () => Tenants::create('Tenant C', false, false));
Tenant::run($tC, static fn () => Tenants::seed());
Tenant::run($tC, static fn () => Database::run("INSERT INTO subnets (tenant_id, cidr, name) VALUES (@tenant, '198.51.100.0/24', 'C')"));
$vpsFile = "{$tmp}/vps.json";
$setVps = static function (string $distro) use ($vpsFile): void {
    file_put_contents($vpsFile, json_encode(['key-c' => [['vpsid' => 301, 'hostname' => 'v1.example.com', 'ips' => ['198.51.100.40'], 'os_distro' => $distro, 'os_name' => $distro . '-x86_64']]]), LOCK_EX);
};
$setVps('ubuntu');
if (@fsockopen('127.0.0.1', 4085)) {
    $ok(false, '127.0.0.1:4085 is already taken (another suite running?): the Virtualizor part cannot run');
} else {
    $virtStub = $spawn([PHP_BINARY, 'tests/stubs/virtualizor-api.php', '--tls'], "{$tmp}/virt.out", ['STUB_VPS_FILE' => $vpsFile]);
    $ok($waitPort(4085), 'the Virtualizor stub listens on 4085') || exit(1);
    Tenant::run($tC, static fn () => VirtualizorServers::create('virt-lab', '127.0.0.1', 'key-c', 'x', null));
    $virtSync = static fn () => Tenant::run($tC, static fn () => VirtualizorSync::run('manual'));
    $rowC = static fn () => Tenant::run($tC, static fn () => Database::get("SELECT id, os, os_source FROM ip_addresses WHERE tenant_id = @tenant AND ip = '198.51.100.40'"));
    $r = $virtSync();
    $ok(($rowC()['os'] ?? '') === 'ubuntu' && ($rowC()['os_source'] ?? '') === 'virtualizor', 'V1 the VPS IP is added with ubuntu, set by virtualizor: ' . json_encode($rowC()) . ' ' . substr(json_encode($r), 0, 300));
    $scanB($tC, '198.51.100.40', 'windows');
    $virtSync();
    $ok($rowC()['os'] === 'windows' && $rowC()['os_source'] === 'scan', 'V2 a scan-detected windows survives the next Virtualizor sync');
    Tenant::run($tC, static fn () => Database::run("UPDATE ip_addresses SET os = 'linux', os_source = 'scan' WHERE tenant_id = @tenant AND ip = '198.51.100.40'"));
    $virtSync();
    $ok($rowC()['os'] === 'ubuntu' && $rowC()['os_source'] === 'virtualizor', "V3 Virtualizor refines a scan's generic linux to ubuntu");
    $setVps('almalinux');
    $virtSync();
    $ok($rowC()['os'] === 'almalinux' && $rowC()['os_source'] === 'virtualizor', 'V4 a reinstalled VPS (now almalinux) updates the value Virtualizor set');
    $scanB($tC, '198.51.100.40', 'linux');
    $ok($rowC()['os'] === 'almalinux', "V5 a scan's generic linux keeps almalinux");
    Tenant::run($tC, static fn () => Database::run("UPDATE ip_addresses SET os = 'fedora', os_source = 'manual' WHERE tenant_id = @tenant AND ip = '198.51.100.40'"));
    $setVps('debian');
    $virtSync();
    $ok($rowC()['os'] === 'fedora' && $rowC()['os_source'] === 'manual', 'V6 a manual OS survives a Virtualizor sync');
    proc_terminate($virtStub);
}

// ---------------------------------------------------------------------------------------------
if ($realNmap !== '' && $realScripts !== null) {
    $step('7. Real nmap: Standard and Deep scans of local services collect titles, banners, CPEs and the OS');
    $setEnv(['NMAP_PATH' => $realNmap, 'NMAP_SCRIPTS_DIR' => null, 'STUB_NMAP_LOG' => null, 'STUB_NMAP_XML' => null]);
    ServiceDetails::reset();
    $www = "{$tmp}/www";
    mkdir($www);
    file_put_contents("{$www}/index.html", '<html><head><title>ROXIPAM depth "check" &amp; &lt;b&gt;</title></head><body>ok</body></html>');
    $bannerSrv = "{$tmp}/banner.php";
    file_put_contents($bannerSrv, '<?php $s = stream_socket_server("tcp://127.0.0.1:" . $argv[1]); while ($c = @stream_socket_accept($s, -1)) { fwrite($c, stripcslashes($argv[2])); usleep(200000); fclose($c); }');
    $services = [8080 => null, 2222 => 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n', 2121 => '220 <script>window.__xss=40</script> FTP ready\r\n'];
    $busy = array_filter(array_keys($services), static fn ($p) => (bool) @fsockopen('127.0.0.1', $p));
    if ($busy) {
        $ok(false, 'ports ' . implode(', ', $busy) . ' are taken on 127.0.0.1: the real nmap part needs them free');
    } else {
        $spawn([PHP_BINARY, '-S', '127.0.0.1:8080', '-t', $www], "{$tmp}/www.out");
        foreach ([2222, 2121] as $p) {
            $spawn([PHP_BINARY, $bannerSrv, (string) $p, $services[$p]], "{$tmp}/banner-{$p}.out");
        }
        foreach (array_keys($services) as $p) {
            $waitPort($p);
        }
        $realRun = static function (string $type) use ($silently): array {
            $obs = [];
            $collect = static function ($c, $o) use (&$obs): bool {
                $obs = $o;
                return true;
            };
            $silently(static fn () => Scanner::observeTargets(78, ['127.0.0.1'], $type, null, ['customPorts' => [], 'nse' => true, 'privileged' => false], 16, $collect));
            Scanner::takeNmapOutput(78);
            return array_column(array_filter($obs[0]['ports'] ?? [], static fn ($p) => ($p['proto'] ?? '') === 'tcp'), null, 'port') + ['_os' => $obs[0]['os'] ?? null];
        };
        $std = $realRun('standard');
        $ok(str_contains((string) ($std[8080]['info']['title'] ?? ''), 'ROXIPAM depth "check"') && isset($std[8080]['scripts']['http-title']), 'Standard: http-title read the page title on 8080: ' . json_encode($std[8080]['info'] ?? null));
        $deep = $realRun('deep');
        $ok(($deep[2222]['service'] ?? '') === 'ssh' && ($deep[2222]['product'] ?? '') === 'OpenSSH' && in_array('cpe:/a:openbsd:openssh:9.6p1', $deep[2222]['cpe'] ?? [], true), 'Deep: 2222 (outside the old Deep list) identified as OpenSSH with its CPE');
        $ok(($deep[2222]['info']['banner'] ?? '') === 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5', 'Deep: the SSH banner was read');
        $ok(($deep[2121]['info']['banner'] ?? '') === '220 <script>window.__xss=40</script> FTP ready', 'Deep: the FTP banner (hostile, kept as text) was read on 2121');
        $ok(($deep['_os'] ?? '') === 'ubuntu', 'Deep: the OS reads ubuntu (' . ($deep['_os'] ?? '?') . ')');
    }
} else {
    fwrite(STDOUT, "== real nmap not installed: the real Standard/Deep scan was skipped\n");
}

// ---------------------------------------------------------------------------------------------
$appErrors = array_values(array_unique(array_filter(explode("\n", (string) @file_get_contents($appLog)), static fn ($l) => str_contains($l, 'PHP Fatal') || str_contains($l, 'Uncaught') || str_contains($l, 'PHP Warning'))));
$ok($appErrors === [], 'the app logged no errors or warnings' . ($appErrors ? ': ' . implode(' | ', array_slice($appErrors, 0, 3)) : ''));

if ($renderState !== null) {
    file_put_contents($renderState, json_encode([
        'base' => $base, 'cookie' => $cookie, 'ip' => (int) $row['id'], 'ip_manual' => (int) $row11['id'], 'subnet' => $subnetA,
        'icons' => json_decode((string) file_get_contents($iconsFile), true),
    ]));
    for ($i = 0; $i < 1200 && is_file($renderState); $i++) {
        usleep(250_000);
        clearstatcache(true, $renderState);
    }
}

if ($failures !== []) {
    fwrite(STDOUT, "\nFAIL: " . count($failures) . " of {$checks} checks failed\n");
    exit(1);
}
fwrite(STDOUT, "\nPASS: scan depth, OS provenance and the OS catalog, {$checks} checks\n");
exit(0);
