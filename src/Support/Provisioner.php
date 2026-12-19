<?php

namespace App\Support;

final class Provisioner
{
    public static function enabled(): bool
    {
        return env('PROVISION_ENABLED', false) === true;
    }

    public static function isValidDomain(string $domain): bool
    {
        $domain = strtolower(trim($domain));
        if ($domain === '' || strlen($domain) > 253) {
            return false;
        }
        return (bool) preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/', $domain);
    }

    public static function listenLines(string $port, bool $ssl = false, bool $http2 = false): string
    {
        [$addr, $addr6] = self::listenAddresses();
        $suffix = $ssl ? ' ssl' : '';
        if ($http2) {
            $suffix .= ' http2';
        }
        $v4 = $addr !== '' ? "{$addr}:{$port}" : $port;
        $lines = "    listen {$v4}{$suffix};\n";
        if ($addr6 !== '') {
            $lines .= "    listen [{$addr6}]:{$port}{$suffix};\n";
        } elseif ($addr === '') {
            $lines .= "    listen [::]:{$port}{$suffix};\n";
        }
        return $lines;
    }

    private static ?array $listenCache = null;

    private static function listenAddresses(): array
    {
        if (self::$listenCache !== null) {
            return self::$listenCache;
        }
        $addr = trim((string) env('PROVISION_LISTEN_ADDR', ''));
        $addr6 = trim((string) env('PROVISION_LISTEN_ADDR6', ''));
        if ($addr === '' && env('PROVISION_LISTEN_ADDR', null) === null) {
            $detected = self::detectListenAddresses();
            if ($detected['v4'] !== '') {
                $addr = $detected['v4'];
            }
            if ($addr6 === '' && $detected['v6'] !== '') {
                $addr6 = $detected['v6'];
            }
        }
        self::$listenCache = [$addr, $addr6];
        return self::$listenCache;
    }

    private static function detectListenAddresses(): array
    {
        $dirs = ['/etc/nginx/sites-enabled', '/etc/nginx/conf.d'];
        $v4Counts = [];
        $v6Counts = [];
        foreach ($dirs as $dir) {
            if (!is_dir($dir)) {
                continue;
            }
            foreach (glob($dir . '/*') ?: [] as $file) {
                if (!is_file($file) || !is_readable($file)) {
                    continue;
                }
                if (str_contains($file, 'ipam-')) {
                    continue;
                }
                $content = (string) @file_get_contents($file);
                if ($content === '') {
                    continue;
                }
                if (preg_match_all('/^\s*listen\s+(\d{1,3}(?:\.\d{1,3}){3}):(?:80|443)\b/mi', $content, $m4)) {
                    foreach ($m4[1] as $ip) {
                        $v4Counts[$ip] = ($v4Counts[$ip] ?? 0) + 1;
                    }
                }
                if (preg_match_all('/^\s*listen\s+\[([0-9a-fA-F:]+)\]:(?:80|443)\b/mi', $content, $m6)) {
                    foreach ($m6[1] as $ip) {
                        if ($ip !== '::') {
                            $v6Counts[$ip] = ($v6Counts[$ip] ?? 0) + 1;
                        }
                    }
                }
            }
        }
        arsort($v4Counts);
        arsort($v6Counts);
        return [
            'v4' => $v4Counts !== [] ? (string) array_key_first($v4Counts) : '',
            'v6' => $v6Counts !== [] ? (string) array_key_first($v6Counts) : '',
        ];
    }

    /**
     * Runs the root helper. It takes only plain values (domain, webroot, PHP-FPM socket, listen
     * addresses, Let's Encrypt email), validates each one itself and writes the nginx config from
     * its own template: nothing staged by the web user ever reaches root.
     */
    public static function provision(string $domain): array
    {
        if (!self::enabled()) {
            return ['ok' => false, 'error' => 'Auto-provisioning is disabled. Set PROVISION_ENABLED=true and configure sudoers (see docs).'];
        }
        $domain = strtolower(trim($domain));
        if (!self::isValidDomain($domain)) {
            return ['ok' => false, 'error' => 'Invalid domain'];
        }

        $root = (string) env('PROVISION_WEBROOT', '/var/www/ipam/public');
        $root = realpath($root) ?: $root;
        $fpm = (string) env('PROVISION_FPM', 'unix:/run/php/php8.3-fpm.sock');
        [$addr, $addr6] = self::listenAddresses();
        $addr6 = strtolower($addr6);

        $cmd = array_merge(self::helper(), ['add', $domain, '--root', $root, '--fpm', $fpm]);
        $cmd = array_merge($cmd, self::emailArgs());
        if ($addr !== '') {
            array_push($cmd, '--listen4', $addr);
        }
        if ($addr6 !== '') {
            array_push($cmd, '--listen6', $addr6);
        }
        $res = self::run($cmd);

        if ($res['code'] !== 0) {
            return ['ok' => false, 'error' => trim($res['err'] ?: $res['out']) ?: 'Provisioning failed', 'output' => $res['out'] . $res['err']];
        }
        return ['ok' => true, 'message' => trim($res['out']) ?: 'Provisioned', 'output' => $res['out'] . $res['err']];
    }

    /** @return list<string> sudo -n and the helper */
    private static function helper(): array
    {
        return [
            (string) env('SUDO_PATH', '/usr/bin/sudo'),
            '-n',
            (string) env('PROVISION_HELPER', base_path('bin/provision-domain.sh')),
        ];
    }

    /** @return list<string> */
    private static function emailArgs(): array
    {
        $email = trim((string) env('PROVISION_LE_EMAIL', ''));
        return $email !== '' ? ['--email', $email] : [];
    }

    public static function deprovision(string $domain): array
    {
        if (!self::enabled()) {
            return ['ok' => true, 'skipped' => true];
        }
        $domain = strtolower(trim($domain));
        if (!self::isValidDomain($domain)) {
            return ['ok' => false, 'error' => 'Invalid domain'];
        }
        $res = self::run(array_merge(self::helper(), ['remove', $domain]));
        if ($res['code'] !== 0) {
            return ['ok' => false, 'error' => trim($res['err'] ?: $res['out']) ?: 'Removal failed'];
        }
        return ['ok' => true, 'message' => trim($res['out']) ?: 'Removed'];
    }

    public static function renew(string $domain): array
    {
        if (!self::enabled()) {
            return ['ok' => false, 'error' => 'Auto-provisioning is disabled. Set PROVISION_ENABLED=true and configure sudoers (see README).'];
        }
        $domain = strtolower(trim($domain));
        if (!self::isValidDomain($domain)) {
            return ['ok' => false, 'error' => 'Invalid domain'];
        }
        $res = self::run(array_merge(self::helper(), ['renew', $domain], self::emailArgs()));
        if ($res['code'] !== 0) {
            return ['ok' => false, 'error' => trim($res['err'] ?: $res['out']) ?: 'Renewal failed', 'output' => $res['out'] . $res['err']];
        }
        return ['ok' => true, 'message' => trim($res['out']) ?: 'Renewed', 'output' => $res['out'] . $res['err']];
    }

    private static function run(array $cmd): array
    {
        $descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = @proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($proc)) {
            return ['code' => 127, 'out' => '', 'err' => 'Could not start provisioning helper'];
        }
        $out = stream_get_contents($pipes[1]);
        $err = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);
        return ['code' => $code, 'out' => (string) $out, 'err' => (string) $err];
    }
}
