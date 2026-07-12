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

    public static function singleServerBlock(string $domain, string $root, string $fpm): string
    {
        $out = "server {\n";
        $out .= self::listenLines('80');
        $out .= "    server_name {$domain};\n\n";
        $out .= "    location /.well-known/acme-challenge/ { root /var/www/certbot; }\n";
        $out .= "    location / { return 301 https://\$host\$request_uri; }\n";
        $out .= "}\n\n";
        $out .= "server {\n";
        $out .= self::listenLines('443', true, true);
        $out .= "    server_name {$domain};\n\n";
        $out .= "    ssl_certificate     /etc/letsencrypt/live/{$domain}/fullchain.pem;\n";
        $out .= "    ssl_certificate_key /etc/letsencrypt/live/{$domain}/privkey.pem;\n";
        $out .= "    ssl_protocols TLSv1.2 TLSv1.3;\n";
        $out .= "    ssl_ciphers HIGH:!aNULL:!MD5;\n\n";
        $out .= "    root {$root};\n";
        $out .= "    index index.php;\n\n";
        $out .= "    client_max_body_size 12m;\n\n";
        $out .= "    location / {\n        try_files \$uri \$uri/ /index.php\$is_args\$args;\n    }\n\n";
        $out .= "    location ~ \\.php\$ {\n";
        $out .= "        include fastcgi_params;\n";
        $out .= "        fastcgi_pass {$fpm};\n";
        $out .= "        fastcgi_param SCRIPT_FILENAME \$document_root/index.php;\n";
        $out .= "        fastcgi_param HTTP_HOST \$host;\n";
        $out .= "    }\n\n";
        $out .= "    location ~* \\.(?:css|js|gif|png|jpg|jpeg|svg|ico|webp|woff2?)\$ {\n";
        $out .= "        try_files \$uri /index.php\$is_args\$args;\n";
        $out .= "        expires 7d;\n";
        $out .= "        access_log off;\n";
        $out .= "    }\n\n";
        $out .= "    location ~ /\\.(?!well-known) { deny all; }\n";
        $out .= "}\n";
        return $out;
    }

    private static function fallbackHttpOnlyBlock(string $domain, string $root, string $fpm): string
    {
        $out = "server {\n";
        $out .= self::listenLines('80');
        $out .= "    server_name {$domain};\n\n";
        $out .= "    location /.well-known/acme-challenge/ { root /var/www/certbot; }\n\n";
        $out .= "    root {$root};\n";
        $out .= "    index index.php;\n\n";
        $out .= "    client_max_body_size 12m;\n\n";
        $out .= "    location / {\n        try_files \$uri \$uri/ /index.php\$is_args\$args;\n    }\n\n";
        $out .= "    location ~ \\.php\$ {\n";
        $out .= "        include fastcgi_params;\n";
        $out .= "        fastcgi_pass {$fpm};\n";
        $out .= "        fastcgi_param SCRIPT_FILENAME \$document_root/index.php;\n";
        $out .= "        fastcgi_param HTTP_HOST \$host;\n";
        $out .= "    }\n\n";
        $out .= "    location ~* \\.(?:css|js|gif|png|jpg|jpeg|svg|ico|webp|woff2?)\$ {\n";
        $out .= "        try_files \$uri /index.php\$is_args\$args;\n";
        $out .= "        expires 7d;\n";
        $out .= "        access_log off;\n";
        $out .= "    }\n\n";
        $out .= "    location ~ /\\.(?!well-known) { deny all; }\n";
        $out .= "}\n";
        return $out;
    }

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
        $fpm = (string) env('PROVISION_FPM', 'unix:/run/php/php8.3-fpm.sock');
        $email = (string) env('PROVISION_LE_EMAIL', '');
        $helper = (string) env('PROVISION_HELPER', base_path('bin/provision-domain.sh'));
        $sudo = (string) env('SUDO_PATH', '/usr/bin/sudo');

        $stageDir = base_path('storage/cache/nginx');
        if (!is_dir($stageDir)) {
            @mkdir($stageDir, 0775, true);
        }
        $stagedHttps = $stageDir . '/ipam-' . $domain . '.conf';
        $stagedHttp = $stageDir . '/ipam-' . $domain . '.http.conf';
        if (@file_put_contents($stagedHttps, self::singleServerBlock($domain, $root, $fpm)) === false) {
            return ['ok' => false, 'error' => 'Could not write staged config'];
        }
        if (@file_put_contents($stagedHttp, self::fallbackHttpOnlyBlock($domain, $root, $fpm)) === false) {
            @unlink($stagedHttps);
            return ['ok' => false, 'error' => 'Could not write staged config'];
        }

        $cmd = [$sudo, '-n', $helper, 'add', $domain, $stagedHttps, $email, $stagedHttp];
        $res = self::run($cmd);

        @unlink($stagedHttps);
        @unlink($stagedHttp);

        if ($res['code'] !== 0) {
            return ['ok' => false, 'error' => trim($res['err'] ?: $res['out']) ?: 'Provisioning failed', 'output' => $res['out'] . $res['err']];
        }
        return ['ok' => true, 'message' => trim($res['out']) ?: 'Provisioned', 'output' => $res['out'] . $res['err']];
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
        $helper = (string) env('PROVISION_HELPER', base_path('bin/provision-domain.sh'));
        $sudo = (string) env('SUDO_PATH', '/usr/bin/sudo');
        $res = self::run([$sudo, '-n', $helper, 'remove', $domain]);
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
        $helper = (string) env('PROVISION_HELPER', base_path('bin/provision-domain.sh'));
        $sudo = (string) env('SUDO_PATH', '/usr/bin/sudo');
        $email = (string) env('PROVISION_LE_EMAIL', '');
        $res = self::run([$sudo, '-n', $helper, 'renew', $domain, '', $email]);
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
