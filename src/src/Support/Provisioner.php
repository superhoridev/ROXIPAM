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

    public static function listenLines(string $port, bool $ssl = false): string
    {
        $addr = trim((string) env('PROVISION_LISTEN_ADDR', ''));
        $addr6 = trim((string) env('PROVISION_LISTEN_ADDR6', ''));
        $sslSuffix = $ssl ? ' ssl' : '';
        $v4 = $addr !== '' ? "{$addr}:{$port}" : $port;
        $lines = "    listen {$v4}{$sslSuffix};\n";
        if ($addr6 !== '') {
            $lines .= "    listen [{$addr6}]:{$port}{$sslSuffix};\n";
        } elseif ($addr === '') {
            $lines .= "    listen [::]:{$port}{$sslSuffix};\n";
        }
        return $lines;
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
        $out .= self::listenLines('443', true);
        $out .= "    http2 on;\n";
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

        $certLive = "/etc/letsencrypt/live/{$domain}/fullchain.pem";
        $body = is_file($certLive)
            ? self::singleServerBlock($domain, $root, $fpm)
            : self::fallbackHttpOnlyBlock($domain, $root, $fpm);

        $stageDir = base_path('storage/cache/nginx');
        if (!is_dir($stageDir)) {
            @mkdir($stageDir, 0775, true);
        }
        $staged = $stageDir . '/ipam-' . $domain . '.conf';
        if (@file_put_contents($staged, $body) === false) {
            return ['ok' => false, 'error' => 'Could not write staged config'];
        }

        $cmd = [$sudo, '-n', $helper, 'add', $domain, $staged, $email];
        $res = self::run($cmd);

        if (is_file($certLive) === false && $res['code'] === 0) {
            if (is_file($certLive)) {
                $body = self::singleServerBlock($domain, $root, $fpm);
                @file_put_contents($staged, $body);
                self::run([$sudo, '-n', $helper, 'add', $domain, $staged, $email]);
            }
        }

        @unlink($staged);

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
