<?php

declare(strict_types=1);

/*
 * Router of the app under tests/oidc-sso.php (php -S ... tests/stubs/oidc-hosts.php): sends the preset
 * providers' fixed host names to tests/stubs/oidc-provider.php (OIDC_STUB=ip:port), then runs
 * public/index.php. The presets run unchanged, TLS verification included, without ever reaching the
 * real Google, Microsoft or GitHub. (An auto_prepend_file would not do: php -S skips it for a router.)
 */

require_once dirname(__DIR__, 2) . '/vendor/autoload.php';

foreach (['accounts.google.com', 'login.microsoftonline.com', 'github.com', 'api.github.com'] as $host) {
    \App\Sso\OidcHttp::$testHosts["{$host}:443"] = (string) getenv('OIDC_STUB');
}
return require dirname(__DIR__, 2) . '/public/index.php';
