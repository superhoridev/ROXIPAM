<?php

declare(strict_types=1);

/*
 * A fake identity provider for tests/oidc-sso.php: OpenID Connect (discovery, JWKS, authorize, token,
 * userinfo) for any host and path prefix, and GitHub's OAuth and API paths, over TLS. authorize signs
 * the person in the state file in without asking.
 *
 *   php tests/stubs/oidc-provider.php --listen=127.0.0.1:PORT --dir=DIR --cert=FILE --key=FILE
 *
 * DIR/state.json is read on every request:
 *   client_id, client_secret   what the token endpoint accepts (Basic or post; "" for a public client)
 *   auth_methods               token_endpoint_auth_methods_supported (default both)
 *   claims                     added to (null: removed from) the ID token's claims
 *   userinfo                   the userinfo answer
 *   sign                       RS256 (default), PS256, ES256, none, HS256 (keyed with the public key),
 *                              tampered (claims changed after signing), forged (another key, same kid),
 *                              rotated (the second key, published only once DIR/rotated exists)
 *   discovery                  merged into the discovery document
 *   github                     {user, emails}
 *   authorize_error            authorize answers with this error
 *   redirect                   the token endpoint answers a redirect to this URL
 * DIR/requests.log gets one line per request: "METHOD host path [auth method]".
 */

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;

$opt = getopt('', ['listen:', 'dir:', 'cert:', 'key:']);
$dir = (string) $opt['dir'];
@mkdir("{$dir}/codes", 0700, true);
foreach (['k1', 'k2', 'evil'] as $name) {
    file_put_contents("{$dir}/{$name}.pem", RSA::createKey(2048)->toString('PKCS8'));
}
file_put_contents("{$dir}/ec.pem", EC::createKey('nistp256')->toString('PKCS8'));

$b64 = static fn (string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
$load = static fn (string $name) => PublicKeyLoader::load((string) file_get_contents("{$dir}/{$name}.pem"));
$jwk = static function (string $name, string $kid) use ($load): array {
    return ['kid' => $kid, 'use' => 'sig'] + json_decode($load($name)->getPublicKey()->toString('JWK'), true)['keys'][0];
};
$token = static function (array $claims, string $sign) use ($b64, $load): string {
    $alg = in_array($sign, ['PS256', 'ES256', 'none', 'HS256'], true) ? $sign : 'RS256';
    $kid = ['rotated' => 'k2', 'ES256' => 'ec'][$sign] ?? 'k1';
    $head = $b64((string) json_encode(['alg' => $alg, 'typ' => 'JWT', 'kid' => $kid]));
    $data = $head . '.' . $b64((string) json_encode($claims));
    if ($sign === 'none') {
        return $data . '.';
    }
    if ($sign === 'HS256') {
        return $data . '.' . $b64(hash_hmac('sha256', $data, $load('k1')->getPublicKey()->toString('PKCS8'), true));
    }
    $key = $load(['rotated' => 'k2', 'forged' => 'evil', 'ES256' => 'ec'][$sign] ?? 'k1')->withHash('sha256');
    $key = match ($alg) {
        'ES256' => $key->withSignatureFormat('IEEE'),
        'PS256' => $key->withPadding(RSA::SIGNATURE_PSS)->withMGFHash('sha256')->withSaltLength(32),
        default => $key->withPadding(RSA::SIGNATURE_PKCS1),
    };
    $sig = $b64($key->sign($data));
    return ($sign === 'tampered' ? $head . '.' . $b64((string) json_encode(['sub' => 'someone-else'] + $claims)) : $data) . '.' . $sig;
};

$answer = static function (string $method, string $host, string $target, array $headers, string $body) use ($dir, $b64, $jwk, $token): array {
    $state = json_decode((string) file_get_contents("{$dir}/state.json"), true) ?: [];
    $path = (string) parse_url($target, PHP_URL_PATH);
    parse_str((string) parse_url($target, PHP_URL_QUERY), $query);
    parse_str($body, $form);
    $how = isset($form['client_secret']) ? 'post' : (isset($headers['authorization']) ? strtok($headers['authorization'], ' ') : '-');
    file_put_contents("{$dir}/requests.log", "{$method} {$host} {$path} {$how}\n", FILE_APPEND | LOCK_EX);
    $json = static fn (int $status, array $data): array => [$status, ['Content-Type: application/json'], (string) json_encode($data)];

    if ($path === '/user' || $path === '/user/emails') {
        if (($headers['authorization'] ?? '') !== 'Bearer stub-access') {
            return $json(401, ['message' => 'Bad credentials']);
        }
        return $json(200, $state['github'][$path === '/user' ? 'user' : 'emails'] ?? []);
    }
    if (str_ends_with($path, '/authorize')) {
        $back = $query['redirect_uri'] . '?state=' . rawurlencode((string) $query['state']);
        if (isset($state['authorize_error'])) {
            return [302, ['Location: ' . $back . '&error=' . rawurlencode($state['authorize_error'])], ''];
        }
        $code = bin2hex(random_bytes(12));
        file_put_contents("{$dir}/codes/{$code}", (string) json_encode($query));
        return [302, ['Location: ' . $back . '&code=' . $code], ''];
    }
    $issuer = "https://{$host}" . preg_replace('#/(\.well-known/openid-configuration|jwks|token|userinfo|login/oauth/access_token)$#', '', $path);
    if (str_ends_with($path, '/openid-configuration')) {
        return $json(200, ($state['discovery'] ?? []) + [
            'issuer' => $issuer, 'authorization_endpoint' => "{$issuer}/authorize", 'token_endpoint' => "{$issuer}/token",
            'jwks_uri' => "{$issuer}/jwks", 'userinfo_endpoint' => "{$issuer}/userinfo",
            'token_endpoint_auth_methods_supported' => $state['auth_methods'] ?? ['client_secret_basic', 'client_secret_post'],
        ]);
    }
    if (str_ends_with($path, '/jwks')) {
        return $json(200, ['keys' => [$jwk('k1', 'k1'), $jwk('ec', 'ec'), ...(is_file("{$dir}/rotated") ? [$jwk('k2', 'k2')] : [])]]);
    }
    if (str_ends_with($path, '/userinfo')) {
        return ($headers['authorization'] ?? '') === 'Bearer stub-access' ? $json(200, $state['userinfo'] ?? []) : $json(401, ['error' => 'invalid_token']);
    }
    if (!str_ends_with($path, '/token') && !str_ends_with($path, '/access_token')) {
        return $json(404, ['error' => 'not_found']);
    }
    if (isset($state['redirect'])) {
        return [307, ['Location: ' . $state['redirect']], '{}'];
    }
    $basic = $how === 'Basic' ? array_map('rawurldecode', explode(':', (string) base64_decode(substr($headers['authorization'], 6)), 2)) : null;
    if (($basic[0] ?? $form['client_id'] ?? '') !== $state['client_id'] || ($basic[1] ?? $form['client_secret'] ?? '') !== $state['client_secret']) {
        return $json(401, ['error' => 'invalid_client', 'error_description' => 'echo ' . ($basic[1] ?? $form['client_secret'] ?? '')]);
    }
    $file = "{$dir}/codes/" . preg_replace('/[^0-9a-f]/', '', (string) ($form['code'] ?? ''));
    $asked = is_file($file) ? json_decode((string) file_get_contents($file), true) : null;
    @unlink($file);
    if ($asked === null || ($form['redirect_uri'] ?? '') !== $asked['redirect_uri'] || ($asked['code_challenge_method'] ?? '') !== 'S256'
        || $b64(hash('sha256', (string) ($form['code_verifier'] ?? ''), true)) !== ($asked['code_challenge'] ?? '')) {
        return $json(400, ['error' => 'invalid_grant']);
    }
    if (str_ends_with($path, '/access_token')) {
        return $json(200, ['access_token' => 'stub-access', 'token_type' => 'bearer', 'scope' => 'read:user,user:email']);
    }
    $claims = array_filter(($state['claims'] ?? []) + [
        'iss' => $issuer, 'aud' => $asked['client_id'], 'exp' => time() + 300, 'iat' => time(), 'nonce' => $asked['nonce'] ?? null, 'sub' => 'subject-1',
    ], static fn (mixed $v): bool => $v !== null);
    return $json(200, ['access_token' => 'stub-access', 'token_type' => 'Bearer', 'id_token' => $token($claims, (string) ($state['sign'] ?? 'RS256'))]);
};

pcntl_signal(SIGCHLD, SIG_IGN);
$server = stream_socket_server('tcp://' . $opt['listen'], $errno, $error, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, stream_context_create([
    'ssl' => ['local_cert' => $opt['cert'], 'local_pk' => $opt['key']],
])) ?: exit("listen: {$error}\n");
while (true) {
    $conn = @stream_socket_accept($server, 3600);
    if ($conn === false || pcntl_fork() !== 0) {
        continue;
    }
    stream_set_timeout($conn, 10);
    if (@stream_socket_enable_crypto($conn, true, STREAM_CRYPTO_METHOD_TLS_SERVER) !== true) {
        exit;
    }
    [$method, $target] = explode(' ', (string) fgets($conn)) + ['', '/'];
    $headers = [];
    while (($line = trim((string) fgets($conn))) !== '') {
        [$k, $v] = explode(':', $line, 2) + ['', ''];
        $headers[strtolower($k)] = trim($v);
    }
    $length = (int) ($headers['content-length'] ?? 0);
    $body = $length > 0 ? (string) stream_get_contents($conn, $length) : '';
    [$status, $out, $text] = $answer($method, (string) ($headers['host'] ?? ''), $target, $headers, $body);
    fwrite($conn, "HTTP/1.1 {$status} Stub\r\n" . implode('', array_map(static fn (string $h): string => "{$h}\r\n", $out)) . 'Content-Length: ' . strlen($text) . "\r\nConnection: close\r\n\r\n" . $text);
    fclose($conn);
    exit;
}
