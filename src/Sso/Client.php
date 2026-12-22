<?php

declare(strict_types=1);

namespace App\Sso;

/**
 * The protocol side of one provider: its endpoints (discovery, or fixed for GitHub), the
 * authorization URL, and exchanging a code for a verified Identity. GitHub is plain OAuth 2: it has
 * no ID token, so who signed in comes from its API over the access token of this very exchange.
 */
final class Client
{
    private const CACHE_TTL = 3600;
    private const REFETCH_AFTER = 60;
    private const GITHUB = [
        'authorization_endpoint' => 'https://github.com/login/oauth/authorize',
        'token_endpoint' => 'https://github.com/login/oauth/access_token',
    ];

    public function __construct(private readonly array $provider)
    {
    }

    private function isGithub(): bool
    {
        return $this->provider['type'] === 'github';
    }

    /**
     * The provider's metadata. The document must name the configured issuer (a trailing slash aside)
     * and hold https endpoints.
     *
     * @return array<string, mixed>
     */
    public function metadata(bool $fresh = false): array
    {
        if ($this->isGithub()) {
            return self::GITHUB;
        }
        $issuer = (string) $this->provider['issuer'];
        $doc = self::cached($issuer . '/.well-known/openid-configuration', $fresh);
        if (!is_string($doc['issuer'] ?? null) || rtrim($doc['issuer'], '/') !== $issuer) {
            throw new SsoError('provider', 'The discovery document names another issuer than the one configured');
        }
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $key) {
            if (!is_string($doc[$key] ?? null) || OidcHttp::urlProblem($doc[$key]) !== null) {
                throw new SsoError('provider', "The discovery document has no usable {$key}");
            }
        }
        return $doc;
    }

    /** @return list<array<string, mixed>> the published signing keys */
    public function keys(bool $fresh = false): array
    {
        $keys = self::cached((string) $this->metadata()['jwks_uri'], $fresh)['keys'] ?? null;
        return is_array($keys) ? array_values(array_filter($keys, 'is_array')) : [];
    }

    /**
     * GET $url through a file cache. The entries are public documents, keyed by URL. A forced
     * refetch happens at most once per REFETCH_AFTER seconds, so tokens with made-up key ids cannot
     * make the server hammer a provider.
     */
    private static function cached(string $url, bool $fresh): array
    {
        $file = base_path('storage/cache/oidc-' . hash('sha256', $url) . '.json');
        $entry = json_decode((string) @file_get_contents($file), true);
        $age = is_array($entry) && is_array($entry['doc'] ?? null) ? time() - (int) ($entry['at'] ?? 0) : PHP_INT_MAX;
        if ($age >= 0 && $age < ($fresh ? self::REFETCH_AFTER : self::CACHE_TTL)) {
            return $entry['doc'];
        }
        $r = OidcHttp::json($url);
        if ($r['status'] !== 200) {
            throw new SsoError('provider', parse_url($url, PHP_URL_HOST) . " answered HTTP {$r['status']} for " . parse_url($url, PHP_URL_PATH));
        }
        $tmp = $file . '.' . bin2hex(random_bytes(6));
        if (@file_put_contents($tmp, (string) json_encode(['at' => time(), 'doc' => $r['json']])) !== false) {
            @rename($tmp, $file);
        }
        return $r['json'];
    }

    /** Drops the cached documents, so the settings page's Test asks the provider itself. */
    public function forget(): void
    {
        $url = $this->provider['issuer'] . '/.well-known/openid-configuration';
        $doc = json_decode((string) @file_get_contents(base_path('storage/cache/oidc-' . hash('sha256', $url) . '.json')), true);
        foreach (array_filter([$url, $doc['doc']['jwks_uri'] ?? null], 'is_string') as $u) {
            @unlink(base_path('storage/cache/oidc-' . hash('sha256', $u) . '.json'));
        }
    }

    public function authorizationUrl(string $redirectUri, string $state, string $nonce, string $verifier, bool $freshLogin): string
    {
        $endpoint = (string) $this->metadata()['authorization_endpoint'];
        $params = [
            'response_type' => 'code',
            'client_id' => $this->provider['client_id'],
            'redirect_uri' => $redirectUri,
            'scope' => $this->provider['scopes'],
            'state' => $state,
            'code_challenge' => self::b64u(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
        ];
        if (!$this->isGithub()) {
            $params['nonce'] = $nonce;
        }
        if ($freshLogin) {
            $params['prompt'] = $this->isGithub() || $this->provider['type'] === 'google' ? 'select_account' : 'login';
        }
        return $endpoint . (str_contains($endpoint, '?') ? '&' : '?') . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    /** Trades the code for tokens and returns the verified identity. */
    public function identity(string $code, string $redirectUri, string $nonce, string $verifier): Identity
    {
        $secret = Providers::secret($this->provider);
        if ($secret === null) {
            throw new SsoError('provider', 'The stored client secret cannot be decrypted; an administrator enters it again');
        }
        $meta = $this->metadata();
        $form = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'code_verifier' => $verifier,
            'client_id' => (string) $this->provider['client_id'],
        ];
        $headers = [];
        if ($secret !== '') {
            $methods = $meta['token_endpoint_auth_methods_supported'] ?? ($this->isGithub() ? ['client_secret_post'] : ['client_secret_basic']);
            if (is_array($methods) && in_array('client_secret_post', $methods, true)) {
                $form['client_secret'] = $secret;
            } else {
                $headers[] = 'Authorization: Basic ' . base64_encode(rawurlencode((string) $this->provider['client_id']) . ':' . rawurlencode($secret));
            }
        }
        $r = OidcHttp::json((string) $meta['token_endpoint'], $form, $headers);
        if ($r['status'] !== 200 || isset($r['json']['error'])) {
            $error = $r['json']['error'] ?? '';
            throw new SsoError('code_refused', "The provider refused the code (HTTP {$r['status']}" . (is_string($error) && preg_match('/^[a-z0-9_]{1,64}$/i', $error) ? ", {$error}" : '') . ')');
        }
        $access = $r['json']['access_token'] ?? null;
        $access = is_string($access) && preg_match('/^[\x21-\x7e]+$/', $access) ? $access : null;
        if ($this->isGithub()) {
            return $this->githubIdentity($access);
        }
        if (!is_string($r['json']['id_token'] ?? null)) {
            throw new SsoError('token_malformed', 'The provider sent no ID token');
        }
        $claims = IdToken::verify($r['json']['id_token'], $this->keys(...), (string) $meta['issuer'], (string) $this->provider['client_id'], $nonce);
        if (!isset($claims['email']) && $access !== null && is_string($meta['userinfo_endpoint'] ?? null)) {
            $info = OidcHttp::json($meta['userinfo_endpoint'], null, ['Authorization: Bearer ' . $access]);
            if ($info['status'] === 200 && ($info['json']['sub'] ?? null) === $claims['sub']) {
                $claims = array_intersect_key($info['json'], array_flip(['email', 'email_verified', 'name'])) + $claims;
            }
        }
        $true = static fn (string $claim): bool => in_array($claims[$claim] ?? null, [true, 'true', 1, '1'], true);
        $verified = $this->provider['type'] === 'microsoft' ? $true('xms_edov') : $true('email_verified');
        return new Identity((string) $this->provider['issuer'], $claims['sub'], $claims['email'] ?? null, $verified, $claims['name'] ?? '');
    }

    /** GitHub's numeric user id is the subject; the address is a verified one, in an allowed domain when a list is set, else the primary. */
    private function githubIdentity(?string $access): Identity
    {
        if ($access === null) {
            throw new SsoError('token_malformed', 'GitHub sent no access token');
        }
        $headers = ['Authorization: Bearer ' . $access, 'X-GitHub-Api-Version: 2022-11-28'];
        $user = OidcHttp::json('https://api.github.com/user', null, $headers);
        $id = $user['json']['id'] ?? null;
        if ($user['status'] !== 200 || !is_int($id) || $id <= 0) {
            throw new SsoError('provider', "GitHub did not say who signed in (HTTP {$user['status']})");
        }
        $emails = OidcHttp::json('https://api.github.com/user/emails', null, $headers);
        $verified = $emails['status'] === 200
            ? array_values(array_filter($emails['json'], static fn (mixed $e): bool => is_array($e) && ($e['verified'] ?? null) === true && is_string($e['email'] ?? null)))
            : [];
        usort($verified, static fn (array $a, array $b): int => (int) (($b['primary'] ?? false) === true) <=> (int) (($a['primary'] ?? false) === true));
        $name = $user['json']['name'] ?? $user['json']['login'] ?? '';
        $first = null;
        foreach ($verified as $e) {
            $identity = new Identity((string) $this->provider['issuer'], (string) $id, $e['email'], true, $name);
            $first ??= $identity;
            if (in_array($identity->emailDomain(), $this->provider['allowed_domains'], true)) {
                return $identity;
            }
        }
        return $first ?? new Identity((string) $this->provider['issuer'], (string) $id, null, false, $name);
    }

    public static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }
}
