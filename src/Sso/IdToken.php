<?php

declare(strict_types=1);

namespace App\Sso;

use phpseclib3\Crypt\Common\PublicKey;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;

/**
 * Verifies an OpenID Connect ID token: the signature with one of the provider's published keys
 * (asymmetric algorithms only; `none` and the HMAC family are refused, so a client secret or a
 * public key can never act as a signing key), then issuer, audience, authorised party, lifetime,
 * nonce and subject.
 */
final class IdToken
{
    /** alg => [key type, hash, EC curve] */
    private const ALGORITHMS = [
        'RS256' => ['RSA', 'sha256', null], 'RS384' => ['RSA', 'sha384', null], 'RS512' => ['RSA', 'sha512', null],
        'PS256' => ['RSA', 'sha256', null], 'PS384' => ['RSA', 'sha384', null], 'PS512' => ['RSA', 'sha512', null],
        'ES256' => ['EC', 'sha256', 'P-256'], 'ES384' => ['EC', 'sha384', 'P-384'],
    ];
    private const LEEWAY = 60;
    private const MIN_RSA_BITS = 2048;

    /**
     * The verified claims. $keys gives the provider's keys; it is called again with true (refetch)
     * when no key matches the token, since providers rotate them.
     *
     * @param callable(bool): list<array<string, mixed>> $keys
     * @return array<string, mixed>
     */
    public static function verify(string $jwt, callable $keys, string $issuer, string $clientId, string $nonce): array
    {
        $parts = explode('.', $jwt);
        if (strlen($jwt) > 65536 || count($parts) !== 3) {
            throw new SsoError('token_malformed', 'The ID token is not a signed JWT');
        }
        $header = self::decode($parts[0]);
        $claims = self::decode($parts[1]);
        $signature = self::raw($parts[2]);
        if ($header === null || $claims === null || $signature === null || $signature === '') {
            throw new SsoError('token_malformed', 'The ID token cannot be decoded');
        }
        $alg = $header['alg'] ?? null;
        if (!is_string($alg) || !isset(self::ALGORITHMS[$alg])) {
            throw new SsoError('token_algorithm', 'The ID token is signed with an algorithm that is not accepted');
        }
        if (isset($header['crit'])) {
            throw new SsoError('token_malformed', 'The ID token needs an extension that is not supported');
        }
        $candidates = self::candidates($keys(false), $header, $alg) ?: self::candidates($keys(true), $header, $alg);
        if (!$candidates) {
            throw new SsoError('token_signature', 'No published key of the provider matches the ID token');
        }
        if (!self::signedByAny($candidates, $alg, "{$parts[0]}.{$parts[1]}", $signature)) {
            throw new SsoError('token_signature', 'The signature of the ID token is not valid');
        }
        self::checkClaims($claims, $issuer, $clientId, $nonce);
        return $claims;
    }

    /** @param array<string, mixed> $claims */
    private static function checkClaims(array $claims, string $issuer, string $clientId, string $nonce): void
    {
        if (!is_string($claims['iss'] ?? null) || !hash_equals($issuer, $claims['iss'])) {
            throw new SsoError('token_issuer', 'The ID token comes from another issuer');
        }
        $aud = is_string($claims['aud'] ?? null) ? [$claims['aud']] : ($claims['aud'] ?? null);
        if (!is_array($aud) || !in_array($clientId, $aud, true)) {
            throw new SsoError('token_audience', 'The ID token was issued for another application');
        }
        if ((count($aud) > 1 || isset($claims['azp'])) && ($claims['azp'] ?? null) !== $clientId) {
            throw new SsoError('token_audience', 'The ID token was issued to another application');
        }
        $now = time();
        if (!self::number($claims['exp'] ?? null) || $claims['exp'] <= $now - self::LEEWAY) {
            throw new SsoError('token_expired', 'The ID token has expired');
        }
        if (!self::number($claims['iat'] ?? null) || $claims['iat'] > $now + self::LEEWAY
            || (isset($claims['nbf']) && (!self::number($claims['nbf']) || $claims['nbf'] > $now + self::LEEWAY))) {
            throw new SsoError('token_time', "The ID token is not valid yet; check this server's clock");
        }
        if (!is_string($claims['nonce'] ?? null) || !hash_equals($nonce, $claims['nonce'])) {
            throw new SsoError('token_nonce', 'The ID token does not belong to this sign-in');
        }
        if (!is_string($claims['sub'] ?? null) || $claims['sub'] === '' || strlen($claims['sub']) > 255) {
            throw new SsoError('token_subject', 'The ID token names no user');
        }
    }

    private static function number(mixed $v): bool
    {
        return is_int($v) || is_float($v);
    }

    /**
     * The published keys that may have signed the token: right type and curve, not an encryption
     * key, no other algorithm declared, and the token's key id (without one, only a sole candidate).
     *
     * @param list<array<string, mixed>> $keys
     * @param array<string, mixed> $header
     * @return list<array<string, mixed>>
     */
    private static function candidates(array $keys, array $header, string $alg): array
    {
        [$type, , $curve] = self::ALGORITHMS[$alg];
        $fit = array_values(array_filter($keys, static fn (mixed $k): bool => is_array($k)
            && ($k['kty'] ?? null) === $type
            && ($curve === null || ($k['crv'] ?? null) === $curve)
            && ($k['use'] ?? 'sig') === 'sig'
            && ($k['alg'] ?? $alg) === $alg));
        if (!isset($header['kid'])) {
            return count($fit) === 1 ? $fit : [];
        }
        return array_values(array_filter($fit, static fn (array $k): bool => ($k['kid'] ?? null) === $header['kid']));
    }

    /** @param list<array<string, mixed>> $candidates */
    private static function signedByAny(array $candidates, string $alg, string $signed, string $signature): bool
    {
        foreach ($candidates as $jwk) {
            try {
                $key = self::key($jwk, $alg);
                if ($key !== null && $key->verify($signed, $signature)) {
                    return true;
                }
            } catch (\Throwable) {
                continue;
            }
        }
        return false;
    }

    /** @param array<string, mixed> $jwk */
    private static function key(array $jwk, string $alg): ?PublicKey
    {
        [$type, $hash] = self::ALGORITHMS[$alg];
        $public = array_intersect_key($jwk, array_flip($type === 'RSA' ? ['kty', 'n', 'e'] : ['kty', 'crv', 'x', 'y']));
        $key = PublicKeyLoader::load((string) json_encode($public));
        if ($type === 'RSA') {
            if (!$key instanceof RSA\PublicKey || $key->getLength() < self::MIN_RSA_BITS) {
                return null;
            }
            $key = $key->withHash($hash);
            return $alg[0] === 'P'
                ? $key->withMGFHash($hash)->withSaltLength(intdiv((int) substr($alg, 2), 8))->withPadding(RSA::SIGNATURE_PSS)
                : $key->withPadding(RSA::SIGNATURE_PKCS1);
        }
        return $key instanceof EC\PublicKey ? $key->withHash($hash)->withSignatureFormat('IEEE') : null;
    }

    private static function raw(string $part): ?string
    {
        if ($part === '' || !preg_match('/^[A-Za-z0-9_-]+$/', $part)) {
            return null;
        }
        $bin = base64_decode(strtr($part, '-_', '+/'), true);
        return $bin === false ? null : $bin;
    }

    /** @return array<string, mixed>|null */
    private static function decode(string $part): ?array
    {
        $data = json_decode((string) self::raw($part), true, 16);
        return is_array($data) ? $data : null;
    }
}
