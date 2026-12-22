<?php

declare(strict_types=1);

namespace App\Sso;

use App\Hypervisor\Egress;

/**
 * Requests to an identity provider. A tenant admin chooses the issuer, and its discovery document
 * the other endpoints, so every request is held to public https servers: the host is resolved once,
 * every address is checked (Egress: loopback, private, link-local, metadata and reserved ranges are
 * refused) and the connection is pinned to the checked addresses. Certificates are always verified,
 * redirects are never followed, and an answer is limited in size and time. An install with an
 * internal identity provider lists its network in OIDC_ALLOWED_NETWORKS.
 */
final class OidcHttp
{
    private const TIMEOUT = 10;
    private const MAX_BYTES = 524288;

    /** @var array<string, string> "host:port" => "ip:port", set only by tests to play the preset providers */
    public static array $testHosts = [];

    /** Checks that need no DNS (the settings form): the shape of the URL, IP literals, localhost and metadata names. */
    public static function urlProblem(string $url): ?string
    {
        $p = parse_url($url);
        if (!is_array($p) || strtolower($p['scheme'] ?? '') !== 'https' || ($p['host'] ?? '') === '') {
            return 'the address must start with https://';
        }
        if (strlen($url) > 2048 || preg_match('/[\x00-\x20\x7f-\xff"<>\\\\]/', $url) || isset($p['user']) || isset($p['pass']) || isset($p['fragment'])) {
            return 'the address is not a plain https URL';
        }
        $host = strtolower(rtrim(trim($p['host'], '[]'), '.'));
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return self::addressProblem($host);
        }
        if (Egress::isMetadataName($host)) {
            return "{$host} is a cloud metadata host name";
        }
        if (($host === 'localhost' || str_ends_with($host, '.localhost')) && self::addressProblem('127.0.0.1') !== null) {
            return "{$host} is this ROXIPAM server itself";
        }
        return null;
    }

    private static function addressProblem(string $ip): ?string
    {
        return Egress::addressProblemWith($ip, false, false, Egress::cidrList((string) env('OIDC_ALLOWED_NETWORKS', '')));
    }

    /**
     * One request; $form posts url-encoded fields. Returns the status and the decoded JSON object.
     *
     * @param array<string, string>|null $form
     * @param list<string> $headers
     * @return array{status: int, json: array<mixed>}
     */
    public static function json(string $url, ?array $form = null, array $headers = []): array
    {
        $problem = self::urlProblem($url);
        if ($problem !== null) {
            throw new SsoError('provider', self::refusal($problem));
        }
        $host = strtolower(trim((string) parse_url($url, PHP_URL_HOST), '[]'));
        $port = (int) (parse_url($url, PHP_URL_PORT) ?? 443);
        $ch = curl_init($url);
        $options = [];
        if (isset(self::$testHosts["{$host}:{$port}"])) {
            $options[CURLOPT_CONNECT_TO] = ["{$host}:{$port}:" . self::$testHosts["{$host}:{$port}"]];
        } elseif (filter_var($host, FILTER_VALIDATE_IP) === false) {
            $ips = Egress::resolve($host);
            if (!$ips) {
                throw new SsoError('provider', "Cannot resolve {$host}");
            }
            foreach ($ips as $ip) {
                $problem = self::addressProblem($ip);
                if ($problem !== null) {
                    throw new SsoError('provider', self::refusal("{$host} resolves to {$problem}"));
                }
            }
            $options[CURLOPT_RESOLVE] = ["{$host}:{$port}:" . implode(',', array_map(static fn (string $ip): string => str_contains($ip, ':') ? "[{$ip}]" : $ip, $ips))];
        }
        $body = '';
        $tooBig = false;
        curl_setopt_array($ch, $options + [
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROXY => '',
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => self::TIMEOUT,
            CURLOPT_HTTPHEADER => ['Accept: application/json', 'User-Agent: ROXIPAM', ...$headers],
            CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$body, &$tooBig): int {
                if (strlen($body) + strlen($chunk) > self::MAX_BYTES) {
                    $tooBig = true;
                    return 0;
                }
                $body .= $chunk;
                return strlen($chunk);
            },
        ]);
        if ($form !== null) {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($form, '', '&', PHP_QUERY_RFC1738));
        }
        $done = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);
        curl_close($ch);
        if ($done === false) {
            throw new SsoError('provider', $tooBig ? "The answer of {$host} is too large" : "Cannot reach {$host}: {$error}");
        }
        $json = json_decode($body, true, 32);
        if (!is_array($json)) {
            throw new SsoError('provider', "{$host} answered HTTP {$status} without JSON");
        }
        return ['status' => $status, 'json' => $json];
    }

    private static function refusal(string $why): string
    {
        return "An identity provider must be a public https server: {$why}. A server administrator can allow an internal one with OIDC_ALLOWED_NETWORKS";
    }
}
