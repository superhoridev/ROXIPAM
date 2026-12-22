<?php

declare(strict_types=1);

namespace App\Notify;

use App\Hypervisor\Egress;
use App\Mail\SmtpConfig;

/**
 * Where an organisation's notification webhook may point: a tenant admin chooses the URL and the
 * panel posts to it on their behalf, so it is held to public HTTPS endpoints.
 *
 * Refused: everything Hypervisor\Egress always refuses (unspecified, link-local, cloud metadata
 * addresses and names, multicast, reserved, also embedded in IPv6), loopback and `localhost`, and
 * private and shared ranges (RFC 1918, CGNAT and Tailscale, ULA). An install that posts to an
 * internal service lists its network in NOTIFY_WEBHOOK_ALLOWED_NETWORKS (CIDRs; loopback and private
 * addresses inside them are allowed, also over http://; metadata and link-local never). Ports:
 * NOTIFY_WEBHOOK_ALLOWED_PORTS, default 443 and 8443; `*` allows any.
 *
 * The URL is taken apart, checked and put together again, so curl requests exactly what was checked.
 * A name is resolved once per request, every address is checked and curl is pinned to them, so a DNS
 * answer that changes in between cannot move the request.
 */
final class WebhookTarget
{
    public const DEFAULT_PORTS = [443, 8443];
    public const MAX_URL = 2048;

    private function __construct(
        public readonly string $scheme,
        public readonly string $host,
        public readonly int $port,
        public readonly string $path,
    ) {
    }

    /** @throws \InvalidArgumentException with a message for the form (never the URL: its path is often a credential) */
    public static function parse(#[\SensitiveParameter] string $url): self
    {
        if (strlen($url) > self::MAX_URL) {
            throw new \InvalidArgumentException('The webhook URL is longer than ' . self::MAX_URL . ' characters');
        }
        if ($url === '' || preg_match('/[^\x21-\x7e]|[\\\\"<>^`{|}]/', $url)) {
            throw new \InvalidArgumentException('The webhook URL must be a plain URL without spaces or special characters');
        }
        $p = parse_url($url);
        $scheme = strtolower((string) ($p['scheme'] ?? ''));
        if (!is_array($p) || !in_array($scheme, ['https', 'http'], true) || ($p['host'] ?? '') === '') {
            throw new \InvalidArgumentException('The webhook URL must start with https:// and name a host');
        }
        if (isset($p['user']) || isset($p['pass'])) {
            throw new \InvalidArgumentException('The webhook URL cannot carry a username or password; use the signing secret');
        }
        $host = strtolower(trim($p['host'], '[]'));
        $isIp = filter_var($host, FILTER_VALIDATE_IP) !== false;
        $labels = explode('.', $host);
        if (!SmtpConfig::validHost($host) || (!$isIp && preg_match('/^(\d+|0x[0-9a-f]*)$/', (string) end($labels)))) {
            throw new \InvalidArgumentException('The webhook URL does not name a valid host');
        }
        $path = ($p['path'] ?? '') === '' ? '/' : $p['path'];
        $target = new self($scheme, $host, (int) ($p['port'] ?? ($scheme === 'https' ? 443 : 80)), $path . (isset($p['query']) ? '?' . $p['query'] : ''));
        $problem = $target->problem();
        if ($problem !== null) {
            throw new \InvalidArgumentException($problem);
        }
        return $target;
    }

    public function url(): string
    {
        return $this->origin() . $this->path;
    }

    /** Scheme, host and port: all that is ever shown, logged or audited. */
    public function origin(): string
    {
        $host = str_contains($this->host, ':') ? "[{$this->host}]" : $this->host;
        return "{$this->scheme}://{$host}" . ($this->port === ($this->scheme === 'https' ? 443 : 80) ? '' : ":{$this->port}");
    }

    /** @return list<int>|null the allowed ports, null for any */
    public static function allowedPorts(): ?array
    {
        $raw = trim((string) env('NOTIFY_WEBHOOK_ALLOWED_PORTS', ''));
        if ($raw === '*') {
            return null;
        }
        $ports = [];
        foreach (preg_split('/[\s,]+/', $raw) ?: [] as $p) {
            if (ctype_digit($p) && (int) $p >= 1 && (int) $p <= 65535) {
                $ports[] = (int) $p;
            }
        }
        return $ports ?: self::DEFAULT_PORTS;
    }

    private function addressProblem(string $ip): ?string
    {
        $exempt = Egress::cidrList((string) env('NOTIFY_WEBHOOK_ALLOWED_NETWORKS', ''));
        $problem = Egress::addressProblemWith($ip, false, false, $exempt);
        if ($problem === null && $this->scheme === 'http' && Egress::addressProblemWith($ip, false, false, []) === null) {
            return "{$ip} is a public address, which needs https://";
        }
        return $problem;
    }

    /** Checks that need no DNS (for the settings form): the port, an IP literal, metadata and localhost names. */
    private function problem(): ?string
    {
        $ports = self::allowedPorts();
        if ($ports !== null && !in_array($this->port, $ports, true)) {
            return self::refusal("port {$this->port} is not allowed (allowed: " . implode(', ', $ports) . ')');
        }
        if (filter_var($this->host, FILTER_VALIDATE_IP) !== false) {
            $problem = $this->addressProblem($this->host);
        } elseif (Egress::isMetadataName($this->host)) {
            $problem = "{$this->host} is a cloud metadata host name";
        } elseif ($this->host === 'localhost' || str_ends_with($this->host, '.localhost')) {
            $problem = $this->addressProblem('127.0.0.1') !== null ? "{$this->host} is this ROXIPAM server itself" : null;
        } elseif ($this->scheme === 'http' && trim((string) env('NOTIFY_WEBHOOK_ALLOWED_NETWORKS', '')) === '') {
            $problem = 'http:// is not encrypted';
        } else {
            $problem = null;
        }
        return $problem === null ? null : self::refusal($problem);
    }

    /**
     * Resolves and checks the host. `resolve` is the CURLOPT_RESOLVE pin (empty for an IP literal);
     * `retry` says whether trying again later can help (the name did not resolve).
     *
     * @return array{ok: true, resolve: list<string>}|array{ok: false, error: string, retry: bool}
     */
    public function check(): array
    {
        $problem = $this->problem();
        if ($problem !== null) {
            return ['ok' => false, 'error' => $problem, 'retry' => false];
        }
        if (filter_var($this->host, FILTER_VALIDATE_IP) !== false) {
            return ['ok' => true, 'resolve' => []];
        }
        $ips = Egress::resolve($this->host);
        if (!$ips) {
            return ['ok' => false, 'error' => "Cannot resolve {$this->host}: no A or AAAA record", 'retry' => true];
        }
        foreach ($ips as $ip) {
            $problem = $this->addressProblem($ip);
            if ($problem !== null) {
                return ['ok' => false, 'error' => self::refusal("{$this->host} resolves to {$problem}"), 'retry' => false];
            }
        }
        $pinned = implode(',', array_map(static fn (string $ip): string => str_contains($ip, ':') ? "[{$ip}]" : $ip, $ips));
        return ['ok' => true, 'resolve' => ["{$this->host}:{$this->port}:{$pinned}"]];
    }

    private static function refusal(string $why): string
    {
        return "A webhook must be a public HTTPS endpoint: {$why}. A server administrator can allow internal networks with NOTIFY_WEBHOOK_ALLOWED_NETWORKS and other ports with NOTIFY_WEBHOOK_ALLOWED_PORTS";
    }
}
