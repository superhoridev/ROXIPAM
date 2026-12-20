<?php

declare(strict_types=1);

namespace App\Mail;

use App\Hypervisor\Egress;

/**
 * Where an organisation's own SMTP relay may be: a tenant admin chooses its host and port, and the
 * panel connects there on their behalf, so it is held to public mail servers.
 *
 * Refused: everything Hypervisor\Egress always refuses (unspecified, link-local, cloud metadata
 * addresses and names, multicast, reserved, also embedded in IPv6), loopback and `localhost` (this
 * server, where a local MTA would relay for it), and private and shared ranges (RFC 1918, CGNAT and
 * Tailscale, ULA). An install whose organisations really use an internal relay lists its network
 * in TENANT_SMTP_ALLOWED_NETWORKS (CIDRs; loopback and private addresses inside them are allowed,
 * metadata and link-local never). Ports: TENANT_SMTP_ALLOWED_PORTS, default 25, 465, 587 and 2525;
 * `*` allows any port. The Main SMTP, which only a super-admin sets, is not limited.
 *
 * A host name is resolved once, every address is checked, and the connection goes to a checked
 * address (TLS still verifies the certificate for the name), so a DNS answer that changes between
 * the check and the connection cannot move it.
 */
final class SmtpEgress
{
    public const DEFAULT_PORTS = [25, 465, 587, 2525];

    /** @return list<int>|null the allowed ports, null for any */
    public static function allowedPorts(): ?array
    {
        $raw = trim((string) env('TENANT_SMTP_ALLOWED_PORTS', ''));
        if ($raw === '') {
            return self::DEFAULT_PORTS;
        }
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

    /** @return list<array{0: string, 1: int}> */
    private static function exempt(): array
    {
        return Egress::cidrList((string) env('TENANT_SMTP_ALLOWED_NETWORKS', ''));
    }

    private static function addressProblem(string $ip): ?string
    {
        return Egress::addressProblemWith($ip, false, false, self::exempt());
    }

    /** Checks that need no DNS (for the settings form): the port, an IP literal, metadata and localhost names. */
    public static function hostProblem(string $host, int $port): ?string
    {
        $ports = self::allowedPorts();
        if ($ports !== null && !in_array($port, $ports, true)) {
            return self::refusal("port {$port} is not a mail submission port (allowed: " . implode(', ', $ports) . ')');
        }
        $h = strtolower(rtrim(trim($host, '[]'), '.'));
        if (filter_var($h, FILTER_VALIDATE_IP) !== false) {
            $problem = self::addressProblem($h);
        } elseif (Egress::isMetadataName($h)) {
            $problem = "{$h} is a cloud metadata host name";
        } elseif ($h === 'localhost' || str_ends_with($h, '.localhost')) {
            $problem = self::addressProblem('127.0.0.1') !== null ? "{$h} is this ROXIPAM server itself" : null;
        } else {
            $problem = null;
        }
        return $problem === null ? null : self::refusal($problem);
    }

    /**
     * Resolves and checks the relay. On success `address` is the checked IP to connect to.
     *
     * @return array{ok: true, address: string}|array{ok: false, error: string}
     */
    public static function check(string $host, int $port): array
    {
        $problem = self::hostProblem($host, $port);
        if ($problem !== null) {
            return ['ok' => false, 'error' => $problem];
        }
        $h = strtolower(rtrim(trim($host, '[]'), '.'));
        if (filter_var($h, FILTER_VALIDATE_IP) !== false) {
            return ['ok' => true, 'address' => $h];
        }
        $ips = Egress::resolve($h);
        if (!$ips) {
            return ['ok' => false, 'error' => "Cannot resolve {$h}: no A or AAAA record"];
        }
        foreach ($ips as $ip) {
            $problem = self::addressProblem($ip);
            if ($problem !== null) {
                return ['ok' => false, 'error' => self::refusal("{$h} resolves to {$problem}")];
            }
        }
        return ['ok' => true, 'address' => $ips[0]];
    }

    public static function refusal(string $why): string
    {
        return "An organisation's SMTP must be a public mail server: {$why}. A server administrator can allow internal relays with TENANT_SMTP_ALLOWED_NETWORKS and other ports with TENANT_SMTP_ALLOWED_PORTS";
    }
}
