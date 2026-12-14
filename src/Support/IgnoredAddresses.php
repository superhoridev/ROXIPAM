<?php

declare(strict_types=1);

namespace App\Support;

/**
 * The tenant's ignored address ranges: five named built-in classes whose ranges live here, plus a
 * custom list, kept as one JSON override in tenant_settings (`ignored_ranges`). No row means the
 * defaults: every built-in class on, no custom ranges. Reset deletes the row.
 *
 * Discovery drops an address inside an ignored range as soon as it is read from a guest (the QEMU
 * guest agent, LXC config and interfaces, cloud-init), before it is stored, linked or counted.
 * Virtualizor's API-declared primary address is not filtered.
 *
 * Matching is binary and family-strict: an IPv4 CIDR never matches an IPv6 address and an IPv6 CIDR
 * never matches an IPv4 one, so an IPv4-mapped address (::ffff:192.0.2.1) is only inside an IPv6
 * range such as ::ffff:0:0/96, never inside 192.0.2.0/24.
 */
final class IgnoredAddresses
{
    public const KEY = 'ignored_ranges';

    /** At most this many custom ranges, a CIDR this long, and a text box this big. */
    public const MAX_CUSTOM = 64;
    public const MAX_CIDR_LENGTH = 64;
    public const MAX_TEXT = 2048;

    /** Built-in classes, in display order: the label, what turning it on ignores, and its ranges. */
    public const CLASSES = [
        'private_ipv4' => ['label' => 'Private IPv4', 'ranges' => ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']],
        'loopback' => ['label' => 'Loopback', 'ranges' => ['127.0.0.0/8', '::1/128']],
        'link_local' => ['label' => 'Link-local', 'ranges' => ['169.254.0.0/16', 'fe80::/10']],
        'cgnat' => ['label' => 'Carrier-grade NAT', 'ranges' => ['100.64.0.0/10']],
        'unique_local' => ['label' => 'IPv6 unique-local', 'ranges' => ['fc00::/7']],
    ];

    /** @var array<string, bool> class key => enabled */
    private array $classes;

    /** @var list<string> canonical custom CIDRs */
    private array $custom;

    /** @var list<array{0: int, 1: int, 2: string}> family (4 or 16 bytes), prefix, packed network */
    private array $compiled = [];

    private bool $isDefault;

    /** @param array<string, bool> $classes @param list<string> $custom */
    private function __construct(array $classes, array $custom, bool $isDefault)
    {
        $this->classes = $classes;
        $this->custom = $custom;
        $this->isDefault = $isDefault;
        foreach (self::cidrsFor($classes, $custom) as $cidr) {
            $compiled = self::compile($cidr);
            if ($compiled !== null) {
                $this->compiled[] = $compiled;
            }
        }
    }

    /** Every built-in class on, no custom ranges: what a tenant without an override gets. */
    public static function defaults(): self
    {
        $classes = [];
        foreach (array_keys(self::CLASSES) as $key) {
            $classes[$key] = true;
        }
        return new self($classes, [], true);
    }

    /** The current tenant's setting: defaults when there is no override (or it is unreadable). */
    public static function fromSettings(): self
    {
        return self::fromStored(Settings::get(self::KEY));
    }

    public static function fromStored(?string $raw): self
    {
        if ($raw === null || trim($raw) === '') {
            return self::defaults();
        }
        $state = json_decode($raw, true);
        if (!is_array($state)) {
            return self::defaults();
        }
        $classes = self::normalizeClasses($state['classes'] ?? null);
        $custom = self::normalizeCustom($state['custom'] ?? []);
        if (is_string($classes) || is_string($custom)) {
            return self::defaults();
        }
        return new self($classes, $custom, false);
    }

    /** An already validated state, as the settings API stores it. */
    public static function fromState(array $classes, array $custom): self
    {
        return new self($classes, array_values($custom), false);
    }

    public function isDefault(): bool
    {
        return $this->isDefault;
    }

    /** @return array<string, bool> */
    public function classes(): array
    {
        return $this->classes;
    }

    /** @return list<string> */
    public function custom(): array
    {
        return $this->custom;
    }

    /** @return list<string> every range that currently filters: enabled classes then custom */
    public function cidrs(): array
    {
        return self::cidrsFor($this->classes, $this->custom);
    }

    /** The value stored in tenant_settings. */
    public function toJson(): string
    {
        return (string) json_encode(
            ['classes' => $this->classes, 'custom' => $this->custom],
            JSON_UNESCAPED_SLASHES
        );
    }

    /** What GET/PUT /api/settings/ignored-ranges answers. */
    public function forApi(): array
    {
        $classes = [];
        foreach (self::CLASSES as $key => $class) {
            $classes[] = [
                'key' => $key,
                'label' => $class['label'],
                'ranges' => $class['ranges'],
                'enabled' => $this->classes[$key] ?? true,
            ];
        }
        return [
            'classes' => $classes,
            'custom' => $this->custom,
            'default' => $this->isDefault,
            'limits' => ['custom' => self::MAX_CUSTOM, 'cidr' => self::MAX_CIDR_LENGTH, 'text' => self::MAX_TEXT],
        ];
    }

    public function matches(string $address): bool
    {
        $bin = self::pack($address);
        if ($bin === null) {
            return false;
        }
        $family = strlen($bin);
        foreach ($this->compiled as [$prefix, $networkFamily, $network]) {
            if ($networkFamily !== $family) {
                continue;
            }
            $whole = intdiv($prefix, 8);
            if ($whole > 0 && substr($bin, 0, $whole) !== substr($network, 0, $whole)) {
                continue;
            }
            $bits = $prefix % 8;
            if ($bits === 0) {
                return true;
            }
            $mask = (0xFF << (8 - $bits)) & 0xFF;
            if ((ord($bin[$whole]) & $mask) === (ord($network[$whole]) & $mask)) {
                return true;
            }
        }
        return false;
    }

    /** @param list<string> $ipv4 @param list<string> $ipv6 @return array{ipv4: list<string>, ipv6: list<string>, dropped: int} */
    public function partition(array $ipv4, array $ipv6): array
    {
        $kept4 = array_values(array_filter($ipv4, fn (string $ip): bool => !$this->matches($ip)));
        $kept6 = array_values(array_filter($ipv6, fn (string $ip): bool => !$this->matches($ip)));
        return ['ipv4' => $kept4, 'ipv6' => $kept6, 'dropped' => count($ipv4) - count($kept4) + count($ipv6) - count($kept6)];
    }

    /** Validates the class flags from an API body: unknown keys are refused, missing ones stay on. @return array<string, bool>|string */
    public static function normalizeClasses(mixed $input): array|string
    {
        $classes = [];
        foreach (array_keys(self::CLASSES) as $key) {
            $classes[$key] = true;
        }
        if ($input === null) {
            return $classes;
        }
        if (!is_array($input) || array_is_list($input)) {
            return 'classes must be an object of class name => on or off';
        }
        foreach ($input as $key => $value) {
            if (!is_string($key) || !array_key_exists($key, self::CLASSES)) {
                return 'unknown address class "' . mb_substr((string) $key, 0, 40) . '"';
            }
            $bool = is_bool($value) ? $value : filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            if ($bool === null) {
                return 'classes.' . $key . ' must be on or off';
            }
            $classes[$key] = $bool;
        }
        return $classes;
    }

    /**
     * Validates the custom ranges: one CIDR per line (or a list), blanks and # comments skipped,
     * canonicalised, deduplicated. @return list<string>|string
     */
    public static function normalizeCustom(mixed $input): array|string
    {
        if ($input === null) {
            return [];
        }
        if (is_string($input)) {
            if (strlen($input) > self::MAX_TEXT) {
                return 'custom ranges are too long: at most ' . self::MAX_TEXT . ' characters, one CIDR per line';
            }
            $lines = preg_split('/\R/', $input) ?: [];
        } elseif (is_array($input) && array_is_list($input)) {
            $lines = [];
            foreach ($input as $value) {
                if (!is_string($value)) {
                    return 'custom ranges must be a list of CIDR strings';
                }
                $lines[] = $value;
            }
        } else {
            return 'custom ranges must be text, one CIDR per line';
        }
        $out = [];
        foreach ($lines as $index => $line) {
            $line = trim((string) preg_replace('/#.*$/', '', (string) $line));
            if ($line === '') {
                continue;
            }
            $cidr = self::normalizeCidr($line);
            if ($cidr === null) {
                return 'line ' . ($index + 1) . ': "' . mb_substr($line, 0, self::MAX_CIDR_LENGTH) . '" is not a CIDR (for example 192.0.2.0/24 or 2001:db8::/32)';
            }
            if (!isset($out[$cidr])) {
                $out[$cidr] = true;
                if (count($out) > self::MAX_CUSTOM) {
                    return 'at most ' . self::MAX_CUSTOM . ' custom ranges';
                }
            }
        }
        return array_keys($out);
    }

    /** A canonical CIDR (network address, lower-case, /prefix), or null when it is not one. */
    public static function normalizeCidr(string $value): ?string
    {
        $value = trim($value);
        if ($value === '' || strlen($value) > self::MAX_CIDR_LENGTH) {
            return null;
        }
        if (!preg_match('/^([0-9A-Fa-f:.]+)\/(\d{1,3})$/', $value, $m)) {
            return null;
        }
        $bin = @inet_pton($m[1]);
        if ($bin === false) {
            return null;
        }
        $prefix = (int) $m[2];
        $bits = strlen($bin) * 8;
        if ($prefix > $bits) {
            return null;
        }
        return strtolower((string) inet_ntop(self::mask($bin, $prefix))) . '/' . $prefix;
    }

    /** @param array<string, bool> $classes @param list<string> $custom @return list<string> */
    private static function cidrsFor(array $classes, array $custom): array
    {
        $cidrs = [];
        foreach (self::CLASSES as $key => $class) {
            if (($classes[$key] ?? true) !== true) {
                continue;
            }
            foreach ($class['ranges'] as $cidr) {
                $cidrs[$cidr] = true;
            }
        }
        foreach ($custom as $cidr) {
            $cidrs[$cidr] = true;
        }
        return array_keys($cidrs);
    }

    /** @return array{0: int, 1: int, 2: string}|null */
    private static function compile(string $cidr): ?array
    {
        [$ip, $prefix] = array_pad(explode('/', trim($cidr), 2), 2, null);
        if ($ip === null || $prefix === null || !ctype_digit($prefix)) {
            return null;
        }
        $bin = self::pack($ip);
        if ($bin === null) {
            return null;
        }
        $bits = strlen($bin) * 8;
        $prefix = (int) $prefix;
        if ($prefix > $bits) {
            return null;
        }
        return [$prefix, strlen($bin), self::mask($bin, $prefix)];
    }

    private static function pack(string $address): ?string
    {
        $address = trim($address);
        if ($address === '' || strlen($address) > self::MAX_CIDR_LENGTH) {
            return null;
        }
        $bin = @inet_pton($address);
        return $bin === false ? null : $bin;
    }

    private static function mask(string $bin, int $prefix): string
    {
        $out = '';
        for ($i = 0, $n = strlen($bin); $i < $n; $i++) {
            $left = $prefix - $i * 8;
            if ($left >= 8) {
                $out .= $bin[$i];
            } elseif ($left <= 0) {
                $out .= "\0";
            } else {
                $out .= chr(ord($bin[$i]) & ((0xFF << (8 - $left)) & 0xFF));
            }
        }
        return $out;
    }
}
