<?php

declare(strict_types=1);

namespace App\Hypervisor;

/**
 * One provider's slice of virtualizor_servers (rows whose `provider` is that provider's key), in
 * the current tenant. Rows never carry plaintext credentials; runtime rows have them attached, or
 * `credential_problem` set when they cannot be opened.
 */
interface ServerRegistry
{
    /** The provider key stored in virtualizor_servers.provider. */
    public static function provider(): string;

    /** @return list<array<string, mixed>> */
    public static function rows(): array;

    /** @return array<string, mixed>|null */
    public static function row(int $id): ?array;

    /** @return list<array<string, mixed>> */
    public static function runtimeAll(): array;

    /** @return array<string, mixed>|null */
    public static function runtime(int $id): ?array;

    public static function remove(int $id): void;
}
