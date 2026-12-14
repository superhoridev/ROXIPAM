<?php

declare(strict_types=1);

namespace App\Hypervisor;

/**
 * What the worker's hypervisor scheduler needs from a provider. Every method runs inside the
 * tenant the scheduler entered.
 */
interface SyncProvider
{
    /** Provider key, e.g. `virtualizor` or `proxmox`. */
    public function key(): string;

    /** Name used in worker log lines, e.g. `Virtualizor`. */
    public function label(): string;

    /** Whether the current tenant's interval has passed since its last run started. */
    public function due(): bool;

    /** Whether the current tenant has any server of this provider. */
    public function hasServers(): bool;

    /** Whether no run of this provider holds the current tenant's sync lock. */
    public function lockFree(): bool;

    /** Records that a run starts now, so the next due() waits a full interval. */
    public function markStarted(): void;

    /** Runs one sync of the current tenant and returns its result. */
    public function run(string $trigger): array;

    /** One worker log line for a finished run's result. */
    public function describe(array $result): string;
}
