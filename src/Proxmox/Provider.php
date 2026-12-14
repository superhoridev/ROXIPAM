<?php

declare(strict_types=1);

namespace App\Proxmox;

use App\Hypervisor\SyncProvider;
use App\Support\Settings;

final class Provider implements SyncProvider
{
    public function key(): string
    {
        return 'proxmox';
    }

    public function label(): string
    {
        return 'Proxmox';
    }

    public function due(): bool
    {
        return Sync::due();
    }

    public function hasServers(): bool
    {
        return (bool) Servers::rows();
    }

    public function lockFree(): bool
    {
        return Sync::lockFree();
    }

    public function markStarted(): void
    {
        Settings::set('proxmox_sync_started_at', gmdate('c'));
    }

    public function run(string $trigger): array
    {
        return Sync::run($trigger);
    }

    public function describe(array $result): string
    {
        return implode(' ', array_map(static fn ($s) => "{$s['name']}={$s['status']}({$s['guests']} guests)", $result['servers'] ?? []));
    }
}
