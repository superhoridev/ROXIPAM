<?php

declare(strict_types=1);

namespace App\Mail\Templates;

use App\Mail\Layout;
use App\Mail\MailBrand;
use App\Mail\Template;
use App\Notify\DeliveryConfig;

/** The daily summary: how many notifications of each type since the last one, then the list. Data as NotificationAlert, plus types (type => count). */
final class NotificationDigest implements Template
{
    public static function label(): string
    {
        return 'Daily notification digest';
    }

    public static function subject(MailBrand $brand, array $data): string
    {
        return '[' . $brand->siteName() . '] Daily digest: ' . self::count($data) . NotificationAlert::critical($data['events']);
    }

    private static function count(array $data): string
    {
        $n = (int) ($data['total'] ?? count($data['events']));
        return $n === 1 ? '1 notification' : "{$n} notifications";
    }

    public static function sample(): array
    {
        $data = NotificationAlert::sample();
        $data['events'][] = ['id' => 3, 'type' => 'ping_recovered', 'severity' => 'success', 'title' => '198.51.100.23 back online', 'message' => 'Latency: 19ms', 'target_url' => '/ip/detail?id=1', 'subject' => '198.51.100.23', 'guest' => null, 'at' => '2026-12-22 09:41:00'];
        return ['total' => 3, 'types' => ['ping_failed' => 1, 'exposure' => 1, 'ping_recovered' => 1]] + $data;
    }

    public static function content(MailBrand $brand, array $data): array
    {
        $facts = [];
        $lines = '';
        foreach ((array) ($data['types'] ?? []) as $type => $n) {
            $facts[DeliveryConfig::label((string) $type)] = (string) $n;
            $lines .= DeliveryConfig::label((string) $type) . ": {$n}\n";
        }
        $count = self::count($data);
        return NotificationAlert::build(
            $brand,
            $data,
            'Daily digest',
            $count . NotificationAlert::critical($data['events']) . '.',
            Layout::para($brand, Layout::e("{$count} since the last digest.")) . Layout::facts($brand, $facts),
            "{$count} since the last digest.\n\n{$lines}\n",
        );
    }
}
