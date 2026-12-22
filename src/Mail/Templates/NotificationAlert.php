<?php

declare(strict_types=1);

namespace App\Mail\Templates;

use App\Mail\Layout;
use App\Mail\MailBrand;
use App\Mail\Template;
use App\Notify\DeliveryConfig;

/**
 * Notifications as they happen: one, or the burst that arrived within a minute. Data: events
 * (Notify\Outbox::event() rows), total (more than the listed events when the burst was cut), timezone.
 * Titles and messages carry text from scans and hypervisors, so every value is escaped and links
 * only ever point into the panel.
 */
final class NotificationAlert implements Template
{
    private const COLORS = ['danger' => 'color_red', 'warning' => 'color_yellow', 'success' => 'color_green'];
    private const WORDS = ['danger' => 'Critical', 'warning' => 'Warning', 'success' => 'Resolved', 'info' => 'Info'];

    public static function label(): string
    {
        return 'Notifications';
    }

    public static function subject(MailBrand $brand, array $data): string
    {
        $events = $data['events'];
        $total = (int) ($data['total'] ?? count($events));
        $title = trim((string) preg_replace('/[\s\p{Cc}]+/u', ' ', mb_scrub((string) $events[0]['title'], 'UTF-8')));
        $what = $total === 1 ? mb_strimwidth($title, 0, 140, '…') : "{$total} notifications" . self::critical($events);
        return '[' . $brand->siteName() . "] {$what}";
    }

    /** ", 2 critical" when any listed event is, else ''. */
    public static function critical(array $events): string
    {
        $n = count(array_filter($events, static fn (array $e): bool => $e['severity'] === 'danger'));
        return $n > 0 ? ", {$n} critical" : '';
    }

    public static function sample(): array
    {
        return [
            'timezone' => 'UTC', 'total' => 2, 'types' => ['ping_failed' => 1, 'exposure' => 1],
            'events' => [
                ['id' => 1, 'type' => 'ping_failed', 'severity' => 'danger', 'title' => '198.51.100.23 unreachable', 'message' => 'db-01.example.net failed ping', 'target_url' => '/ip/detail?id=1', 'subject' => '198.51.100.23', 'guest' => null, 'at' => '2026-12-22 09:14:00'],
                ['id' => 2, 'type' => 'exposure', 'severity' => 'warning', 'title' => 'New exposure: 198.51.100.40 port 3306 (mysql)', 'message' => 'Open from external node: probe-1.', 'target_url' => '/exposure?finding=2', 'subject' => '198.51.100.40', 'guest' => null, 'at' => '2026-12-22 09:14:30'],
            ],
        ];
    }

    public static function content(MailBrand $brand, array $data): array
    {
        $events = $data['events'];
        $total = (int) ($data['total'] ?? count($events));
        return self::build(
            $brand,
            $data,
            $total === 1 ? 'New notification' : "{$total} notifications",
            $total === 1 ? (string) $events[0]['title'] : "{$total} new notifications" . self::critical($events) . '.',
            '',
            '',
        );
    }

    /**
     * The mail around a list of events, shared with the digest: $lead and $leadText come before the list.
     *
     * @return array{heading: string, preheader: string, html: string, text: string, reason: string}
     */
    public static function build(MailBrand $brand, array $data, string $heading, string $preheader, string $lead, string $leadText): array
    {
        $events = $data['events'];
        $more = max(0, (int) ($data['total'] ?? 0) - count($events));
        $zone = new \DateTimeZone(DeliveryConfig::validTimezone((string) ($data['timezone'] ?? '')) ? (string) $data['timezone'] : 'UTC');
        $site = $brand->siteName();
        $linked = $brand->domain !== '';
        $rows = '';
        $text = $leadText;
        foreach ($events as $e) {
            $at = \DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', (string) $e['at'], new \DateTimeZone('UTC'));
            $when = $at !== false ? $at->setTimezone($zone)->format('Y-m-d H:i T') : 'time unknown';
            $word = self::WORDS[$e['severity']] ?? 'Info';
            $label = DeliveryConfig::label((string) $e['type']);
            $url = $linked && str_starts_with((string) $e['target_url'], '/') ? $brand->url((string) $e['target_url']) : '';
            $rows .= Layout::notice($brand, $brand->color(self::COLORS[$e['severity']] ?? 'color_cyan'), "{$word} / {$label} / {$when}", (string) $e['title'], (string) $e['message'], $url);
            $text .= "{$word}: {$e['title']}\n" . ($e['message'] !== '' ? "{$e['message']}\n" : '') . "{$label}, {$when}\n" . ($url !== '' ? "{$url}\n" : '') . "\n";
        }
        if ($more > 0) {
            $rest = "And {$more} more, listed on the Alerts page.";
            $rows .= Layout::para($brand, Layout::e($rest), true);
            $text .= "{$rest}\n\n";
        }
        $settings = '';
        if ($linked) {
            $rows .= Layout::button($brand, $brand->url('/alerts'), 'Open alerts');
            $url = $brand->url('/settings#notification-delivery');
            $settings = Layout::para($brand, 'Too many of these? <a href="' . Layout::e($url) . '" style="color:' . $brand->color('color_cyan') . ';text-decoration:underline;">Change or turn off notification emails</a>', true);
            $text .= 'All alerts: ' . $brand->url('/alerts') . "\nChange or turn off notification emails: {$url}";
        }
        return [
            'heading' => $heading,
            'preheader' => $preheader,
            'html' => $lead . $rows . $settings . Layout::end($brand),
            'text' => $text,
            'reason' => "You received this because an administrator of {$site} sends its notifications to this address. An administrator changes the recipients, the events and the schedule, or stops these emails, under Settings > Notification delivery.",
        ];
    }
}
