<?php

declare(strict_types=1);

namespace App\Mail\Templates;

use App\Mail\Layout;
use App\Mail\MailBrand;
use App\Mail\Template;

/** The message the Test button sends. Data: by (username), relay (host:port, encryption), at. */
final class SmtpTest implements Template
{
    public static function label(): string
    {
        return 'SMTP test message';
    }

    public static function subject(MailBrand $brand, array $data): string
    {
        return $brand->siteName() . ' mail test';
    }

    public static function sample(): array
    {
        return ['by' => 'admin', 'relay' => 'smtp.example.com:587 (STARTTLS)', 'at' => '2026-12-19 12:30 UTC'];
    }

    public static function content(MailBrand $brand, array $data): array
    {
        $site = $brand->siteName();
        $facts = ['Sent by' => (string) ($data['by'] ?? ''), 'Relay' => (string) ($data['relay'] ?? ''), 'Sent at' => (string) ($data['at'] ?? '')];
        $html = Layout::para($brand, 'Mail from ' . Layout::e($site) . ' reaches this inbox. Sign-in codes and address checks will be sent through the same relay.')
            . Layout::facts($brand, $facts)
            . Layout::end($brand);
        $text = "Mail from {$site} reaches this inbox. Sign-in codes and address checks will be sent through the same relay.\n\n"
            . "Sent by: {$facts['Sent by']}\nRelay:   {$facts['Relay']}\nSent at: {$facts['Sent at']}";
        return [
            'heading' => 'Mail is working',
            'preheader' => "Test message from {$site}.",
            'html' => $html,
            'text' => $text,
            'reason' => "You received this because an administrator of {$site} pressed Test in the mail settings and entered this address.",
        ];
    }
}
