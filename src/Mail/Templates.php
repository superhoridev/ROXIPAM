<?php

declare(strict_types=1);

namespace App\Mail;

use App\Mail\Templates\NotificationAlert;
use App\Mail\Templates\NotificationDigest;
use App\Mail\Templates\SmtpTest;
use App\Mail\Templates\TwoFactorCode;
use App\Mail\Templates\VerifyEmail;

/** Every email the app sends, by name. */
final class Templates
{
    /** @var array<string, class-string<Template>> */
    public const ALL = [
        'two-factor-code' => TwoFactorCode::class,
        'verify-email' => VerifyEmail::class,
        'smtp-test' => SmtpTest::class,
        'notification-alert' => NotificationAlert::class,
        'notification-digest' => NotificationDigest::class,
    ];

    public static function exists(string $name): bool
    {
        return isset(self::ALL[$name]);
    }

    /** @param array<string, mixed> $data */
    public static function render(string $name, MailBrand $brand, array $data, string $to): Message
    {
        $class = self::ALL[$name] ?? throw new \InvalidArgumentException("Unknown mail template {$name}");
        $c = $class::content($brand, $data);
        $subject = $class::subject($brand, $data);
        return new Message(
            $to,
            $subject,
            Layout::html($brand, $subject, $c['heading'], $c['preheader'], $c['html'], $c['reason']),
            Layout::text($brand, $c['heading'], $c['text'], $c['reason']),
            $name,
        );
    }
}
