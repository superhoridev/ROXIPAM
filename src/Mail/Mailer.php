<?php

declare(strict_types=1);

namespace App\Mail;

/**
 * The one way the app sends mail: render a template for a tenant's branding and hand it to the
 * transport (the configured SMTP relay; tests swap in a fake with useTransport()). Sending is
 * synchronous and bounded by SmtpTransport::TIMEOUT; a failure is a MailError, already scrubbed.
 */
final class Mailer
{
    private static ?Transport $transport = null;

    public static function useTransport(?Transport $transport): void
    {
        self::$transport = $transport;
    }

    /** @throws MailError */
    public static function send(Message $message): void
    {
        (self::$transport ?? SmtpTransport::fromSettings())->send($message);
    }

    /**
     * Renders $template for $brand and sends it to $to.
     *
     * @param array<string, mixed> $data
     * @throws MailError
     */
    public static function sendTemplate(string $template, string $to, MailBrand $brand, array $data): void
    {
        self::send(Templates::render($template, $brand, $data, $to));
    }
}
