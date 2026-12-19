<?php

declare(strict_types=1);

namespace App\Mail;

/**
 * The one way the app sends mail: render a template for a tenant's branding and hand it to the
 * transport: the relay SmtpConfig::relayFor() picks for the tenant (its own SMTP when configured,
 * else the Main SMTP), or the one relay asked for; tests swap in a fake with useTransport(). Sending
 * is synchronous and bounded by SmtpTransport::TIMEOUT; a failure is a MailError, already scrubbed.
 */
final class Mailer
{
    private static ?Transport $transport = null;

    public static function useTransport(?Transport $transport): void
    {
        self::$transport = $transport;
    }

    /**
     * Sends through the relay of $scope (SmtpConfig::MAIN or a tenant id; see SmtpConfig::relayFor()).
     *
     * @throws MailError
     */
    public static function send(Message $message, int $scope = SmtpConfig::MAIN): void
    {
        (self::$transport ?? SmtpTransport::fromSettings($scope))->send($message);
    }

    /**
     * Renders $template for $brand and sends it to $to through the relay of $tenantId: its own SMTP
     * when configured, else the Main SMTP.
     *
     * @param array<string, mixed> $data
     * @throws MailError
     */
    public static function sendTemplate(string $template, string $to, MailBrand $brand, array $data, ?int $tenantId): void
    {
        self::send(Templates::render($template, $brand, $data, $to), SmtpConfig::relayFor($tenantId));
    }

    /**
     * Renders $template for $brand and sends it through exactly the relay of $scope, without a
     * fallback (the Test buttons: each tests the relay it is next to).
     *
     * @param array<string, mixed> $data
     * @throws MailError
     */
    public static function sendTemplateVia(int $scope, string $template, string $to, MailBrand $brand, array $data): void
    {
        self::send(Templates::render($template, $brand, $data, $to), $scope);
    }
}
