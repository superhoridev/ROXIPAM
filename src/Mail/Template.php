<?php

declare(strict_types=1);

namespace App\Mail;

/**
 * One kind of email. Adding a template is one class implementing this and one line in
 * Templates::ALL; Layout supplies the branded frame, the footer and the plain-text frame.
 */
interface Template
{
    /** What the preview page calls it. */
    public static function label(): string;

    /** @param array<string, mixed> $data */
    public static function subject(MailBrand $brand, array $data): string;

    /** Sample data for the preview page. @return array<string, mixed> */
    public static function sample(): array;

    /**
     * The message: 'heading', 'preheader' (the inbox preview line), 'html' (rows inside the frame,
     * built with Layout's helpers), 'text' (the plain-text body) and 'reason' (why the recipient got it).
     *
     * @param array<string, mixed> $data
     * @return array{heading: string, preheader: string, html: string, text: string, reason: string}
     */
    public static function content(MailBrand $brand, array $data): array;
}
