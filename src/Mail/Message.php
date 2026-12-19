<?php

declare(strict_types=1);

namespace App\Mail;

/** One message to one stored address: a subject, an HTML body and its plain-text alternative. */
final class Message
{
    public function __construct(
        public readonly string $to,
        public readonly string $subject,
        public readonly string $html,
        public readonly string $text,
        public readonly string $template = '',
    ) {
    }
}
