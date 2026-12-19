<?php

declare(strict_types=1);

namespace App\Mail;

/** Delivers one message or throws MailError. SmtpTransport in production; tests pass a fake to Mailer::useTransport(). */
interface Transport
{
    /** @throws MailError */
    public function send(Message $message): void;
}
