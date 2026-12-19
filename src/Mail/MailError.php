<?php

declare(strict_types=1);

namespace App\Mail;

/**
 * A failed send, already scrubbed of credentials. $category is one of CATEGORIES: what went wrong
 * in words an administrator can act on. getMessage() is safe to show, audit and log.
 */
final class MailError extends \RuntimeException
{
    public const CATEGORIES = ['not_configured', 'config', 'connect', 'tls', 'timeout', 'auth', 'sender', 'recipient', 'data', 'other'];

    public function __construct(public readonly string $category, string $message, public readonly string $smtpCode = '')
    {
        parent::__construct($message);
    }
}
