<?php

declare(strict_types=1);

namespace App\Sso;

/**
 * A single sign-on attempt or provider call that failed. $reason is a short code for the audit log;
 * the message is for administrators (audit log, the Test button) and never holds a token, a code or
 * a secret. What the person signing in sees comes from userMessage() only.
 */
final class SsoError extends \RuntimeException
{
    /** reason => what the sign-in page says; anything else gets the generic text */
    private const USER = [
        'state' => 'This sign-in expired or was already used. Start again.',
        'cancelled' => 'The sign-in was cancelled at the provider.',
        'suspended' => 'This organisation is suspended',
        'locked' => 'Too many attempts. Try again in a few minutes.',
        'unavailable' => 'That sign-in method is not available here.',
        'email_unverified' => 'Your identity provider has not confirmed your email address, so you cannot sign in with it here.',
        'domain_not_allowed' => 'Your email domain is not allowed to sign in here. Use your work account.',
        'not_linked' => 'No account here is linked to that sign-in. Ask an administrator for access.',
        'link_first' => 'An account here may already be yours, but it is not linked to this sign-in. Sign in as usual and link it on your Security page, or ask an administrator.',
        'subject_taken' => 'That sign-in is already linked to another account here.',
        'already_linked' => 'Your account is already linked to a different sign-in at this provider. Unlink that one first.',
        'provider' => 'The identity provider could not be reached or refused the request. Try again, or ask an administrator.',
    ];

    public function __construct(public readonly string $reason, string $message = '')
    {
        parent::__construct($message !== '' ? $message : $reason);
    }

    public function userMessage(): string
    {
        return self::USER[$this->reason] ?? 'The sign-in could not be verified. Start again, or ask an administrator.';
    }
}
