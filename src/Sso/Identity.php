<?php

declare(strict_types=1);

namespace App\Sso;

/** Who the provider says signed in. $email is a plain valid ASCII address or null. */
final class Identity
{
    public readonly ?string $email;
    public readonly bool $emailVerified;
    public readonly string $name;

    public function __construct(public readonly string $issuer, public readonly string $subject, mixed $email, bool $emailVerified, mixed $name)
    {
        $email = is_string($email) ? strtolower(trim($email)) : '';
        $this->email = strlen($email) <= 191 && filter_var($email, FILTER_VALIDATE_EMAIL) !== false ? $email : null;
        $this->emailVerified = $emailVerified && $this->email !== null;
        $name = is_string($name) && mb_check_encoding($name, 'UTF-8') ? trim((string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', $name)) : '';
        $this->name = mb_substr($name, 0, 191);
    }

    /** What the unique key of user_identities holds: exact, whatever the column's collation. */
    public function subjectHash(): string
    {
        return hash('sha256', $this->issuer . "\n" . $this->subject);
    }

    public function emailDomain(): ?string
    {
        return $this->email === null ? null : substr((string) strrchr($this->email, '@'), 1);
    }
}
