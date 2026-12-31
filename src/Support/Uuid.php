<?php

declare(strict_types=1);

namespace App\Support;

/**
 * The public, immutable identifier of a tenant or a user (tenants.uuid, users.uuid). Every insert
 * into those tables sets one; nothing updates it and no request can supply it.
 */
final class Uuid
{
    /** A random RFC 4122 version 4 UUID, in lowercase. */
    public static function v4(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }
}
