<?php

declare(strict_types=1);

namespace App\Support;

use RuntimeException;

/** An address request that cannot go through: the message is for the user, the code is the HTTP status. */
final class IpRequestError extends RuntimeException
{
}
