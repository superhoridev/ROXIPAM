<?php

declare(strict_types=1);

namespace App\Support;

use RuntimeException;

/** A statement or call that needed a tenant ran without one. */
final class TenantScopeError extends RuntimeException
{
}
