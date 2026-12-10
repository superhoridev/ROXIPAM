<?php

declare(strict_types=1);

namespace App\Support;

use RuntimeException;

/** A setup problem an operator must fix; carries the SQL to run as root when there is one. */
final class SetupError extends RuntimeException
{
    public function __construct(
        public readonly string $title,
        public readonly string $detail,
        public readonly ?string $sql = null
    ) {
        parent::__construct($title . ': ' . $detail);
    }
}
