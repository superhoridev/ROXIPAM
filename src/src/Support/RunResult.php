<?php

namespace App\Support;

final class RunResult
{
    public function __construct(
        public readonly int $changes,
        public readonly int $lastInsertRowid,
    ) {}
}
