<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Support\Auth;
use App\Support\Docs;
use App\Support\Http;

final class HelpController
{
    public function searchIndex(): void
    {
        if (!Auth::check()) {
            Http::error('Unauthorized', 401);
        }
        header('Cache-Control: private, max-age=300');
        Http::json(Docs::make()->searchIndex());
    }

    public function asset(string $path = ''): void
    {
        if (!Auth::check()) {
            http_response_code(401);
            exit;
        }
        $asset = Docs::make()->resolveAsset($path);
        if ($asset === null) {
            http_response_code(404);
            header('Content-Type: text/plain; charset=utf-8');
            echo 'Not found';
            exit;
        }
        header('Content-Type: ' . $asset['type']);
        header('Content-Length: ' . filesize($asset['file']));
        header("Content-Security-Policy: default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox");
        header('Cache-Control: private, max-age=3600');
        header('Last-Modified: ' . gmdate('D, d M Y H:i:s', (int) filemtime($asset['file'])) . ' GMT');
        readfile($asset['file']);
        exit;
    }
}
