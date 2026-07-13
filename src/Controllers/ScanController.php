<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;

final class ScanController
{
    public function store(): void
    {
        Acl::require('scans', 'execute');
        $target = Http::input('target');
        if (!$target) {
            Http::error('Target is required (IP or CIDR)', 400);
        }
        $type = Http::input('scan_type', 'quick') ?: 'quick';
        if (!in_array($type, ['quick', 'standard', 'deep', 'custom'], true)) {
            Http::error('Invalid scan type', 400);
        }
        if (!IpUtils::isValidIPv4($target) && !IpUtils::isValidCidrOrPool($target)) {
            Http::error('Target must be a valid IPv4 address or CIDR/Pool', 400);
        }

        $paramsJson = null;
        $auditParams = ['scan_type' => $type];
        if ($type === 'custom') {
            $raw = Http::input('scan_params', []);
            if (!is_array($raw)) {
                $raw = [];
            }
            $normalized = \App\Scanner\ScanProfile::normalize($raw);
            $paramsJson = json_encode($normalized);
            $auditParams['scan_params'] = $normalized;
        }

        $res = Database::run(
            'INSERT INTO scan_jobs (target, scan_type, created_by, scan_params) VALUES (?, ?, ?, ?)',
            [$target, $type, Auth::id(), $paramsJson]
        );
        $job = Database::get('SELECT * FROM scan_jobs WHERE id = ?', [$res->lastInsertRowid]);
        $auditParams['jobId'] = $job['id'];
        Audit::log(Auth::id(), $_SESSION['username'], 'scan.start', $target, $auditParams);
        Http::json($job, 201);
    }

    public function index(): void
    {
        Acl::require('scans', 'read');
        $limit = (int) Http::query('limit', 20);
        Http::json(Database::all('SELECT * FROM scan_jobs ORDER BY id DESC LIMIT ?', [$limit]));
    }

    public function show(string $id): void
    {
        Acl::require('scans', 'read');
        $scan = Database::get('SELECT * FROM scan_jobs WHERE id = ?', [$id]);
        if (!$scan) {
            Http::error('Scan job not found', 404);
        }
        $scan['scan_params'] = !empty($scan['scan_params']) ? json_decode((string) $scan['scan_params'], true) : null;
        $scan['result_summary'] = !empty($scan['result_summary']) ? json_decode((string) $scan['result_summary'], true) : null;
        if (!Acl::can('scans', 'execute')) {
            $scan['scan_params'] = null;
            if (is_array($scan['result_summary'])) {
                unset($scan['result_summary']['nmap_output']);
            }
        }
        Http::json($scan);
    }

    public function stream(string $id): void
    {
        Acl::require('scans', 'execute');

        @ini_set('zlib.output_compression', '0');
        while (ob_get_level() > 0) {
            ob_end_flush();
        }
        header('Content-Type: text/event-stream');
        header('Cache-Control: no-cache');
        header('Connection: keep-alive');
        header('X-Accel-Buffering: no');

        $lastProgress = -1;
        $maxSeconds = 1800;
        $start = time();

        while (!connection_aborted() && (time() - $start) < $maxSeconds) {
            $scan = Database::get('SELECT * FROM scan_jobs WHERE id = ?', [$id]);
            if (!$scan) {
                break;
            }
            $progress = (int) $scan['progress'];
            $done = in_array($scan['status'], ['completed', 'failed'], true);
            if ($progress !== $lastProgress || $done) {
                $lastProgress = $progress;
                echo 'data: ' . json_encode($scan, JSON_UNESCAPED_SLASHES) . "\n\n";
                @ob_flush();
                flush();
            }
            if ($done) {
                break;
            }
            sleep(1);
        }
        exit;
    }
}
