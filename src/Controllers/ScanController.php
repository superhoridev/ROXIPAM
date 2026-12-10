<?php

namespace App\Controllers;

use App\Scanner\FanOut;
use App\Scanner\Scanner;
use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;
use App\Support\Scoped;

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
        $policyError = Scanner::targetPolicyError($target);
        if ($policyError !== null) {
            Http::error($policyError, 400);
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

        $nodeIds = Http::input('nodes');
        $localId = FanOut::localNodeId();
        $multi = is_array($nodeIds) && $nodeIds !== [] && array_map('intval', $nodeIds) !== [$localId];
        if ($multi) {
            Acl::require('scanners', 'execute');
            try {
                $job = FanOut::createJob($target, $type, $paramsJson, $nodeIds, Auth::id());
            } catch (\InvalidArgumentException $e) {
                Http::error($e->getMessage(), 400);
            }
            $auditParams['nodes'] = Database::all(
                'SELECT n.id, n.name FROM scan_assignments a JOIN scanner_nodes n ON n.id = a.node_id AND n.tenant_id = a.tenant_id WHERE a.tenant_id = @tenant AND a.job_id = ?',
                [$job['id']]
            );
            $auditParams['consensus'] = $job['consensus'];
        } else {
            $res = Database::run(
                'INSERT INTO scan_jobs (tenant_id, target, scan_type, created_by, scan_params) VALUES (@tenant, ?, ?, ?, ?)',
                [$target, $type, Auth::id(), $paramsJson]
            );
            $job = Scoped::find('scan_jobs', $res->lastInsertRowid);
        }
        $auditParams['jobId'] = $job['id'];
        Audit::log(Auth::id(), Auth::username(), 'scan.start', $target, $auditParams);
        Http::json($job, 201);
    }

    public function index(): void
    {
        Acl::require('scans', 'read');
        $limit = (int) Http::query('limit', 20);
        Http::json(Database::all('SELECT * FROM scan_jobs WHERE tenant_id = @tenant ORDER BY id DESC LIMIT ?', [$limit]));
    }

    public function show(string $id): void
    {
        Acl::require('scans', 'read');
        $scan = Scoped::findOr404('scan_jobs', $id, 'Scan job');
        $scan['scan_params'] = !empty($scan['scan_params']) ? json_decode((string) $scan['scan_params'], true) : null;
        $scan['result_summary'] = !empty($scan['result_summary']) ? json_decode((string) $scan['result_summary'], true) : null;
        if (!Acl::can('scans', 'execute')) {
            $scan['scan_params'] = null;
            if (is_array($scan['result_summary'])) {
                unset($scan['result_summary']['nmap_output']);
            }
        }
        if ((int) ($scan['multi_node'] ?? 0)) {
            $scan['assignments'] = Database::all(
                'SELECT a.id, a.node_id, n.name, n.kind, n.is_local, a.status, a.progress, a.progress_text, a.ips_done, a.ips_total,
                        a.started_at, a.completed_at, a.error
                 FROM scan_assignments a JOIN scanner_nodes n ON n.id = a.node_id AND n.tenant_id = a.tenant_id WHERE a.tenant_id = @tenant AND a.job_id = ? ORDER BY n.is_local DESC, n.name',
                [$scan['id']]
            );
        }
        Http::json($scan);
    }

    public function comparison(string $id): void
    {
        Acl::require('scans', 'read');
        Acl::require('scanners', 'read');
        $scan = Scoped::findOr404('scan_jobs', $id, 'Scan job', 'id, multi_node');
        if (!(int) $scan['multi_node']) {
            Http::error('Not a multi-node scan', 400);
        }
        Http::json(FanOut::comparison((int) $scan['id']));
    }

    public function stream(string $id): void
    {
        Acl::require('scans', 'execute');
        Scoped::findOr404('scan_jobs', $id, 'Scan');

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
            $scan = Scoped::find('scan_jobs', $id);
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
