<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Http;
use App\Support\IpUtils;

final class ToolController
{
    public function traceroute(): void
    {
        Acl::require('tools', 'execute');
        $target = (string) Http::query('ip', '');
        if (!$target || !IpUtils::isValidIPv4($target)) {
            Http::error('Valid IPv4 address is required', 400);
        }

        Audit::log(Auth::id(), $_SESSION['username'], 'tools.traceroute', $target, []);

        while (ob_get_level() > 0) {
            ob_end_flush();
        }
        header('Content-Type: text/plain; charset=utf-8');
        header('X-Accel-Buffering: no');

        $mtr = (string) env('MTR_PATH', '/usr/bin/mtr');

        $cmd = [$mtr, '-b', '-r', '-w', '-c', '60', $target];

        $descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = @proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($proc)) {
            echo "\n[Error starting traceroute. Is mtr installed at {$mtr}?]\n";
            exit;
        }

        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);

        while (true) {
            if (connection_aborted()) {
                proc_terminate($proc, 2);
                break;
            }
            $status = proc_get_status($proc);

            $out = stream_get_contents($pipes[1]);
            if ($out !== '' && $out !== false) {

                $out = preg_replace('/HOST:\s+[a-zA-Z0-9.\-]+/', 'HOST: ROXY IPAM', $out);
                echo $out;
                flush();
            }
            $err = stream_get_contents($pipes[2]);
            if ($err !== '' && $err !== false) {
                echo $err;
                flush();
            }

            if (!$status['running']) {
                echo "\n[Traceroute finished with exit code {$status['exitcode']}]\n";
                break;
            }
            usleep(200_000);
        }

        foreach ($pipes as $p) {
            if (is_resource($p)) {
                fclose($p);
            }
        }
        proc_close($proc);
        exit;
    }
}
