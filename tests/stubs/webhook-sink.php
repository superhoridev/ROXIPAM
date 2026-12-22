<?php

declare(strict_types=1);

/*
 * A fake webhook receiver for the notification delivery check, a `php -S` router:
 *
 *   SINK_DIR=/tmp/hooks php -S 127.0.0.1:8099 tests/stubs/webhook-sink.php
 *
 * Every request becomes <dir>/req-<n>.json (method, path, headers, body). <dir>/behaviour says how to
 * answer: a status code, optionally followed by "Name: value" for one header; "hang" sleeps 5 seconds;
 * "flood" answers 200 with 1 MB. Default 204.
 */

$dir = (string) getenv('SINK_DIR');
$n = count(glob("{$dir}/req-*.json") ?: []) + 1;
$headers = [];
foreach ($_SERVER as $k => $v) {
    if (str_starts_with($k, 'HTTP_')) {
        $headers[strtolower(str_replace('_', '-', substr($k, 5)))] = $v;
    }
}
$headers['content-type'] = $_SERVER['CONTENT_TYPE'] ?? '';
file_put_contents(sprintf('%s/req-%04d.json', $dir, $n), json_encode(['method' => $_SERVER['REQUEST_METHOD'], 'path' => $_SERVER['REQUEST_URI'], 'headers' => $headers, 'body' => file_get_contents('php://input')]));
[$what, $header] = array_pad(explode(' ', trim((string) @file_get_contents("{$dir}/behaviour")), 2), 2, '');
if ($what === 'hang') {
    sleep(5);
} elseif ($what === 'flood') {
    echo str_repeat('x', 1_000_000);
    return true;
}
http_response_code(ctype_digit($what) ? (int) $what : 204);
if ($header !== '') {
    header($header);
}
return true;
