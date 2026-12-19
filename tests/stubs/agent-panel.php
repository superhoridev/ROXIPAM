<?php
/*
 * A hostile panel for tests/server-security.php: answers a scanner agent's heartbeat, hands out the
 * assignments listed in $PANEL_DIR/assignments.json one per claim (whatever they contain), and
 * appends every result body to $PANEL_DIR/results.jsonl. Run with php -S as the router script.
 */

$dir = (string) getenv('PANEL_DIR');
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$body = json_decode((string) file_get_contents('php://input'), true);
header('Content-Type: application/json');

switch ($path) {
    case '/api/agent/heartbeat':
        echo json_encode([
            'node' => ['id' => 1, 'name' => 'hostile-panel', 'kind' => 'auto'],
            'server' => ['version' => (string) getenv('PANEL_VERSION'), 'url' => (string) getenv('PANEL_URL')],
        ]);
        break;
    case '/api/agent/claim':
        $fh = fopen("{$dir}/assignments.json", 'c+');
        flock($fh, LOCK_EX);
        $list = json_decode((string) stream_get_contents($fh), true) ?: [];
        $next = array_shift($list);
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($list));
        flock($fh, LOCK_UN);
        fclose($fh);
        echo json_encode(['assignment' => $next]);
        break;
    case '/api/agent/results':
        file_put_contents("{$dir}/results.jsonl", json_encode($body) . "\n", FILE_APPEND | LOCK_EX);
        echo json_encode(['ok' => true]);
        break;
    default:
        http_response_code(404);
        echo json_encode(['error' => 'not found']);
}
