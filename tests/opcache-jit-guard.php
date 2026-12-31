<?php

declare(strict_types=1);

/*
 * Opcache JIT guard: bootstrap.php switches the JIT of PHP's opcache off before any app code
 * loads, because in its function mode (opcache.jit=1235) the JIT of PHP 8.1 to 8.3 crashes the
 * process on code this app runs (App\Sso\Providers::hydrate() among it).
 *
 *   - bootstrap.php sets opcache.jit off, before it requires the autoloader;
 *   - every entry point (web, daemons and CLI tools) requires bootstrap.php;
 *   - a PHP process started with opcache.jit=1235 and a 64 MB JIT buffer that requires
 *     bootstrap.php ends with the JIT off, while the same flags without bootstrap.php leave it
 *     on (the runtime half is skipped, with a note, when this PHP has no opcache or no JIT).
 *
 *   php tests/opcache-jit-guard.php
 *
 * Exit status 0 when every check passes, 1 otherwise. No database, no network.
 */

$root = dirname(__DIR__);
$failures = 0;
$checks = 0;
$ok = static function (bool $cond, string $what) use (&$failures, &$checks): void {
    $checks++;
    if (!$cond) {
        $failures++;
        echo "FAIL  {$what}\n";
    }
};
$step = static fn (string $s) => print("== {$s}\n");

// ---------------------------------------------------------------------------------------------
$step('bootstrap.php switches opcache.jit off before the autoloader');
$bootstrap = (string) file_get_contents($root . '/bootstrap.php');
$guardAt = strpos($bootstrap, "@ini_set('opcache.jit', 'off');");
$autoloadAt = strpos($bootstrap, "require __DIR__ . '/vendor/autoload.php';");
$ok($guardAt !== false, 'bootstrap.php calls @ini_set(\'opcache.jit\', \'off\')');
$ok($autoloadAt !== false, 'bootstrap.php requires vendor/autoload.php');
$ok($guardAt !== false && $autoloadAt !== false && $guardAt < $autoloadAt, 'the guard runs before the autoloader');

// ---------------------------------------------------------------------------------------------
$step('Every entry point requires bootstrap.php');
$entryPoints = [
    'public/index.php',
    'bin/worker.php',
    'bin/console-relay.php',
    'bin/ping-monitor.php',
    'bin/create-admin.php',
    'bin/deploy.php',
    'bin/tenant.php',
    'database/migrate.php',
];
foreach ($entryPoints as $entry) {
    $source = (string) @file_get_contents($root . '/' . $entry);
    $ok($source !== '' && preg_match('/\brequire(?:_once)?\b[^;]*bootstrap\.php/', $source) === 1, "{$entry} requires bootstrap.php");
}

// ---------------------------------------------------------------------------------------------
$step('With opcache.jit=1235 the guard leaves the JIT off');
$hasOpcache = function_exists('opcache_get_status');
$probe = static function (string $code) use ($root): array {
    $cmd = [
        PHP_BINARY,
        '-d', 'opcache.enable_cli=1',
        '-d', 'opcache.jit=1235',
        '-d', 'opcache.jit_buffer_size=64M',
        '-r', $code,
    ];
    $proc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        return ['exit' => -1, 'out' => '', 'err' => 'proc_open failed'];
    }
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return ['exit' => proc_close($proc), 'out' => (string) $out, 'err' => (string) $err];
};
$jitState = 'echo json_encode(["jit" => ini_get("opcache.jit"), "on" => opcache_get_status()["jit"]["on"] ?? null]);';
$control = $probe($jitState);
$controlState = json_decode($control['out'], true);
$runtime = $hasOpcache && $control['exit'] === 0 && is_array($controlState) && ($controlState['on'] ?? null) === true;
if (!$runtime) {
    echo "SKIP  This PHP cannot run with opcache JIT on (exit {$control['exit']}, out " . trim($control['out']) . '); the runtime guard was not exercised' . "\n";
} else {
    $guarded = $probe('require ' . var_export($root . '/bootstrap.php', true) . '; ' . $jitState);
    $state = json_decode($guarded['out'], true);
    $ok($guarded['exit'] === 0, 'a process with opcache.jit=1235 and a 64 MB JIT buffer loads bootstrap.php without crashing: ' . trim($guarded['err']));
    $ok(is_array($state) && ($state['on'] ?? null) === false, 'the JIT is off after bootstrap.php: ' . trim($guarded['out']));
    $ok(is_array($state) && in_array(strtolower((string) ($state['jit'] ?? '')), ['off', '0', ''], true), 'opcache.jit reads off after bootstrap.php: ' . trim($guarded['out']));
}

echo $failures === 0 ? "OK: {$checks} checks, 0 failed.\n" : "FAIL: {$checks} checks, {$failures} failed.\n";
exit($failures === 0 ? 0 : 1);
