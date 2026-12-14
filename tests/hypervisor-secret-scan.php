<?php

declare(strict_types=1);

/*
 * Scans every tracked file (git ls-files; vendor/ and node_modules/ are not tracked) for anything
 * credential-shaped: private keys, cloud and chat tokens, Proxmox API tokens, Virtualizor admin
 * API credentials in a URL, filled-in DEPLOY_SECRET_KEY / APP_KEY values, Tailscale auth keys, and
 * token-like UUIDs that are not one of the obviously fake test values (each group one repeated
 * character, e.g. 11111111-2222-4333-8444-555555555555). Binary files (the screenshots in
 * docs/assets) are searched as raw bytes for the same text; what a screenshot shows as pixels is
 * outside what this can see.
 *
 *   php tests/hypervisor-secret-scan.php
 *
 * Exit status 0 when nothing is found, 1 otherwise (each hit printed as file:line: pattern).
 */

$root = dirname(__DIR__);
$files = array_filter(explode("\0", (string) shell_exec('git -C ' . escapeshellarg($root) . ' ls-files -z')));
if (!$files) {
    fwrite(STDERR, "git ls-files returned nothing; run this from a git checkout\n");
    exit(1);
}

const PATTERNS = [
    'private key'          => '/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s*(?:\\n)?\s*[A-Za-z0-9+\/=]{40,}/',
    'AWS access key'       => '/\bAKIA[0-9A-Z]{16}\b/',
    'GitHub token'         => '/\bgh[pousr]_[A-Za-z0-9]{36,}\b/',
    'Slack token'          => '/\bxox[abposr]-[A-Za-z0-9-]{10,}/',
    'Tailscale key'        => '/\btskey-[a-z]+-[A-Za-z0-9]{8,}/',
    'OpenAI-style key'     => '/\bsk-[A-Za-z0-9]{32,}\b/',
    'Proxmox API token'    => '/PVEAPIToken=[^\s=\'"]+=[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/',
    'Virtualizor API URL'  => '/adminapi(?:key|pass)=(?!\[redacted\]|\{|\$|<|%s|&|[\'"])[A-Za-z0-9]{8,}/',
    'filled-in key in env' => '/^\s*(?:export\s+)?(?:DEPLOY_SECRET_KEY|APP_KEY)=["\']?(?:base64:)?([A-Za-z0-9+\/]{40,}={0,2})/m',
];
const UUID = '/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/';
const FAKE_UUID = '/^(.)\1{7}-(.)\2{3}-.(.)\3{2}-.(.)\4{2}-(.)\5{11}$/';

$hits = [];
$scanned = 0;
foreach ($files as $rel) {
    $path = $root . '/' . $rel;
    if (!is_file($path) || $rel === 'tests/hypervisor-secret-scan.php') {
        continue;
    }
    $text = (string) file_get_contents($path);
    $scanned++;
    foreach (PATTERNS as $label => $re) {
        if (preg_match_all($re, $text, $m, PREG_OFFSET_CAPTURE)) {
            foreach ($m[0] as $n => [$match, $off]) {
                if ($label === 'filled-in key in env' && preg_match('/not-a-secret|demo-only|never-use/', (string) base64_decode($m[1][$n][0], true))) {
                    continue;
                }
                $hits[] = $rel . ':' . (substr_count($text, "\n", 0, $off) + 1) . ": {$label}";
            }
        }
    }
    foreach (preg_split('/\n/', $text) ?: [] as $i => $line) {
        if (!preg_match('/secret|token|apikey|apipass|password/i', $line) || !preg_match_all(UUID, $line, $m)) {
            continue;
        }
        foreach ($m[0] as $uuid) {
            if (!preg_match(FAKE_UUID, strtolower($uuid))) {
                $hits[] = $rel . ':' . ($i + 1) . ": token-like UUID that is not an obviously fake value ({$uuid})";
            }
        }
    }
}
foreach ($hits as $h) {
    fwrite(STDOUT, "  FOUND {$h}\n");
}
fwrite(STDOUT, "Secret scan: {$scanned} tracked files, " . count($hits) . " credential-shaped strings.\n");
exit($hits ? 1 : 0);
