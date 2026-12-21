<?php

declare(strict_types=1);

/*
 * The scanner agent bundle runs on nodes whose PHP may have nothing but the core, SimpleXML and
 * Phar (ZOR-1106: agent 1.4.0 called mb_* and every remote scan failed on nodes without mbstring).
 *
 *   - every file AgentController::bundle() ships exists, and no shipped PHP file calls a function of
 *     an extension a node may lack (mbstring, iconv, ctype, intl, ...); curl, sockets, posix and
 *     pcntl only in a file that checks function_exists() for them;
 *   - exactly the shipped files, copied to an empty directory, pass `bin/agent.php --self-test`
 *     (which sanitises hostile scan data) with every mbstring, iconv, ctype, intl and curl function
 *     disabled;
 *   - the deploy script's package step (RemoteScript), run against stub php, apt-get, dnf and nmap,
 *     installs php-mbstring and php-curl next to php-cli and php-xml, for the node's PHP version,
 *     retries without them when they cannot be installed, and fails only on a missing required one (a
 *     package manager failure on a node that already has every required extension is only a note).
 *
 *   php tests/agent-bundle-check.php
 *
 * Exit status 0 when every check passes, 1 otherwise. No database, no network.
 */

$root = dirname(__DIR__);
require $root . '/src/Support/helpers.php';
require $root . '/src/Deploy/RemoteScript.php';
require $root . '/src/Scanner/NodeInfo.php';

$checks = 0;
$failed = 0;
$ok = static function (bool $cond, string $what) use (&$checks, &$failed): void {
    $checks++;
    if (!$cond) {
        $failed++;
        echo "FAIL {$what}\n";
    }
};

// ---------------------------------------------------------------------------------------------
$controller = (string) file_get_contents($root . '/src/Controllers/AgentController.php');
preg_match('/function bundle\(\).*?\$files = \[(.*?)\];/s', $controller, $m);
preg_match_all("/'([^']+)'/", $m[1] ?? '', $mm);
$bundle = $mm[1];
$ok(in_array('bin/agent.php', $bundle, true) && in_array('src/Support/Utf8.php', $bundle, true), 'the bundle list was found and ships bin/agent.php and src/Support/Utf8.php: ' . implode(' ', $bundle));

$forbidden = [
    'mbstring' => '/^mb_/', 'iconv' => '/^(iconv|ob_iconv_handler)/', 'ctype' => '/^ctype_/', 'intl' => '/^(grapheme_|idn_to_|intl|normalizer_|numfmt_|msgfmt_|transliterator_|collator_|locale_)/',
    'gmp' => '/^gmp_/', 'bcmath' => '/^bc(add|sub|mul|div|mod|pow|powmod|sqrt|comp|scale|floor|ceil|round|divmod)$/', 'sodium' => '/^sodium_/',
    'openssl' => '/^openssl_/', 'zlib' => '/^(gz|zlib_|deflate_|inflate_|readgzfile)/', 'zip' => '/^zip_/', 'gd' => '/^(image|gd_)/',
    'xml' => '/^(xml_|utf8_encode|utf8_decode)/', 'dom' => '/^dom_/', 'pdo/mysqli' => '/^mysqli_/', 'readline' => '/^readline/', 'exif' => '/^exif_/',
];
$guarded = ['curl' => '/^curl_/', 'sockets' => '/^socket_/', 'posix' => '/^posix_/', 'pcntl' => '/^pcntl_/'];
$calls = 0;
$problems = [];
foreach ($bundle as $file) {
    $path = $root . '/' . $file;
    $ok(is_file($path), "{$file} (in the bundle list) exists");
    if (!str_ends_with($file, '.php') || !is_file($path)) {
        continue;
    }
    $src = (string) file_get_contents($path);
    $tokens = array_values(array_filter(token_get_all($src), static fn ($t): bool => !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)));
    foreach ($tokens as $i => $t) {
        if (!is_array($t) || !in_array($t[0], [T_STRING, T_NAME_FULLY_QUALIFIED], true) || ($tokens[$i + 1] ?? null) !== '(') {
            continue;
        }
        $prev = $tokens[$i - 1] ?? null;
        if (is_array($prev) && in_array($prev[0], [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW], true)) {
            continue;
        }
        $calls++;
        $name = strtolower(ltrim($t[1], '\\'));
        foreach ($forbidden as $ext => $re) {
            if (preg_match($re, $name)) {
                $problems[] = "{$file}:{$t[2]} calls {$name}() from {$ext}, which a node's PHP may not have";
            }
        }
        foreach ($guarded as $ext => $re) {
            if (preg_match($re, $name) && !preg_match('/function_exists\(\s*[\'"]\\\\?' . substr($re, 2, -2) . '/', $src)) {
                $problems[] = "{$file}:{$t[2]} calls {$name}() and the file never checks function_exists() for {$ext}";
            }
        }
    }
}
$ok($problems === [], "no shipped file calls into an extension a node may lack:\n  " . implode("\n  ", $problems));
$ok($calls > 500, "the shipped files were tokenised ({$calls} function calls)");
$ripe = (string) file_get_contents($root . '/src/Scanner/RipeAtlas.php');
$ok((bool) preg_match("/function isAvailable\(\): bool\s*\{\s*if \(!function_exists\('curl_init'\)\)/", $ripe), 'RipeAtlas::isAvailable() is false without curl');

// ---------------------------------------------------------------------------------------------
$tmp = sys_get_temp_dir() . '/roxipam-agent-bundle-' . bin2hex(random_bytes(4));
foreach ($bundle as $file) {
    @mkdir(dirname("{$tmp}/{$file}"), 0700, true);
    copy("{$root}/{$file}", "{$tmp}/{$file}");
}
$disable = [];
foreach (['mbstring', 'iconv', 'ctype', 'intl', 'curl'] as $ext) {
    foreach (extension_loaded($ext) ? (get_extension_funcs($ext) ?: []) : [] as $f) {
        $disable[] = $f;
    }
}
$ok(in_array('mb_scrub', $disable, true) || !extension_loaded('mbstring'), 'mbstring is disabled for the self-test run');
$selfTest = static function (string $dir) use ($disable): array {
    $cmd = [PHP_BINARY, '-d', 'disable_functions=' . implode(',', $disable), '-d', 'display_errors=stderr', "{$dir}/bin/agent.php", '--self-test'];
    $p = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, '/');
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    return [proc_close($p), $out, $err];
};
[$rc, $out, $err] = $selfTest($tmp);
$ok($rc === 0 && str_starts_with($out, 'roxipam-agent ' . \App\Scanner\NodeInfo::VERSION . ' on PHP '), "the shipped files alone pass the self-test without mbstring, iconv, ctype, intl or curl (exit {$rc}: " . trim($out . ' ' . $err) . ')');
file_put_contents("{$tmp}/src/Support/Utf8.php", str_replace("return preg_match('//u', \$s) === 1;", "return mb_check_encoding(\$s, 'UTF-8');", (string) file_get_contents("{$tmp}/src/Support/Utf8.php")));
[$rc, $out, $err] = $selfTest($tmp);
$ok($rc !== 0 && str_contains($out . $err, 'mb_check_encoding'), 'a bundle that calls mb_* fails the self-test on a PHP without mbstring (exit ' . $rc . ')');
exec('rm -rf ' . escapeshellarg($tmp));

// ---------------------------------------------------------------------------------------------
$script = \App\Deploy\RemoteScript::build('https://ipam.example.com', 'rxa_x', \App\Scanner\NodeInfo::VERSION, false);
$start = strpos($script, 'REQUIRED_EXT=');
$end = strpos($script, "php -r 'exit(PHP_VERSION_ID >= 80000");
$ok($start !== false && $end !== false, 'the deploy script has its package step');
$block = substr($script, (int) $start, (int) $end - (int) $start);

/**
 * $node: missing => extensions the stub php lacks ('' = php not installed), pm => apt-get|dnf,
 * versioned => apt has php8.3-* packages, broken => packages the package manager refuses.
 */
$deploy = static function (array $node) use ($block): array {
    $d = sys_get_temp_dir() . '/roxipam-deploy-pkg-' . bin2hex(random_bytes(4));
    mkdir("{$d}/bin", 0700, true);
    mkdir("{$d}/tmp");
    file_put_contents("{$d}/missing", $node['missing']);
    if ($node['php']) {
        touch("{$d}/has-php");
    }
    $stub = static function (string $name, string $body) use ($d): void {
        file_put_contents("{$d}/bin/{$name}", "#!/bin/bash\nD=" . escapeshellarg($d) . "\n" . $body);
        chmod("{$d}/bin/{$name}", 0755);
    };
    $stub('php', <<<'SH'
[ -f "$D/has-php" ] || exit 127
case "$2" in
  *extension_loaded*) shift 3; out=""; for e in "$@"; do grep -qw "$e" "$D/missing" && out="$out $e"; done; printf '%s' "${out# }";;
  *PHP_MAJOR_VERSION*) printf '8.3';;
  *PHP_VERSION*) printf '8.3.6';;
esac
SH);
    $stub('nmap', "[ -f \"\$D/has-php\" ] || exit 127\necho 'Nmap version 7.94'\n");
    $install = <<<'SH'
echo "$(basename "$0") $*" >> "$D/calls"
for p in "$@"; do case " $BROKEN " in *" $p "*) echo "E: Unable to locate package $p"; exit 100;; esac; done
for p in "$@"; do
  case "$p" in
    php*-cli) touch "$D/has-php"; sed -i -E 's/\b(json|filter|pcre|spl|phar)\b//g' "$D/missing";;
    php*-xml) sed -i -E 's/\bsimplexml\b//g' "$D/missing";;
    php*-mbstring) sed -i -E 's/\bmbstring\b//g' "$D/missing";;
    php*-curl) sed -i -E 's/\bcurl\b//g' "$D/missing";;
    php-process) sed -i -E 's/\b(posix|pcntl)\b//g' "$D/missing";;
  esac
  echo "Setting up $p (1.0) ..."
done
SH;
    if ($node['pm'] === 'apt-get') {
        $stub('apt-get', "BROKEN=" . escapeshellarg($node['broken']) . "\n[ \"\$1\" = update ] && { echo \"apt-get update\" >> \"\$D/calls\"; case \" \$BROKEN \" in *\" update \"*) echo 'E: Could not get lock /var/lib/apt/lists/lock'; exit 100;; esac; exit 0; }\nshift 6\n" . $install);
        $stub('apt-cache', '[ "' . ($node['versioned'] ? 1 : 0) . '" = 1 ] && [ -f "$D/has-php" ]' . "\n");
    } else {
        $stub('dnf', "BROKEN=" . escapeshellarg($node['broken']) . "\nshift 2\n" . $install);
    }
    $snippet = "set -euo pipefail\nexport PATH=" . escapeshellarg("{$d}/bin") . ":/usr/bin:/bin\nhash -r\n"
        . "for c in apt-get dnf yum apk php nmap apt-cache; do [ -x " . escapeshellarg("{$d}/bin") . "/\$c ] || eval \"\$c() { return 127; }\"; done\n"
        . "command() { if [ \"\$1\" = -v ]; then case \"\$2\" in php|nmap) [ -f " . escapeshellarg("{$d}/has-php") . " ] || return 1;; esac; [ -x " . escapeshellarg("{$d}/bin") . "/\$2 ] && echo " . escapeshellarg("{$d}/bin") . "/\$2; else builtin command \"\$@\"; fi; }\n"
        . "step() { echo \"##STEP \$*\"; }\nfail() { echo \"##FAIL \$*\"; exit 1; }\nTMP=" . escapeshellarg("{$d}/tmp") . "\n" . $block . "echo DONE\n";
    exec('bash -c ' . escapeshellarg($snippet) . ' 2>&1', $o, $rc);
    $calls = trim((string) @file_get_contents("{$d}/calls"));
    exec('rm -rf ' . escapeshellarg($d));
    return [$rc, implode("\n", $o), $calls];
};

[$rc, $out, $calls] = $deploy(['php' => true, 'missing' => 'mbstring curl', 'pm' => 'apt-get', 'versioned' => true, 'broken' => '']);
$ok($rc === 0 && str_contains($out, 'DONE') && !str_contains($out, 'Note:'), "a Debian node with php-cli and php-xml but no mbstring/curl gets them installed ({$rc}: {$out})");
$ok($calls === "apt-get update\napt-get php8.3-cli php8.3-xml nmap iputils-ping ca-certificates php8.3-mbstring php8.3-curl", "for its PHP version, after apt-get update: {$calls}");
$ok(str_contains($out, 'PHP 8.3.6 has no mbstring curl'), 'the deploy log says what was missing');

[$rc, $out, $calls] = $deploy(['php' => true, 'missing' => '', 'pm' => 'apt-get', 'versioned' => true, 'broken' => '']);
$ok($rc === 0 && $calls === '' && str_contains($out, 'Already installed: PHP 8.3.6'), "a node with everything installs nothing ({$calls})");

[$rc, $out, $calls] = $deploy(['php' => false, 'missing' => 'simplexml phar json filter pcre spl mbstring curl', 'pm' => 'apt-get', 'versioned' => false, 'broken' => '']);
$ok($rc === 0 && $calls === "apt-get update\napt-get php-cli php-xml nmap iputils-ping ca-certificates php-mbstring php-curl", "a fresh Debian node gets php-cli php-xml php-mbstring php-curl nmap ({$rc}: {$calls} / {$out})");

[$rc, $out, $calls] = $deploy(['php' => true, 'missing' => 'mbstring curl', 'pm' => 'apt-get', 'versioned' => true, 'broken' => 'php8.3-mbstring']);
$ok($rc === 0 && str_contains($out, 'trying without') && str_contains($out, 'Note: PHP on this node has no mbstring curl'), "a node whose apt cannot install php-mbstring still deploys, with a note ({$rc}: {$out})");

[$rc, $out, $calls] = $deploy(['php' => false, 'missing' => 'simplexml phar json filter pcre spl mbstring curl posix pcntl', 'pm' => 'dnf', 'versioned' => false, 'broken' => '']);
$ok($rc === 0 && $calls === 'dnf php-cli php-xml php-process nmap iputils ca-certificates php-mbstring php-curl', "a fresh RHEL-family node gets php-cli php-xml php-process php-mbstring php-curl nmap ({$rc}: {$calls} / {$out})");

[$rc, $out, $calls] = $deploy(['php' => false, 'missing' => 'simplexml phar json filter pcre spl', 'pm' => 'dnf', 'versioned' => false, 'broken' => 'php-xml']);
$ok($rc !== 0 && str_contains($out, '##FAIL packages_failed'), "a node that cannot install php-xml fails the deploy ({$rc}: {$out})");

[$rc, $out, $calls] = $deploy(['php' => true, 'missing' => 'mbstring curl', 'pm' => 'apt-get', 'versioned' => true, 'broken' => 'update']);
$ok($rc === 0 && $calls === 'apt-get update' && str_contains($out, 'Note: apt-get update failed') && str_contains($out, 'Note: PHP on this node has no mbstring curl') && str_contains($out, 'DONE'), "a node that already runs the agent still deploys when apt-get update fails ({$rc}: {$calls} / {$out})");

[$rc, $out, $calls] = $deploy(['php' => false, 'missing' => 'simplexml phar json filter pcre spl', 'pm' => 'apt-get', 'versioned' => false, 'broken' => 'update']);
$ok($rc !== 0 && str_contains($out, '##FAIL packages_failed apt-get update failed'), "a fresh node fails the deploy when apt-get update fails ({$rc}: {$out})");

[$rc, $out, $calls] = $deploy(['php' => true, 'missing' => 'mbstring', 'pm' => 'dnf', 'versioned' => false, 'broken' => 'php-cli']);
$ok($rc === 0 && str_contains($out, 'Note: ') && str_contains($out, 'could not install the packages; PHP and nmap already have everything') && str_contains($out, 'DONE'), "a node that already runs the agent still deploys when no package installs ({$rc}: {$out})");

[$rc, $out, $calls] = $deploy(['php' => true, 'missing' => 'sockets', 'pm' => 'apt-get', 'versioned' => true, 'broken' => '']);
$ok($rc === 0 && str_contains($out, 'Note: PHP on this node has no sockets'), "a node whose PHP has no sockets deploys with a note ({$rc}: {$out})");

echo "{$checks} checks, {$failed} failed.\n";
exit($failed === 0 ? 0 : 1);
