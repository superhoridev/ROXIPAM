<?php

declare(strict_types=1);

/*
 * Static check that a visitor's browser contacts no host but the panel's own (no CDN sees an IP
 * address), and that the fonts and icons served instead are complete:
 *
 *   - no file under src/, public/ (not the Mermaid and noVNC libraries) or bin/ names a font or
 *     script CDN;
 *   - no view loads anything from another host (link, script, img, iframe, @import, url()), and no
 *     stylesheet does;
 *   - Http::CSP names no other host in any directive, and its style-src and font-src are exactly
 *     'self' 'unsafe-inline' and 'self' data:;
 *   - fonts.css has every family, weight and subset the pages use, each file it names exists, is a
 *     woff2 file and no other font file lies around; the same for Font Awesome, whose stylesheet is
 *     the unmodified 6.7.2 one (its hash); the licence texts and READMEs are there;
 *   - the three page heads link both stylesheets, and the service worker precaches them.
 *
 *   php tests/vendored-assets-lint.php
 *
 * Exit status 0 with no findings, 1 otherwise.
 */

require dirname(__DIR__) . '/vendor/autoload.php';

use App\Support\Http;
use App\Support\Pwa;

const CDN = '#fonts\.googleapis\.com|fonts\.gstatic\.com|cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|use\.fontawesome\.com|kit\.fontawesome\.com|ajax\.googleapis\.com|fonts\.bunny\.net#i';
const FACES = [
    'Michroma'        => [[400], ['latin', 'latin-ext']],
    'Rajdhani'        => [[500, 600, 700], ['latin', 'latin-ext', 'devanagari']],
    'Share Tech Mono' => [[400], ['latin']],
    'Titillium Web'   => [[300, 400, 600], ['latin', 'latin-ext']],
];
/** sha512 of css/all.min.css in @fortawesome/fontawesome-free 6.7.2 (the integrity hash cdnjs published). */
const FONT_AWESOME = 'Evv84Mr4kqVGRNSgIGL/F/aIDqQb7xQ2vcrdIwxfjThSH8CSR7PBEakCr51Ck+w+/U6swU2Im1vVX0SVk9ABhg==';

$root = dirname(__DIR__);
$vendor = "{$root}/public/assets/vendor";
$findings = [];
$checked = 0;
$ok = static function (bool $cond, string $finding) use (&$findings, &$checked): void {
    $checked++;
    if (!$cond) {
        $findings[] = $finding;
    }
};

foreach (['src', 'public', 'bin'] as $dir) {
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$root}/{$dir}", FilesystemIterator::SKIP_DOTS)) as $f) {
        $rel = substr($f->getPathname(), strlen($root) + 1);
        if (preg_match('#^public/(uploads|assets/vendor/(mermaid|novnc))/#', $rel) || !preg_match('/\.(php|js|mjs|css|html|svg)$/', $rel)) {
            continue;
        }
        $src = (string) file_get_contents($f->getPathname());
        $ok(!preg_match(CDN, $src, $m), "{$rel}: names the CDN " . ($m[0] ?? ''));
        if (!str_starts_with($rel, 'src/views/') && !str_ends_with($rel, '.css')) {
            continue;
        }
        $loads = '#<link\b[^>]*\bhref\s*=\s*["\']?\s*(?:https?:)?//|<(?:script|img|iframe|source|video|audio|embed)\b[^>]*\bsrc\s*=\s*["\']?\s*(?:https?:)?//|@import\s+(?:url\()?\s*["\']?\s*(?:https?:)?//|url\(\s*["\']?\s*(?:https?:)?//#i';
        $ok(!preg_match($loads, $src, $m), "{$rel}: loads from another host: " . ($m[0] ?? ''));
    }
}

$csp = [];
foreach (explode(';', Http::CSP) as $directive) {
    $parts = preg_split('/\s+/', trim($directive)) ?: [];
    $csp[(string) array_shift($parts)] = $parts;
}
foreach ($csp as $name => $sources) {
    foreach ($sources as $source) {
        $ok(in_array($source, ["'self'", "'none'", "'unsafe-inline'", 'data:', 'blob:'], true), "Http::CSP: {$name} allows {$source}");
    }
}
$ok(($csp['style-src'] ?? []) === ["'self'", "'unsafe-inline'"], "Http::CSP: style-src must be 'self' 'unsafe-inline'");
$ok(($csp['font-src'] ?? []) === ["'self'", 'data:'], "Http::CSP: font-src must be 'self' data:");
$ok(($csp['script-src'] ?? []) === ["'self'"], "Http::CSP: script-src must be 'self'");

$woff2 = static fn (string $path): bool => is_file($path) && file_get_contents($path, false, null, 0, 4) === 'wOF2';
/** The woff2 files a stylesheet names, as paths, against the ones in $dir. */
$files = static function (string $css, string $base, string $dir) use ($ok, $woff2): void {
    preg_match_all('#url\(([^)]+\.woff2)\)#', $css, $m);
    $named = array_unique($m[1]);
    foreach ($named as $file) {
        $ok($woff2("{$base}/{$file}"), "{$file}: named by the stylesheet but missing or not a woff2 file");
    }
    $have = array_map('basename', glob("{$dir}/*.woff2") ?: []);
    $ok($named !== [] && array_diff($have, array_map('basename', $named)) === [], "{$dir}: holds font files no rule uses");
};

$css = (string) @file_get_contents("{$vendor}/fonts/fonts.css");
$files($css, "{$vendor}/fonts", "{$vendor}/fonts");
preg_match_all('#/\* ([\w-]+) \*/\s*@font-face \{(.*?)\}#s', $css, $rules, PREG_SET_ORDER);
$faces = [];
foreach ($rules as [, $subset, $rule]) {
    preg_match("/font-family: '([^']+)'/", $rule, $family);
    preg_match('/font-weight: (\d+)/', $rule, $weight);
    $face = ($family[1] ?? '?') . ' ' . ($weight[1] ?? '?') . ' ' . $subset;
    $faces[] = $face;
    $ok(str_contains($rule, 'font-display: swap') && str_contains($rule, 'unicode-range: U+'), "fonts.css: {$face} needs font-display: swap and a unicode-range");
}
$want = [];
foreach (FACES as $family => [$weights, $subsets]) {
    foreach ($weights as $weight) {
        foreach ($subsets as $subset) {
            $want[] = "{$family} {$weight} {$subset}";
        }
    }
}
sort($want);
sort($faces);
$ok($faces === $want, 'fonts.css: faces missing: ' . implode(', ', array_diff($want, $faces)) . '; unexpected: ' . implode(', ', array_diff($faces, $want)));

$css = (string) @file_get_contents("{$vendor}/fontawesome/css/all.min.css");
$ok(base64_encode(hash('sha512', $css, true)) === FONT_AWESOME, 'fontawesome/css/all.min.css is not the unmodified 6.7.2 stylesheet');
$files($css, "{$vendor}/fontawesome/css", "{$vendor}/fontawesome/webfonts");

foreach (['fonts/OFL-Michroma.txt', 'fonts/OFL-Rajdhani.txt', 'fonts/OFL-ShareTechMono.txt', 'fonts/OFL-TitilliumWeb.txt', 'fontawesome/LICENSE.txt'] as $file) {
    $ok(str_contains((string) @file_get_contents("{$vendor}/{$file}"), 'SIL OPEN FONT LICENSE'), "{$file}: the licence text is missing");
}
foreach (glob("{$vendor}/*", GLOB_ONLYDIR) ?: [] as $dir) {
    $ok(is_file("{$dir}/README.md"), basename($dir) . ': no README.md');
}

foreach (['vendor/fonts/fonts.css', 'vendor/fontawesome/css/all.min.css'] as $sheet) {
    foreach (['src/views/app/layout.php', 'src/views/app/login-head.php', 'src/views/setup/admin.php'] as $view) {
        $ok(str_contains((string) file_get_contents("{$root}/{$view}"), "Pwa::asset('{$sheet}')"), "{$view}: does not link {$sheet}");
    }
    $ok(in_array($sheet, Pwa::SHELL_ASSETS, true), "Pwa::SHELL_ASSETS: {$sheet} is not precached");
}

foreach ($findings as $finding) {
    echo $finding, "\n";
}
echo "{$checked} checks, ", count($findings), " findings.\n";
exit($findings === [] ? 0 : 1);
