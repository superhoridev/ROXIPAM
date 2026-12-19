<?php

declare(strict_types=1);

/*
 * Static check that no markup the app builds carries script, so the Content-Security-Policy
 * (script-src 'self', no 'unsafe-inline') holds and an injected handler has nothing to hide behind:
 *
 *   - no inline event handler attribute (onclick=, onchange=, onerror=, ...) in the page scripts
 *     (public/assets/, not vendor/) or the PHP views (src/views/), and no setAttribute('on...');
 *   - no javascript: URL in either;
 *   - no inline <script> block in a view: scripts are files under public/assets/. The only
 *     exceptions are JSON data blocks (<script type="application/json">, never executed) and the
 *     offline page, which must work with no network and is allowed by its hash (Pwa::offlinePolicy);
 *   - every action a control names (data-action="x", act('x', ...)) has a handler (onAction('x', ...)),
 *     so no converted button silently does nothing;
 *   - no '${esc(...)}' anywhere (a quoted esc() is almost always a JavaScript string in markup).
 *
 *   php tests/xss-sink-lint.php
 *
 * Exit status 0 with no findings, 1 otherwise.
 */

$root = dirname(__DIR__);
$scripts = array_merge(glob("{$root}/public/assets/*.js") ?: [], glob("{$root}/public/assets/pages/*.js") ?: []);
$views = [];
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$root}/src/views", FilesystemIterator::SKIP_DOTS)) as $f) {
    if (str_ends_with($f->getPathname(), '.php')) {
        $views[] = $f->getPathname();
    }
}
sort($views);
$inlineScriptAllowed = ['src/views/pwa/offline.php'];

$findings = [];
$actions = [];
$handlers = [];
$lineOf = static fn (string $src, int $at): int => substr_count($src, "\n", 0, $at) + 1;
foreach (array_merge($scripts, $views) as $file) {
    $src = (string) file_get_contents($file);
    $rel = substr($file, strlen($root) + 1);
    $isView = str_ends_with($file, '.php');
    if (preg_match_all('/(?<![\w.$-])on[a-z]+\s*=\s*(?:["\'`\\\\]|\$\{|<\?)/i', $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as [$match, $at]) {
            $findings[] = sprintf('%s:%d inline event handler %s: use data-action / act() and onAction(), or a listener', $rel, $lineOf($src, $at), trim($match));
        }
    }
    if (preg_match_all('/setAttribute\(\s*[\'"`]on/i', $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as [, $at]) {
            $findings[] = sprintf('%s:%d sets an event handler attribute', $rel, $lineOf($src, $at));
        }
    }
    if (preg_match_all('/javascript:/i', $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as [, $at]) {
            $findings[] = sprintf('%s:%d javascript: URL', $rel, $lineOf($src, $at));
        }
    }
    if (preg_match_all("/'\\$\\{esc\\(/", $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as [, $at]) {
            $findings[] = sprintf('%s:%d esc() inside a quoted JavaScript string in markup: use a data- attribute', $rel, $lineOf($src, $at));
        }
    }
    if ($isView && !in_array($rel, $inlineScriptAllowed, true) && preg_match_all('/<script\b([^>]*)>/i', $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[1] as $i => [$attrs]) {
            if (preg_match('/\bsrc\s*=/i', $attrs) || preg_match('/\btype\s*=\s*["\']application\/json["\']/i', $attrs)) {
                continue;
            }
            $findings[] = sprintf('%s:%d inline <script> block: move it into a file under public/assets/', $rel, $lineOf($src, $m[0][$i][1]));
        }
    }
    if (preg_match_all('/data-action="([\w-]+)"|\bact\(\s*\'([\w-]+)\'/', $src, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $hit) {
            $name = ($hit[2][0] ?? '') !== '' ? $hit[2][0] : $hit[1][0];
            if ($name === '${esc(name)}') {
                continue;
            }
            $actions[$name][] = $rel . ':' . $lineOf($src, $hit[0][1]);
        }
    }
    if (preg_match_all('/\bonAction\(\s*\'([\w-]+)\'/', $src, $m)) {
        foreach ($m[1] as $name) {
            $handlers[$name] = true;
        }
    }
}
foreach ($actions as $name => $where) {
    if (!isset($handlers[$name])) {
        $findings[] = sprintf('%s action "%s" has no onAction() handler', $where[0], $name);
    }
}
foreach ($findings as $f) {
    fwrite(STDOUT, $f . "\n");
}
fwrite(STDOUT, sprintf("%d page scripts and %d views checked, %d actions, %d findings.\n", count($scripts), count($views), count($actions), count($findings)));
exit($findings === [] ? 0 : 1);
