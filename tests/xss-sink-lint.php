<?php

declare(strict_types=1);

/*
 * Static check of the front end's riskiest XSS sink: inline event handler attributes built in
 * template literals (onclick="f(${...})"). The browser HTML-decodes an attribute before it runs it
 * as JavaScript, so esc() does not protect a value placed inside a JavaScript string there
 * (&#39; turns back into a quote), and JSON in a single-quoted attribute ends at the first quote in
 * the data. Every interpolation in a handler must therefore be
 *
 *   - jsArg(value): the value as a JavaScript literal, HTML-escaped for the attribute;
 *   - a number: Number(...), +x, an id field (x.id, x.ip_id, ...), or a ternary of literals.
 *
 * It also refuses '${esc(...)}' anywhere (a quoted esc() is almost always a JavaScript string in
 * markup) and handler attributes quoted with ' that interpolate anything.
 *
 *   php tests/xss-sink-lint.php
 *
 * Exit status 0 with no findings, 1 otherwise.
 */

$root = dirname(__DIR__);
$files = array_merge(glob("{$root}/public/assets/*.js") ?: [], glob("{$root}/public/assets/pages/*.js") ?: []);
$safe = [
    '/^jsArg\(.*\)$/s',
    '/^Number\([^()]*\)$/',
    '/^\+[\w.]+$/',
    '/^[\w.]*\b(id|ip_id|subnet_id|node_id|group_id|vpsid|vmid|tenant_id|page)$/',
    "/^[\\w.!]+ \\? '(true|false|[\\w-]*)' : '(true|false|[\\w-]*)'$/",
];
$findings = [];
$handlers = 0;
foreach ($files as $file) {
    $src = (string) file_get_contents($file);
    $rel = substr($file, strlen($root) + 1);
    if (preg_match_all("/'\\$\\{esc\\(/", $src, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as [, $at]) {
            $findings[] = sprintf('%s:%d esc() inside a quoted JavaScript string in markup: use jsArg()', $rel, substr_count($src, "\n", 0, $at) + 1);
        }
    }
    if (!preg_match_all('/\bon[a-z]+=(["\'])/', $src, $m, PREG_OFFSET_CAPTURE)) {
        continue;
    }
    foreach ($m[0] as $i => [$match, $at]) {
        $quote = $m[1][$i][0];
        $pos = $at + strlen($match);
        $value = '';
        $exprs = [];
        $len = strlen($src);
        while ($pos < $len && $src[$pos] !== $quote) {
            if ($src[$pos] === '$' && ($src[$pos + 1] ?? '') === '{') {
                $depth = 1;
                $start = $pos + 2;
                $pos += 2;
                while ($pos < $len && $depth > 0) {
                    $depth += $src[$pos] === '{' ? 1 : ($src[$pos] === '}' ? -1 : 0);
                    $pos++;
                }
                $exprs[] = trim(substr($src, $start, $pos - $start - 1));
                continue;
            }
            if ($src[$pos] === "\n" || $src[$pos] === '`') {
                break;
            }
            $value .= $src[$pos];
            $pos++;
        }
        $handlers++;
        $line = substr_count($src, "\n", 0, $at) + 1;
        foreach ($exprs as $expr) {
            $ok = false;
            foreach ($safe as $re) {
                $ok = $ok || preg_match($re, $expr) === 1;
            }
            if ($quote === "'" || !$ok) {
                $findings[] = sprintf('%s:%d %s handler interpolates ${%s}: pass it through jsArg() (or use a data- attribute and a listener)', $rel, $line, $quote === "'" ? "a single-quoted" : 'a', $expr);
            }
        }
    }
}
foreach ($findings as $f) {
    fwrite(STDOUT, $f . "\n");
}
fwrite(STDOUT, sprintf("%d inline handlers checked in %d files, %d findings.\n", $handlers, count($files), count($findings)));
exit($findings === [] ? 0 : 1);
