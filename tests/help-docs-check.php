<?php

declare(strict_types=1);

/*
 * Help docs check: the /help page resolver, the asset resolver, link rewriting and the render
 * cache in App\Support\Docs, against a throwaway docs tree in the system temp dir. No database.
 *
 *   php tests/help-docs-check.php
 */

$root = dirname(__DIR__);
require $root . '/vendor/autoload.php';

use App\Support\Docs;

$failures = 0;
$checks = 0;
$ok = static function (bool $cond, string $what) use (&$failures, &$checks): void {
    $checks++;
    if (!$cond) {
        $failures++;
        echo "FAIL  {$what}\n";
    }
};
$eq = static function (mixed $actual, mixed $expected, string $what) use ($ok): void {
    $ok($actual === $expected, $what . ': expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
};

$tmp = sys_get_temp_dir() . '/roxipam-help-check-' . bin2hex(random_bytes(4));
$docsDir = $tmp . '/docs';
$cacheDir = $tmp . '/cache';
$outside = $tmp . '/outside';
foreach ([$docsDir . '/guides', $docsDir . '/getting-started', $docsDir . '/assets/shots', $docsDir . '/extra', $outside] as $d) {
    mkdir($d, 0777, true);
}
register_shutdown_function(static function () use ($tmp): void {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) {
        $f->isDir() && !$f->isLink() ? rmdir($f->getPathname()) : unlink($f->getPathname());
    }
    rmdir($tmp);
});

file_put_contents($docsDir . '/index.md', "# Overview\n\nStart [here](getting-started/install.md).\n");
file_put_contents($docsDir . '/stray.md', "# Stray root page\n");
file_put_contents($docsDir . '/getting-started/install.md', "# Install\n\n```bash\n# not a heading\n```\n");
file_put_contents($docsDir . '/getting-started/requirements.md', "# Requirements\n");
file_put_contents($docsDir . '/getting-started/zz-extra.md', "# Another page\n");
file_put_contents($docsDir . '/guides/tenants.md', implode("\n", [
    '# Tenants',
    '',
    '## How tenants work',
    '',
    'See [install](../getting-started/install.md#first-run), [subnets](subnets-and-pools.md),',
    '[the index](../index.md), [this section](#how-tenants-work), [installer](../../install.sh),',
    '[example](https://example.com/x), [bad](javascript:alert(1)).',
    '',
    '![Shot](../assets/shots/one.png)',
    '',
    '<script>alert(1)</script>',
    '',
    '| A | B |',
    '|---|---|',
    '| 1 | 2 |',
    '',
    '```mermaid',
    'flowchart LR',
    '  A --> B',
    '```',
    '',
    '## How tenants work',
    '',
]));
file_put_contents($docsDir . '/guides/notes.txt', 'not markdown');
file_put_contents($docsDir . '/assets/shots/one.png', 'png');
file_put_contents($docsDir . '/assets/evil.php', '<?php');
file_put_contents($docsDir . '/assets/page.html', '<b>x</b>');
file_put_contents($outside . '/secret.md', "# Secret\n");
file_put_contents($outside . '/secret.png', 'png');
@symlink($outside . '/secret.md', $docsDir . '/guides/escape.md');
@symlink($outside, $docsDir . '/assets/linked');
@symlink($outside . '/secret.md', $docsDir . '/guides/escape-png.png');

$docs = new Docs($docsDir, $cacheDir);

echo "== page resolver\n";
$eq($docs->resolve('')['rel'] ?? null, 'index.md', "'' is the index");
$eq($docs->resolve('index')['slug'] ?? null, '', "'index' is the index");
$eq($docs->resolve('guides/tenants')['rel'] ?? null, 'guides/tenants.md', 'guides/tenants');
$eq($docs->resolve('/guides/tenants/')['slug'] ?? null, 'guides/tenants', 'surrounding slashes are trimmed');
foreach ([
    '../composer', 'guides/../index', 'guides/../../outside/secret', '..', '/etc/passwd', '//etc/passwd',
    'guides/tenants.md', 'guides/notes', 'guides/notes.txt', 'guides/escape', 'stray', 'assets/shots/one',
    "guides/tenants\0", 'guides\\tenants', 'guides/%2e%2e/index', 'guides/./tenants', 'guides//tenants', 'nope/nope',
] as $bad) {
    $ok($docs->resolve($bad) === null, 'resolve(' . json_encode($bad) . ') is refused');
}

echo "== asset resolver\n";
$eq($docs->resolveAsset('shots/one.png')['type'] ?? null, 'image/png', 'shots/one.png');
foreach (['evil.php', 'page.html', '../index.md', 'shots/../../index.md', '/etc/passwd', 'linked/secret.png', '.hidden.png', 'shots/one.png/', ''] as $bad) {
    $ok($docs->resolveAsset($bad) === null, 'resolveAsset(' . json_encode($bad) . ') is refused');
}

echo "== link rewriting\n";
$cases = [
    ['foo.md', 'guides/tenants.md', false, '/help/guides/foo', false],
    ['../getting-started/install.md#first-run', 'guides/tenants.md', false, '/help/getting-started/install#first-run', false],
    ['../index.md', 'guides/tenants.md', false, '/help', false],
    ['getting-started/install.md', 'index.md', false, '/help/getting-started/install', false],
    ['guides/', 'index.md', false, '/help/guides', false],
    ['index.md', 'guides/tenants.md', false, '/help/guides', false],
    ['../assets/shots/one.png', 'guides/tenants.md', true, '/help/assets/shots/one.png', false],
    ['assets/a b.png', 'index.md', true, '/help/assets/a%20b.png', false],
    ['../../install.sh', 'guides/tenants.md', false, Docs::GITHUB_BLOB . 'install.sh', true],
    ['../../src/routes.php#L10', 'guides/tenants.md', false, Docs::GITHUB_BLOB . 'src/routes.php#L10', true],
    ['../example.plan.json', 'guides/tenants.md', false, Docs::GITHUB_BLOB . 'docs/example.plan.json', true],
    ['../runbook.md#steps', 'guides/tenants.md', false, Docs::GITHUB_BLOB . 'docs/runbook.md#steps', true],
    ['../../public/assets/brand/logo.png', 'guides/tenants.md', true, Docs::GITHUB_RAW . 'public/assets/brand/logo.png', true],
    ['../../../etc/passwd', 'guides/tenants.md', false, '#', false],
    ['#anchor', 'guides/tenants.md', false, '#anchor', false],
    ['/subnets', 'guides/tenants.md', false, '/subnets', false],
    ['https://example.com/', 'guides/tenants.md', false, 'https://example.com/', true],
    ['mailto:ops@example.com', 'guides/tenants.md', false, 'mailto:ops@example.com', false],
];
foreach ($cases as [$in, $rel, $image, $url, $external]) {
    $r = Docs::rewriteUrl($in, $rel, $image);
    $eq([$r['url'], $r['external']], [$url, $external], "rewrite {$in} in {$rel}");
}

echo "== render\n";
$page = $docs->resolve('guides/tenants');
$doc = $docs->render($page);
$html = $doc['html'];
$eq($doc['title'], 'Tenants', 'title from the H1');
$ok(str_contains($html, 'href="/help/getting-started/install#first-run"'), 'relative .md link rewritten');
$ok(str_contains($html, 'href="/help/guides/subnets-and-pools"'), 'sibling link rewritten');
$ok(str_contains($html, 'href="/help"'), 'index link rewritten');
$ok(str_contains($html, 'src="/help/assets/shots/one.png"'), 'image rewritten to /help/assets');
$ok(str_contains($html, '<a target="_blank" rel="noopener noreferrer" href="' . Docs::GITHUB_BLOB . 'install.sh">'), 'repo file goes to GitHub in a new tab');
$ok(str_contains($html, '<a target="_blank" rel="noopener noreferrer" href="https://example.com/x">'), 'external link opens in a new tab');
$ok(!str_contains($html, 'javascript:'), 'unsafe link dropped');
$ok(!str_contains($html, '<script'), 'raw HTML stripped');
$ok(str_contains($html, '<h2 id="how-tenants-work">') && str_contains($html, '<h2 id="how-tenants-work-1">'), 'heading ids, unique per page');
$ok(str_contains($html, '<div class="help-table"><table>'), 'tables wrapped for scrolling');
$ok($doc['mermaid'] && str_contains($html, 'class="language-mermaid"'), 'mermaid block detected');
$eq(array_column($doc['headings'], 'id'), ['how-tenants-work', 'how-tenants-work-1'], 'headings listed');

echo "== cache\n";
$prefix = sha1('guides/tenants.md');
$entries = glob($cacheDir . '/' . $prefix . '-*.json');
$eq(count($entries), 1, 'one cache entry after the first render');
file_put_contents($entries[0], json_encode(['title' => 'From cache', 'html' => '<p>cached</p>', 'headings' => [], 'mermaid' => false]));
$eq($docs->render($page)['title'], 'From cache', 'second render is served from the cache');
file_put_contents($docsDir . '/guides/tenants.md', "# Tenants v2\n\n## New\n");
touch($docsDir . '/guides/tenants.md', time() + 5);
$doc2 = $docs->render($page);
$eq($doc2['title'], 'Tenants v2', 'an edited file is rendered again');
$after = glob($cacheDir . '/' . $prefix . '-*.json');
$ok(count($after) === 1 && $after[0] !== $entries[0], 'the stale cache entry is replaced');

echo "== nav\n";
$nav = $docs->nav();
$eq($nav['index']['title'] ?? null, 'Overview', 'index title');
$eq(array_column($nav['sections'], 'label'), ['Getting started', 'Guides'], 'sections in order, empty and unknown-only folders skipped');
$eq(array_column($nav['sections'][0]['pages'], 'title'), ['Requirements', 'Install', 'Another page'], 'ORDER first, then by title; H1 inside code fences ignored');
$guideSlugs = array_column($nav['sections'][1]['pages'], 'slug');
$ok(!in_array('guides/escape', $guideSlugs, true), 'symlink escaping docs/ is not listed');
$flatSlugs = array_column($docs->flatPages(), 'slug');
$ok(!in_array('stray', $flatSlugs, true), 'root pages other than index.md are not listed');
$index = $docs->searchIndex();
$eq($index[0]['u'] ?? null, '/help', 'search index starts with the index page');

printf("\n%d checks, %d failed\n", $checks, $failures);
exit($failures ? 1 : 0);
