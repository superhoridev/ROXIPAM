<?php

declare(strict_types=1);

namespace App\Support;

use Composer\InstalledVersions;
use League\CommonMark\Environment\Environment;
use League\CommonMark\Event\DocumentParsedEvent;
use League\CommonMark\Extension\CommonMark\CommonMarkCoreExtension;
use League\CommonMark\Extension\CommonMark\Node\Block\Heading;
use League\CommonMark\Extension\CommonMark\Node\Inline\Image;
use League\CommonMark\Extension\CommonMark\Node\Inline\Link;
use League\CommonMark\Extension\GithubFlavoredMarkdownExtension;
use League\CommonMark\Extension\HeadingPermalink\HeadingPermalink;
use League\CommonMark\Extension\HeadingPermalink\HeadingPermalinkExtension;
use League\CommonMark\MarkdownConverter;
use League\CommonMark\Node\StringContainerHelper;

final class Docs
{
    public const GITHUB_BLOB = 'https://github.com/superhoridev/roxipam/blob/main/';
    public const GITHUB_RAW = 'https://github.com/superhoridev/roxipam/raw/main/';

    private const RENDER_VERSION = '2';

    public const SECTIONS = [
        'getting-started' => 'Getting started',
        'guides'          => 'Guides',
        'operations'      => 'Operations',
        'reference'       => 'Reference',
        'developers'      => 'Developers',
    ];

    public const ORDER = [
        'getting-started' => ['requirements', 'install', 'first-login', 'first-scan'],
        'guides'          => [
            'subnets-and-pools', 'ip-addresses', 'scans-and-consensus', 'scanner-nodes', 'exposure', 'virtualizor', 'proxmox',
            'notifications', 'monitoring-and-tools', 'health', 'branding-and-domains', 'tenants', 'users-roles-acl', 'account-security',
        ],
        'operations'      => [
            'manual-install', 'docker-compose', 'upgrading-with-installer', 'upgrading', 'backups', 'mail', 'moving-servers',
            'tenant-split-example', 'troubleshooting', 'uninstalling',
        ],
        'reference'       => ['configuration', 'cli', 'api', 'permissions', 'scan-types', 'settings', 'installer'],
        'developers'      => ['architecture', 'project-structure', 'local-dev', 'testing', 'tenant-guard', 'migrations', 'contributing'],
    ];

    public const ASSET_TYPES = [
        'png'  => 'image/png',
        'gif'  => 'image/gif',
        'jpg'  => 'image/jpeg',
        'jpeg' => 'image/jpeg',
        'webp' => 'image/webp',
        'svg'  => 'image/svg+xml',
    ];

    private string $currentRel = '';

    public function __construct(private string $root, private ?string $cacheDir = null)
    {
    }

    public static function make(): self
    {
        return new self(base_path('docs'), base_path('storage/cache/help'));
    }

    /**
     * Maps a URL slug (guides/tenants, '' for the index) to a Markdown file under the docs root.
     * Only [A-Za-z0-9_-] segments are accepted, so '..', absolute paths and extensions never get
     * this far; the realpath prefix check then rejects symlinks that leave the docs root.
     * Files at the docs root other than index.md and anything under assets/ are not pages.
     *
     * @return array{slug: string, rel: string, file: string}|null
     */
    public function resolve(string $slug): ?array
    {
        $slug = trim($slug, '/');
        if ($slug === '' || $slug === 'index') {
            $slug = '';
            $candidates = ['index.md'];
        } else {
            if (!preg_match('#^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$#', $slug)) {
                return null;
            }
            if (explode('/', $slug)[0] === 'assets') {
                return null;
            }
            if (str_ends_with($slug, '/index')) {
                $slug = substr($slug, 0, -6);
            }
            $candidates = str_contains($slug, '/') ? [$slug . '.md', $slug . '/index.md'] : [$slug . '/index.md'];
        }
        $base = realpath($this->root);
        if ($base === false) {
            return null;
        }
        foreach ($candidates as $rel) {
            $real = realpath($this->root . '/' . $rel);
            if ($real === false || !is_file($real) || !str_starts_with($real, $base . DIRECTORY_SEPARATOR)) {
                continue;
            }
            if (strtolower(pathinfo($real, PATHINFO_EXTENSION)) !== 'md') {
                continue;
            }
            return ['slug' => $slug, 'rel' => $rel, 'file' => $real];
        }
        return null;
    }

    /**
     * @return array{file: string, type: string}|null
     */
    public function resolveAsset(string $path): ?array
    {
        if (!preg_match('#^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$#', $path)) {
            return null;
        }
        $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        if (!isset(self::ASSET_TYPES[$ext])) {
            return null;
        }
        $base = realpath($this->root . '/assets');
        $real = realpath($this->root . '/assets/' . $path);
        if ($base === false || $real === false || !is_file($real) || !str_starts_with($real, $base . DIRECTORY_SEPARATOR)) {
            return null;
        }
        if (strtolower(pathinfo($real, PATHINFO_EXTENSION)) !== $ext) {
            return null;
        }
        return ['file' => $real, 'type' => self::ASSET_TYPES[$ext]];
    }

    public static function url(string $slug, string $fragment = ''): string
    {
        return '/help' . ($slug === '' ? '' : '/' . $slug) . ($fragment !== '' ? '#' . $fragment : '');
    }

    /**
     * The navigation tree: the index page, then one section per docs/ subfolder (known sections
     * first, in SECTIONS order, others alphabetically). Pages inside a section follow ORDER, then
     * their title. Labels come from each file's first H1.
     *
     * @return array{index: ?array{slug: string, title: string, section: string}, sections: list<array{id: string, label: string, pages: list<array{slug: string, title: string, section: string}>}>}
     */
    public function nav(): array
    {
        $index = $this->resolve('');
        $out = ['index' => $index ? ['slug' => '', 'title' => $this->titleOf($index['file'], 'Overview'), 'section' => ''] : null, 'sections' => []];
        $dirs = [];
        foreach (glob($this->root . '/*', GLOB_ONLYDIR) ?: [] as $dir) {
            $name = basename($dir);
            if ($name !== 'assets' && preg_match('#^[A-Za-z0-9_-]+$#', $name)) {
                $dirs[] = $name;
            }
        }
        $known = array_keys(self::SECTIONS);
        usort($dirs, static function (string $a, string $b) use ($known): int {
            $ia = array_search($a, $known, true);
            $ib = array_search($b, $known, true);
            return [$ia === false ? PHP_INT_MAX : $ia, $a] <=> [$ib === false ? PHP_INT_MAX : $ib, $b];
        });
        foreach ($dirs as $dir) {
            $label = self::SECTIONS[$dir] ?? ucfirst(str_replace(['-', '_'], ' ', $dir));
            $order = self::ORDER[$dir] ?? [];
            $pages = [];
            foreach (glob($this->root . '/' . $dir . '/*.md') ?: [] as $file) {
                $name = basename($file, '.md');
                $page = $this->resolve($dir . '/' . $name);
                if ($page === null) {
                    continue;
                }
                $rank = $name === 'index' ? -1 : array_search($name, $order, true);
                $pages[] = [
                    'rank'    => $rank === false ? PHP_INT_MAX : $rank,
                    'slug'    => $page['slug'],
                    'title'   => $this->titleOf($page['file'], ucfirst(str_replace(['-', '_'], ' ', $name))),
                    'section' => $label,
                ];
            }
            usort($pages, static fn (array $a, array $b): int => [$a['rank'], strtolower($a['title'])] <=> [$b['rank'], strtolower($b['title'])]);
            if ($pages) {
                $out['sections'][] = ['id' => $dir, 'label' => $label, 'pages' => array_map(static function (array $p): array {
                    unset($p['rank']);
                    return $p;
                }, $pages)];
            }
        }
        return $out;
    }

    /**
     * @return list<array{slug: string, title: string, section: string}>
     */
    public function flatPages(): array
    {
        $nav = $this->nav();
        $pages = $nav['index'] ? [$nav['index']] : [];
        foreach ($nav['sections'] as $section) {
            array_push($pages, ...$section['pages']);
        }
        return $pages;
    }

    public function titleOf(string $file, string $fallback): string
    {
        $fh = @fopen($file, 'rb');
        if ($fh === false) {
            return $fallback;
        }
        $fence = null;
        $title = null;
        while (($line = fgets($fh)) !== false) {
            if (preg_match('/^\s{0,3}(`{3,}|~{3,})/', $line, $m)) {
                if ($fence === null) {
                    $fence = $m[1][0];
                } elseif ($m[1][0] === $fence) {
                    $fence = null;
                }
                continue;
            }
            if ($fence === null && preg_match('/^\s{0,3}#\s+(.+?)(\s+#+)?\s*$/', $line, $m)) {
                $title = $m[1];
                break;
            }
        }
        fclose($fh);
        if ($title === null) {
            return $fallback;
        }
        $title = trim(preg_replace(['/\[([^\]]*)\]\([^)]*\)/', '/[`*_]/'], ['$1', ''], $title) ?? $title);
        return $title !== '' ? $title : $fallback;
    }

    /**
     * Renders a resolved page, cached in storage/cache/help as <sha1(rel)>-<sha1(mtime|size|lib|v)>.json.
     * An edited file gets a new key, and writing it deletes the stale entry for the same page.
     *
     * @param array{slug: string, rel: string, file: string} $page
     * @return array{title: string, html: string, headings: list<array{level: int, id: string, text: string}>, mermaid: bool}
     */
    public function render(array $page): array
    {
        clearstatcache(true, $page['file']);
        $prefix = sha1($page['rel']);
        $key = $prefix . '-' . sha1((int) @filemtime($page['file']) . '|' . (int) @filesize($page['file']) . '|' . self::libraryVersion() . '|' . self::RENDER_VERSION);
        $cacheFile = $this->cacheDir !== null ? $this->cacheDir . '/' . $key . '.json' : null;
        if ($cacheFile !== null && is_file($cacheFile)) {
            $cached = json_decode((string) @file_get_contents($cacheFile), true);
            if (is_array($cached) && isset($cached['html'], $cached['title'], $cached['headings'], $cached['mermaid'])) {
                return $cached;
            }
        }
        $result = $this->renderMarkdown((string) file_get_contents($page['file']), $page['rel']);
        if ($result['title'] === '') {
            $result['title'] = $this->titleOf($page['file'], 'Help');
        }
        if ($cacheFile !== null) {
            $this->writeCache($prefix, $cacheFile, $result);
        }
        return $result;
    }

    public static function libraryVersion(): string
    {
        try {
            return (string) (InstalledVersions::getVersion('league/commonmark') ?? 'unknown');
        } catch (\Throwable) {
            return 'unknown';
        }
    }

    /**
     * @return array{title: string, html: string, headings: list<array{level: int, id: string, text: string}>, mermaid: bool}
     */
    public function renderMarkdown(string $markdown, string $rel): array
    {
        $this->currentRel = $rel;
        $environment = new Environment([
            'html_input'         => 'strip',
            'allow_unsafe_links' => false,
            'max_nesting_level'  => 50,
            'heading_permalink'  => [
                'html_class'          => 'heading-permalink',
                'id_prefix'           => '',
                'fragment_prefix'     => '',
                'apply_id_to_heading' => true,
                'insert'              => 'after',
                'min_heading_level'   => 2,
                'max_heading_level'   => 4,
                'title'               => 'Link to this section',
                'symbol'              => '#',
            ],
            'slug_normalizer'    => ['unique' => 'document'],
        ]);
        $environment->addExtension(new CommonMarkCoreExtension());
        $environment->addExtension(new GithubFlavoredMarkdownExtension());
        $environment->addExtension(new HeadingPermalinkExtension());
        $environment->addEventListener(DocumentParsedEvent::class, function (DocumentParsedEvent $event): void {
            foreach ($event->getDocument()->iterator() as $node) {
                if (!$node instanceof Link && !$node instanceof Image) {
                    continue;
                }
                $rewritten = self::rewriteUrl($node->getUrl(), $this->currentRel, $node instanceof Image);
                $node->setUrl($rewritten['url']);
                if ($node instanceof Image) {
                    $node->data->set('attributes/loading', 'lazy');
                } elseif ($rewritten['external']) {
                    $node->data->set('attributes/target', '_blank');
                    $node->data->set('attributes/rel', 'noopener noreferrer');
                }
            }
        });

        $rendered = (new MarkdownConverter($environment))->convert($markdown);

        $title = '';
        $headings = [];
        foreach ($rendered->getDocument()->iterator() as $node) {
            if (!$node instanceof Heading) {
                continue;
            }
            $text = trim(StringContainerHelper::getChildText($node, [HeadingPermalink::class]));
            if ($node->getLevel() === 1) {
                if ($title === '') {
                    $title = $text;
                }
                continue;
            }
            $id = (string) $node->data->get('attributes/id', '');
            if ($id !== '' && $node->getLevel() <= 3) {
                $headings[] = ['level' => $node->getLevel(), 'id' => $id, 'text' => $text];
            }
        }

        $html = str_replace(['<table>', '</table>'], ['<div class="help-table"><table>', '</table></div>'], $rendered->getContent());

        return [
            'title'    => $title,
            'html'     => $html,
            'headings' => $headings,
            'mermaid'  => str_contains($html, 'class="language-mermaid"'),
        ];
    }

    /**
     * Rewrites a link or image URL written in docs/<rel>:
     *   foo.md -> /help/<dir>/foo, ../x/y.md#a -> /help/x/y#a, ../assets/p.png -> /help/assets/p.png,
     *   ../../install.sh -> GitHub (external). Fragments, absolute paths and URLs with a scheme are
     *   left alone; http(s) URLs are marked external. A path climbing above the repository becomes '#'.
     *
     * @return array{url: string, external: bool}
     */
    public static function rewriteUrl(string $url, string $rel, bool $image = false): array
    {
        $url = trim($url);
        if ($url === '' || $url[0] === '#' || $url[0] === '/' || $url[0] === '?') {
            return ['url' => $url, 'external' => str_starts_with($url, '//')];
        }
        if (preg_match('#^[a-z][a-z0-9+.-]*:#i', $url)) {
            return ['url' => $url, 'external' => (bool) preg_match('#^https?:#i', $url)];
        }
        $fragment = '';
        if (($pos = strpos($url, '#')) !== false) {
            $fragment = substr($url, $pos);
            $url = substr($url, 0, $pos);
        }
        $query = '';
        if (($pos = strpos($url, '?')) !== false) {
            $query = substr($url, $pos);
            $url = substr($url, 0, $pos);
        }
        $isDir = $url === '' || $url === '.' || $url === '..' || str_ends_with($url, '/') || str_ends_with($url, '/.') || str_ends_with($url, '/..');
        $segments = [];
        foreach (explode('/', dirname('docs/' . ltrim($rel, '/')) . '/' . $url) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                if ($segments === []) {
                    return ['url' => '#', 'external' => false];
                }
                array_pop($segments);
                continue;
            }
            $segments[] = $segment;
        }
        $path = implode('/', $segments);
        if ($path === '') {
            return ['url' => self::GITHUB_BLOB . $fragment, 'external' => true];
        }
        if (str_starts_with($path, 'docs/assets/')) {
            return ['url' => '/help/assets/' . self::encodePath(substr($path, 12)) . $query . $fragment, 'external' => false];
        }
        if ($path === 'docs' || str_starts_with($path, 'docs/')) {
            $inner = $path === 'docs' ? '' : substr($path, 5);
            if ($isDir) {
                return ['url' => self::url(self::encodePath($inner)) . $fragment, 'external' => false];
            }
            if (strtolower(substr($inner, -3)) === '.md') {
                $slug = substr($inner, 0, -3);
                if ($slug === 'index') {
                    $slug = '';
                } elseif (str_ends_with($slug, '/index')) {
                    $slug = substr($slug, 0, -6);
                } elseif (!str_contains($slug, '/')) {
                    return ['url' => self::GITHUB_BLOB . self::encodePath($path) . $fragment, 'external' => true];
                }
                return ['url' => self::url(self::encodePath($slug)) . $fragment, 'external' => false];
            }
        }
        $base = $image ? self::GITHUB_RAW : self::GITHUB_BLOB;
        return ['url' => $base . self::encodePath($path) . ($isDir ? '/' : '') . $query . $fragment, 'external' => true];
    }

    private static function encodePath(string $path): string
    {
        return implode('/', array_map('rawurlencode', explode('/', $path)));
    }

    /**
     * Search index: every page in the nav with its title, section and h2/h3 headings.
     *
     * @return list<array{u: string, t: string, s: string, h: list<array{0: string, 1: string}>}>
     */
    public function searchIndex(): array
    {
        $out = [];
        foreach ($this->flatPages() as $p) {
            $page = $this->resolve($p['slug']);
            if ($page === null) {
                continue;
            }
            $doc = $this->render($page);
            $out[] = [
                'u' => self::url($p['slug']),
                't' => $p['title'],
                's' => $p['section'] !== '' ? $p['section'] : 'Help',
                'h' => array_map(static fn (array $h): array => [$h['text'], $h['id']], $doc['headings']),
            ];
        }
        return $out;
    }

    private function writeCache(string $prefix, string $cacheFile, array $result): void
    {
        $dir = (string) $this->cacheDir;
        if (!is_dir($dir) && !@mkdir($dir, 0770, true) && !is_dir($dir)) {
            return;
        }
        $tmp = $cacheFile . '.' . bin2hex(random_bytes(4)) . '.tmp';
        if (@file_put_contents($tmp, json_encode($result, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)) === false) {
            return;
        }
        if (!@rename($tmp, $cacheFile)) {
            @unlink($tmp);
            return;
        }
        foreach (glob($dir . '/' . $prefix . '-*.json') ?: [] as $stale) {
            if ($stale !== $cacheFile) {
                @unlink($stale);
            }
        }
    }
}
