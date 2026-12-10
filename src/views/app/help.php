<?php
use App\Support\Docs;

$flat = [];
if ($docNav['index'] !== null) {
    $flat[] = $docNav['index'];
}
foreach ($docNav['sections'] as $section) {
    foreach ($section['pages'] as $p) {
        $flat[] = $p;
    }
}
$currentSlug = $docPage['slug'] ?? null;
$position = null;
foreach ($flat as $i => $p) {
    if ($p['slug'] === $currentSlug) {
        $position = $i;
        break;
    }
}
$current = $position !== null ? $flat[$position] : null;
$prev = $position !== null && $position > 0 ? $flat[$position - 1] : null;
$next = $position !== null && $position < count($flat) - 1 ? $flat[$position + 1] : null;
$sectionLabel = $current !== null && $current['section'] !== '' ? $current['section'] : 'Help';
$githubUrl = $docPage !== null ? Docs::GITHUB_BLOB . 'docs/' . $docPage['rel'] : null;
$onPage = $doc !== null ? array_values(array_filter($doc['headings'], static fn ($h) => $h['level'] === 2 || $h['level'] === 3)) : [];
?>
<div class="help<?= $onPage ? ' has-onpage' : '' ?>"<?= $doc !== null && $doc['mermaid'] ? ' data-mermaid="1"' : '' ?>>
    <aside class="help-side" aria-label="Help topics">
        <div class="help-search" role="search">
            <i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i>
            <input type="search" id="help-search" class="input" placeholder="Search help" autocomplete="off" spellcheck="false"
                   role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="help-search-results" aria-label="Search help pages and headings">
            <kbd aria-hidden="true">/</kbd>
            <ul class="help-search-results" id="help-search-results" role="listbox" aria-label="Search results" hidden></ul>
        </div>
        <?php if ($flat): ?>
        <label class="help-jump">
            <span class="sr-only">Go to page</span>
            <select class="select" id="help-jump">
                <?php if ($docNav['index'] !== null): ?>
                <option value="<?= e(Docs::url('')) ?>"<?= $currentSlug === '' ? ' selected' : '' ?>><?= e($docNav['index']['title']) ?></option>
                <?php endif; ?>
                <?php foreach ($docNav['sections'] as $section): ?>
                <optgroup label="<?= e($section['label']) ?>">
                    <?php foreach ($section['pages'] as $p): ?>
                    <option value="<?= e(Docs::url($p['slug'])) ?>"<?= $currentSlug === $p['slug'] ? ' selected' : '' ?>><?= e($p['title']) ?></option>
                    <?php endforeach; ?>
                </optgroup>
                <?php endforeach; ?>
                <?php if ($current === null): ?>
                <option value="" selected disabled>Choose a page</option>
                <?php endif; ?>
            </select>
        </label>
        <nav class="help-nav">
            <?php if ($docNav['index'] !== null): ?>
            <a href="<?= e(Docs::url('')) ?>" class="help-link help-link-home<?= $currentSlug === '' ? ' active' : '' ?>"<?= $currentSlug === '' ? ' aria-current="page"' : '' ?>><?= e($docNav['index']['title']) ?></a>
            <?php endif; ?>
            <?php foreach ($docNav['sections'] as $section): ?>
            <div class="help-group">
                <div class="nav-section"><?= e($section['label']) ?></div>
                <?php foreach ($section['pages'] as $p): ?>
                <a href="<?= e(Docs::url($p['slug'])) ?>" class="help-link<?= $currentSlug === $p['slug'] ? ' active' : '' ?>"<?= $currentSlug === $p['slug'] ? ' aria-current="page"' : '' ?>><?= e($p['title']) ?></a>
                <?php endforeach; ?>
            </div>
            <?php endforeach; ?>
        </nav>
        <?php endif; ?>
    </aside>

    <article class="help-main">
        <?php if ($doc !== null): ?>
        <div class="help-meta">
            <span class="help-eyebrow"><?= e($sectionLabel) ?></span>
            <?php if ($githubUrl !== null): ?>
            <a class="help-gh" href="<?= e($githubUrl) ?>" target="_blank" rel="noopener noreferrer"><i class="fa-brands fa-github" aria-hidden="true"></i> Open on GitHub</a>
            <?php endif; ?>
        </div>
        <div class="help-doc" id="help-doc">
            <?= $doc['html'] ?>
        </div>
        <?php if ($prev !== null || $next !== null): ?>
        <nav class="help-pager" aria-label="Previous and next page">
            <?php if ($prev !== null): ?>
            <a class="help-pager-link prev" href="<?= e(Docs::url($prev['slug'])) ?>"><span>Previous</span><b><?= e($prev['title']) ?></b></a>
            <?php else: ?><span></span><?php endif; ?>
            <?php if ($next !== null): ?>
            <a class="help-pager-link next" href="<?= e(Docs::url($next['slug'])) ?>"><span>Next</span><b><?= e($next['title']) ?></b></a>
            <?php endif; ?>
        </nav>
        <?php endif; ?>
        <?php elseif ($flat === []): ?>
        <div class="help-empty">
            <h1 class="page-title">Help</h1>
            <p>The help pages are not installed on this server. They live in the <code>docs/</code> folder of the ROXIPAM repository; copy that folder next to <code>src/</code> to read them here.</p>
            <a class="btn" href="<?= e(Docs::GITHUB_BLOB . 'docs/index.md') ?>" target="_blank" rel="noopener noreferrer"><i class="fa-brands fa-github"></i> Read the docs on GitHub</a>
        </div>
        <?php else: ?>
        <div class="help-empty">
            <span class="help-eyebrow">404</span>
            <h1 class="page-title">Page not found</h1>
            <p>There is no help page at this address. Pick a topic from the list or search for it.</p>
            <a class="btn" href="/help"><i class="fa-solid fa-arrow-left"></i> Help home</a>
        </div>
        <?php endif; ?>
    </article>

    <?php if ($onPage): ?>
    <aside class="help-onpage" aria-label="On this page">
        <div class="nav-section">On this page</div>
        <?php foreach ($onPage as $h): ?>
        <a href="#<?= e($h['id']) ?>" class="help-onpage-link level-<?= (int) $h['level'] ?>"><?= e($h['text']) ?></a>
        <?php endforeach; ?>
    </aside>
    <?php endif; ?>
</div>
