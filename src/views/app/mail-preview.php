<?php
/** @var list<array{name: string, label: string, subject: string}> $templates */
$host = \App\Support\Branding::currentDomain();
?>
<div class="page-head">
    <div><h1 class="page-title">Email preview</h1><div class="page-sub">Your branding as <span class="mono"><?= e($host) ?></span> sends it</div></div>
    <div class="page-head-actions">
        <div class="seg" role="group" aria-label="Preview width">
            <button type="button" class="btn btn-sm btn-ghost is-on" data-width="640" aria-pressed="true"><i class="fa-solid fa-desktop"></i> Desktop</button>
            <button type="button" class="btn btn-sm btn-ghost" data-width="375" aria-pressed="false"><i class="fa-solid fa-mobile-screen"></i> Phone</button>
        </div>
    </div>
</div>
<p class="muted mail-lead">Each email with sample data, exactly as it is sent: the colours, name and logo come from <a href="/branding">Branding</a> for this domain. Nothing here is sent.</p>
<div class="mail-previews">
<?php foreach ($templates as $t): ?>
    <section class="panel mail-preview" aria-labelledby="mp-<?= e($t['name']) ?>">
        <div class="panel-head">
            <h2 class="panel-title" id="mp-<?= e($t['name']) ?>"><i class="fa-solid fa-envelope-open-text"></i> <?= e($t['label']) ?></h2>
            <a class="btn btn-sm btn-ghost" href="/mail/preview/<?= e($t['name']) ?>?format=text" target="_blank" rel="noopener">Plain text</a>
        </div>
        <div class="mail-subject"><span>Subject</span> <?= e($t['subject']) ?></div>
        <div class="mail-frame-wrap"><iframe class="mail-frame" src="/mail/preview/<?= e($t['name']) ?>" title="<?= e($t['label']) ?>" loading="lazy" sandbox="allow-popups allow-popups-to-escape-sandbox allow-same-origin" style="width:640px"></iframe></div>
    </section>
<?php endforeach; ?>
</div>
<script>
(function () {
    const frames = () => document.querySelectorAll('.mail-frame');
    const fit = (f) => { try { f.style.height = (f.contentDocument.documentElement.scrollHeight + 4) + 'px'; } catch (e) { f.style.height = '900px'; } };
    frames().forEach(f => f.addEventListener('load', () => fit(f)));
    document.querySelectorAll('[data-width]').forEach(b => b.addEventListener('click', () => {
        document.querySelectorAll('[data-width]').forEach(x => { x.classList.toggle('is-on', x === b); x.setAttribute('aria-pressed', x === b ? 'true' : 'false'); });
        frames().forEach(f => { f.style.width = b.dataset.width + 'px'; setTimeout(() => fit(f), 50); });
    }));
})();
</script>
