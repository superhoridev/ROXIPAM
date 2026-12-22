<?php /** @var bool $canWrite */ ?>
<section class="panel" id="scan-alerts" style="margin-top:18px" aria-labelledby="scan-alerts-title" data-can-write="<?= $canWrite ? '1' : '0' ?>">
    <div class="panel-head">
        <h2 class="panel-title" id="scan-alerts-title"><i class="fa-solid fa-satellite-dish"></i> Service Changes and Certificates</h2>
<?php if ($canWrite): ?>
        <button class="btn btn-sm btn-primary" type="button" id="sa-save"><i class="fa-solid fa-floppy-disk"></i> Save alerts</button>
<?php endif; ?>
    </div>
    <div class="panel-body" id="sa-body"><div class="loading"><span class="spinner"></span> Loading alerts</div></div>
</section>
