<?php
/** @var string $csrf @var ?string $error @var string $username @var bool $recovery @var int $expiresIn */
require __DIR__ . '/login-head.php';
?>
<body>
<div class="bg"><div class="bg-grid"></div></div>
<div class="login-page">
    <main class="login-frame">
        <span class="login-corner lc-tl"></span><span class="login-corner lc-br"></span>
        <img src="<?= e($logoUrl) ?>" alt="" class="login-logo">
        <h1 class="login-title">Two-factor check</h1>
        <div class="login-sub">Enter the 6-digit code from your authenticator app.</div>
        <div class="login-who">Signing in as <b><?= e($username) ?></b></div>
        <div class="login-err<?= !empty($error) ? ' show' : '' ?>" id="login-err" role="alert"><?= e($error ?? '') ?></div>
        <form id="totp-form" method="post" action="/login/2fa">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="text" class="sr-only" name="username" value="<?= e($username) ?>" autocomplete="username" tabindex="-1" aria-hidden="true" readonly>
            <div class="field">
                <label for="code">Authentication code</label>
                <input class="input otp-input" type="text" id="code" name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" <?= $recovery ? '' : 'autofocus' ?> required>
            </div>
            <button class="btn btn-primary" type="submit" style="width:100%;margin-top:6px">
                <i class="fa-solid fa-shield-halved" aria-hidden="true"></i> Verify
            </button>
        </form>
        <details class="recovery"<?= $recovery ? ' open' : '' ?>>
            <summary>Lost your phone? Use a recovery code</summary>
            <form id="recovery-form" method="post" action="/login/2fa">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <div class="field">
                    <label for="recovery_code">Recovery code</label>
                    <input class="input mono" type="text" id="recovery_code" name="recovery_code" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="xxxx-xxxx-xxxx-xxxx" <?= $recovery ? 'autofocus' : '' ?> required>
                </div>
                <button class="btn btn-ghost login-alt" type="submit">Use recovery code</button>
            </form>
        </details>
        <div class="login-links"><a href="/login">Cancel and start over</a> &middot; <span id="mfa-ttl" data-ttl="<?= (int) $expiresIn ?>">expires in <?= (int) ceil($expiresIn / 60) ?> min</span></div>
    </main>
</div>
<script>
(function () {
    const code = document.getElementById('code');
    code.addEventListener('input', () => {
        const digits = code.value.replace(/\D/g, '');
        if (digits.length === 6 && !code.dataset.sent) { code.dataset.sent = '1'; document.getElementById('totp-form').requestSubmit(); }
    });
    const ttl = document.getElementById('mfa-ttl');
    const end = Date.now() + Number(ttl.dataset.ttl) * 1000;
    const tick = () => {
        const s = Math.max(0, Math.round((end - Date.now()) / 1000));
        ttl.textContent = s > 0 ? `expires in ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}` : 'expired';
        if (s > 0) setTimeout(tick, 1000);
    };
    tick();
})();
</script>
</body>
</html>
