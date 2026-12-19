<?php
/** @var string $csrf @var ?string $error @var ?string $notice @var string $username @var bool $passkeys @var string $next */
require __DIR__ . '/login-head.php';
?>
<body>
<div class="bg"><div class="bg-grid"></div></div>
<div class="login-page">
    <main class="login-frame">
        <span class="login-corner lc-tl"></span><span class="login-corner lc-br"></span>
        <img src="<?= e($logoUrl) ?>" alt="" class="login-logo">
        <div class="login-status"><span class="dot-status"></span> System Online</div>
        <h1 class="login-title"><?= e($branding['site_name']) ?></h1>
        <div class="login-sub"><?= e($branding['login_subtitle'] ?: $branding['tagline']) ?></div>
        <?php if (!empty($notice)): ?><div class="login-note" role="status"><?= e($notice) ?></div><?php endif; ?>
        <div class="login-err<?= !empty($error) ? ' show' : '' ?>" id="login-err" role="alert"><?= e($error ?? '') ?></div>
        <form id="login-form" method="post" action="/login">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <?php if (($next ?? '/') !== '/'): ?><input type="hidden" name="next" value="<?= e($next) ?>"><?php endif; ?>
            <div class="field">
                <label for="username">Username</label>
                <input class="input" type="text" id="username" name="username" value="<?= e($username) ?>" autocomplete="username<?= $passkeys ? ' webauthn' : '' ?>" autocapitalize="none" autocorrect="off" spellcheck="false" <?= $username === '' ? 'autofocus' : '' ?> required>
            </div>
            <div class="field">
                <label for="password">Password</label>
                <input class="input" type="password" id="password" name="password" autocomplete="current-password" <?= $username !== '' ? 'autofocus' : '' ?> required>
            </div>
            <button class="btn btn-primary" type="submit" style="width:100%;margin-top:6px" id="login-btn">
                <i class="fa-solid fa-arrow-right-to-bracket" aria-hidden="true"></i> Sign In
            </button>
        </form>
        <?php if ($passkeys): ?>
        <div id="passkey-block" hidden>
            <div class="login-or">or</div>
            <button class="btn btn-ghost login-alt" type="button" id="passkey-btn">
                <i class="fa-solid fa-fingerprint" aria-hidden="true"></i> Sign in with a passkey
            </button>
        </div>
        <?php endif; ?>
        <?php if (!empty($branding['footer_text'])): ?>
        <div class="login-footer"><?= e($branding['footer_text']) ?></div>
        <?php endif; ?>
    </main>
</div>
<script>
document.getElementById('login-form').addEventListener('submit', () => {
    const btn = document.getElementById('login-btn');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Authenticating...';
});
window.addEventListener('pageshow', (e) => {
    if (e.persisted) { const btn = document.getElementById('login-btn'); btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-arrow-right-to-bracket" aria-hidden="true"></i> Sign In'; }
});
</script>
<?php if ($passkeys): ?>
<script src="/assets/passkeys.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/passkeys.js') ?>"></script>
<script>
(function () {
    if (!Passkeys.supported()) return;
    const block = document.getElementById('passkey-block');
    const btn = document.getElementById('passkey-btn');
    const errBox = document.getElementById('login-err');
    block.hidden = false;
    const showErr = (msg) => { errBox.textContent = msg; errBox.classList.add('show'); };
    const nextField = document.querySelector('#login-form input[name="next"], form input[name="next"]');
    const done = (res) => { window.location.assign(res.next && res.next !== '/' ? res.next : (nextField ? nextField.value : '/')); };
    const fail = (e) => {
        if (!e || e.name === 'AbortError') return;
        if (e.status) { showErr(e.message); return; }
        showErr('Passkey sign-in was cancelled, or this device has no passkey for ' + location.hostname + '.');
    };
    Passkeys.conditional().then((res) => { if (res) done(res); }).catch((e) => { if (e && e.status) fail(e); });
    btn.addEventListener('click', async () => {
        btn.disabled = true;
        errBox.classList.remove('show');
        try { done(await Passkeys.signIn()); } catch (e) { fail(e); }
        btn.disabled = false;
    });
})();
</script>
<?php endif; ?>
</body>
</html>
