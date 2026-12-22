<?php
/** @var string $csrf @var ?string $error @var ?string $notice @var string $username @var bool $passkeys @var string $next
 * @var list<array{slug: string, type: string, label: string}> $ssoProviders @var bool $passwordLogin */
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
        <?php if ($ssoProviders): ?>
        <div class="login-sso" id="sso-block">
            <?php foreach ($ssoProviders as $p): ?>
            <a class="btn <?= $passwordLogin ? 'btn-ghost' : 'btn-primary' ?> login-alt" href="/auth/oidc/<?= e($p['slug']) ?><?= ($next ?? '/') !== '/' ? '?next=' . e(rawurlencode($next)) : '' ?>" data-sso="<?= e($p['slug']) ?>">
                <i class="<?= ['google' => 'fa-brands fa-google', 'microsoft' => 'fa-brands fa-microsoft', 'github' => 'fa-brands fa-github'][$p['type']] ?? 'fa-solid fa-id-badge' ?>" aria-hidden="true"></i> <span><?= e($p['label']) ?></span>
            </a>
            <?php endforeach; ?>
        </div>
        <?php endif; ?>
        <?php if (!$passwordLogin): ?>
        <details class="recovery" id="super-login"<?= $username !== '' ? ' open' : '' ?>>
            <summary>Super-admin sign-in</summary>
        <?php elseif ($ssoProviders): ?>
        <div class="login-or">or</div>
        <?php endif; ?>
        <form id="login-form" method="post" action="/login">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <?php if (($next ?? '/') !== '/'): ?><input type="hidden" name="next" value="<?= e($next) ?>"><?php endif; ?>
            <div class="field">
                <label for="username">Username</label>
                <input class="input" type="text" id="username" name="username" value="<?= e($username) ?>" autocomplete="username<?= $passkeys ? ' webauthn' : '' ?>" autocapitalize="none" autocorrect="off" spellcheck="false" <?= $username === '' && !$ssoProviders ? 'autofocus' : '' ?> required>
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
        <?php if (!$passwordLogin): ?>
        </details>
        <?php endif; ?>
        <?php if (!empty($branding['footer_text'])): ?>
        <div class="login-footer"><?= e($branding['footer_text']) ?></div>
        <?php endif; ?>
    </main>
</div>
<?php if ($passkeys): ?>
<script src="/assets/passkeys.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/passkeys.js') ?>"></script>
<?php endif; ?>
<script src="/assets/login.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/login.js') ?>"></script>
</body>
</html>
