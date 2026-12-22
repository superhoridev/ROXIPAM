<?php
/** @var string $username @var string $next @var array $policy @var bool $passkeys */
require __DIR__ . '/login-head.php';
?>
<body>
<div class="bg"><div class="bg-grid"></div></div>
<div class="login-page">
    <main class="login-frame tfs-frame" id="tfs" data-next="<?= e($next) ?>" data-user="<?= e($username) ?>">
        <span class="login-corner lc-tl"></span><span class="login-corner lc-br"></span>
        <img src="<?= e($logoUrl) ?>" alt="" class="login-logo">
        <h1 class="login-title">Add a second step</h1>
        <div class="login-sub">Your organisation requires two-factor sign-in. Set up one of these to continue; it takes about a minute.</div>
        <div class="login-who">Signed in as <b><?= e($username) ?></b></div>
        <div class="login-err" id="tfs-err" role="alert"></div>
        <div class="login-note" id="tfs-note" role="status" hidden></div>

        <div id="tfs-choose">
            <button class="btn btn-primary login-alt" type="button" id="tfs-totp" disabled><i class="fa-solid fa-mobile-screen-button" aria-hidden="true"></i> Authenticator app</button>
            <?php if ($passkeys): ?><button class="btn btn-ghost login-alt tfs-gap" type="button" id="tfs-passkey" hidden><i class="fa-solid fa-fingerprint" aria-hidden="true"></i> Passkey: fingerprint, face or device PIN</button><?php endif; ?>
            <?php if ($policy['email']): ?><button class="btn btn-ghost login-alt tfs-gap" type="button" id="tfs-email" hidden><i class="fa-solid fa-envelope" aria-hidden="true"></i> Codes by email</button><?php endif; ?>
        </div>

        <form id="tfs-password" hidden>
            <input type="text" class="sr-only" name="username" value="<?= e($username) ?>" autocomplete="username" readonly tabindex="-1" aria-hidden="true">
            <div class="field"><label for="tfs-pass">Confirm your password</label><input class="input" type="password" id="tfs-pass" name="password" autocomplete="current-password" required></div>
            <button class="btn btn-primary login-alt" type="submit">Continue</button>
        </form>

        <form id="tfs-code-form" autocomplete="off" hidden>
            <ol class="totp-steps"><li>Scan this with your authenticator app, or enter the key by hand (time-based, 6 digits).</li><li>Type the code the app shows.</li></ol>
            <div class="totp-qr tfs-qr"><img id="tfs-qr" alt="QR code to scan with your authenticator app"></div>
            <div class="totp-secret" id="tfs-secret"></div>
            <div class="field"><label for="tfs-code">Code from the app</label><input class="input otp-input" type="text" id="tfs-code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" required></div>
            <button class="btn btn-primary login-alt" type="submit" id="tfs-verify"><i class="fa-solid fa-check" aria-hidden="true"></i> Verify and turn on</button>
        </form>

        <form id="tfs-email-form" autocomplete="off" hidden>
            <div class="field"><label for="tfs-address">Email address</label><input class="input mono" type="email" id="tfs-address" autocomplete="email" spellcheck="false" autocapitalize="none" maxlength="191" required></div>
            <button class="btn btn-primary login-alt" type="submit"><i class="fa-solid fa-paper-plane" aria-hidden="true"></i> Send me a link</button>
        </form>

        <div id="tfs-codes" hidden>
            <p class="tfs-lead">Save these recovery codes somewhere safe, such as your password manager. Each one signs you in once if you lose your second step. <b>They are shown only now.</b></p>
            <div class="codes-grid" id="tfs-code-list"></div>
            <button class="btn btn-ghost login-alt" type="button" id="tfs-copy"><i class="fa-solid fa-copy" aria-hidden="true"></i> Copy the codes</button>
            <button class="btn btn-primary login-alt tfs-gap" type="button" id="tfs-done">I saved them, continue</button>
        </div>

        <div class="login-links"><button type="button" class="linkish" id="tfs-back" hidden>Choose another way</button><span id="tfs-sep" hidden> &middot; </span><button type="button" class="linkish" id="tfs-out">Sign out</button></div>
    </main>
</div>
<script src="/assets/passkeys.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/passkeys.js') ?>"></script>
<script src="/assets/two-factor-setup.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/two-factor-setup.js') ?>"></script>
</body>
</html>
