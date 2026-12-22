<?php
/**
 * @var string $csrf @var ?string $error @var string $username @var bool $recovery @var int $expiresIn
 * @var string $method 'totp', 'email' or 'passkey' @var ?array $sent the last send's result @var string $maskedTo @var int $resendIn
 */
$email = $method === 'email';
$sentStatus = (string) ($sent['status'] ?? '');
$sentNote = match ($sentStatus) {
    'sent' => 'We sent a 6-digit code to ' . $maskedTo . '. It is valid for 10 minutes.',
    'cooldown' => 'A code was sent to ' . $maskedTo . ' moments ago. You can ask for another in ' . (int) ($sent['retry'] ?? 60) . ' s.',
    'limited' => 'Too many codes were sent. Try again in ' . \App\Support\Throttle::minutes((int) ($sent['retry'] ?? 60)) . ' minute(s), or use a recovery code.',
    'failed' => 'The code could not be sent right now. Try again shortly, or use a recovery code.',
    default => 'Email codes are not available for this sign-in. Use a recovery code, or start over.',
};
require __DIR__ . '/login-head.php';
?>
<body>
<div class="bg"><div class="bg-grid"></div></div>
<div class="login-page">
    <main class="login-frame">
        <span class="login-corner lc-tl"></span><span class="login-corner lc-br"></span>
        <img src="<?= e($logoUrl) ?>" alt="" class="login-logo">
        <h1 class="login-title">Two-factor check</h1>
        <div class="login-sub"><?= ['email' => 'Enter the 6-digit code we emailed you.', 'passkey' => 'Your organisation asks for a second step: confirm with your passkey.'][$method] ?? 'Enter the 6-digit code from your authenticator app.' ?></div>
        <div class="login-who">Signing in as <b><?= e($username) ?></b></div>
        <?php if ($email): ?><div class="login-note<?= in_array($sentStatus, ['sent', 'cooldown'], true) ? '' : ' warn' ?>" role="status" id="mail-note"><?= e($sentNote) ?></div><?php endif; ?>
        <div class="login-err<?= !empty($error) ? ' show' : '' ?>" id="login-err" role="alert"><?= e($error ?? '') ?></div>
        <?php if ($method === 'passkey'): ?>
        <button class="btn btn-primary login-alt" type="button" id="step-passkey" autofocus><i class="fa-solid fa-fingerprint" aria-hidden="true"></i> Use your passkey</button>
        <p class="login-hint">It works on the domain it was created on. If you no longer have it, ask an administrator to reset your two-factor sign-in.</p>
        <?php else: ?>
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
        <?php if ($email): ?>
        <form id="resend-form" method="post" action="/login/2fa/resend" class="resend">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <button class="btn btn-ghost login-alt" type="submit" id="resend-btn" data-wait="<?= (int) $resendIn ?>"<?= $resendIn > 0 ? ' disabled' : '' ?>><i class="fa-solid fa-paper-plane" aria-hidden="true"></i> <span>Send a new code</span></button>
        </form>
        <?php endif; ?>
        <details class="recovery"<?= $recovery ? ' open' : '' ?>>
            <summary><?= $email ? 'No access to your email? Use a recovery code' : 'Lost your phone? Use a recovery code' ?></summary>
            <form id="recovery-form" method="post" action="/login/2fa">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <div class="field">
                    <label for="recovery_code">Recovery code</label>
                    <input class="input mono" type="text" id="recovery_code" name="recovery_code" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="xxxx-xxxx-xxxx-xxxx" <?= $recovery ? 'autofocus' : '' ?> required>
                </div>
                <button class="btn btn-ghost login-alt" type="submit">Use recovery code</button>
            </form>
        </details>
        <?php endif; ?>
        <div class="login-links"><a href="/login">Cancel and start over</a> &middot; <span id="mfa-ttl" data-ttl="<?= (int) $expiresIn ?>">expires in <?= (int) ceil($expiresIn / 60) ?> min</span></div>
    </main>
</div>
<?php if ($method === 'passkey'): ?>
<script src="/assets/passkeys.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/passkeys.js') ?>"></script>
<?php endif; ?>
<script src="/assets/login-2fa.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/login-2fa.js') ?>"></script>
</body>
</html>
