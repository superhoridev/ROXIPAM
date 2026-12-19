<?php
/**
 * @var string $csrf @var string $state confirm|done|invalid|locked|expired-page @var string $token
 * @var ?string $address @var string $username
 */
require __DIR__ . '/login-head.php';
$copy = match ($state) {
    'confirm' => ['Confirm your email address', 'Confirm that this address belongs to ' . $username . '.'],
    'done' => ['Email address verified', 'Your address is confirmed. You can now turn on email sign-in codes on your Security page.'],
    'locked' => ['Too many attempts', 'Wait a few minutes, then open the link from your latest email again.'],
    'expired-page' => ['The page expired', 'Open the link from your email again.'],
    default => ['This link does not work', 'It was already used, has expired, was replaced by a newer one, or belongs to another account. Sign in as the account the email was for, or send a new link from your Security page.'],
};
?>
<body>
<div class="bg"><div class="bg-grid"></div></div>
<div class="login-page">
    <main class="login-frame">
        <span class="login-corner lc-tl"></span><span class="login-corner lc-br"></span>
        <img src="<?= e($logoUrl) ?>" alt="" class="login-logo">
        <h1 class="login-title"><?= e($copy[0]) ?></h1>
        <div class="login-sub"><?= e($copy[1]) ?></div>
        <?php if ($address !== null && $address !== ''): ?><div class="login-who"><b><?= e($address) ?></b></div><?php endif; ?>
        <?php if ($state === 'confirm'): ?>
        <form method="post" action="/verify-email" id="verify-form">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="token" value="<?= e($token) ?>">
            <button class="btn btn-primary" type="submit" style="width:100%;margin-top:6px" id="verify-btn">
                <i class="fa-solid fa-envelope-circle-check" aria-hidden="true"></i> Confirm email address
            </button>
        </form>
        <?php endif; ?>
        <div class="login-links"><a href="/security#email">Security page</a> &middot; <a href="/">Dashboard</a></div>
    </main>
</div>
</body>
</html>
