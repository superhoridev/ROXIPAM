<?php
$me = \App\Support\Auth::username() ?? '';
?>
<div class="page-head">
    <div><h1 class="page-title">Security</h1><div class="page-sub">Your sign-in: password, single sign-on, email, authenticator app and passkeys &middot; <span class="mono"><?= e($me) ?></span></div></div>
</div>
<div class="sec-grid">
    <section class="panel" id="password" aria-labelledby="pw-title">
        <div class="panel-head"><h2 class="panel-title" id="pw-title"><i class="fa-solid fa-key"></i> Password</h2></div>
        <div class="panel-body">
            <form id="pw-form" method="post" action="/api/auth/password" autocomplete="on">
                <input type="text" class="sr-only" id="pw-username" name="username" value="<?= e($me) ?>" autocomplete="username" readonly tabindex="-1" aria-hidden="true">
                <div class="field"><label for="pw-current">Current password</label><input class="input" type="password" id="pw-current" name="current-password" autocomplete="current-password" required></div>
                <div class="field"><label for="pw-new">New password</label><input class="input" type="password" id="pw-new" name="new-password" autocomplete="new-password" minlength="8" required><small>At least 8 characters. A password manager can generate one.</small></div>
                <div class="field"><label for="pw-confirm">Confirm new password</label><input class="input" type="password" id="pw-confirm" name="confirm-password" autocomplete="new-password" minlength="8" required></div>
                <button class="btn btn-primary" type="submit" id="pw-save"><i class="fa-solid fa-floppy-disk"></i> Change password</button>
            </form>
            <p id="pw-none" class="muted sec-lead" hidden>Your account signs in through your organisation's provider and has no password here. An administrator can set one on the Users page.</p>
            <div id="pw-done" class="sec-done" hidden><i class="fa-solid fa-circle-check"></i> Password changed. <button type="button" class="btn btn-sm btn-ghost" id="pw-again">Change it again</button></div>
        </div>
    </section>
    <section class="panel" id="totp" aria-labelledby="totp-title">
        <div class="panel-head"><h2 class="panel-title" id="totp-title"><i class="fa-solid fa-mobile-screen-button"></i> Authenticator app</h2><span id="totp-badge"></span></div>
        <div class="panel-body" id="totp-body"><div class="loading"><span class="spinner"></span> Loading</div></div>
    </section>
    <section class="panel sec-wide" id="email" aria-labelledby="em-title">
        <div class="panel-head"><h2 class="panel-title" id="em-title"><i class="fa-solid fa-envelope"></i> Email</h2><span id="em-badge"></span></div>
        <div class="panel-body">
            <div class="em-grid">
                <form id="em-form" autocomplete="off" novalidate>
                    <div class="field"><label for="em-address">Email address</label><input class="input mono" type="email" id="em-address" name="email" autocomplete="email" spellcheck="false" autocapitalize="none" maxlength="191"><small id="em-hint">Used for sign-in codes once you confirm it from the link we send.</small></div>
                    <div class="sec-actions"><button class="btn btn-primary" type="submit" id="em-save"><i class="fa-solid fa-floppy-disk"></i> Save address</button><button class="btn btn-ghost" type="button" id="em-resend" hidden><i class="fa-solid fa-paper-plane"></i> Send the link again</button></div>
                </form>
                <div id="em-2fa"><div class="loading"><span class="spinner"></span> Loading</div></div>
            </div>
        </div>
    </section>
    <section class="panel sec-wide" id="sso" aria-labelledby="sso-title" hidden>
        <div class="panel-head"><h2 class="panel-title" id="sso-title"><i class="fa-solid fa-right-to-bracket"></i> Single sign-on</h2></div>
        <div class="panel-body"><div id="sso-body"></div></div>
    </section>
    <section class="panel sec-wide" id="passkeys" aria-labelledby="pk-title">
        <div class="panel-head"><h2 class="panel-title" id="pk-title"><i class="fa-solid fa-fingerprint"></i> Passkeys</h2><button class="btn btn-sm btn-primary" id="pk-add" type="button" hidden><i class="fa-solid fa-plus"></i> Add a passkey</button></div>
        <div class="panel-body">
            <p class="muted sec-lead">Sign in with your fingerprint, face or device PIN instead of a password. A passkey counts as both factors, so no code is asked after it. Each passkey works only on the domain it was created on (<span class="mono" id="pk-domain"></span> here); add one on each domain you use.</p>
            <div id="pk-list"><div class="loading"><span class="spinner"></span> Loading</div></div>
        </div>
    </section>
</div>
