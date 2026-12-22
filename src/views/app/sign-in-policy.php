<?php /** @var bool $policyCanEdit admins only, whatever settings write is granted to */ ?>
<section class="panel mail-panel" id="sign-in-policy" aria-labelledby="sip-title">
    <div class="panel-head">
        <h2 class="panel-title" id="sip-title"><i class="fa-solid fa-user-shield"></i> Sign-in Policy</h2>
        <span id="sip-state"></span>
    </div>
    <div class="panel-body">
        <p class="muted mail-lead">Who must use two-factor sign-in, and how long a sign-in lasts. An authenticator app or a passkey counts as the second step. Someone who has none is asked to set one up before they can use anything else. API keys are not affected. <a href="/help/guides/account-security#require-two-factor-sign-in">How it works</a></p>
        <form id="sip-form" autocomplete="off" novalidate>
            <fieldset class="mail-fieldset"<?= $policyCanEdit ? '' : ' disabled' ?>>
            <div class="mail-grid">
                <div class="field"><label for="sip-mode">Require two-factor sign-in</label>
                    <select class="select" id="sip-mode">
                        <option value="off">Off: everyone chooses</option>
                        <option value="admins">Admins only</option>
                        <option value="all">All users</option>
                    </select><small id="sip-missing"></small></div>
                <div class="field"><label for="sip-grace">Days to set it up</label><input class="input" id="sip-grace" type="number" inputmode="numeric" min="0" max="30" step="1"><small>0 asks at the next click. Otherwise a reminder is shown until the time is up.</small></div>
                <div class="field"><label for="sip-hours">Sign-in lasts (hours)</label><input class="input" id="sip-hours" type="number" inputmode="numeric" min="0" step="1"><small id="sip-hours-hint"></small></div>
                <label class="mail-check"><input type="checkbox" id="sip-email"> Email codes count as a second step <small>They are weaker: anyone who can read the mailbox can complete the sign-in.</small></label>
                <label class="mail-check" id="sip-clients-wrap"><input type="checkbox" id="sip-clients"> Client accounts too <small>With All users: turn off to leave accounts with the client role to choose for themselves.</small></label>
            </div>
<?php if ($policyCanEdit): ?>
            <div class="mail-actions"><button class="btn btn-primary" type="submit" id="sip-save"><i class="fa-solid fa-floppy-disk"></i> Save sign-in policy</button></div>
<?php else: ?>
            <p class="muted" style="margin:6px 0 0;font-size:13px">Only an admin can change this.</p>
<?php endif; ?>
            </fieldset>
        </form>
    </div>
</section>
