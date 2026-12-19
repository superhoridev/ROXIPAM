<?php
/** @var string $mailScope 'main' (System settings, the Main SMTP) or 'tenant' (Settings, this organisation's own SMTP) */
/** @var bool $mailCanWrite */
$tenantScope = ($mailScope ?? 'main') === 'tenant';
$disabled = !empty($mailCanWrite) ? '' : ' disabled';
?>
<section class="panel mail-panel" id="mail" aria-labelledby="mail-title" data-mail-api="<?= $tenantScope ? '/api/settings/mail' : '/api/system/mail' ?>" data-mail-scope="<?= $tenantScope ? 'tenant' : 'main' ?>" data-can-write="<?= !empty($mailCanWrite) ? '1' : '0' ?>">
    <div class="panel-head">
        <h2 class="panel-title" id="mail-title"><i class="fa-solid fa-envelope"></i> <?= $tenantScope ? 'Mail' : 'Main SMTP' ?></h2>
        <span id="mail-state"></span>
    </div>
    <div class="panel-body">
<?php if ($tenantScope): ?>
        <p class="muted mail-lead">This organisation's own SMTP relay. When it is set up, every email this organisation sends goes through it: sign-in codes and address checks for every user, the owner's included. Leave it empty to send through the server's Main SMTP. <a href="/mail/preview">Preview the emails</a></p>
<?php else: ?>
        <p class="muted mail-lead">The server's Main SMTP. Every organisation sends through it, with its own name, logo and colours, unless it sets up its own SMTP under Settings &gt; Mail; then that organisation's mail goes through its own relay instead. <a href="/mail/preview">Preview the emails</a></p>
<?php endif; ?>
        <div id="mail-warn" class="mail-warn" role="alert" hidden></div>
        <form id="mail-form" autocomplete="off" novalidate>
            <fieldset class="mail-fieldset"<?= $disabled ?>>
            <div class="mail-grid">
                <div class="field mail-host"><label for="mail-host">SMTP host</label><input class="input mono" id="mail-host" name="host" placeholder="smtp.example.com" spellcheck="false" autocapitalize="none"></div>
                <div class="field"><label for="mail-encryption">Encryption</label>
                    <select class="select" id="mail-encryption" name="encryption">
                        <option value="starttls">STARTTLS (usually port 587)</option>
                        <option value="tls">TLS from the start (usually port 465)</option>
                        <option value="none">None (port 25, no sign-in)</option>
                    </select></div>
                <div class="field"><label for="mail-port">Port</label><input class="input mono" id="mail-port" name="port" type="number" inputmode="numeric" min="1" max="65535"></div>
                <div class="field"><label for="mail-username">Username</label><input class="input mono" id="mail-username" name="username" autocomplete="off" spellcheck="false" autocapitalize="none"><small>Leave empty for a relay that needs no sign-in.</small></div>
                <div class="field"><label for="mail-password">Password</label><input class="input mono" id="mail-password" name="password" type="password" autocomplete="new-password"><small id="mail-password-hint">Stored encrypted; never shown again.</small></div>
                <div class="field"><label for="mail-from-address">From address</label><input class="input mono" id="mail-from-address" name="from_address" type="email" placeholder="ipam@example.com" spellcheck="false" autocapitalize="none"></div>
                <div class="field"><label for="mail-from-name">From name</label><input class="input" id="mail-from-name" name="from_name" placeholder="Leave empty to show the address only"></div>
                <label class="mail-check"><input type="checkbox" id="mail-verify" name="verify_tls"> Verify the server's certificate <small>Turn off only for a relay on your own network with a self-signed certificate.</small></label>
                <label class="mail-check" id="mail-clear-wrap" hidden><input type="checkbox" id="mail-clear" name="clear_password"> Remove the stored password</label>
            </div>
<?php if (!empty($mailCanWrite)): ?>
            <div class="mail-actions">
                <button class="btn btn-primary" type="submit" id="mail-save"><i class="fa-solid fa-floppy-disk"></i> Save mail settings</button>
<?php if ($tenantScope): ?>
                <button class="btn btn-ghost" type="button" id="mail-remove" hidden><i class="fa-solid fa-rotate-left"></i> Remove, use the Main SMTP</button>
<?php endif; ?>
            </div>
<?php endif; ?>
            </fieldset>
        </form>
<?php if (!empty($mailCanWrite)): ?>
        <form id="mail-test-form" class="mail-test" novalidate>
            <div class="field"><label for="mail-test-to"><?= $tenantScope ? "Send a test through this organisation's SMTP to" : 'Send a test message to' ?></label><input class="input mono" id="mail-test-to" type="email" placeholder="you@example.com" spellcheck="false" autocapitalize="none" required></div>
            <button class="btn btn-ghost" type="submit" id="mail-test"><i class="fa-solid fa-paper-plane"></i> Send test</button>
        </form>
        <div id="mail-test-result" class="mail-result" role="status" hidden></div>
<?php endif; ?>
    </div>
</section>
