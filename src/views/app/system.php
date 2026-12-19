<div class="page-head">
    <div><h1 class="page-title">System settings</h1><div class="page-sub">Platform &middot; this server, for every tenant</div></div>
    <div class="page-head-actions"><button class="btn btn-primary" id="sys-save"><i class="fa-solid fa-floppy-disk"></i> Save</button></div>
</div>
<p class="muted" style="margin:-8px 0 20px;max-width:76ch;font-size:14px">These limits belong to the box, not to a tenant. Each tenant's own scanning, alerts and integrations are on its Settings page.</p>
<div class="panel panel-flush"><div id="sys-body"><div class="loading"><span class="spinner"></span></div></div></div>
<section class="panel mail-panel" id="mail" aria-labelledby="mail-title">
    <div class="panel-head">
        <h2 class="panel-title" id="mail-title"><i class="fa-solid fa-envelope"></i> Mail</h2>
        <span id="mail-state"></span>
    </div>
    <div class="panel-body">
        <p class="muted mail-lead">One SMTP relay for this server. Every organisation sends through it, with its own name, logo and colours, to addresses stored on its users: sign-in codes and address checks. <a href="/mail/preview">Preview the emails</a></p>
        <div id="mail-warn" class="mail-warn" role="alert" hidden></div>
        <form id="mail-form" autocomplete="off" novalidate>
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
            <div class="mail-actions">
                <button class="btn btn-primary" type="submit" id="mail-save"><i class="fa-solid fa-floppy-disk"></i> Save mail settings</button>
            </div>
        </form>
        <form id="mail-test-form" class="mail-test" novalidate>
            <div class="field"><label for="mail-test-to">Send a test message to</label><input class="input mono" id="mail-test-to" type="email" placeholder="you@example.com" spellcheck="false" autocapitalize="none" required></div>
            <button class="btn btn-ghost" type="submit" id="mail-test"><i class="fa-solid fa-paper-plane"></i> Send test</button>
        </form>
        <div id="mail-test-result" class="mail-result" role="status" hidden></div>
    </div>
</section>
