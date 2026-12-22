<section class="panel mail-panel" id="sso" aria-labelledby="sso-title">
    <div class="panel-head">
        <h2 class="panel-title" id="sso-title"><i class="fa-solid fa-right-to-bracket"></i> Single sign-on</h2>
        <span id="sso-state"></span>
    </div>
    <div class="panel-body">
        <p class="muted mail-lead">Let people sign in with Google, Microsoft, GitHub or any OpenID Connect provider. Each provider you enable adds a button to this organisation's sign-in page. <a href="/help/guides/single-sign-on">How to set one up</a></p>
        <div id="sso-warn" class="mail-warn" role="alert" hidden></div>
        <div id="sso-list"><div class="loading"><span class="spinner"></span> Loading</div></div>
        <div class="sso-add" id="sso-add" hidden>
            <span class="muted">Add a provider</span>
            <div id="sso-add-buttons"></div>
        </div>
        <div class="sso-switch">
            <label class="check-opt"><input type="checkbox" id="sso-password-login" disabled> Allow password and passkey sign-in</label>
            <small id="sso-password-hint" class="muted"></small>
        </div>
    </div>
</section>
