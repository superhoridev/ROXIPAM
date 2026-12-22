<?php
/** @var bool $ndCanWrite */
$write = !empty($ndCanWrite);
?>
<section class="panel mail-panel nd" id="notification-delivery" aria-labelledby="nd-title" data-can-write="<?= $write ? '1' : '0' ?>">
    <div class="panel-head">
        <h2 class="panel-title" id="nd-title"><i class="fa-solid fa-paper-plane"></i> Notification Delivery</h2>
        <span id="nd-state"></span>
    </div>
    <div class="panel-body">
        <p class="muted mail-lead">Send this organisation's notifications by email, to a webhook, or both. Everything also stays on <a href="/alerts">Alerts</a>, whatever you choose here.</p>
        <div id="nd-warn" class="mail-warn" role="alert" hidden></div>
        <form id="nd-form" autocomplete="off" novalidate>
            <fieldset class="mail-fieldset"<?= $write ? '' : ' disabled' ?>>

            <section class="nd-block" aria-labelledby="nd-email-h">
                <h3 id="nd-email-h"><label class="check-opt"><input type="checkbox" id="nd-email-enabled"> Email</label></h3>
                <p class="nd-hint" id="nd-email-hint"></p>
                <div class="nd-options" id="nd-email-options">
                    <div class="mail-grid">
                        <div class="field"><label for="nd-email-mode">Send</label>
                            <select class="select" id="nd-email-mode"><option value="immediate">As it happens</option><option value="digest">One daily digest</option></select>
                            <small id="nd-email-mode-hint"></small></div>
                        <div class="field" id="nd-digest-wrap"><label for="nd-digest-time">Digest time</label><input class="input" type="time" id="nd-digest-time"></div>
                        <div class="field"><label for="nd-email-severity">Severity</label>
                            <select class="select" id="nd-email-severity"><option value="any">Any</option><option value="warning">Warning and critical</option><option value="danger">Critical only</option></select></div>
                        <div class="field"><label for="nd-email-cap">Emails per hour, at most</label><input class="input" type="number" inputmode="numeric" min="1" max="60" id="nd-email-cap"><small>Beyond it, notifications wait and go out together.</small></div>
                    </div>
                    <div class="field nd-recipients" role="group" aria-label="Recipients"><span class="nd-label">Recipients</span>
                        <label class="check-opt"><input type="checkbox" id="nd-admins"> Every admin of this organisation</label>
                        <div id="nd-users" class="nd-users"></div>
                        <small>Only verified addresses get mail. A user verifies theirs under Security.</small></div>
                    <div class="field"><label for="nd-addresses">Other addresses, one per line</label><textarea class="input mono" id="nd-addresses" rows="3" placeholder="team@example.com" spellcheck="false" autocapitalize="none"></textarea></div>
                </div>
            </section>

            <section class="nd-block" aria-labelledby="nd-webhook-h">
                <h3 id="nd-webhook-h"><label class="check-opt"><input type="checkbox" id="nd-webhook-enabled"> Webhook</label></h3>
                <p class="nd-hint">Posts each notification to a URL within seconds: your own service, Discord or Slack.</p>
                <div class="nd-options" id="nd-webhook-options">
                    <div class="mail-grid">
                        <div class="field"><label for="nd-format">Format</label>
                            <select class="select" id="nd-format"><option value="json">JSON</option><option value="discord">Discord</option><option value="slack">Slack (also Mattermost, Rocket.Chat)</option></select></div>
                        <div class="field nd-url"><label for="nd-url">Webhook URL</label><input class="input mono" type="password" id="nd-url" autocomplete="new-password" spellcheck="false" autocapitalize="none"><small id="nd-url-hint"></small></div>
                        <div class="field nd-secret"><label for="nd-secret">Signing secret (optional)</label>
                            <div class="nd-with-btn"><input class="input mono" type="password" id="nd-secret" autocomplete="new-password" spellcheck="false" autocapitalize="none"><button class="btn btn-sm btn-ghost" type="button" id="nd-secret-new">Generate</button></div>
                            <small id="nd-secret-hint"></small></div>
                        <div class="field"><label for="nd-webhook-severity">Severity</label>
                            <select class="select" id="nd-webhook-severity"><option value="any">Any</option><option value="warning">Warning and critical</option><option value="danger">Critical only</option></select></div>
                        <div class="field"><label for="nd-timeout">Timeout (seconds)</label><input class="input" type="number" inputmode="numeric" min="1" max="30" id="nd-timeout"></div>
                        <div class="field"><label for="nd-retries">Retries after a failure</label><input class="input" type="number" inputmode="numeric" min="0" max="8" id="nd-retries"><small>With growing pauses, from 30 seconds.</small></div>
                        <div class="field"><label for="nd-webhook-cap">Requests per hour, at most</label><input class="input" type="number" inputmode="numeric" min="1" max="600" id="nd-webhook-cap"></div>
                        <label class="mail-check" id="nd-clear-url-wrap" hidden><input type="checkbox" id="nd-clear-url"> Remove the stored URL</label>
                        <label class="mail-check" id="nd-clear-secret-wrap" hidden><input type="checkbox" id="nd-clear-secret"> Remove the stored signing secret</label>
                    </div>
                </div>
            </section>

            <section class="nd-block" aria-labelledby="nd-events-h">
                <h3 id="nd-events-h">Events</h3>
                <div id="nd-types"><div class="loading"><span class="spinner"></span> Loading events</div></div>
                <div class="mail-grid" style="margin-top:14px"><div class="field"><label for="nd-scan-alerts">Raise a notification when a scan ends</label>
                    <select class="select" id="nd-scan-alerts"><option value="off">Never</option><option value="failed">When it fails</option><option value="all">Always</option></select>
                    <small>Off by default. This also decides whether it shows on Alerts.</small></div></div>
            </section>

            <section class="nd-block" aria-labelledby="nd-quiet-h">
                <h3 id="nd-quiet-h"><label class="check-opt"><input type="checkbox" id="nd-quiet-enabled"> Quiet hours</label></h3>
                <p class="nd-hint">Notifications wait until quiet hours end, then go out together. The daily digest keeps its own time.</p>
                <div class="nd-options" id="nd-quiet-options">
                    <div class="mail-grid">
                        <div class="field"><label for="nd-quiet-start">From</label><input class="input" type="time" id="nd-quiet-start"></div>
                        <div class="field"><label for="nd-quiet-end">To</label><input class="input" type="time" id="nd-quiet-end"></div>
                    </div>
                    <div class="nd-checks">
                        <label class="check-opt"><input type="checkbox" id="nd-quiet-email"> Hold emails</label>
                        <label class="check-opt"><input type="checkbox" id="nd-quiet-webhook"> Hold webhook</label>
                        <label class="check-opt"><input type="checkbox" id="nd-quiet-danger"> Let critical ones through</label>
                    </div>
                </div>
            </section>

            <div class="mail-grid nd-general">
                <div class="field"><label for="nd-timezone">Time zone</label><select class="select" id="nd-timezone"></select><small>For the digest time, quiet hours and the times in emails.</small></div>
                <div class="field"><label for="nd-log-days">Keep the delivery log (days)</label><input class="input" type="number" inputmode="numeric" min="1" max="365" id="nd-log-days"></div>
            </div>
<?php if ($write): ?>
            <div class="mail-actions"><button class="btn btn-primary" type="submit" id="nd-save"><i class="fa-solid fa-floppy-disk"></i> Save notification delivery</button></div>
<?php endif; ?>
            </fieldset>
        </form>
<?php if ($write): ?>
        <form id="nd-test-form" class="mail-test nd-test" novalidate>
            <div class="field"><label for="nd-test-to">Send a test email to</label><input class="input mono" id="nd-test-to" type="email" placeholder="you@example.com" spellcheck="false" autocapitalize="none"></div>
            <button class="btn btn-ghost" type="submit" id="nd-test-email"><i class="fa-solid fa-envelope"></i> Send test email</button>
            <button class="btn btn-ghost" type="button" id="nd-test-webhook"><i class="fa-solid fa-plug"></i> Send test to the webhook</button>
        </form>
        <p class="nd-hint">Tests use the saved settings.</p>
        <div id="nd-test-result" class="mail-result" role="status" hidden></div>
<?php endif; ?>

        <section class="nd-block" aria-labelledby="nd-log-h">
            <div class="nd-log-head"><h3 id="nd-log-h">Delivery log</h3>
                <select class="select" id="nd-log-channel" aria-label="Channel"><option value="">Email and webhook</option><option value="email">Email</option><option value="webhook">Webhook</option></select>
                <select class="select" id="nd-log-status" aria-label="Status"><option value="">Any status</option><option value="sent">Sent</option><option value="failed">Failed</option><option value="pending">Waiting to retry</option><option value="cancelled">Cancelled</option><option value="dropped">Dropped</option></select>
                <button class="btn btn-sm btn-ghost" type="button" id="nd-log-refresh"><i class="fa-solid fa-rotate"></i> Refresh</button></div>
            <p class="nd-hint" id="nd-waiting"></p>
            <div id="nd-log"><div class="loading"><span class="spinner"></span> Loading log</div></div>
            <div id="nd-log-pager" class="alerts-pager"></div>
        </section>
    </div>
</section>
