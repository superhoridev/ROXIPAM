# Mail

ROXIPAM sends a small number of emails: a test message when someone checks a relay, and sign-in codes and email address checks. There are two kinds of SMTP relay:

- the **Main SMTP**, one for the whole server, set up by a super-admin under **System > Main SMTP**;
- an organisation's **own SMTP**, optional, set up by that organisation's admins under **Settings > Mail**.

Every email an organisation sends goes through **its own SMTP when it has one**, and through the Main SMTP when it has none. There are no exceptions by account: the organisation's owner, its admins and every other user get their verification links and sign-in codes through the same relay. Each organisation's mail carries its own name, logo and colours whichever relay sends it.

Nothing is sent until a relay is set up: an organisation without its own SMTP sends nothing while the Main SMTP is not set up either. Sign-in codes, verification links and tests are never queued: each is sent while the request that needs it waits, and gives up after `MAIL_TIMEOUT` seconds (15 by default). Notification emails are sent by the scan worker and tried again when the relay does not answer.

## What is sent

| Email | When | To | Template |
|---|---|---|---|
| Mail test | A super-admin presses **Send test** under **System > Main SMTP** (always the Main SMTP), or an organisation admin under **Settings > Mail** (always that organisation's own SMTP) | The address typed next to the button | `smtp-test` |
| Sign-in code | A user who chose email as their second factor signs in | The user's own verified address | `two-factor-code` |
| Verify your email address | An address is set or changed | The new address | `verify-email` |
| Notifications | An organisation turned on [notification emails](../guides/notifications.md#email), as they happen | Its verified admins and chosen users, and the addresses entered there | `notification-alert` |
| Daily notification digest | The same, with one digest a day | The same | `notification-digest` |

Templates live in `src/Mail/Templates/`, one class each, listed in `App\Mail\Templates::ALL`. Every one shares the frame in `src/Mail/Layout.php`.

### What the messages look like

The panel's own look, built the way mail clients need it: a 600 px table (fluid on a phone), inline styles only, the void background with the framed panel and its magenta and amber corner marks, Michroma for the heading, Rajdhani for text and Share Tech Mono for codes, each with fallbacks (`Trebuchet MS`/`Verdana`, `Segoe UI`/`Helvetica`/`Arial`, `Consolas`/`Courier New`) because mail clients do not load web fonts. Every message also has a plain-text part.

The colours, site name and logo come from the organisation's **Branding**, as seen on the domain the request came in on, so a per-domain override applies. That domain is used only when it is one of the organisation's mapped domains, or `APP_URL`'s host for the default organisation. A request with any other `Host` header gets the organisation's primary domain, else `APP_URL`'s host, so a forged header cannot put another site into a link. Set `APP_URL` to the address people use when the default organisation has no mapped domain. The logo is linked as `https://<that domain>/logo.png`; it is the only remote resource. There are no tracking pixels, no remote style sheets, no scripts and no web fonts. Every table cell carries its background as an HTML attribute as well as a style, so a client that drops CSS backgrounds still shows the light text on the dark ground.

**To see them:** Branding > **Email preview** (or `/mail/preview`) renders each template with sample data for your organisation, at desktop and phone width, with a link to its plain-text part. Anyone who can read Branding can open it; it only ever shows your own organisation's branding (`?domain=` accepts your own domains only). Nothing is sent from it.

## Setting up the Main SMTP

You need a super-admin account, and `DEPLOY_SECRET_KEY` in `.env` if the relay needs a password (the password is encrypted with it, like hypervisor credentials).

1. Open **System** (`/system`) and scroll to **Main SMTP**.
2. Fill in:

   | Field | What to enter |
   |---|---|
   | SMTP host | Your provider's SMTP server name, for example `smtp.example.com`. No `smtp://`, no port. |
   | Encryption | **STARTTLS** (port 587, most providers), **TLS from the start** (port 465), or **None** (port 25, only for a relay on your own network that needs no sign-in). |
   | Port | Filled in when you pick the encryption; change it if your provider says so. |
   | Username, Password | The SMTP account. Leave both empty for a relay that needs no sign-in. With **None** they cannot be used: a password is only ever sent over an encrypted connection. |
   | From address | The sender, for example `ipam@example.com`. Your provider must allow this account to send as it (SPF, DKIM and DMARC for its domain decide whether mail lands in spam). |
   | From name | Optional, shown as the sender's name. |
   | Verify the server's certificate | Leave on. Turn it off only for a relay on your own network with a self-signed certificate. |

3. **Save mail settings**. The password field empties and says a password is stored; it is never shown again.
4. Type your own address next to **Send test** and press it. You get one message, or a reason in words (see below).

Changing the host or the username needs the password typed again: the stored password only opens for the host and username it was saved with. To remove it, tick **Remove the stored password** and save.

The same settings are in the API: `GET`/`PUT /api/system/mail` and `POST /api/system/mail/test` (see the [API reference](../reference/api.md#tenants-and-platform-super-admin)), and they are stored as `smtp_*` keys in the install-wide `settings` table (see [Settings](../reference/settings.md#mail-relay)).

## An organisation's own SMTP

An organisation that wants its mail to come from its own provider (its own domain, its own SPF and DKIM) sets up its own relay. It then carries **all** of that organisation's mail, the owner's sign-in codes and verification links included.

Who can: anyone whose role has **Settings: write** in that organisation (the admin role always; see [Permissions](../reference/permissions.md)), and a super-admin while acting in that organisation. **Settings: read** shows the form read-only, without the password and without **Send test**. Nobody in an organisation can see or change the Main SMTP or another organisation's relay.

1. Open **Settings** (`/settings`) and scroll to **Mail**. The badge says which relay the organisation's mail uses now: **Own SMTP in use**, **Using the Main SMTP**, or **Not set up** (neither is).
2. Fill in the same fields as for the Main SMTP (see the table above) and **Save mail settings**.
3. **Send test** sends one message through **this organisation's SMTP only**: it never falls back to the Main SMTP, so a test while none is set up answers **Not set up**.

### Where an organisation's relay may be

The panel connects to an organisation's relay on behalf of its admins, so the relay must be a public mail server on a mail port:

- refused: loopback and `localhost` (the panel's own server, where a local MTA would relay mail from anyone), private and shared ranges (RFC 1918, CGNAT and Tailscale, IPv6 ULA), link-local and cloud metadata addresses and names, multicast and reserved ranges, also inside IPv6 forms such as `::ffff:127.0.0.1`;
- ports: 25, 465, 587 and 2525 only.

Saving such a host or port answers 400 with the reason. A host name is resolved when mail is sent, every address it resolves to is checked, and the connection goes to a checked address (the TLS certificate is still verified for the name), so DNS cannot move it to a refused address afterwards. An install whose organisations really use an internal relay lists its network in `TENANT_SMTP_ALLOWED_NETWORKS` and other ports in `TENANT_SMTP_ALLOWED_PORTS` (see [Configuration](../reference/configuration.md#mail)); link-local and metadata addresses stay refused. The Main SMTP, which only a super-admin sets, has none of these limits.

When an organisation's relay cannot be reached (refused, silent, no SMTP greeting, or a refused address), its admins get one and the same answer, "Could not reach *host:port* as an SMTP server", in **Send test** and in the audit log; the precise reason is written to the PHP error log for the server's administrator. After 10 such failures in 15 minutes the relay is paused for the rest of that time: its mail fails at once with "paused" and nothing connects, so creating users (each of whom is sent a verification link) cannot be used to probe ports either.

**Remove, use the Main SMTP** deletes the organisation's relay and its stored password; its mail goes through the Main SMTP again.

The organisation's relay counts as set up once it has a host and a from address. From then on, a problem with it (a wrong password, a relay that is down, a password that does not open) makes that organisation's mail fail with the reason, as with the Main SMTP; ROXIPAM does **not** silently send through the Main SMTP instead. Users can still sign in with a [recovery code](../guides/account-security.md#recovery-codes) while it is broken; remove the organisation's relay to go back to the Main SMTP.

The API is `GET`/`PUT`/`DELETE /api/settings/mail` and `POST /api/settings/mail/test` (see the [API reference](../reference/api.md#settings-users-roles-and-api-keys)), with the same validation, answers and rate limit as the Main SMTP. The settings are stored as `tenant_smtp_*` keys in that organisation's `tenant_settings` (see [Settings](../reference/settings.md#organisation-mail-relay)).

## When it fails

**Send test** answers with what went wrong and where, never with a server error page. The words come from the relay, with the username and password (and their base64 forms, which some servers echo back) replaced by `[redacted]`.

| Shown as | Means | Usually |
|---|---|---|
| Not set up | No host or from address is saved. | Fill in the form. |
| Settings | The stored password cannot be decrypted. | `DEPLOY_SECRET_KEY` was changed or removed, or the value was copied from another organisation or from the Main SMTP: enter the password again. |
| Connection | Could not reach the host and port, or it refused the greeting. | Wrong host or port, a firewall (many cloud providers block outbound 25 and sometimes 465/587), or DNS. |
| TLS | The encrypted connection failed. | The wrong encryption for the port (TLS on 587, STARTTLS on 465), or a certificate that is expired, self-signed or for another name than the host you typed. |
| Timeout | No answer within `MAIL_TIMEOUT` seconds. | A firewall silently dropping the connection, or a very slow relay. |
| Sign-in refused | The relay refused the username or password (535). | A wrong password, or a provider that needs an app password. |
| Sender refused | The relay refused the from address. | The account is not allowed to send as that address. |
| Recipient refused | The relay refused the address. | A typo, or a relay that only delivers to its own domain. |
| Message refused | The relay refused the message after receiving it. | Spam filtering on the relay. |

Each test of the Main SMTP is recorded in the platform audit log (`system_mail.test`, with the address, the relay, and either `sent` or the category and the scrubbed reason), and each change of its settings as `system_mail.update` (the password only as `(changed)` or `(removed)`). An organisation's own relay is audited in that organisation's audit log the same way: `settings_mail.test`, `settings_mail.update`, and `settings_mail.remove` when it is removed (a super-admin's changes are marked `super_admin`). At most five tests per user are sent in 15 minutes, counting both kinds; the sixth answers 429 and sends nothing.

Verification links are also limited, whichever relay sends them: one a minute and five an hour per user, 30 an hour per organisation, and three an hour per address across the whole server. A link that is held back is recorded as `auth.email_verification_limited` in the organisation's audit log, and the user can ask for it again later from their Security page.

## Security notes

- The password is sealed with XChaCha20-Poly1305 under `DEPLOY_SECRET_KEY` together with the username, bound to the host and to its owner (the Main SMTP, or one organisation by id), and never returned by any endpoint, page, audit entry or log line. A sealed value copied into another organisation, or between an organisation and the Main SMTP, does not open; `bin/tenant.php copy-settings` refuses the `tenant_smtp_*` keys.
- TLS certificates are checked against the system CA store and the host name unless you turn verification off.
- Mail is only sent to addresses typed by someone who can change that relay or the notification settings (tests and up to 20 notification recipients) or stored on a user account; there is no endpoint that sends to an arbitrary address for anyone else.
- PHPMailer's debug transcript is never enabled.
