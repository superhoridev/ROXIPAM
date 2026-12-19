# Mail

ROXIPAM sends a small number of emails: a test message when a super-admin checks the relay, and sign-in codes and email address checks. Everything goes through **one SMTP relay for the whole server**, configured by a super-admin. Each organisation's mail carries that organisation's own name, logo and colours.

Nothing is sent until a relay is set up. Mail is never queued: each message is sent while the request that needs it waits, and gives up after `MAIL_TIMEOUT` seconds (15 by default).

## What is sent

| Email | When | To | Template |
|---|---|---|---|
| Mail test | A super-admin presses **Send test** under **System > Mail** | The address typed next to the button | `smtp-test` |
| Sign-in code | A user who chose email as their second factor signs in | The user's own verified address | `two-factor-code` |
| Verify your email address | An address is set or changed | The new address | `verify-email` |

Templates live in `src/Mail/Templates/`, one class each, listed in `App\Mail\Templates::ALL`. Every one shares the frame in `src/Mail/Layout.php`.

### What the messages look like

The panel's own look, built the way mail clients need it: a 600 px table (fluid on a phone), inline styles only, the void background with the framed panel and its magenta and amber corner marks, Michroma for the heading, Rajdhani for text and Share Tech Mono for codes, each with fallbacks (`Trebuchet MS`/`Verdana`, `Segoe UI`/`Helvetica`/`Arial`, `Consolas`/`Courier New`) because mail clients do not load web fonts. Every message also has a plain-text part.

The colours, site name and logo come from the organisation's **Branding**, as seen on the domain the request came in on, so a per-domain override applies. That domain is used only when it is one of the organisation's mapped domains, or `APP_URL`'s host for the default organisation. A request with any other `Host` header gets the organisation's primary domain, else `APP_URL`'s host, so a forged header cannot put another site into a link. Set `APP_URL` to the address people use when the default organisation has no mapped domain. The logo is linked as `https://<that domain>/logo.png`; it is the only remote resource. There are no tracking pixels, no remote style sheets, no scripts and no web fonts. Every table cell carries its background as an HTML attribute as well as a style, so a client that drops CSS backgrounds still shows the light text on the dark ground.

**To see them:** Branding > **Email preview** (or `/mail/preview`) renders each template with sample data for your organisation, at desktop and phone width, with a link to its plain-text part. Anyone who can read Branding can open it; it only ever shows your own organisation's branding (`?domain=` accepts your own domains only). Nothing is sent from it.

## Setting up the relay

You need a super-admin account, and `DEPLOY_SECRET_KEY` in `.env` if the relay needs a password (the password is encrypted with it, like hypervisor credentials).

1. Open **System** (`/system`) and scroll to **Mail**.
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

## When it fails

**Send test** answers with what went wrong and where, never with a server error page. The words come from the relay, with the username and password (and their base64 forms, which some servers echo back) replaced by `[redacted]`.

| Shown as | Means | Usually |
|---|---|---|
| Not set up | No host or from address is saved. | Fill in the form. |
| Settings | The stored password cannot be decrypted. | `DEPLOY_SECRET_KEY` was changed or removed: enter the password again. |
| Connection | Could not reach the host and port, or it refused the greeting. | Wrong host or port, a firewall (many cloud providers block outbound 25 and sometimes 465/587), or DNS. |
| TLS | The encrypted connection failed. | The wrong encryption for the port (TLS on 587, STARTTLS on 465), or a certificate that is expired, self-signed or for another name than the host you typed. |
| Timeout | No answer within `MAIL_TIMEOUT` seconds. | A firewall silently dropping the connection, or a very slow relay. |
| Sign-in refused | The relay refused the username or password (535). | A wrong password, or a provider that needs an app password. |
| Sender refused | The relay refused the from address. | The account is not allowed to send as that address. |
| Recipient refused | The relay refused the address. | A typo, or a relay that only delivers to its own domain. |
| Message refused | The relay refused the message after receiving it. | Spam filtering on the relay. |

Each test is recorded in the platform audit log (`system_mail.test`, with the address, the relay, and either `sent` or the category and the scrubbed reason), and each change of the settings as `system_mail.update` (the password only as `(changed)` or `(removed)`). At most five tests per super-admin are sent in 15 minutes; the sixth answers 429 and sends nothing.

## Security notes

- The password is sealed with XChaCha20-Poly1305 under `DEPLOY_SECRET_KEY` together with the username, bound to the host, and never returned by any endpoint, page, audit entry or log line.
- TLS certificates are checked against the system CA store and the host name unless you turn verification off.
- Mail is only sent to addresses typed by a super-admin (the test) or stored on a user account; there is no endpoint that sends to an arbitrary address for anyone else.
- PHPMailer's debug transcript is never enabled.

## Per-organisation relays

There is one relay for the whole server today. If organisations ever need their own relays, the same settings would gain a per-tenant layer in `tenant_settings` that, when present, wins over the install-wide one, with the same sealing bound to the tenant; the mailer already receives the tenant with every message.
