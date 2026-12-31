# Browser and identity security: threats, invariants and checks

This page is for anyone who changes a page, a script under `public/assets/`, a route, the sign-in or session code, or a dependency. It lists the attacks on the browser-facing side of ROXIPAM that have been checked, the rules the code follows to stop them, and the check that proves each rule. The server-side surface (root helpers, commands, temporary files, uploads, error answers) is covered in [Server-side security](#server-side-security) at the end of this page; the hypervisor integrations have their own page, [Hypervisor security](hypervisor-security.md); SQL injection is covered in [Testing](testing.md#sql-injection-lint).

This is a record of a review, not a guarantee. The checks show that the attacks listed here fail against the current code. They do not show that no other attack exists.

## Who attacks, and how

| Attacker | Reaches the app through | Examples |
|---|---|---|
| A stranger on the internet | Unauthenticated routes, and links or pages they get a signed-in user to open | Cross-site request forgery, open redirects, framing, guessing passwords |
| A user with fewer rights | Their own session or API key | An operator who stores markup that runs in an admin's browser; a role with Users write trying to become admin; a viewer calling routes the menu hides |
| A tenant admin | Everything in their tenant | Markup in names that runs when a super-admin opens the tenant |
| Whatever the scanners and hypervisors report | Hostnames, OS names, banners, guest names and errors, stored and shown | Reverse DNS names or service banners carrying markup |
| Someone with a copy of a session cookie | The cookie | Keeps using the session after the password was changed |

## Invariants

**Escaping.** Every value is escaped where it is put into markup: `e()` in PHP templates, `esc()` in page scripts, `Layout::e()` in email. The signed-in pages' boot data (`window.APP`) is a `<script type="application/json">` block, encoded with `JSON_HEX_TAG`, `JSON_HEX_AMP`, `JSON_HEX_APOS` and `JSON_HEX_QUOT`, and read by `app.js`; it never runs. Markdown in Help is rendered with raw HTML stripped and unsafe links refused.

**No script in markup.** Pages never put JavaScript in markup: no `onclick=` or other event handler attribute, no `javascript:` URL, no inline `<script>` block. A control names its action instead. In page scripts, `act('delTag', t.id, t.name)` (in `app.js`) writes `data-action="delTag" data-args="[...]"`, the arguments as JSON escaped for the attribute, and one delegated listener calls the handler the page registered with `onAction('delTag', fn)`, with those arguments and the element as `this`. `data-href="/path"` makes an element a link (same-site paths only), and a click inside a `data-stop` area goes no further than its own controls. Only registered actions run, so an injected `data-action` can do nothing a real button could not. Values are never placed in JavaScript source, so `esc()` is enough for every attribute. Page scripts live in `public/assets/` (`pages/<page>.js`, `login.js`, `login-2fa.js`). The Users page's own `data-edit` listeners are the same idea. `tests/xss-sink-lint.php` enforces all of this, and the CSP blocks anything that slips through.

**Links built from data.** Only same-site paths become links in alert titles and `data-href` targets (`isLocalPath()` in `app.js`: one leading `/`, then no `/` or `\`, no backslash, control character or space anywhere, because browsers drop tabs and newlines and read `\` as `/`, and the URL must still resolve to this origin), and only `http(s)` URLs become buttons in email (`Layout::button` refuses anything else).

**CSRF.** `Csrf::guard()` runs before routing for every request other than GET, HEAD and OPTIONS. It refuses a browser request whose `Origin` is not this host (or a `CORS_ORIGINS` entry), including `Origin: null`, and, without an `Origin`, a `Sec-Fetch-Site` of `cross-site` or `same-site`. An `/api/` request that carries the session cookie must also send `X-Requested-With: XMLHttpRequest`, which another site cannot add without a CORS preflight that the app never grants. The server-rendered forms (`/login`, `/login/2fa`, `/login/2fa/resend`, `/verify-email`, `/setup`) also check the per-session token. The cookie is `SameSite=Lax`. GET routes change nothing apart from caches, the traceroute tool (which needs the XHR header) and audit entries.

**Sessions.**
- The cookie is `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` when `APP_URL` is `https://`.
- Session ids come only from PHP (`session.use_strict_mode`): an id the client invents is never used, so it cannot be planted.
- Signing in, finishing the second step and changing your own password each give the session a new id.
- A session stores its sign-in time and an HMAC of the password hash it signed in with, never the hash itself. On every request, including the console relay's checks, the session ends when the password has changed since, or when it is older than `SESSION_LIFETIME`, whatever the cookie says. Sessions that existed before this check start counting at their next request. A tenant's sign-in policy can shorten the lifetime.
- Every session is registered in `user_sessions` (`App\Support\Sessions`): the session holds a random key and the row only its SHA-256, so neither the list nor the table can be used to take a session over. Revoking marks the row, and the check runs on every request, on every console relay re-check and in the live scan and deploy streams.
- A session that owes a second step under the tenant's policy (`App\Support\SignInPolicy`) reaches only `Auth::SETUP_ROUTES`: signing in and out, and setting one up. The check runs once in `public/index.php`, on the path the router will match, before any controller; a new route is therefore refused unless it is added to that list.
- Logout destroys the session on the server and tells the service worker to drop its caches.
- The user row is reloaded on every request, so role changes, demotion from super-admin, deletion, suspension and a move to another tenant's domain apply at the next request.

**Privileges.** Every API route checks its permission on the server; hiding a menu item is not the boundary. A role other than admin that is granted Users write can manage only accounts, and give out only roles, that can do no more than its own (`Acl::covers`), and cannot change its own role (`UserController::guardDelegated`). Only an admin may edit Permissions, change the sign-in policy, end another user's sessions, reset passwords or reset second factors, and only a super-admin may touch a super-admin's account. API keys are stored as SHA-256, act with their user's current role, stop working when revoked or when the user is deleted, and are not ambient credentials, so they need no CSRF header. A browser request carrying one is still refused from another origin.

**Redirects.** `Login::safeNext()` accepts only a path that starts with a single `/`, has no backslash, no control or space character and at most 2048 bytes. Every other redirect target is a fixed path.

**Headers.** `public/index.php` sends, on every answer: `Content-Security-Policy` (below), `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` (camera, microphone, geolocation, payment, USB, serial and Bluetooth off), `Strict-Transport-Security` when `APP_URL` is `https://`, and no `X-Powered-By`. Signed-in pages and API answers are `no-store` (PHP's session cache limiter), as are the sign-in pages. The console, Help assets, uploaded branding images and email previews send stricter policies of their own.

**Content-Security-Policy.** `default-src 'self'`, `style-src 'self' 'unsafe-inline'`, `font-src 'self' data:`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, `frame-ancestors 'self'`, `connect-src 'self'`, `img-src 'self' data: blob:`. `script-src 'self'`: scripts come only from files on this origin, so no inline script, event handler attribute or `javascript:` URL runs. Markup that slips past escaping, such as a stored `<img src=x onerror=...>`, stays inert. The policy also stops a payload from loading a script from elsewhere, sending data to another host with `fetch`, rewriting where forms post or where relative links point, and framing the app. It is a second line of defence: escaping is still the XSS fix. The policy is `Http::CSP` (`src/Support/Http.php`). The offline page is the one exception. The service worker precaches it and it must work with no network, so its one small retry script stays inline. That script is allowed by its SHA-256 hash in that page's own policy (`Pwa::offlinePolicy`), which allows that exact script and nothing else. `style-src` still allows `'unsafe-inline'`, because the pages use `style=""` attributes and the offline page and emails use `<style>` blocks. Inline styles cannot run script. No other host is allowed anywhere in the policy: the web fonts and Font Awesome are vendored in `public/assets/vendor/`, so opening a page sends no visitor's address or browser details to a CDN. `tests/vendored-assets-lint.php` keeps it that way.

**Service worker.** It never touches `/api/`, the console relay, other origins or anything but GET. It never stores a page, and caches only the offline page and versioned shell assets fetched without cookies. See [Testing](testing.md) for `scripts/check-pwa.sh`.

**Email.** Links take their host from the request only when it is a domain mapped to the recipient's organisation, or `APP_URL`'s host for the default organisation; otherwise from the organisation's primary domain, else `APP_URL` (`MailBrand::forTenant`). Header values such as the subject and the From name pass through PHPMailer, which strips line breaks. Every value in the HTML goes through `Layout::e()`, and the only links are `http(s)` URLs that the app builds.

**Rate limits.** Password, second-step code, passkey, emailed-code, verification-link and mail-test attempts are throttled and locked per account and address (`Throttle::LIMITS`; see [Account security](../guides/account-security.md#failed-sign-ins)). An IPv6 client counts by its /64 (`Throttle::address()`). An unknown username is checked against a dummy bcrypt hash, so it takes as long to refuse as a known one (also one in another tenant). API keys are 192 random bits, so they are not rate-limited.

**Single sign-on.** The provider's answer is untrusted until `IdToken::verify()` has checked its signature (RS256, PS256 or ES256, with a published key), issuer, audience, nonce and times. The state is single use and bound to the session, provider, tenant and host. An account is found by provider and subject, never by email; the one-time link by email needs an address the provider verified, by default one verified here too, and never reaches a super-admin. Provider settings need the admin role and the password. Requests to a provider go through `OidcHttp`: https, public addresses unless `OIDC_ALLOWED_NETWORKS` says otherwise, pinned to the checked address, no redirects. A session opened through a provider ends when its link or provider goes. Refusals are generic on the page and precise in the audit log. See [Single sign-on](../guides/single-sign-on.md#how-it-is-protected) and `scripts/check-oidc-sso.sh`.

**New credentials need the password.** Adding a passkey, setting up an authenticator app and creating an API key ask for the current password (`Reauth`), throttled and audited like a sign-in, as turning factors off and making recovery codes already did. The two-step ones (passkey options then registration, TOTP setup then the first code) carry a one-use grant bound to the session, the user and the purpose for 5 minutes. A stolen session or key alone therefore cannot add a credential that outlives a password change.

**Exports.** Every CSV goes through `App\Support\Csv`: every cell quoted, quotes doubled, line breaks folded, and a text cell starting with `=`, `+`, `-`, `@`, tab or carriage return prefixed with `'` (plain numbers stay numbers). Download names are reduced to letters, digits, `.`, `-` and `_`.

## The checks

| Check | Proves |
|---|---|
| `php tests/xss-sink-lint.php` | No event handler attribute (`on*=`), `setAttribute('on…')` or `javascript:` URL in the page scripts (`public/assets/`) or the views (`src/views/`). No inline `<script>` block in a view apart from JSON data blocks and the hashed offline page. Every `data-action` and `act()` name has an `onAction()` handler, and no `'${esc(...)}'` remains. Under a second, no database. |
| `scripts/check-browser-security.sh` | Everything below, against the demo data on a throwaway MariaDB. About 4 to 6 minutes. |

`scripts/check-browser-security.sh` runs `tests/browser-security.php` and then `tests/browser-security-render-check.mjs`. Each step prints a `==` heading:

- **Security headers**: the headers above on pages, API answers, 404s, the sign-in page and the PWA files; `no-store` when signed in; no file paths or stack traces in answers.
- **CSRF**: every state-changing route in `src/routes.php`, about 140 of them, each sent with a signed-in super-admin's cookie, as JSON and as a form, from another site, from another port of the same host, with `Origin: null`, with a look-alike origin, with `Sec-Fetch-Site: cross-site` and with `same-site`. Each API route is also sent same-origin without `X-Requested-With`, in four content types. All of them (about 1,900 requests) are refused, and a checksum of every table is unchanged afterwards. The forms refuse a missing, empty, wrong or other-session token.
- **Sessions**: cookie flags (including `Secure` under `https://`), a planted id is never used, sign-in rotates the id, a copied cookie is dead after logout, password change, admin reset and a Users edit end the other sessions while the changer stays signed in, the server-side lifetime, older sessions keep working, and a role change applies at the next request.
- **Privileges**: an operator granted Users write cannot make or touch an admin or change their own role, and nothing changes when they try. Viewer and client sessions get no 2xx from any route outside their own account and notifications, and no shared table or other account changes. API keys follow revocation, demotion and deletion.
- **Redirects**: 13 hostile `next=` values (`//host`, `/\host`, `https:`, `javascript:`, tab, CR/LF and encoded variants) never leave the site, and neither do a hostile verification token or a Help path.
- **Rate limit**: the sixth wrong password is locked out, even when it is the right one.
- **Email**: links in mail sent from a request with a foreign `Host` use `APP_URL` (`tests/email-auth.php`). Each template is sent to the fake SMTP server with a CR/LF `Bcc:` and markup in the site name, tagline, user name and other values. There is one recipient and no injected header, and a `javascript:` link is refused.
- **Render check (Chromium)**: every free-text column in the database (about 140, over 1,000 values) gets a payload built for HTML, attribute, JavaScript-string and JSON-in-attribute contexts. Each calls `_x(<column number>)`. Then about 70 pages are opened, with their Edit buttons, detail rows and tabs, in both tenants. So are the global search and about 16 pages with reflected payloads. The response headers must carry a `script-src` without `'unsafe-inline'`. The test fails if a payload runs, becomes an element, or would run from an inline handler when clicked (each handler runs in a sandbox where every other name is inert, so nothing needs clicking), or if a `javascript:` URL appears. Every page must also load with no CSP violation and no script error. Forged form posts and fetches from the attacker's pages, same-site and cross-site, change nothing and sign nobody out. The app does not render inside another site's frame. The service worker caches nothing signed-in before or after logout, and serves the offline page, not a stored copy, when offline. The emails' HTML runs nothing.

To run it: `composer install`, `cd scripts/docs && npm ci && npx playwright install chromium`, then `scripts/check-browser-security.sh` (or with `MARIADB_IMAGE=mariadb:11`). `RENDER_SHOTS=<dir>` keeps screenshots. `BROWSER_SECURITY_NO_BROWSER=1` skips the Chromium half, and says so.

### What Chromium cannot show

The render check runs headless desktop Chromium. It does not show how Safari/WebKit or Firefox treat `SameSite=Lax`, `Sec-Fetch-Site` (older Safari does not send it, so the `Origin` check is what protects there) or the CSP. It does not show how an installed PWA on a real phone stores its caches, or how email clients render the HTML. Those parts were checked by reading the code, not run.

## When you change something

- New page script or control: put it in a file under `public/assets/`, never inline. For a button, use `act('name', ...args)` with `onAction('name', fn)`, `data-href` for a link, or a listener in the script. Run `php tests/xss-sink-lint.php`.
- New free-text column: the render check marks it automatically. Make sure a page that shows it is in the check's page list.
- New state-changing route: the CSRF matrix picks it up from `src/routes.php`. A GET route must not change state.
- New script, stylesheet, font or icon: vendor it under `public/assets/vendor/` with its licence and a README. Do not link another host: the CSP refuses it, and it would hand every visitor's IP address to that host.
- New place that sets a password: call `Auth::passwordChanged()` when it is the signed-in user's own password, so their session survives the change.

## Known limits

- The CSP allows inline styles (`style-src 'unsafe-inline'`, see above).

## Security sweep (ZOR-1104)

The 2026-12 sweep (ROX-116 server side, ROX-117 web side) found no critical or high issues; its medium and low findings are fixed and each has a section in `scripts/check-security-sweep.sh` that fails on the code before the fix:

| Finding | Rule now |
|---|---|
| An organisation's SMTP host and port reached loopback and internal ports; error text told closed from open; every new user's verification mail was a free probe; a local MTA would relay any From | `SmtpEgress`: public mail servers on ports 25, 465, 587 and 2525 only (`TENANT_SMTP_ALLOWED_NETWORKS` / `_PORTS` to widen), checked when saved and, resolved and pinned, when sending; one answer for every unreachable port (details in the PHP log); 10 failures in 15 minutes pause the relay |
| Passkey, TOTP and API key creation with a session alone | `Reauth` (above) |
| A huge CIDR exhausted PHP memory and left an empty subnet row | `IpUtils::sizeProblem()` against `MAX_SUBNET_HOSTS` before any insert or allocation (subnets, scans, fan-out, workers); addresses are generated one at a time inside one transaction |
| Formula injection in every CSV export, an unescaped hostname in the full export | `Csv` (above) |
| IPv6 address rotation inside one /64 escaped the sign-in lock | `Throttle::address()` |
| A tenant admin could make the Main SMTP mail any address | Verification mail: 30 an hour per organisation, 3 per address, audited (`auth.email_verification_limited`) |
| Username enumeration by timing | Dummy `password_verify()` |
| `.env` beat the process environment under `php -S` (APP_DEBUG, TENANT_GUARD, HYPERVISOR_ALLOW_LOOPBACK) | `env()` asks `getenv()` first in every SAPI; `bootstrap.php` reads `APP_DEBUG` through it |
| `/\t/host` passed the link check | `isLocalPath()` (above) |

Left as is: KaTeX 0.16.47 inside the bundled Mermaid has a low advisory (GHSA-238p-pmpm-9mq7) that needs an existing prototype-pollution primitive; Help renders only repository Markdown with `securityLevel: 'strict'`, so no path reaches it. Take a Mermaid release that bundles KaTeX 0.18.2 or later when one ships.

## Server-side security

This part records the server-side review (ROX-103): what runs as root or as another user on the web user's behalf, what reaches a command line, what is written to shared temporary directories and what an error answer may contain.

### Who attacks, and how

| Attacker | Reaches | Examples |
|---|---|---|
| Code running as the web user (`www-data`), from any foothold | The sudoers rules, files the web user can write, the shared `/tmp` | Getting root through a sudo helper; planting a symlink where root or the scanner writes |
| A user with Branding write | Uploaded logos and favicons | An SVG with script served from the app's own origin |
| A user with Scanners write | A node's Server URL, which ends up in a command an admin pastes as root | Shell syntax in the URL |
| A compromised panel, or anyone who can tamper with its answers or database | What a scanner agent is told to scan | nmap options (`--script`, `-oN`) in place of IP addresses or scan options |
| Any signed-in user | Error answers | Database details in a 500 |

### Invariants

**Root helpers trust nothing they are given.** The only sudoers rule ROXIPAM ships is `deploy/ipam-provision.sudoers`, for `bin/provision-domain.sh`, limited to its `add`, `renew` and `remove` actions. The helper takes plain values only, validates every one against a strict pattern (domain, web root, PHP-FPM socket, listen addresses, email), refuses unknown or repeated options, generates the nginx config from its own template and never reads a file or path the caller names. The web root it accepts must be root-owned and not group- or world-writable, like the helper and its directories (the installer checks the helper's path). `renew` and `remove` act only on domains it provisioned. certbot gets the email as one argument of a bash array. `nginx -t` with rollback stays as a last check, not the boundary. See [How the helper stays safe](../guides/branding-and-domains.md#how-the-helper-stays-safe).

**No sudo for nmap.** A sudoers rule for nmap is root for its user (NSE scripts, output files), whatever arguments it is restricted to. The installer has no sudo mode (`--privileged-scans caps|off`); it gives nmap file capabilities, removes an `ipam-nmap` rule it wrote earlier and warns about one it did not write. The scanner never builds a sudo command, and `NMAP_SUDO` is ignored. Raw-socket scans get `--privileged`; if nmap then cannot open raw sockets, the chunk runs again as a connect scan. Remote nodes get raw sockets from the deploy's capability copy of nmap, and every deploy removes `NMAP_SUDO` from the node's env file.

**Only IPv4 addresses and allowlisted options reach nmap.** `Scanner::checkedScan()` refuses any target that is not a plain IPv4 address, any scan type outside `quick`, `standard`, `deep`, `custom`, and re-normalises a custom profile with `ScanProfile::normalize()` before building the argument list, on the server's worker and on every agent. The agent additionally drops non-IPv4 entries from an assignment and refuses an unknown scan type before calling the scanner. Commands are started with an argument array, never a shell.

**No predictable names in shared temporary directories.** nmap's XML and text output, and the agent bundle the server builds, go into a new directory with a random name and mode 0700 (`Scanner::privateTempDir()`), removed afterwards. The provisioning helper uses `mktemp -d` per run.

**Uploads are never served from the web root.** Branding images are stored in `storage/branding/` and served only by `BrandingController::sendImage()` (`/logo.png`, `/favicon.ico`) with `default-src 'none'; style-src 'unsafe-inline'; sandbox` and `nosniff`. The front controller never serves a file under `/uploads/`, and the installer's and the helper's nginx sites answer it with 404. An SVG upload must also pass `SvgGuard` (no script, event handlers, foreign HTML, outside links, attribute animation, DOCTYPE, entities, processing instructions, or CSS that imports or loads a URL). Files left in `public/uploads/branding/` by an older version are moved out on the next request; anything that is not a plain image goes to `storage/branding-quarantine/`.

**Generated shell is quoted.** Every value spliced into the copy-paste install command is passed through `escapeshellarg()`, and the env file is a quoted heredoc. A node's Server URL may only contain the characters of a host, port and plain path (`ServerUrl::plain()`), as a second line of defence; `RemoteScript` already quoted every value it splices.

**Errors do not leak.** A controller never sends an exception message with a 5xx status; database errors reach the front controller, which answers a generic 400/409 for bad input and logs the details. Input is checked before it reaches a column (subnet names, branding text). Audit rows are clamped to their columns, and when an audit insert still fails, the tenant gets a danger notification "Audit record not saved" in addition to the PHP log line.

### The checks

`scripts/check-server-security.sh` (about 3 minutes; see [Testing](testing.md#server-side-security-check)):

- **Provisioning helper**, in an Ubuntu container with real nginx and sudo and a stub certbot, attacked as `www-data` through the shipped sudoers rule: the audit's root-file disclosure and cron-RCE calls, nginx directive injection through every value, symlinked, relative and web-user-owned roots, option games, certbot option injection through the email, the reach of the sudoers rule, renew/remove of a domain it did not provision, symlinks at the old fixed `/tmp` names, the 0700 work directory; and the working paths (HTTP, certificate, HTTPS, partial, renew, remove, rollback), with `nginx -t` on every generated config.
- **Uploads**: 17 kinds of hostile SVG refused for both logo and favicon, a plain SVG and a PNG stored outside the web root and served with the sandbox CSP, `/uploads/` answering 404, legacy files moved or quarantined; in Chromium, an SVG with script served as `/logo.png` and opened as a page runs nothing.
- **Scanner agent**: the real `bin/agent.php` against a hostile panel (`tests/stubs/agent-panel.php`) handing out IPs, a custom profile and a scan type carrying `--script`, `-iL` and `-oN`; with the stub nmap no option reaches nmap, and with real nmap the NSE script never runs and no file is written. The connect-scan fallback when nmap has no raw sockets.
- **nmap temp files**: symlinks planted at the old predictable names are not followed, the output directory is fresh, 0700 and removed; `NMAP_SUDO=true` runs no sudo.
- **Install command**: Server URLs with shell syntax refused; a hostile `APP_URL` reaches `curl` as one argument and runs nothing.
- **Errors and audit**: over-long subnet names and branding text answer 400 without SQL; no controller sends an exception message with a 5xx; a 300-character audit target is clamped and kept; a failing audit insert raises the notification.
- **Installer and deploy**: `--privileged-scans sudo` is refused; a deploy removes `NMAP_SUDO` from the node's env file with the switch on or off.

### What the checks cannot show

Certificate issuance by Let's Encrypt and a reload of the production nginx (with its own modules and other sites) are not exercised: certbot is a stub and the container's nginx is stock. Whether a live host's helper path and web root are root-owned is for the operator to check (`namei -l`, see the provisioning steps).
