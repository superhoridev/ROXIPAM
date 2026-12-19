# Browser and identity security: threats, invariants and checks

This page is for anyone who changes a page, a script under `public/assets/`, a route, the sign-in or session code, or a dependency. It lists the attacks on the browser-facing side of ROXIPAM that have been checked, the rules the code follows to stop them, and the check that proves each rule. The server-side surface (commands, files, uploads, outbound requests) and the hypervisor integrations have their own pages: [Hypervisor security](hypervisor-security.md); SQL injection is covered in [Testing](testing.md#sql-injection-lint).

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

**Escaping.** Every value is escaped where it is put into markup: `e()` in PHP templates, `esc()` in page scripts, `Layout::e()` in email. JSON inside an inline `<script>` is encoded with `JSON_HEX_TAG`. Markdown in Help is rendered with raw HTML stripped and unsafe links refused.

**Inline event handlers.** A browser HTML-decodes an attribute before running it as JavaScript, so `esc()` does not protect a value placed inside a JavaScript string there: `onclick="del('${esc(name)}')"` runs `del('x');evil()//')` for the name `x');evil()//`, because `&#39;` turns back into a quote. JSON in a single-quoted attribute ends at the first quote in the data. So a value in a handler is always written as `onclick="f(${jsArg(value)})"`: `jsArg()` (in `app.js`) JSON-encodes it into a JavaScript literal, then escapes that for the attribute. Numbers may be written as they are (`${x.id}`, `Number(...)`). For anything more complex, use a `data-` attribute and attach the listener in the script, as the Users page does. `tests/xss-sink-lint.php` enforces this.

**Links built from data.** Only same-site paths (`/` followed by neither `/` nor `\`) become links in alert titles, and only `http(s)` URLs become buttons in email (`Layout::button` refuses anything else).

**CSRF.** `Csrf::guard()` runs before routing for every request other than GET, HEAD and OPTIONS. It refuses a browser request whose `Origin` is not this host (or a `CORS_ORIGINS` entry), including `Origin: null`, and, without an `Origin`, a `Sec-Fetch-Site` of `cross-site` or `same-site`. An `/api/` request that carries the session cookie must also send `X-Requested-With: XMLHttpRequest`, which another site cannot add without a CORS preflight that the app never grants. The server-rendered forms (`/login`, `/login/2fa`, `/login/2fa/resend`, `/verify-email`, `/setup`) also check the per-session token. The cookie is `SameSite=Lax`. GET routes change nothing apart from caches, the traceroute tool (which needs the XHR header) and audit entries.

**Sessions.**
- The cookie is `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` when `APP_URL` is `https://`.
- Session ids come only from PHP (`session.use_strict_mode`): an id the client invents is never used, so it cannot be planted.
- Signing in, finishing the second step and changing your own password each give the session a new id.
- A session stores its sign-in time and an HMAC of the password hash it signed in with, never the hash itself. On every request, including the console relay's checks, the session ends when the password has changed since, or when it is older than `SESSION_LIFETIME`, whatever the cookie says. Sessions that existed before this check start counting at their next request.
- Logout destroys the session on the server and tells the service worker to drop its caches.
- The user row is reloaded on every request, so role changes, demotion from super-admin, deletion, suspension and a move to another tenant's domain apply at the next request.

**Privileges.** Every API route checks its permission on the server; hiding a menu item is not the boundary. A role other than admin that is granted Users write can manage only non-admin accounts and cannot change its own role (`UserController::guardDelegated`). Only an admin may edit Permissions, reset passwords or reset second factors, and only a super-admin may touch a super-admin's account. API keys are stored as SHA-256, act with their user's current role, stop working when revoked or when the user is deleted, and are not ambient credentials, so they need no CSRF header. A browser request carrying one is still refused from another origin.

**Redirects.** `Login::safeNext()` accepts only a path that starts with a single `/`, has no backslash, no control or space character and at most 2048 bytes. Every other redirect target is a fixed path.

**Headers.** `public/index.php` sends, on every answer: `Content-Security-Policy` (below), `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` (camera, microphone, geolocation, payment, USB, serial and Bluetooth off), `Strict-Transport-Security` when `APP_URL` is `https://`, and no `X-Powered-By`. Signed-in pages and API answers are `no-store` (PHP's session cache limiter), as are the sign-in pages. The console, Help assets, uploaded branding images and email previews send stricter policies of their own.

**Content-Security-Policy.** `default-src 'self'`, with the stylesheet and font hosts the pages use, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, `frame-ancestors 'self'`, `connect-src 'self'`, `img-src 'self' data: blob:`. It stops a payload from loading a script from elsewhere, sending data to another host with `fetch`, rewriting where forms post or where relative links point, and framing the app. **It allows inline scripts** (`script-src 'self' 'unsafe-inline'`), because many pages still use inline event handlers. It is therefore a second line of defence, not an XSS fix: escaping is. Removing the inline handlers so that `'unsafe-inline'` can go is tracked in ZOR-1093. The Font Awesome stylesheet is loaded with a Subresource Integrity hash. The Google Fonts stylesheet cannot be, because its contents depend on the browser.

**Service worker.** It never touches `/api/`, the console relay, other origins or anything but GET. It never stores a page, and caches only the offline page and versioned shell assets fetched without cookies. See [Testing](testing.md) for `scripts/check-pwa.sh`.

**Email.** Header values such as the subject and the From name pass through PHPMailer, which strips line breaks. Every value in the HTML goes through `Layout::e()`, and the only links are `http(s)` URLs that the app builds.

**Rate limits.** Password, second-step code, passkey, emailed-code, verification-link and mail-test attempts are throttled and locked per account and address (`Throttle::LIMITS`; see [Account security](../guides/account-security.md#failed-sign-ins)). API keys are 192 random bits, so they are not rate-limited.

## The checks

| Check | Proves |
|---|---|
| `php tests/xss-sink-lint.php` | No inline handler in `public/assets/` interpolates anything but `jsArg()` or a number, and no `'${esc(...)}'` remains. Under a second, no database. |
| `scripts/check-browser-security.sh` | Everything below, against the demo data on a throwaway MariaDB. About 4 to 6 minutes. |

`scripts/check-browser-security.sh` runs `tests/browser-security.php` and then `tests/browser-security-render-check.mjs`. Each step prints a `==` heading:

- **Security headers**: the headers above on pages, API answers, 404s, the sign-in page and the PWA files; `no-store` when signed in; no file paths or stack traces in answers.
- **CSRF**: every state-changing route in `src/routes.php`, about 140 of them, each sent with a signed-in super-admin's cookie, as JSON and as a form, from another site, from another port of the same host, with `Origin: null`, with a look-alike origin, with `Sec-Fetch-Site: cross-site` and with `same-site`. Each API route is also sent same-origin without `X-Requested-With`, in four content types. All of them (about 1,900 requests) are refused, and a checksum of every table is unchanged afterwards. The forms refuse a missing, empty, wrong or other-session token.
- **Sessions**: cookie flags (including `Secure` under `https://`), a planted id is never used, sign-in rotates the id, a copied cookie is dead after logout, password change, admin reset and a Users edit end the other sessions while the changer stays signed in, the server-side lifetime, older sessions keep working, and a role change applies at the next request.
- **Privileges**: an operator granted Users write cannot make or touch an admin or change their own role, and nothing changes when they try. Viewer and client sessions get no 2xx from any route outside their own account and notifications, and no shared table or other account changes. API keys follow revocation, demotion and deletion.
- **Redirects**: 13 hostile `next=` values (`//host`, `/\host`, `https:`, `javascript:`, tab, CR/LF and encoded variants) never leave the site, and neither do a hostile verification token or a Help path.
- **Rate limit**: the sixth wrong password is locked out, even when it is the right one.
- **Email**: each template is sent to the fake SMTP server with a CR/LF `Bcc:` and markup in the site name, tagline, user name and other values. There is one recipient and no injected header, and a `javascript:` link is refused.
- **Render check (Chromium)**: every free-text column in the database (about 140, over 1,000 values) gets a payload built for HTML, attribute, JavaScript-string and JSON-in-attribute contexts. Each calls `_x(<column number>)`. Then about 70 pages are opened, with their Edit buttons, detail rows and tabs, in both tenants. So are the global search and about 16 pages with reflected payloads. The test fails if a payload runs, becomes an element, or would run from an inline handler when clicked (each handler runs in a sandbox where every other name is inert, so nothing needs clicking), or if a `javascript:` URL appears. Every page must also load with no CSP violation and no script error. Forged form posts and fetches from the attacker's pages, same-site and cross-site, change nothing and sign nobody out. The app does not render inside another site's frame. The service worker caches nothing signed-in before or after logout, and serves the offline page, not a stored copy, when offline. The emails' HTML runs nothing.

To run it: `composer install`, `cd scripts/docs && npm ci && npx playwright install chromium`, then `scripts/check-browser-security.sh` (or with `MARIADB_IMAGE=mariadb:11`). `RENDER_SHOTS=<dir>` keeps screenshots. `BROWSER_SECURITY_NO_BROWSER=1` skips the Chromium half, and says so.

### What Chromium cannot show

The render check runs headless desktop Chromium. It does not show how Safari/WebKit or Firefox treat `SameSite=Lax`, `Sec-Fetch-Site` (older Safari does not send it, so the `Origin` check is what protects there) or the CSP. It does not show how an installed PWA on a real phone stores its caches, or how email clients render the HTML. Those parts were checked by reading the code, not run.

## When you change something

- New page script: write values in handlers with `jsArg()`, or better with `data-` attributes and a listener. Run `php tests/xss-sink-lint.php`.
- New free-text column: the render check marks it automatically. Make sure a page that shows it is in the check's page list.
- New state-changing route: the CSRF matrix picks it up from `src/routes.php`. A GET route must not change state.
- New external script, style or font host: it has to be added to the CSP in `public/index.php`. Prefer serving it from `public/assets/`.
- New place that sets a password: call `Auth::passwordChanged()` when it is the signed-in user's own password, so their session survives the change.

## Known limits

- The CSP allows inline scripts (see above).
- The Google Fonts stylesheet has no integrity hash.
- Email links take their host from the request when the request's domain belongs to the user's tenant (or is unmapped and the user is in the default tenant). Only a signed-in user or an admin can make the app send such a mail, so a forged `Host` header only affects mail they trigger themselves. Mapping every domain you use, and setting `APP_URL`, avoids relying on the request host (ZOR-1094).
