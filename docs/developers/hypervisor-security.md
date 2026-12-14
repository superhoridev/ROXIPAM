# Hypervisor integrations: threat model and security checks

This page is for anyone who changes the Virtualizor or Proxmox VE integration, or who has to decide how far to trust it. It says what the integrations store and can reach, what each kind of user can do with them, which defences are in place and which check proves each one, and what no code change can fix.

It describes a review pass, not a guarantee. The checks below show that the listed attacks fail against the current code. They do not show that no other attack exists.

## What the integrations hold and reach

| Asset | Where | Protection |
|---|---|---|
| Virtualizor Admin API key and password | `virtualizor_servers.credentials` | Sealed with XChaCha20-Poly1305 under `DEPLOY_SECRET_KEY`. The additional data is the provider, row id and host, so a value copied to another row or host does not open. |
| Proxmox API token ID and secret | same column, `provider = 'proxmox'` | Same seal. The token ID is also kept in clear in `token_name`, for display. |
| Inventory (guest names, nodes, tags, pools, OS, hostnames, addresses, usage) | `virtualizor_vps`, `ip_addresses.v*` | Tenant-scoped rows. Treated as untrusted text. |
| Sync results and errors | `virtualizor_servers.last_sync_*`, notifications, audit log | Scrubbed of credentials before they are stored. |

Outbound, the panel talks only HTTPS. Virtualizor is always port 4085. Proxmox uses the configured port, 8006 by default. Requests go from the web process (Test, manual sync, power, console, SSO) and from the worker (scheduled sync). Every request carries the server's credentials: Virtualizor puts them in the query string because its API takes nothing else, and Proxmox puts them in the `Authorization` header.

What a credential can do depends on how the operator created it on the hypervisor. For a Virtualizor Admin API key, that can be the whole panel. For a Proxmox token, it is whatever its role allows (see the Security notes in [Proxmox VE](../guides/proxmox.md#security-notes) and [Virtualizor](../guides/virtualizor.md#security-notes)).

## Trust boundaries

```mermaid
flowchart LR
  B[Browser of a tenant user] -->|session + CSRF checks| P[ROXIPAM web / worker]
  P -->|sealed creds, tenant-scoped SQL| D[(MariaDB)]
  K[.env DEPLOY_SECRET_KEY] --> P
  P -->|HTTPS + credentials, egress policy| H[Hypervisor API]
  G[Guest OS / guest agent] -->|addresses, hostnames| H
```

1. **Browser to panel.** Users are authenticated, role-checked per resource (`virtualizor` and `proxmox`, each with read, write and execute) and tenant-scoped. Cross-site requests are refused by the CSRF guard.
2. **Panel to hypervisor.** The panel trusts the API to the extent of storing what it reports. It does not trust it to be harmless: every string is escaped at render, sizes and nesting are capped, IDs and node names are validated before they reach a URL, and redirects are not followed.
3. **Hypervisor to guest.** Guest-agent and LXC interface data comes from inside the guest, so whoever has root in a guest controls it. See residual risk 5.
4. **Operator to panel.** Whoever adds a server chooses where the panel connects. In a multi-tenant install, that can be a tenant admin.

## What each role can do

| Who | With the integrations |
|---|---|
| Someone with only network access to the panel | Nothing without signing in. Every `/api/virtualizor/*` and `/api/proxmox/*` route needs a session or API key, and the pages need a session. |
| Client | Nothing. The client role can only ever be granted IP-address access, never `virtualizor` or `proxmox`. |
| Viewer, operator (defaults) | Nothing. Both default to no `virtualizor` and no `proxmox` access. A tenant admin can grant read, write or execute to a role, and that role then gets exactly what the grant says. |
| Tenant admin, or a role granted write and execute | Add, edit and remove servers in their own tenant, test them, sync, turn a server's power and console switches on, then power guests on and off, open consoles and SSO, and edit notes and tags. **They choose the host the panel connects to.** The egress policy below limits where that can be. They cannot see or touch another tenant's servers, guests, IP links or sync errors. The same host in two tenants is allowed, so a "host already taken" answer cannot be used to probe another tenant. |
| Super-admin | Everything a tenant admin can do, in every tenant, plus the system settings, including `virtualizor_verify_tls`. Can read neither `.env` nor stored secrets through the UI. See residual risk 3. |

## Mitigations and the checks that prove them

`scripts/check-hypervisor-security.sh` runs `tests/hypervisor-secret-scan.php`, then `tests/hypervisor-security.php` against a throwaway MariaDB. That second test points the app at `tests/fake-proxmox.php` and `tests/stubs/virtualizor-api.php` made to behave like hostile hypervisors. It then runs `tests/hypervisor-render-check.mjs` in Chromium. Each step of the test prints a `==` heading, used as the check name below.

| # | Mitigation | Code | Check |
|---|---|---|---|
| 1 | **Egress policy.** Always refused: unspecified addresses; link-local (`169.254.0.0/16` and `fe80::/10`, where cloud metadata lives); the other metadata addresses (`100.100.100.200`, `168.63.129.16`, `192.0.0.192`, `fd00:ec2::254`, `fd20:ce::254`); multicast, reserved and broadcast addresses; the same addresses embedded in IPv6 (mapped, compatible, NAT64, 6to4); and metadata host names. Loopback is refused unless `HYPERVISOR_ALLOW_LOOPBACK=true`. Private ranges (RFC 1918, CGNAT/Tailscale, ULA) are allowed, because that is where hypervisors usually are. `HYPERVISOR_ALLOWED_NETWORKS` and `HYPERVISOR_ALLOWED_PORTS` narrow this for installs that need it. | `src/Hypervisor/Egress.php` | *Egress policy*; *SSRF through the API* |
| 2 | **Checked when saved and when sent.** The add/edit form refuses IP literals and names on the list before anything is stored. Every request then resolves the host and checks each address. If the server row is edited in the database later, the request is still refused. | `Egress::hostProblem`, `Egress::check` | *SSRF: a stored server re-pointed at the metadata address* |
| 3 | **DNS rebinding.** The request is pinned to the addresses that were checked (`CURLOPT_RESOLVE`), so a second DNS answer cannot move it. | `Transport::send` | *Egress policy* (pin entry) |
| 4 | **No redirects, HTTPS only, no proxy from the environment.** | `Transport::send` | *SSRF: redirects are never followed* (Proxmox and Virtualizor) |
| 5 | **Response limits.** Bodies over `HYPERVISOR_MAX_RESPONSE_MB` (16 MiB by default) are cut off, headers are limited to 64 KiB and JSON nesting to 64 levels. Each request has a timeout, and one server's whole sync is limited to `HYPERVISOR_SYNC_BUDGET` (600 s by default). | `Transport` | *Blast radius* (giant 200, giant 500, deep, header flood, one byte per second); *Egress policy* (budget, depth) |
| 6 | **Address floods.** At most 1024 addresses are kept per guest or VPS. A guest that reports more makes the sync incomplete, so nothing is reconciled from it. | `Proxmox\Discovery::MAX_ADDRESSES`, `Virtualizor\Parser::MAX_ADDRESSES` | *Blast radius* (1500 addresses from a VPS and from a guest agent) |
| 7 | **Credentials never leave the server.** They are sealed at rest and never returned: endpoints return `has_credentials` or `credential_problem`, never the column. Errors are scrubbed of the raw, URL-encoded and form-encoded secret and of `PVEAPIToken=` and `adminapi*=` values. Parameters that carry them are marked `#[\SensitiveParameter]`, so they stay out of stack traces on PHP 8.2+. | `Sealer`, `*\Client::scrub` | *Credentials echoed back by a hostile API*, which searches the sync and test answers, server, guest and VPS lists, audit log, audit API, notifications, server rows and the PHP error log for the secrets after a 401 that echoes them |
| 8 | **Authorization.** Each route checks its resource permission. Queries are anchored to `@tenant` (tenant guard and SQL lint). Guests, IPs and servers of another tenant are 404. | controllers, `Acl`, tenant guard | *Authorization* (viewer, operator and client on 19 routes; tenant B); `scripts/check-tenant-isolation.sh` (every route, every role, API keys) |
| 9 | **CSRF.** An API request made with the session cookie must send `X-Requested-With`, and a request from a foreign `Origin` (or a cross-site `Sec-Fetch-Site`) is refused. Actions are POST, PUT or DELETE only. | `Csrf` | *Authorization* (no header, foreign origin, GET) |
| 10 | **Output escaping.** Every hypervisor string is escaped where it is rendered (`esc()`, `Modal.open` titles, `confirmAction`). Element ids in handlers are integers. SSO URLs are only followed when they are HTTPS on the server's own host, and opened tabs lose `window.opener`. | `public/assets/pages/*.js`, `Virtualizor\Client::onServer` | *Egress policy* (SSO link cases); *Hostile strings* (stored raw); render check on the Proxmox, Virtualizor, IP detail, audit, alerts, history and dashboard pages and the IP editor modal |
| 11 | **Write actions.** Power changes the stored state only after Proxmox accepted the action and reported the new state. Every attempt is audited with the user, guest, server, node and outcome, including failures. One power action per guest per 10 s, 20 actions per user per minute, 20 connection tests per user per 5 minutes, checked and recorded under a named lock so concurrent requests cannot slip through together. | `ProxmoxController::power`, `ActionLimit`, `Throttle` | *Power actions* |
| 12 | **Hostile IDs.** A Proxmox node must be a host name, the type `qemu` or `lxc`, and the vmid a number. These are checked when synced and again when an API path is built. Virtualizor VPS ids must be numbers. | `Proxmox\Client::guestPath`, `Virtualizor\Parser::vpsList` | *Hostile VM IDs and node names* |
| 13 | **Input validation.** Names are at most 64 characters with no control characters. Hosts must be a host name or IP with an optional port from 1 to 65535. Proxmox token IDs and secrets have a fixed character set. Virtualizor keys and passwords are at most 128 printable characters. | controllers | *Input validation* |
| 14 | **Scheduled-sync backoff.** A failing server waits, before its next scheduled attempt, as long as it had been failing at its last attempt (at most 6 h). A manual sync always tries. | `Hypervisor\Backoff` | *Scheduled syncs back off* |
| 15 | **No credential-shaped strings in the tree.** | `tests/hypervisor-secret-scan.php` | the first line of the script's output |
| 16 | **Request allowlists: nothing destructive can be sent.** Proxmox: GET without a body; POST only `status/start|stop|shutdown|reboot`, `vncproxy` and `termproxy` on one guest, without a body (a VM's `vncproxy` may carry `websocket=1` and nothing else, for the console relay); PUT only on a guest's `/config` with `description`, `tags`, `digest` and `delete` of those two; any path with `..` refused. Virtualizor: the VPS list and status, `vps_stats`, `sso`, and `vs` with `action=start|stop|restart|poweroff` for one numeric id. Anything else (delete, snapshot, backup, migrate, resize, disk or ISO config, rebuild, `editvs`, `vnc`) is refused before a request is built, whatever the credential allows. | `Proxmox\Client::allowedCall`, `Virtualizor\Client::allowedCall` | *Guest features: request allowlists* |
| 17 | **Power and console off per server by default.** `power_enabled` and `console_enabled` default to 0, including on upgrade; the API answers 403 before contacting the hypervisor. The IP page's Virtualizor SSO follows the console switch. | `GuestFeatures::switchProblem` | *Power and console are off on every new server* |
| 18 | **Console tickets never leave the server.** A fresh `vncproxy`/`termproxy` ticket is minted per click only to check the token may open a console, then dropped: not returned, stored, logged, audited or cached. The button opens the guest's page in the Proxmox UI, never Proxmox's console viewer (which answers 401 without a Proxmox session). The Virtualizor VNC password (`act=vnc`) is never requested. Console and Open-in links are only handed out for a host that passes the egress policy, open with `noopener`, and carry no credential. | `ProxmoxController::console`, `GuestFeatures::outLink` | *the Open in Proxmox URL builder and guest API paths*, *console targets pass the egress policy*, e2e *no console ticket in …*, render check *Open in … links* |
| 19 | **Stat polling cannot amplify.** A detail read is one guest, at most three Proxmox or two Virtualizor requests, cached for `HYPERVISOR_STATS_CACHE` seconds per guest, with one reader per guest at a time (named lock) and 30 uncached reads per user per minute. Series are thinned to 240 points. | `GuestFeatures::cached`, `withGuestLock`, `ActionLimit::stats` | *the Proxmox detail panel against a hostile API* |
| 20 | **Notes and tags writes.** Validated (8 KiB of UTF-8 without control characters but newlines and tabs; at most 16 tags matching Proxmox's tag rule) before anything is sent; Proxmox writes carry the config digest; ROXIPAM's copy changes only after the hypervisor accepted; audited with the size, not the text; rendered as text. | `GuestFeatures::notes`, `tags`, `ProxmoxController::writeConfig` | *note and tag writes*, render check drawer entries |
| 21 | **The console relay keeps every credential.** The token, the ticket (fresh per connection) and the one-time VNC password stay in the relay process: the relay opens Proxmox's `vncwebsocket` with them and does the RFB password exchange itself; the browser gets an RFB session without authentication. A frame from Proxmox carrying the secret, the ticket or the password ends the session instead of being passed on; error reasons never quote Proxmox's answer. | `Console\Relay` | `tests/console-relay.php` *Hostile Proxmox*, *No token secret, ticket or VNC password* |
| 22 | **The console relay checks every connection, and again while it is open.** Loopback only (`CONSOLE_RELAY_LISTEN` must be 127.x or ::1); a websocket upgrade to `/console-relay/proxmox/<id>` only; the panel session (no API keys), the same `Origin` as the panel, then `proxmox` execute, the tenant's guest, the console switch, a VM, the egress policy and the action rate limit. Re-checked every `CONSOLE_RELAY_RECHECK` seconds; any change ends the session. One audit line per connection: open and close, or denied. | `Console\Relay`, `Console\ProxmoxConsole::check` | *Refusals*, *Re-checks*, *The rate limit* |
| 23 | **The console carries screen and keyboard only.** Browser RFB messages are parsed one by one: pixel format, encodings, update requests, keys, pointer, clipboard (at most 256 KiB), continuous updates, fences, desktop size. XVP power messages are dropped; anything else, a text frame, an unmasked frame or a frame over `CONSOLE_RELAY_MAX_FRAME` ends the session. The page has no power or configuration control and loads only from the panel's origin under a CSP. | `Console\RfbFilter`, `public/assets/console.js` | *The console*, *Hostile viewer*, render check *no power or configuration control* |

## Residual risks

These cannot be fixed in this code. Operators should know them.

1. **A compromised or hostile hypervisor API.** It receives the credentials on every call, because that is how authentication works. It can also report any inventory it likes, so it can mark addresses in use, link them to guests, or make links look orphaned inside the tenant that added it. Within the checks above, it cannot run code in the panel, read other tenants' data, exhaust the worker, or steer requests elsewhere.
2. **A stolen `DEPLOY_SECRET_KEY` together with the database** opens every stored hypervisor credential and every remembered scanner-deploy secret. Keep the key out of database backups, rotate it as [Virtualizor](../guides/virtualizor.md#rotating-the-encryption-key) describes, and use least-privilege credentials so a leak is bounded.
3. **A hostile super-admin** can act in every tenant with every stored credential. They can turn off `virtualizor_verify_tls` or add a server pointing at a host they control. No control in the app stands between a super-admin and the hypervisors. The audit log records their actions, marked `"super_admin": true`.
4. **TLS verification is off by default** because both products ship self-signed certificates. Anyone who can intercept or redirect traffic between the panel and the hypervisor can read the credentials. Virtualizor's sit in the URL, so they also land in the panel's own access logs and in any TLS-terminating proxy in front of it. Use a management network or VPN, trusted certificates with verification on, and the Virtualizor API key's IP restriction. Pinning a certificate when it is first seen would need a schema change and is not done.
5. **Guest-supplied addresses.** The QEMU guest agent and the live LXC interfaces report what the guest OS says. A guest's root user can claim any address inside the tenant's subnets that IPAM does not already hold as reserved or linked elsewhere. Where guests are not trusted, use per-guest overrides or cloud-init and static LXC configuration, or give the token no guest-agent privilege (`VM.GuestAgent.Audit` on PVE 9, `VM.Monitor` on 8).
6. **Private networks are reachable by design.** A tenant admin can make the panel connect over HTTPS to any non-refused address and port, and learn from the error whether a port is open. That is less than the scanner role already can, but in a hosted multi-tenant install set `HYPERVISOR_ALLOWED_NETWORKS` and `HYPERVISOR_ALLOWED_PORTS`, or block it in the host firewall.
7. **What a review cannot see.** The secret scan reads text. A secret drawn into a screenshot is invisible to it. The checks are not run automatically, because the repository has no CI; they prove the code at the commit where someone ran them.

8. **The relayed console is ROXIPAM's login, not Proxmox's.** Through the relay, anyone who can open a console in ROXIPAM reaches the guest's screen without Proxmox's own login, two-factor or audit; Proxmox records the API token's user. The console switch, the execute right and ROXIPAM's audit log are the controls; turn the switch off where that is not acceptable, or set `CONSOLE_RELAY=off` to keep consoles behind Proxmox's login. Without the relay, users sign in to Proxmox with their own account.
9. **`VM.Config.Options` is broader than notes.** Proxmox has no notes-only privilege; the allowlist (mitigation 16) keeps ROXIPAM to the description and tags, but a leaked token with that privilege could change a guest's other general options. Leave it out of the role to keep notes read-only.

## When you change these integrations

- Build every outbound request through `App\Hypervisor\Transport::send`. Never call curl directly. The one exception is the console relay's websocket to `vncwebsocket` (curl cannot hold one open): it connects to the address `Egress::check` returned, with the server's TLS settings.
- Build every Proxmox guest path with `Proxmox\Client::guestPath`.
- Render every API-supplied string with `esc()`.
- Rate-limit and audit every new write action, success and failure.
- Add the hostile case to `tests/hypervisor-security.php`. If the fake APIs cannot produce it yet, extend them.
- Run `scripts/check-hypervisor-security.sh` together with the rest of [the checks](testing.md).
