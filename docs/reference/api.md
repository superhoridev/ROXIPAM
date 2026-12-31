# HTTP API reference

This page lists every HTTP endpoint ROXIPAM serves, who may call it, and how to authenticate: for scripts, automation and anyone writing an integration.

The web UI is itself a client of this JSON API, so everything you can do in the browser can be done with `curl`. Requests and responses are JSON (`Content-Type: application/json`); errors look like `{"error": "message"}` with a matching HTTP status. Request bodies may also be sent as normal form fields.

Passkey and two-factor (TOTP) login may add routes later (tracked as ROX-49); see [Account security](../guides/account-security.md) for the current state.

## Authentication

There are three ways in, each for a different caller:

| Caller | How | Works on |
|---|---|---|
| A person in the browser | Session cookie from `POST /api/auth/login` | All `/api/*` routes except `/api/agent/*`, and the HTML pages |
| A script or integration | `X-Api-Key: roxy_...` header | All `/api/*` routes except `/api/agent/*` |
| A scanner node agent | `Authorization: Bearer rxa_...` (or `X-Agent-Token`) | Only `/api/agent/*` |

### API keys

An API key acts **as the user who created it**, with that user's role and permissions, in that user's tenant.

Make and revoke keys on the **Security** page ([Account security → API keys](../guides/account-security.md#api-keys)); you need the `apikeys` write permission, which admins have by default. The same through the API, with a logged-in session:

1. Log in and keep the session cookie. Session requests must send `X-Requested-With: XMLHttpRequest`:

   ```bash
   curl -s -c jar -H 'X-Requested-With: XMLHttpRequest' -H 'Content-Type: application/json' \
     -d '{"username": "alice", "password": "..."}' https://ipam.example.com/api/auth/login
   ```

2. Create a key with a name and your current password (a session or key alone cannot make a key; a wrong password counts as a failed sign-in). The key (`roxy_` followed by 48 hex characters) is in the response and is shown **once**. Only its SHA-256 hash is stored, so it cannot be shown again; create a new one if you lose it.

   ```bash
   curl -s -b jar -H 'X-Requested-With: XMLHttpRequest' -H 'Content-Type: application/json' \
     -d '{"name": "inventory sync", "password": "..."}' https://ipam.example.com/api/apikeys
   ```

3. Send it in the `X-Api-Key` header on every request. The "last used" time is updated on each use.
4. List live keys with `GET /api/apikeys` (`?revoked=1` includes revoked ones) and revoke one immediately with `DELETE /api/apikeys/{id}` (same session headers).

```bash
curl -s -H "X-Api-Key: roxy_0123...cdef" https://ipam.example.com/api/subnets
```

```bash
curl -s -X POST https://ipam.example.com/api/subnets \
  -H "X-Api-Key: roxy_0123...cdef" -H "Content-Type: application/json" \
  -d '{"name": "Office LAN", "cidr": "192.0.2.0/24", "description": "First floor"}'
```

```bash
curl -s -X POST https://ipam.example.com/api/scans \
  -H "X-Api-Key: roxy_0123...cdef" -H "Content-Type: application/json" \
  -d '{"target": "192.0.2.0/24", "scan_type": "standard"}'
```

A super-admin cannot create a key while switched into another tenant: keys belong to your own organisation.

### Which tenant a request acts in

ROXIPAM is multi-tenant (see [Tenants](../guides/tenants.md)). The `Host` header of the request picks the **host tenant**: a domain mapped to a tenant (for example `ipam.acme.example.com`) selects that tenant; any unmapped host name selects the default tenant.

- **Normal users** (session or key) always act in their own tenant. A key used on a domain mapped to another tenant gets `403 API key belongs to another organisation`; a session cookie for another tenant's user is simply not accepted there.
- **Super-admins with a session** act in the tenant they switched to (`POST /api/tenants/switch`), otherwise the host tenant.
- **Super-admins with an API key** choose the tenant with the `X-Tenant: <slug>` header. Without it: the host tenant if the host is mapped, else their own. An unknown slug gives `404 Unknown tenant in X-Tenant`. A super-admin acts with the admin role in every tenant.

```bash
curl -s -H "X-Api-Key: roxy_0123...cdef" -H "X-Tenant: globex" https://ipam.example.com/api/subnets
```

Normal users may send `X-Tenant` only with their own slug; another slug is refused with 403.

### Session login (browser and session scripts)

```bash
curl -s -c cookies.txt -H "Content-Type: application/json" \
  -d '{"username": "alice", "password": "correct-horse-battery"}' \
  https://ipam.example.com/api/auth/login

curl -s -b cookies.txt -H "X-Requested-With: XMLHttpRequest" https://ipam.example.com/api/subnets
```

- The cookie (`roxy_ipam_sid` by default, see `SESSION_COOKIE`) is `HttpOnly`, `SameSite=Lax`, and `Secure` when `APP_URL` starts with `https://`. A new session id is issued at login.
- **Cross-site protection.** Every write (POST, PUT, DELETE) is checked before routing: a browser request whose `Origin` is not this site or a `CORS_ORIGINS` entry (or, without `Origin`, whose `Sec-Fetch-Site` is `cross-site`/`same-site`) is refused with 403. Every `/api/*` call made with a session cookie must also carry `X-Requested-With: XMLHttpRequest`; without it the answer is `403 Direct API access is not allowed`. Exceptions: plain `GET` downloads whose path contains `/export`, and `GET /api/nginx-config`. API-key requests do not need the header. The server-rendered forms (`/login`, `/login/2fa`, `/setup`) carry their own CSRF token.
- The session user is reloaded on every request, so role changes, demotions, suspensions and deletions apply at once.

### Status codes

| Status | Meaning |
|---|---|
| `400` | Bad input (message says what). |
| `401` | `Not authenticated` (no session/key), `Invalid API key`, `Invalid credentials` on login, `Invalid scanner token` on the agent API. |
| `403` | Logged in but not allowed: `You do not have permission to <action> <resource>.`, `Admin access required`, `Super-admin access required`, `Your organisation requires two-factor sign-in: ...` (with `"two_factor_setup_required": true` and `setup_url`: the session has to set up a second step first), `This organisation is suspended`, `Direct API access is not allowed` (missing `X-Requested-With`), `API key belongs to another organisation`. |
| `404` | Unknown route (`Not found`) or record. |
| `409` / `422` | Conflict or validation failure on some endpoints (Virtualizor, agent results). |
| `429` | Rate limited (see below). |
| `503` | Not ready: `Setup required: create the first admin account at /setup` until the first admin exists, `The database is being upgraded; retry in a few seconds` while a migration runs, or a database setup error. Retry later. `/setup`, `/api/branding`, `/logo.png`, `/favicon.ico`, the installable app's files (below) and `/api/agent/*` are exempt from the setup gate. |

### Rate limits

| What | Limit |
|---|---|
| Sign-in (`/login`, `/api/auth/login`) | 5 failures for one username **from one address**, or 30 from one address for any usernames, within 15 minutes lock that pair or address for 15 minutes (`429 Too many attempts. Try again in N minute(s).`). Someone elsewhere cannot lock you out by guessing your username. At 10 failures for a username from any addresses, ROXIPAM writes `auth.login_suspicious` to the audit log and slows further failures by 1 s, but does not lock. |
| Two-factor codes (`/api/auth/2fa`, `/login/2fa`) | 5 per user and address, 20 per address; the soft signal at 10 per user; plus a hard ceiling of 50 failures per user in 15 minutes (only someone with the password reaches this step). |
| Passkey sign-in | 5 per user and address, 20 per address, soft signal at 10 per user. |
| Agent authentication | 5 bad tokens from one client IP lock that IP out of `/api/agent/*` for 15 minutes (`429`). |
| Agent requests | 120 requests per minute per node (`429` with `Retry-After`). |
| Agent payloads | 4 MB per request (`413`), 1024 observations per results post, 512 ports per host. |

There is no rate limit on API-key or session API calls.

The client address used by these limits and by the audit log is the connection's own address (`REMOTE_ADDR`). `X-Forwarded-For` is only honoured from proxies listed in `TRUSTED_PROXIES` (read from the right, skipping trusted hops); leave it empty when nginx or Apache on the same host serves PHP. See [Configuration](configuration.md).

### Permissions column

Most endpoints check an ACL permission `resource:action` (see [Permissions](permissions.md)): `read`, `write` or `execute`. Admins and super-admins pass every ACL check. Other values in the tables:

- **logged in**: any authenticated user (session or key).
- **admin**: role `admin` in the acting tenant (or super-admin).
- **super-admin**: users with the super-admin flag only.
- **public**: no login.

The **client** role is additionally narrowed to the IPs of its own group (see [Permissions](permissions.md#the-client-role)); it gets its own dashboard endpoint and is refused on the normal dashboard and notification endpoints.

## UUIDs

Every tenant and every user has a `uuid`: a random version 4 UUID in lowercase, made by the server when the tenant or user is created and never changed or given to another one afterwards, not by a rename, a move to another tenant, a password or role change, or a sign-in. Use it to recognise a tenant or user from outside ROXIPAM; paths and parameters keep taking the numeric `id`. It is read-only: a `uuid` in a request body is ignored. You see the UUIDs of your own tenant and its users only; a super-admin sees all of them.

## Auth

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| POST | `/api/auth/login` | public | Log in, start a session. Returns `id, username, role, group_id`, or `{"two_factor_required": true, "methods": [...], "expires_in": N}` when the user has an authenticator app or email codes (`methods` is `["totp", "recovery_code"]` or `["email", "recovery_code"]`; with email codes `code_sent` says whether the code went out): finish with `POST /api/auth/2fa`. 403 when the organisation requires two-factor sign-in and your only second step is a passkey. | `username`, `password` |
| POST | `/api/auth/logout` | public | End the session. | |
| PUT | `/api/auth/password` | logged in | Change your own password (min 8 characters). | `currentPassword`, `newPassword` |
| PUT | `/api/auth/reset-password/{userId}` | admin | Set another user's password (min 8). Only a super-admin can change a super-admin. | `newPassword` |
| GET | `/api/auth/me` | logged in | Who am I: id, `uuid`, username, role, `group_id`, `is_super_admin`, acting `tenant` (`id`, `uuid`, `slug`, `name`), home tenant, and `auth` (`session` or `api_key`). Works with a session or an API key. | |
| GET | `/api/auth/sessions` | logged in (session) | Your signed-in sessions: `id`, `device`, `user_agent`, `ip`, `method`, `created_at`, `last_seen_at`, `expires_at`, `current`. | |
| DELETE | `/api/auth/sessions` | logged in (session) | Sign out every session of yours but this one. Returns `revoked`. | |
| DELETE | `/api/auth/sessions/{id}` | logged in (session) | Sign out one of your sessions; 409 for the current one (log out instead). | |

### Sign-in factors (authenticator app, email codes, recovery codes, passkeys)

These act on **your own** account (session only; API keys are refused). How they behave for users is in [Account security](../guides/account-security.md).

| Method | Path | Permission | Description |
|---|---|---|---|
| POST | `/api/auth/2fa` | pending sign-in | Second step after `/api/auth/login`: a TOTP code, the emailed code, or a recovery code. |
| POST | `/api/auth/2fa/resend` | pending sign-in | Email a new code (email codes only). 200 sent, 429 with `retry` (seconds) inside the one-minute cooldown or past 5 codes in 15 minutes, 502 when the relay refused it. |
| GET | `/api/auth/2fa` | logged in | Your sign-in factors: TOTP on/off, recovery codes left, passkeys, and `email` (address, `verified`, `active`, and `refusal`: why email codes cannot be turned on, or null). While a second step must be set up, `password_needed` says whether doing so asks for the password, and `sso_session` whether to sign in again instead. |
| PUT | `/api/auth/email` | logged in | Set or change your address (`email`, empty to remove; `password`). A new address is unverified, turns email codes off and is sent a verification link. |
| POST | `/api/auth/email/verify` | logged in | Send the verification link again. 200 sent, 409 when already verified or no address, 429 in the cooldown (1 a minute, 5 an hour), 502 when the relay refused it. |
| POST | `/api/auth/email-2fa/enable` | logged in | Turn email codes on (`password`); returns recovery codes. 409 with the reason when the address is unverified, an authenticator app or passkey exists, or mail is not set up. |
| POST | `/api/auth/email-2fa/disable` | logged in | Turn email codes off (`password`). |
| POST | `/api/auth/totp/setup` | logged in | Start authenticator setup (secret and QR code) with your current `password`. Needs `APP_KEY`. |
| POST | `/api/auth/totp/enable` | logged in | Confirm setup with a code, in the session that started it within 5 minutes; returns recovery codes. |
| POST | `/api/auth/totp/disable` | logged in | Turn the authenticator off. |
| POST | `/api/auth/recovery-codes` | logged in | New set of recovery codes (old ones stop working). |
| POST | `/api/auth/passkey/options` | public | Options for signing in with a passkey. |
| POST | `/api/auth/passkey/login` | public | Sign in with a passkey, or finish a [single sign-on](../guides/single-sign-on.md#second-step) whose second step is the passkey. |
| GET | `/api/auth/passkeys` | logged in | List your passkeys. |
| POST | `/api/auth/passkeys/options` | logged in | Options for registering a passkey on this domain, with your current `password`. |
| POST | `/api/auth/passkeys` | logged in | Register a passkey, in the session that asked for the options within 5 minutes (403 otherwise). |
| PUT | `/api/auth/passkeys/{id}` | logged in | Rename a passkey. |
| DELETE | `/api/auth/passkeys/{id}` | logged in | Remove a passkey. |
| POST | `/api/users/{id}/reset-2fa` | admin | Clear another user's authenticator, recovery codes and passkeys, and turn their email codes off. |

### Single sign-on

These act on **your own** account (session only). See [Single sign-on](../guides/single-sign-on.md).

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/api/auth/sso` | logged in | The providers you can link or have linked, `has_password`, `confirm_with` (`password` or `sso`: how sensitive changes are confirmed), `confirmed` (a sign-in at the provider in the last 5 minutes) and a one-time `notice`. |
| POST | `/api/auth/sso/{name}/link` | logged in | Start linking (`password`). Returns `url`, the provider's sign-in, to open in the same browser. |
| POST | `/api/auth/sso/{name}/confirm` | logged in | Start confirming a sensitive change with a fresh sign-in at a linked provider. Returns `url`. |
| DELETE | `/api/auth/sso/{name}` | logged in | Unlink (`password`). 409 when it is your only way to sign in. |

Where an endpoint asks for your `password` and your account confirms with single sign-on instead, it answers 403 with `"confirm": "sso"` until you have confirmed.

Pages: `GET /auth/oidc/{name}` (starts a sign-in) and `GET /auth/oidc/{name}/callback` (where the provider sends the browser back).

Pages: `GET/POST /login`, `GET/POST /login/2fa`, `POST /login/2fa/resend` (email a new code), `GET/POST /verify-email` (the verification link: the GET shows a confirm button, only the signed-in owner's POST verifies), `GET /security` (your password, email, authenticator and passkeys), and `GET /.well-known/change-password` (redirects password managers to `/security`).

## Subnets and IP addresses

See [Subnets and pools](../guides/subnets-and-pools.md) and [IP addresses](../guides/ip-addresses.md).

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/subnets` | subnets:read | List subnets with usage counts: `total_ips`, `used_ips`, `reserved_ips`, `offline_ips` (free and linked to a hypervisor guest) and `free_ips` (free and not linked); this adds up to `total_ips`. Also `auto_scan`, the automatic scan schedule in effect. | |
| POST | `/api/subnets` | subnets:write | Create a subnet or custom pool. A CIDR with more addresses than `MAX_SUBNET_HOSTS` (default 65,536) is a 400. | `name`, `cidr`, `description`, `vlan_id` |
| GET | `/api/subnets/{id}` | subnets:read | One subnet with the same `total_ips`, `used_ips`, `reserved_ips`, `offline_ips` and `free_ips` counts. | |
| PUT | `/api/subnets/{id}` | subnets:write | Edit name, description, VLAN, and whether clients may request addresses in it. | `name`, `description`, `vlan_id`, `client_requests` (`true` or `false`) |
| DELETE | `/api/subnets/{id}` | subnets:write | Delete a subnet. | |
| GET | `/api/subnets/{id}/ips` | ips:read | IPs of a subnet, paginated, with `allocation`, `power` and `guest` as in `/api/ips/all`, plus `subnet`, `counts` (the same five usage counts), `pagination` and `reservation_default_until`, the end date a new reservation gets by default (or null). Status `offline` lists guest-held free addresses and `free` lists unheld free addresses. | query `page`, `limit`, `status`, `os`, `tag`, `search`, `reservation` (`expired`) |
| GET | `/api/ips/all` | ips:read | All IPs, paginated; `status=offline` selects guest-held free addresses and `status=free` selects unheld free addresses. Each carries `allocation` (`free`, `allocated`, `orphaned`), `power` (`running`, `stopped`, `unknown`, or null without a guest) and `guest` (name, vmid, server, provider, raw state, synced at, why power is unknown). | query `page`, `limit`, `status`, `os`, `search`, `reservation` (`expired`) |
| GET | `/api/ips/{id}` | ips:read | One IP with detail, with `allocation`, `power` and `guest` as above, and `flapping` (the address's flapping alert group, or null; not for clients). Clients only for IPs in their group. | |
| POST | `/api/ips` | ips:write | Add one IP. | `ip`, `subnet_id`, `hostname`, `notes` |
| PUT | `/api/ips/{id}` | ips:write (clients: own IPs, hostname and notes only) | Edit an IP. `status` is `free`, `in_use` or `reserved` (anything else is 422). Asking for `free` on an address a guest holds asks its hypervisor first ([Setting an address free](../guides/ip-addresses.md#setting-an-address-free)): refused with 409 (429 past the check limit) and `{error, code, free_check}`, where `code` is `guest_running`, `unreachable`, `permission_refused`, `state_unknown` or `rate_limited`; otherwise the IP is returned with `free_check` (`outcome` `free` or `offline`, `code`, `reason`, `source` `live`/`sync`/`none`, `server`, `guest`, `error`). Send `status` only when you mean to change it. Changing `os` sets `os_source` to `manual`, so hypervisor syncs leave it alone. `reserved_until` is the last day of a reservation in UTC, `YYYY-MM-DD`, today to 3650 days ahead; null or empty = no end date; left out when reserving = the organisation's default. Anything else, or a date on an address that is not reserved, is 422. | `status`, `hostname`, `notes`, `os`, `reserved_until` |
| PUT | `/api/ips/bulk` | ips:write | Bulk-set status, notes or `reserved_until` (as above), all or nothing. With `status: free` every guest-linked address is checked first; if any is blocked nothing changes and the 409 lists `blocked` (one `free_check` each) and `checks`. On success: `updated`, `offline` (the addresses kept for stopped guests) and `checks`. | `ids`, `status`, `notes`, `reserved_until` |
| POST | `/api/ips/import` | ips:write | Import a list of IPs into a subnet. Reserved rows get the default end date. | `subnet_id`, `ips` |
| DELETE | `/api/ips/{id}` | ips:write | Delete an IP. | |
| GET | `/api/search` | logged in | Search IPs and subnets; results limited to what you can read. | query `q` |

### IP requests

See [IP requests from clients](../guides/subnets-and-pools.md#ip-requests-from-clients). Clients only ever see and cancel their own requests, and are always refused on approve and reject.

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/ip-requests` | clients: ips:read; others: ips:write | Clients: their requests, the subnets they may pick, `enabled` and `max_pending`. Staff: the organisation's requests, paginated. | query `page`, `status` (`pending`, `approved`, `rejected`, `cancelled`) |
| POST | `/api/ip-requests` | clients only, ips:read | Ask for an address. The feature must be on and the user in an IP group; a subnet that is not open for requests is 404. At most `ip_request_max_pending` waiting and 20 a day per user. | `subnet_id`, `hostname`, `note` (up to 1000 characters) |
| POST | `/api/ip-requests/{id}/cancel` | clients only, ips:read | Cancel your own waiting request. | |
| POST | `/api/ip-requests/{id}/approve` | ips:write | Reserve an address for the client and add it to their group. | `ip` (empty = the lowest free one), `reserved_until` |
| POST | `/api/ip-requests/{id}/reject` | ips:write | Reject a waiting request. | `reason` (required, up to 500 characters) |

### Open ports

An IP's `open_ports` is a JSON list with one object per open port. The keys older versions wrote are unchanged: `port`, `proto` (`tcp` or `udp`), `service`, `product`, `version`, `extrainfo`, and after a multi-node scan `seen_by` and `nodes`. Since schema 11 a port may also carry (each optional, absent when unknown):

| Key | Meaning |
|---|---|
| `cpe` | up to 6 CPE names from nmap (`cpe:/a:openbsd:openssh:9.6p1`) |
| `tunnel` | `ssl` when nmap reached the service through TLS |
| `ostype`, `devicetype` | what the service fingerprint says about the host |
| `conf` | nmap's service confidence, 0-10 |
| `detect` | `probed` (nmap identified the service) or `table` (named from the port number only) |
| `info` | parsed facts, string values: `banner`, `title`, `redirect`, `server`, `generator`, `tls_subject`, `tls_issuer`, `tls_san`, `tls_not_before`, `tls_not_after`, `tls_key`, `tls_sig`, `tls_fingerprint`, `alpn`, `ssh_hostkeys`, `smb_os`, `smb_computer`, `smb_domain`, `smb_fqdn`, `ntlm_*`, `windows_version`, `netbios_name`, `mysql_info`, `upnp_server`, `ftp_system` and similar |
| `scripts` | raw output per service metadata script id, at most 1024 characters each |

The IP also has `os_source` (`scan`, `virtualizor`, `proxmox`, `manual`, or null when unknown) and `host_details`, a JSON object or null: `os_matches` (each `name`, `accuracy`, `classes`, `cpe`), `mac`, `mac_vendor`, `uptime` (seconds), `last_boot`, `distance`, `info` (host script facts such as `smb_os`). All text comes from scanned hosts: it is cleaned and bounded on the server and must be treated as untrusted when you display it. See [Scan types](scan-types.md#what-a-scan-stores-per-port-and-per-host).

## Groups, tags and custom ports

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/groups` | groups:read (clients: their own group) | List IP groups with member counts. | |
| POST | `/api/groups` | groups:write | Create a group. | `name`, `description`, `color` |
| GET | `/api/groups/{id}` | groups:read | One group with members. | |
| PUT | `/api/groups/{id}` | groups:write | Edit a group. | `name`, `description`, `color` |
| DELETE | `/api/groups/{id}` | groups:write | Delete a group. | |
| POST | `/api/groups/{id}/members` | groups:write | Add IPs to a group. | `ip_ids` |
| DELETE | `/api/groups/{id}/members` | groups:write | Remove IPs from a group. | `ip_ids` |
| GET | `/api/tags` | tags:read | List tags. | |
| POST | `/api/tags` | tags:write | Create a tag. | `name`, `color` |
| DELETE | `/api/tags/{id}` | tags:write | Delete a tag. | |
| GET | `/api/tags/ip/{ipId}` | tags:read | Tags on an IP. | |
| POST | `/api/tags/ip/{ipId}` | tags:write | Assign tags to an IP. | `tag_ids` |
| DELETE | `/api/tags/ip/{ipId}/{tagId}` | tags:write | Remove a tag from an IP. | |
| GET | `/api/ports` | ports:read | Custom port-to-service labels. | |
| POST | `/api/ports` | ports:write | Add a label for a port or range (`22005-22006`). | `port`, `service`, `product` |
| DELETE | `/api/ports/{id}` | ports:write | Delete a label. | |

## Scans

See [Scans and consensus](../guides/scans-and-consensus.md) and [Scan types](scan-types.md).

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| POST | `/api/scans` | scans:execute (+ scanners:execute for more than the `local` node) | Queue a scan. Returns the job (201). The target must be inside the tenant's subnets unless the tenant may scan any target. | `target` (IPv4, CIDR or `custom:` pool), `scan_type` (`quick`, `standard`, `deep`, `custom`; default `quick`), `scan_params` (custom only), `nodes` (list of node ids) |
| GET | `/api/scans` | scans:read | Recent scan jobs. | query `limit` |
| GET | `/api/scans/{id}` | scans:read | One job with result summary and, for multi-node scans, its assignments. Custom parameters and raw nmap output only with scans:execute. | |
| GET | `/api/scans/{id}/stream` | scans:execute | Live progress as Server-Sent Events (`text/event-stream`). | |
| GET | `/api/scans/{id}/comparison` | scans:read + scanners:read | Multi-node scan: IP x node comparison matrix. | |

## Inventory and certificates

What scans found, one row per open port. Client users get 403. See [Inventory](../guides/inventory.md).

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/inventory/services` | ips:read | Open ports with service, product, version, title, banner and OS. `exposure` is filled, and the `exposure` filter applied, only with exposure:read. | query `search`, `service`, `product`, `version` (prefix), `exact` (`true`: service, product and version must equal the given values; a missing one means empty), `port`, `proto`, `os`, `subnet_id`, `tag` (tag id), `exposure` (`open`, `accepted`, `any`), `offline` (`true` includes addresses that do not answer), `sort`, `dir`, `page`, `limit` (max 200) |
| GET | `/api/inventory/services/export` | ips:read | The same rows as a download. More than 50,000 rows is a 422. | the same filters, `format` (`csv` or `json`; default `csv`) |
| GET | `/api/inventory/software` | ips:read | Service, product and version with the number of addresses (`hosts`) and open ports (`endpoints`). | the same filters |
| GET | `/api/inventory/certificates` | ips:read | TLS certificates with validity (UTC), `days_left` and `self_signed`, totals in `counts`, and the alert settings. | query `search`, `state` (`expired`, `expiring`, `self_signed`), `days` (with `expiring`; default 30), `issuer`, `port`, `subnet_id`, `tag`, `offline`, `sort`, `dir`, `page`, `limit` |
| GET | `/api/inventory/certificates/export` | ips:read | The same rows as a download. | the same filters, `format` |
| GET | `/api/inventory/filters` | ips:read | The services, products, operating systems, issuers, subnets and tags to filter by. | |

## Exposure

See [Exposure](../guides/exposure.md).

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/exposure/findings` | exposure:read | List findings. | query `state`, `kind`, `severity`, `subnet_id`, `ip` |
| GET | `/api/exposure/findings/{id}` | exposure:read | One finding. | |
| POST | `/api/exposure/findings/{id}/acknowledge` | exposure:write | Acknowledge. | |
| POST | `/api/exposure/findings/{id}/accept` | exposure:write | Accept (mark as intended). | |
| POST | `/api/exposure/findings/{id}/reopen` | exposure:write | Reopen. | |
| POST | `/api/exposure/findings/bulk` | exposure:write | Acknowledge or accept several. | `ids`, `action` (`acknowledge` or `accept`) |
| GET | `/api/exposure/policy` | exposure:read | Policy rules (which ports must not be public). | |
| POST | `/api/exposure/policy` | exposure:write | Add a rule. | `scope` (`global`, `subnet`, `ip`), `subnet_id`, `ip`, `ports`, `action` (`sensitive`, `allow`), `severity` (`alert`, `warn`), `label`, `note` |
| PUT | `/api/exposure/policy/{id}` | exposure:write | Edit a rule. | same as POST |
| DELETE | `/api/exposure/policy/{id}` | exposure:write | Delete a rule. | |
| GET | `/api/exposure/coverage` | exposure:read | Which subnets were scanned from outside, and when. | |
| GET | `/api/exposure/ip-perspective` | exposure:read | Inside/outside perspective of each node for an IP. | query `ip` |
| PUT | `/api/exposure/ip-perspective` | exposure:write | Override a node's perspective for an IP. | `ip`, `node_id`, `perspective` (`internal`, `external`, empty = derive) |
| GET | `/api/subnets/{id}/scanning` | subnets:read | A subnet's automatic-scan schedule, nodes and perspectives. | |
| PUT | `/api/subnets/{id}/auto-scan` | subnets:write | Choose the nodes automatic scans of this subnet use. | `nodes` (ids), `include_external` |
| PUT | `/api/subnets/{id}/schedule` | subnets:write and scans:execute | Choose when automatic scans of this subnet run, and their scan type. | `mode` (`inherit`, `custom`, `off`), `interval` (`1h`, `6h`, `12h`, `24h`, `168h`; for `custom`), `time` (`HH:MM` UTC, for `24h`), `type` (`quick`, `standard`, `deep`, empty = the default from Settings) |
| PUT | `/api/subnets/{id}/perspective` | exposure:write | Override a node's perspective for a subnet. | `node_id`, `perspective` |

## Scanner nodes

See [Scanner nodes](../guides/scanner-nodes.md).

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/scanners` | scanners:read | Nodes with status, version, capabilities. | |
| POST | `/api/scanners` | scanners:write | Add a node; returns its token once plus an install snippet. | `name`, `kind` (`auto`, `internal`, `external`), `public_addresses`, `allowed_subnets`, `transport` (`public`, `tailnet`, `custom`), `server_url`, `privileged` |
| PUT | `/api/scanners/{id}` | scanners:write | Edit a node. | same fields plus `enabled` |
| POST | `/api/scanners/{id}/rotate` | scanners:write | Issue a new token; the old one stops working. | |
| POST | `/api/scanners/{id}/revoke` | scanners:write | Clear the token, disable the node, cancel its work. | |
| DELETE | `/api/scanners/{id}` | scanners:write | Remove a node. | |
| PUT | `/api/scanners/{id}/sharing` | super-admin | Share the node with every tenant, or stop. | `shared` |
| GET | `/api/scanners/tailnet` | scanners:read | The main server's tailnet address (for the tailnet transport). | |
| POST | `/api/scanners/{id}/deploy` | scanners:execute | Install or update the agent over SSH. | `method`, `host`, `port`, `username`, credentials, `remember`, `use_saved` |
| GET | `/api/scanners/{id}/deploys` | scanners:read | Deploy history of a node. | |
| POST | `/api/scanners/{id}/retrust` | scanners:write | Forget the pinned SSH host key. | |
| DELETE | `/api/scanners/{id}/credentials` | scanners:write | Forget saved deploy credentials. | |
| GET | `/api/scanner-deploys/{id}` | scanners:execute | One deploy with its log. | |
| GET | `/api/scanner-deploys/{id}/stream` | scanners:execute | Live deploy log (Server-Sent Events). | |

## Agent API

Used only by `bin/agent.php` on scanner nodes ([CLI](cli.md#binagentphp)). Authenticated **only** by the node token (`Authorization: Bearer rxa_...` or `X-Agent-Token: rxa_...`), stored as SHA-256. Sessions and API keys do not work here, node tokens do not work anywhere else, and no session is started. A disabled node gets 403. See the rate limits above.

| Method | Path | Description | Notable params |
|---|---|---|---|
| POST | `/api/agent/heartbeat` | Report version, capabilities and network; the reply carries the server's agent version and URL. | `version`, `capabilities`, `network`, `agent` |
| POST | `/api/agent/claim` | Claim the next assignment for this node (`{"assignment": null}` when there is none). Its `context` says whether to run the service metadata scripts (`nse`, true or false); the script list itself is fixed in the agent code. | |
| POST | `/api/agent/progress` | Report progress of an assignment. | `assignment_id`, `ips_done`, `text` |
| POST | `/api/agent/results` | Post observations for a chunk, or finish/fail the assignment. Every IP must belong to the assignment's target and the node's allowlist, or the batch is rejected (422). Port extras and an observation's `host` are cleaned and bounded like a local scan's; unknown keys and malformed values are dropped. | `assignment_id`, `observations`, `ips_done`, `done`, `error`, `nmap_output` |
| GET | `/api/agent/bundle` | Download the agent code as a `.tar.gz` (used by install and self-update). | |

## Dashboard, history and audit

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/dashboard` | logged in, not client | Dashboard numbers `total_ips`, `used_ips`, `reserved_ips`, `offline_ips`, `free_ips` and `subnet_usage` (each subnet's `total`, `used`, `reserved`, `offline`, `free`), with `os_distribution` (every OS key, zero when absent) and `services`: `hosts`, `open_ports`, `udp_ports`, `distinct` and `top` (up to 12 services, each `service`, `hosts`, `ports` and its 3 most common `products` with `count`). | |
| GET | `/api/dashboard/client` | client role with a group | The client dashboard: the client's IPs. | |
| GET | `/api/dashboard/activity` | logged in, not client | Recent activity. | query `limit` |
| GET | `/api/dashboard/trends` | logged in, not client | Usage trends; `current` splits `used`, `reserved`, `offline` and `free` the same way as the Dashboard counts. | query `days` |
| GET | `/api/dashboard/health` | logged in, not client | Database size, scan queue, last scan, ping monitor state. | |
| GET | `/api/history/ip/{ipId}` | history:read | Change history of one IP. | query `limit` |
| GET | `/api/history/recent` | history:read | Recent changes, filtered, paginated. | query `page`, `limit`, `subnet_id`, `change_type`, `changed_by`, `search`, `from`, `to` |
| GET | `/api/history/stats` | history:read | Change statistics. | |
| GET | `/api/history/timeline` | history:read | Changes per day. | query `days` (default 30) |
| GET | `/api/history/scan-diff`, `/api/export/scan-diff` | history:read | Difference between two scans. | query `scan1`, `scan2` |
| GET | `/api/history/export` | history:read | Export change history. | query `days` (30), `format` (`csv` default, `json`) |
| GET | `/api/history/export/subnet/{id}`, `/api/export/subnet/{id}` | history:read | Export a subnet's IPs. The CSV ends with the columns `OS Source`, `OS Match`, `MAC`, `Services` and `Service Details` (after the older columns, each quoted; a value starting with `=`, `+`, `-` or `@` gets a leading `'` so spreadsheets do not run it); JSON IPs also carry `os_source` and `host_details`. | query `format` (`csv` default, `json`) |
| GET | `/api/history/export/all`, `/api/export/all` | history:read | Export all subnets and IPs, with the same scan detail columns and fields as the subnet export. | query `format` (`json` default, `csv`) |
| GET | `/api/audit` | audit:read | Audit log, paginated. | query `page`, `limit`, `username`, `action`, `target`, `from`, `to` |
| GET | `/api/audit/stats` | audit:read | Audit statistics. | |
| GET | `/api/audit/export` | audit:read | Export the audit log. | query `format` (`csv` default, `json`), `days`, `username`, `action` |

## Ping monitor and network tools

See [Monitoring and tools](../guides/monitoring-and-tools.md).

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/ping/targets` | ping:read | Monitored IPs. `interval_ms` is the tenant's `ping_monitor_interval` in milliseconds. | |
| POST | `/api/ping/targets` | ping:write | Start monitoring an IP. | `ip_id` |
| DELETE | `/api/ping/targets/{id}` | ping:write | Stop monitoring. | |
| GET | `/api/ping/history/{ipId}` | ping:read | Ping results of an IP. | query `hours` |
| POST | `/api/ping/history/prune` | settings:write | Prune the current organisation's ping history now using its retention settings; returns `deleted`, `deleted_by_age`, `deleted_by_max_rows`, `remaining`, `keep_days`, `max_rows`, `cutoff`, `oldest_at` and `newest_at`. Audited as `ping_history.prune`. | none |
| GET | `/api/tools/traceroute` | tools:execute | Run `mtr` to an IPv4 address and stream the plain-text report. | query `ip` |

## Health

See [Health](../guides/health.md) and [Settings](settings.md#ping-monitor).

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/health` | admin, operator or super-admin | Read-only system status for the current organisation plus install-wide daemons, database size and disk usage. Viewers, clients and client-narrowed keys get `403`; anonymous requests get `401`. No secrets, tokens, credentials, host names or IP addresses are returned. | none |

The answer carries `checked_at`, `status` (`ok` or `warning`), `app` (`version`, `agent_version`, `schema_version`, `schema_db_version`, `php_version`, `uptime_seconds`, `uptime_human`), `database` (`connected`, `latency_ms`, `size_bytes`, `size_human`), `disk` (`storage_*`, `logs_*`, `db_*`, `free_*`, `total_*`, `free_percent`), `worker` and `ping_monitor` (`last_run_at`, `age_seconds`, `stale`, `never`, `stale_after_seconds`, `status` `ok`/`stale`/`never`, safe `details`; ping monitor also `enabled_for_tenant`, `active_targets`), `queues` (`scan`, `agent`, `deploys`: `pending`, `running`, `failed_24h`, plus oldest pending/active age where tracked and the last deploy's status, node and time), `nodes` (name, kind, owner, online, last seen, active assignments; version only for owned nodes), `ping_history` (`rows`, `oldest_at`, `newest_at`, `retention`) and `warnings` (`code`, `level`, `message`). Warning codes: `worker_never`, `worker_stale`, `ping_monitor_never`, `ping_monitor_stale`, `node_offline`, `agent_queue_stuck`, `deploy_stuck`, `disk_low`, `schema_mismatch`. The scan queue has no oldest-pending time because scan jobs do not store a creation time; its `oldest_pending_at` is `null`.

## Notifications

All need `alerts` read (`alerts` write to mark, dismiss or delete); clients get 403. The settings are also readable with `settings` read. See [Notifications](../guides/notifications.md).

| Method | Path | Description | Notable params |
|---|---|---|---|
| GET | `/api/notifications` | Notification groups, paginated, with unread counts and `flapping_count`. Each group carries `cycles`, `guest` and `guest_power`. | query `page`, `limit` (max 200), `unread`, `dismissed`, `flapping` (flapping groups only, dismissed ones included), `severity`, `type`, `search` |
| GET | `/api/notifications/preview` | The bell dropdown. | |
| GET | `/api/notifications/settings` | Grouping window, repeat-suppression settings with defaults, and `guest_stopped_alerts` with its modes. | |
| GET | `/api/notifications/groups/{id}` | Items of one group. | |
| PUT | `/api/notifications/groups/{id}/read` | Mark a group read. | |
| PUT | `/api/notifications/groups/{id}/dismiss` | Dismiss a group. | |
| DELETE | `/api/notifications/groups/{id}` | Delete a group. | |
| PUT | `/api/notifications/{id}/read` | Mark one read. | |
| PUT | `/api/notifications/{id}/dismiss` | Dismiss one. | |
| DELETE | `/api/notifications/{id}` | Delete one. | |
| PUT | `/api/notifications/read-all` | Mark all read. | |
| DELETE | `/api/notifications/clear` | Delete all. | |

## Settings, users, roles and API keys

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/settings` | settings:read | The tenant's settings (secrets masked). | |
| PUT | `/api/settings` | settings:write | Change tenant settings. Unknown keys are ignored; an invalid value of a validated key (for example `ping_monitor_interval` outside 10 to 3600 whole seconds, `ping_history_keep_days` outside 1 to 3650, or a health threshold outside 10 to 3600) refuses the whole save with 400. See [Settings](settings.md). | any allowed key |
| GET | `/api/settings/ignored-ranges` | settings:read | The tenant's ignored address ranges: the five built-in classes with their ranges and state, plus the custom CIDRs. | |
| PUT | `/api/settings/ignored-ranges` | settings:write | Save the ignored address ranges. Anything that is not a CIDR is refused with `422` and the offending line. | `classes` (object of class to on/off), `custom` (text, one CIDR per line, or a list) |
| DELETE | `/api/settings/ignored-ranges` | settings:write | Reset to the built-in defaults: every class on, no custom range (the tenant override is removed). | |
| GET | `/api/settings/scan-alerts` | settings:read | Service change alerts (`changes`) and certificate expiry alerts (`certificates`), with the kinds, severities, defaults and limits. | |
| PUT | `/api/settings/scan-alerts` | settings:write | Save them. What the body leaves out keeps its value; anything invalid refuses the whole save with 422. Audited as `settings.update`. | `changes` (`enabled`, `kinds`: `{kind: {on, severity}}`), `certificates` (`enabled`, `expired`, `days`) |
| GET | `/api/settings/mail` | settings:read | The organisation's own SMTP relay: the same fields as `GET /api/system/mail` (the password only as `has_password`), plus `in_use` (`tenant` or `main`: which relay its mail goes through now) and `main_configured`. | |
| PUT | `/api/settings/mail` | settings:write | Save the organisation's relay; same fields, validation and password rules as `PUT /api/system/mail`. Once it has a host and a from address, all of the organisation's mail goes through it. Audited as `settings_mail.update`. See [Mail](../operations/mail.md#an-organisations-own-smtp). | `host`, `port`, `encryption`, `verify_tls`, `username`, `password`, `clear_password`, `from_address`, `from_name` |
| DELETE | `/api/settings/mail` | settings:write | Remove the organisation's relay and its password; its mail goes through the Main SMTP again. Audited as `settings_mail.remove`. | |
| POST | `/api/settings/mail/test` | settings:write | Send one test message through the organisation's own relay (never the Main SMTP). Same answers as `POST /api/system/mail/test` (409 `not_configured` while it has none); same limit, shared with it. Audited as `settings_mail.test`. | `to` |
| GET | `/api/settings/sso` | admin | The organisation's single sign-on: `providers` (never a secret, only `has_secret`), the callback addresses, `password_login` and `password_login_effective`. | |
| PUT | `/api/settings/sso` | admin | Allow or refuse password and passkey sign-in. 409 while no provider is enabled or your own account is not linked. Audited as `settings_sso.update`. | `password_login`, `password` |
| POST | `/api/settings/sso/providers` | admin | Add a provider. 400 with the reason for an invalid value. Audited as `settings_sso.provider_add`. | `type` (`google`, `microsoft`, `github`, `oidc`), `slug`, `label`, `issuer` (oidc), `directory_id` (microsoft), `client_id`, `client_secret`, `scopes`, `enabled`, `require_verified_email`, `trust_email`, `link_policy` (`verified`, `any`, `off`), `auto_provision`, `default_role`, `allowed_domains`, `require_2fa`, `password` |
| PUT | `/api/settings/sso/providers/{id}` | admin | Change a provider. A missing key keeps its value, an empty `client_secret` the stored one; a new `issuer` or `client_id` needs the secret again and removes the links (`unlinked`). Audited as `settings_sso.provider_update`. | the same, without `type` and `slug` |
| DELETE | `/api/settings/sso/providers/{id}` | admin | Delete a provider and its links; the accounts stay. Audited as `settings_sso.provider_delete`. | `password` |
| POST | `/api/settings/sso/providers/{id}/test` | admin | Read the provider's discovery document and keys. 200 `{ok, keys, authorization_host}`, 502 with the reason, 429 past 20 in 5 minutes. | |
| GET | `/api/settings/sso/providers/{id}/links` | admin | The accounts linked to the provider. | |
| DELETE | `/api/settings/sso/providers/{id}/links/{linkId}` | admin | Unlink an account. Only a super-admin can unlink a super-admin. | |
| GET | `/api/settings/notification-delivery` | settings:read | How notifications leave the app: `email`, `webhook` (the URL and secret only as `has_url`, `url_hint` and `has_secret`), `quiet`, `scan_alerts`, `log_days`, `timezone`, every notification `types` entry with its two switches, and the `users` who may be chosen. Addresses are masked without settings:write. | |
| PUT | `/api/settings/notification-delivery` | settings:write | Save any part of it; what is left out keeps its value, and an invalid value refuses the whole save with 400. A blank `url` or `secret` keeps the stored one. Audited as `notification_delivery.update`, without the URL or the secret. Fields and limits: [Settings](settings.md#notification-delivery). | `email`, `webhook` (also `url`, `secret`, `clear_url`, `clear_secret`), `quiet`, `types`, `scan_alerts`, `log_days`, `timezone` |
| POST | `/api/settings/notification-delivery/test` | settings:write | Send one test message now with the saved settings, also while the channel is off. 409 without a webhook URL, 502 with `error` when it was not accepted, 429 after 10 per user in 15 minutes. Audited as `notification_delivery.test`. | `channel` (`email`, `webhook`), `to` (email) |
| GET | `/api/settings/notification-delivery/log` | settings:read | The delivery log, newest first, and how many notifications wait per channel. Addresses and reasons are masked without settings:write. | query `page`, `limit` (max 100), `channel`, `status` (`pending`, `sending`, `sent`, `failed`, `cancelled`, `dropped`) |
| GET | `/api/settings/sign-in-policy` | settings:read | The tenant's sign-in policy, with `accounts` (how many admins, members and clients have no second step yet), the limits and `can_edit`. | |
| PUT | `/api/settings/sign-in-policy` | admin | Change it; keys left out stay. An invalid value refuses the whole save with 400. Audited as `settings.sign_in_policy`. See [Settings](settings.md#sign-in-policy). | `require_2fa`, `require_2fa_clients`, `require_2fa_email`, `require_2fa_grace_days`, `session_lifetime_hours` |
| GET | `/api/users` | users:read | Users of the tenant, with `uuid`, `role_label`, `email`, `email_verified`, `email_2fa`, `two_factor_required` and `two_factor_missing`. | |
| POST | `/api/users` | users:write | Create a user (password min 6). Returns its `id` and `uuid`. | `username`, `password`, `role` (the name of any role of the tenant, built in or custom; default `viewer`), `group_id`, `email` (starts unverified; a verification link is sent) |
| PUT | `/api/users/{id}` | users:write | Change role, group, password or address. A changed address is unverified, turns the user's email codes off and is sent a link. Only a super-admin can change a super-admin. A role other than admin can only give out, and change accounts with, roles that can do no more than its own. A new password signs the user out everywhere. The only admin cannot be demoted. | `role`, `group_id`, `password`, `email` |
| DELETE | `/api/users/{id}` | users:write | Delete a user (not yourself, not the last admin or super-admin). | |
| GET | `/api/users/{id}/sessions` | admin | The user's signed-in sessions (same shape as `/api/auth/sessions`). A super-admin's only for a super-admin. | |
| DELETE | `/api/users/{id}/sessions` | admin | Sign the user out everywhere (your own current session stays). Returns `revoked`. | |
| DELETE | `/api/users/{id}/sessions/{sessionId}` | admin | Sign the user out of one session. | |
| GET | `/api/roles` | users:read | The tenant's roles with their permissions, how many users have each, and `assignable`: whether you may give it out. | |
| GET | `/api/acl` | admin | Resources, actions, roles and the permission matrix. | |
| POST | `/api/acl/save` | admin | Save a role's permissions (not `admin`). | `role`, `permissions` (`{resource: {read, write, execute}}`) |
| POST | `/api/acl/roles` | admin | Create a custom role (all permissions off). | `label` |
| DELETE | `/api/acl/roles/{name}` | admin | Delete a custom role with no users. | |
| GET | `/api/apikeys` | apikeys:read | Live API keys of the tenant (prefix only), with `revoked_at` and `revoked_by`. | query `revoked=1` to include revoked keys |
| POST | `/api/apikeys` | apikeys:write | Create a key for yourself; the key is in the response once. 403 without your current password. | `name`, `password` |
| DELETE | `/api/apikeys/{id}` | apikeys:write | Revoke a key. It stops working at once and stays on record; 404 when it is already revoked. | |

## Branding and domains

See [Branding and domains](../guides/branding-and-domains.md).

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/branding` | public | Public branding of the current host (name, colours, logo URL). | |
| GET | `/api/branding/admin` | branding:read | Branding settings for editing. | |
| POST | `/api/branding/save` | branding:write | Save branding (multipart form). | `site_name`, `tagline`, `login_subtitle`, `footer_text`, colours, files `logo`, `favicon`, optional `domain` (per-domain override) |
| POST | `/api/branding/reset` | branding:write | Reset branding (or a domain override). | `domain` |
| POST | `/api/branding/reset-color` | branding:write | Reset one colour. | `key`, `domain` |
| GET | `/api/domains` | branding:read | Domains of the tenant. | |
| POST | `/api/domains` | super-admin | Map a domain to a tenant, optionally provision it. | `domain`, `tenant_id`, `is_primary`, `provision` |
| PUT | `/api/domains/{id}` | super-admin | Move a domain to another tenant or make it primary. | `tenant_id`, `is_primary` |
| DELETE | `/api/domains/{id}` | super-admin | Unmap a domain. | query `deprovision` |
| POST | `/api/domains/{id}/primary` | super-admin | Make primary. | |
| POST | `/api/domains/{id}/provision` | super-admin | Run auto-provisioning (nginx + certificate). | |
| POST | `/api/domains/{id}/renew-cert` | super-admin | Force certificate renewal. | |
| GET | `/api/nginx-config` | super-admin | Generated nginx config for all domains (text download). | |

## Virtualizor

See [Virtualizor](../guides/virtualizor.md).

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/virtualizor/status` | virtualizor:read | Time of the last sync. | |
| GET | `/api/virtualizor/servers` | virtualizor:read | Configured servers with counts, `has_credentials` and any `credential_problem`. | |
| POST | `/api/virtualizor/servers` | virtualizor:write (needs `DEPLOY_SECRET_KEY`) | Add a server. | `name`, `host`, `key`, `pass` |
| PUT | `/api/virtualizor/servers/{id}` | virtualizor:write (needs `DEPLOY_SECRET_KEY`) | Edit a server. | same |
| DELETE | `/api/virtualizor/servers/{id}` | virtualizor:write | Delete a server. | |
| POST | `/api/virtualizor/servers/{id}/sso` | virtualizor:execute | **Login** on a server's row: `{url, sso: true}` with an admin session on that server, or its login page with `sso: false` and a `reason` (console switch off, credentials, no session handed out). `409` when the host fails the egress policy, `429` over 20 hypervisor actions a minute. | |
| POST | `/api/virtualizor/servers/test` | virtualizor:write + execute | Test unsaved credentials. | `host`, `key`, `pass`, `name`, `id` |
| POST | `/api/virtualizor/test/{id}` | virtualizor:execute | Test a saved server. | |
| POST | `/api/virtualizor/sync` | virtualizor:execute | Sync now. | |
| PUT | `/api/virtualizor/settings` | virtualizor:write | Sync interval and stale policy. | `interval` (0 to 1440 min), `stale_policy` (`orphan`, `free`, `leave`) |
| GET | `/api/virtualizor/vps` | virtualizor:read | VPS list. | query `server` |
| GET | `/api/virtualizor/vps/{id}` | virtualizor:read | One VPS. | |
| GET | `/api/virtualizor/synced` | virtualizor:read | Synced IP links. | |
| GET | `/api/virtualizor/ips/{ipId}` | virtualizor:read | VPS linked to an IP. | |
| POST | `/api/virtualizor/orphans/{ipId}` | virtualizor:write | Resolve an orphaned link. `free` asks the server first like `PUT /api/ips/{id}` (409 with `code` and `free_check` when refused; `outcome: offline` when the VPS still exists and is stopped). | `action` (`free`, `unlink`) |
| POST | `/api/virtualizor/sso/{id}` | virtualizor:execute | Single sign-on link into the panel for a VPS. | |
| POST | `/api/virtualizor/guests/{id}/console` | virtualizor:execute | Console button. With the console relay running and a VPS that is not a container: `{url: "/console/virtualizor/{id}", console: true, relay: true}`. Otherwise a Virtualizor SSO session (`url`, `console: true`) or the VPS's page in the panel (`console: false`), `relay: false` and a `reason`. Never a VNC password. | |
| GET | `/console/virtualizor/{id}` | session, virtualizor:execute | The console page (the same vendored noVNC page as Proxmox's). Signed out: redirect to `/login`; refused: a page with the reason. | |
| GET | `/console-relay/virtualizor/{id}` | session, virtualizor:execute | Websocket upgrade served by the console relay through nginx (same `Origin` only). Reaching PHP means nginx has no route: `503`. | |

## Proxmox VE

See [Proxmox VE](../guides/proxmox.md). Token secrets are write-only: no endpoint returns them. Errors from Proxmox come back in `error` with the HTTP status of ROXIPAM's own answer: a power action the token may not do answers `403` with `privilege` set.

| Method | Path | Permission | Description | Notable params |
|---|---|---|---|---|
| GET | `/api/proxmox/servers` | proxmox:read | Servers with nodes, counts, last sync result, the shared sync settings and guest totals. | |
| POST | `/api/proxmox/servers` | proxmox:write (needs `DEPLOY_SECRET_KEY`) | Add a server. | `name`, `host` (host or host:port), `token_id` (`user@realm!tokenid`), `secret`, `verify_tls` (default `true`) |
| PUT | `/api/proxmox/servers/{id}` | proxmox:write (needs `DEPLOY_SECRET_KEY`) | Edit a server. A blank `secret` keeps the saved one (same host and token ID only). | same |
| DELETE | `/api/proxmox/servers/{id}` | proxmox:write | Delete a server, its guest records and the links of its addresses. | |
| POST | `/api/proxmox/servers/test` | proxmox:write + execute | Test unsaved values: version, guest and node counts, or the error. | same as POST, plus `id` to reuse a saved secret |
| POST | `/api/proxmox/test/{id}` | proxmox:execute | Test a saved server. | |
| POST | `/api/proxmox/sync` | proxmox:execute | Sync now (`502` when every server failed). | |
| PUT | `/api/proxmox/settings` | proxmox:write | Sync interval and stale policy (shared with Virtualizor), and how old a cached guest address set may get before it is marked stale. | `interval` (0 to 1440 min), `stale_policy` (`orphan`, `free`, `leave`), `ip_stale_hours` (0 to 8760; 0 = never stale) |
| GET | `/api/proxmox/guests` | proxmox:read | Guests (each address with its IPAM state: `linked`, `other`, `ipam`, `reserved`, `subnet`, `unowned`) and orphaned links. | query `server` |
| PUT | `/api/proxmox/guests/{id}/ips` | proxmox:write | Set a guest's addresses by hand, or `null` to use discovery again. | `ips` (list of IPv4/IPv6, or `null`) |
| POST | `/api/proxmox/guests/{id}/power` | proxmox:execute | Start, shut down, reboot or stop a guest. | `action` (`start`, `shutdown`, `reboot`, `stop`) |
| POST | `/api/proxmox/guests/{id}/console` | proxmox:execute | Console button. With the console relay running and a VM: `{url: "/console/proxmox/{id}", console: true, relay: true}`. Otherwise the guest's page in the Proxmox UI (`url`, `console: false`), the one-line `message` why, and a `reason` (no relay, a container, or the token may not open a console). | |
| GET | `/console/proxmox/{id}` | session, proxmox:execute | The console page (vendored noVNC). Signed out: redirect to `/login`; refused: a page with the reason. | |
| GET | `/console-relay/proxmox/{id}` | session, proxmox:execute | Websocket upgrade served by the console relay through nginx (same `Origin` only). Reaching PHP means nginx has no route: `503`. | |
| GET | `/api/proxmox/ips/{ipId}` | proxmox:read | Guest linked to an IP. | |
| POST | `/api/proxmox/orphans/{ipId}` | proxmox:write | Resolve an orphaned link. `free` asks Proxmox first like `PUT /api/ips/{id}` (409 with `code` and `free_check` when refused; `outcome: offline` when the guest still exists and is stopped). | `action` (`free`, `unlink`) |

## Tenants and platform (super-admin)

All need super-admin. See [Tenants](../guides/tenants.md) and [CLI: tenant.php](cli.md#bintenantphp), which offers the same operations.

| Method | Path | Description | Notable params |
|---|---|---|---|
| GET | `/api/tenants` | All tenants with their `uuid` and counts. | |
| POST | `/api/tenants` | Create a tenant. | `name`, `slug`, `domain`, `scan_any_target` |
| PUT | `/api/tenants/{id}` | Rename, change scan target policy. | `name`, `scan_any_target` |
| POST | `/api/tenants/{id}/suspend` | Suspend. | |
| POST | `/api/tenants/{id}/resume` | Resume. | |
| POST | `/api/tenants/switch` | Switch the session to act in a tenant (sessions only; keys use `X-Tenant`). | `tenant_id` or `slug` |
| GET | `/api/tenants/{id}/movable` | What can be moved out of a tenant. | |
| POST | `/api/tenants/move` | Move subnets, users, nodes, Virtualizor servers, groups between tenants. | `from`, `to`, lists `subnets`, `users`, `nodes`, `virtualizor`, `groups`, `options`, `dry_run` |
| GET | `/api/platform/audit` | Platform-level audit entries. | query `limit`, `offset` |
| GET | `/api/platform/domains` | Every mapped domain. | |
| GET | `/api/platform/users` | Users of every tenant with their `uuid` (max 200). | query `q` |
| PUT | `/api/platform/users/{id}/super-admin` | Promote or demote (never the last one). | `is_super_admin` |
| GET | `/api/system/settings` | Install-wide settings with defaults and limits. | |
| PUT | `/api/system/settings` | Change install-wide settings. See [Settings](settings.md#system-settings-super-admin). | `max_concurrent_scans`, `scan_timeout` (`ping_monitor_interval` is a tenant setting now, refused here with 400) |
| GET | `/api/system/mail` | The Main SMTP (the relay of every organisation without its own): `host`, `port`, `encryption`, `verify_tls`, `username`, `from_address`, `from_name`, `configured`, `has_password`, `password_problem` (why a stored password does not open), `sealing_problem`. The password itself is never returned. | |
| PUT | `/api/system/mail` | Save the relay. A missing key keeps its value; a missing or empty `password` keeps the stored one; changing `host` or `username` needs `password` again. 400 with the reason for any invalid value. See [Mail](../operations/mail.md). | `host`, `port`, `encryption` (`starttls`, `tls`, `none`), `verify_tls`, `username`, `password`, `clear_password`, `from_address`, `from_name` |
| POST | `/api/system/mail/test` | Send one test message through the saved relay. `200 {ok, to, ms}`; `409 {ok: false, error, category}` when the relay is not set up or its password does not open; `502 {ok: false, error, category}` when sending failed (`connect`, `tls`, `timeout`, `auth`, `sender`, `recipient`, `data`, `other`); 429 past five per 15 minutes. Audited. | `to` |

## HTML pages and other routes

These return HTML, not JSON. Pages redirect to `/login` when logged out and to `/` when you lack the permission.

| Path | Who |
|---|---|
| `/setup` (GET, POST) | First-run page; only until the first admin exists. Has its own CSRF token and optional `SETUP_TOKEN`. |
| `/login` | public |
| `/` | logged in (dashboard) |
| `/mail/preview` | branding:read. Every email template with sample data in your organisation's branding. |
| `/mail/preview/{template}` | branding:read. One template's HTML as sent (`?format=text` for the plain-text part, `?domain=` one of your organisation's domains), under a CSP that runs nothing. |
| `/subnets`, `/subnets/detail` | subnets:read |
| `/ip-requests` | clients with ips:read, others with ips:write |
| `/scan` | scans:read |
| `/scanners` | scanners:read |
| `/exposure` | exposure:read |
| `/groups`, `/groups/detail` | groups:read |
| `/history` | history:read |
| `/alerts` | logged in, not client |
| `/settings` | settings:read |
| `/health` | admin or operator (super-admins act as admin); others redirect to `/` |
| `/users` | users:read |
| `/permissions` | admin |
| `/tags` | tags:read |
| `/audit` | audit:read |
| `/virtualizor` | virtualizor:read |
| `/proxmox` | proxmox:read |
| `/branding` | branding:read |
| `/ip/detail` | logged in |
| `/tenants`, `/domains`, `/super-admins`, `/system` | super-admin |
| `/logo.png`, `/favicon.ico` | public |
| `/manifest.webmanifest`, `/sw.js`, `/offline`, `/pwa/icon-192.png`, `/pwa/icon-512.png`, `/pwa/maskable-512.png`, `/apple-touch-icon.png`, `/apple-touch-icon-precomposed.png` | public: the installable app (manifest, service worker, offline page and icons) for the requesting domain's branding. See [Installing it as an app](../guides/branding-and-domains.md#installing-it-as-an-app). |
