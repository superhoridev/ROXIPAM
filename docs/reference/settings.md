# Settings reference

This page lists every setting stored in the database: the per-tenant settings each organisation controls, and the install-wide system settings only a super-admin controls. For each one it gives the default, where to change it, who may change it, and which part of ROXIPAM actually reads it.

ROXIPAM has three places configuration lives:

- **`.env`** (install-wide, edited on the server): paths, database, secrets. See [Configuration](configuration.md).
- **Tenant settings** (one set per tenant, edited in the app on **Settings** and the **Virtualizor** page): scan defaults, automatic scans, reservations, IP requests, ping monitor and ping history retention, health stale thresholds, RIPE Atlas, notification grouping and delivery.
- **System settings** (one set for the whole install, edited by a super-admin on **System Settings**): limits that protect the server itself.

Settings saved in the app apply without a restart: the daemons read them from the database on every loop.

## Tenant settings

Stored in the `tenant_settings` table, one row per tenant and key. A new tenant gets the seeded defaults below. **Who can change:** users with the `settings` write permission (the `admin` role by default; see [Permissions](permissions.md)), through **Settings** in the app or `PUT /api/settings` (see [API](api.md#settings-users-roles-and-api-keys)). The two Virtualizor keys need `virtualizor` (or `proxmox`) write instead. A super-admin can copy keys between tenants with `php bin/tenant.php copy-settings` ([CLI](cli.md#copy-settings)).

### Scanning and automation

| Key | Default | UI location | Read by | What it does |
|---|---|---|---|---|
| `default_scan_type` | `standard` | Settings > Scanning > Default Scan Type | worker | Scan type for **automatic** scans: `quick`, `standard` or `deep`. A subnet can override it. It does not change the preselected type on the Scan page (always Standard). |
| `scan_nse_metadata` | `true` (not seeded; code default) | Settings > Scanning > Collect service metadata | worker, web (node claims) | `true` or `false`. Whether Standard and Deep scans run nmap's fixed list of safe service metadata scripts (HTTP titles, TLS certificates, SSH host keys, SMB/RDP names, database and mail capabilities). Off: they still read versions and banners, but run no scripts. It can only turn the fixed list off; no setting adds scripts. Remote nodes get the switch with each assignment. See [Scan types](scan-types.md#service-metadata-scripts-nse). |
| `scanner_consensus` | `majority` | Settings > Scanning > Multi-node Consensus | web (when a multi-node scan is created), worker (automatic multi-node scans) | How several scanner nodes' results become one status: `majority`, `any`, `local_authoritative`. Captured on each job when it is created. See [Scans and consensus](../guides/scans-and-consensus.md). |
| `auto_scan_enabled` | `false` | Settings > Automation > Enable automatic scans | worker | Switches scheduled scans on for every subnet that follows Settings. A subnet with its own schedule runs regardless. |
| `auto_scan_interval` | `disabled` | Settings > Automation > Auto-scan Interval | worker | `disabled`, `1h`, `6h`, `12h` or `24h` (Daily). Each subnet that follows Settings is scanned when its last scan is older than the interval (or it was never scanned). |
| `auto_scan_time` | `03:00` | Settings > Automation > Daily Scan Time | worker | Time of day for the `24h` interval, in **UTC**, `HH:MM`. The worker starts the scan during that exact minute if the last scan is at least 23 hours old. Ignored for other intervals. |
| `alert_subnet_threshold` | `80` | Settings > Automation > Subnet Alert Threshold (%) | nothing | Saved, but no code reads it: no subnet-usage alerts are raised. |

The schedule and scan type of a single subnet are stored on the subnet, not here: see [Automatic scans](../guides/scans-and-consensus.md#automatic-scans) and `PUT /api/subnets/{id}/schedule`.

### Reservations

See [Reservations and end dates](../guides/ip-addresses.md#reservations-and-end-dates). None of these are seeded; the defaults are in the code. An invalid value is refused with 400 and nothing is saved.

| Key | Default | UI location | Read by | What it does |
|---|---|---|---|---|
| `reservation_default_days` | `0` | Settings > Reservations > New reservations last (days) | web | Days until the end date a new reservation gets when none is given, 0 to 3650. `0` = no end date. |
| `reservation_reminders` | `true` | Settings > Reservations > Remind before a reservation ends | worker | `true` or `false`. Raise a `reservation` alert before a reservation ends. |
| `reservation_reminder_days` | `3` | Settings > Reservations > Remind this many days before | worker | 1 to 90. |
| `reservation_expiry_action` | `alert` | Settings > Reservations > When a reservation has ended | worker | `alert`: the address stays reserved. `free`: it is set free, unless a hypervisor guest uses or may use it. |
| `reservation_notify_expired` | `true` | Settings > Reservations > Alert when a reservation has ended | worker | `true` or `false`. An address kept because of a guest is always announced once. |

### IP requests

See [IP requests from clients](../guides/subnets-and-pools.md#ip-requests-from-clients). Not seeded either.

| Key | Default | UI location | Read by | What it does |
|---|---|---|---|---|
| `ip_requests_enabled` | `false` | Settings > IP Requests > Let client users request addresses | web | `true` or `false`. Whether client users can send requests for the subnets opened to them. |
| `ip_request_max_pending` | `3` | Settings > IP Requests > Open requests per client user | web | 1 to 50 requests waiting at once per client user. |

### Ping monitor

| Key | Default | UI location | Read by | What it does |
|---|---|---|---|---|
| `ping_monitor_enabled` | `false` | Settings > Ping Monitor > Enable ping monitoring | ping monitor, web (dashboard) | When `true`, the ping monitor daemon pings this tenant's ping targets, each once every `ping_monitor_interval` seconds. See [Monitoring and tools](../guides/monitoring-and-tools.md). |
| `ping_monitor_interval` | `30` (not seeded; code default) | Settings > Ping Monitor > Ping interval (seconds or minutes) | ping monitor (every round, no restart), web (`GET /api/ping/targets`) | How often each of this tenant's monitored addresses is pinged, in whole seconds, 10 to 3600. Stored as seconds; anything else (0, negative, a fraction, `1e9`, text, a list) is refused with 400 and nothing is saved. Changing it pings nothing and raises nothing: each target's next ping is due this many seconds after its last one, from the next round on. A stored value outside the range (written by hand) runs as 30. |

This is the only ping interval. Until this release `ping_monitor_interval` was also an install-wide system setting (default 60) that nothing read, and the monitor pinged every 30 seconds regardless: that system key is retired, gone from **System Settings** and refused by `PUT /api/system/settings`. Upgrading needs no migration and no action: every tenant keeps pinging every 30 seconds until someone changes its setting, and an old `ping_monitor_interval` row left in the `settings` table is ignored and stays there (running `migrate.php` again never moves it into a tenant) (delete it if you like: ``DELETE FROM settings WHERE `key` = 'ping_monitor_interval'``). A schema version 1 install that is upgraded moves its old value to the default tenant along with its other tenant settings. The `ping_targets.interval_ms` column is not read either: `GET /api/ping/targets` reports it as the tenant's interval in milliseconds.

#### Ping history retention

Ping history is pruned by the scan worker, not the ping monitor, every 5 minutes for each active tenant while automatic pruning is on. The manual **Prune now** button on **Settings > Ping Monitor** and `POST /api/ping/history/prune` run the saved limits immediately, even when automatic pruning is off. The UI button uses the saved policy (never unsaved form edits) and asks you to save first if the displayed fields differ. Both paths only touch the current organisation's rows. See [Ping monitor and network tools](../guides/monitoring-and-tools.md#ping-history-retention).

| Key | Default | UI location | Read by | What it does |
|---|---|---|---|---|
| `ping_history_prune_enabled` | `true` (not seeded; code default) | Settings > Ping Monitor > Automatic ping history pruning | worker | When `true`, the worker prunes this organisation's ping history on its 5-minute sweep. Off leaves all rows alone until someone presses **Prune now** or calls the API. `true`/`false` (or the strings `true`/`false`) only; anything else is refused with 400. |
| `ping_history_keep_days` | `30` (not seeded; code default) | Settings > Ping Monitor > Keep ping history (days) | worker, manual prune, Health | Whole days, 1 to 3650. Rows checked before the cutoff (`now - keep_days`) are deleted first. A row exactly at the cutoff is kept. Anything else (0, negative, a fraction, `1e9`, text, a list, a boolean) is refused with 400 and nothing is saved. |
| `ping_history_max_rows` | `0` (not seeded; code default) | Settings > Ping Monitor > Max rows (0 = no limit) | worker, manual prune, Health | Whole rows, 0 to 10,000,000. `0` means no row cap. When above `0`, the oldest rows beyond the newest `max_rows` rows are deleted after the age cutoff, newest first; rows with the same timestamp keep the higher ids. Anything else is refused with 400. |

A fresh tenant and an existing install get the code defaults without any row in `tenant_settings`; saving the fields stores the keys for that tenant. `GET /api/settings` returns only keys that are stored. A stored value outside the bounds (written by hand) falls back to the default. Deleting rows is not recoverable; the size of the history is also shown on [Health](../guides/health.md).

### Health thresholds

Read by the Health page and `GET /api/health` for the current organisation; boundaries are 10 to 3600 whole seconds and anything else is refused with 400. Not seeded: the defaults apply until saved. See [Health](../guides/health.md#stale-thresholds).

| Key | Default | UI location | Read by | What it does |
|---|---|---|---|---|
| `health_worker_stale_seconds` | `60` (not seeded; code default) | Settings > Health > Worker stale after (seconds) | web (Health) | How old the scan worker's heartbeat may be before the Health page calls it stale and raises `worker_stale`. |
| `health_ping_stale_seconds` | `60` (not seeded; code default) | Settings > Health > Ping monitor stale after (seconds) | web (Health) | How old the ping monitor's heartbeat may be before the Health page calls it stale and raises `ping_monitor_stale`. |

### RIPE Atlas (external verification)

See [Scan types: RIPE Atlas](scan-types.md#layer-3-ripe-atlas).

| Key | Default | UI location | Read by | What it does |
|---|---|---|---|---|
| `ripe_atlas_enabled` | `false` | Settings > RIPE Atlas > Enable external verification | worker | Turns layer 3 on. |
| `ripe_atlas_api_key` | empty | Settings > RIPE Atlas > API Key | worker | Your RIPE Atlas API key (must be longer than 10 characters to be used). Write-only: the API returns it masked as bullets plus its last 4 characters. |
| `ripe_atlas_probe_count` | `5` | Settings > RIPE Atlas > Probe Count | worker | Probes requested per measurement. |
| `ripe_atlas_min_confirm` | `3` | Settings > RIPE Atlas > Min Confirmations | worker | Probes that must get a reply for a full confirmation (+50). |
| `ripe_atlas_use_for_ambiguous` | `true` | none | nothing | Read into the Atlas settings but never used: ambiguous IPs are always sent to Atlas when Atlas is enabled. |

### Ignored address ranges

Changed on **Settings > Ignored Address Ranges** (`GET`, `PUT` and `DELETE /api/settings/ignored-ranges`, needs `settings` read/write). Dropped from the addresses read from Proxmox guests and interfaces at discovery; either way they are never stored, linked or counted. See [Proxmox VE integration: ignored address ranges](../guides/proxmox.md#ignored-address-ranges).

| Key | Default | Read by | What it does |
|---|---|---|---|
| `ignored_ranges` | absent: every built-in class on, no custom range | web, worker | One JSON object `{"classes": {"private_ipv4": true, "loopback": true, "link_local": true, "cgnat": true, "unique_local": true}, "custom": []}`. The ranges behind each class live in `App\Support\IgnoredAddresses`; the row holds only the tenant's override, so existing installs are filtered with no migration. |

The built-in classes and their ranges:

| Class | Ranges |
|---|---|
| `private_ipv4` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
| `loopback` | `127.0.0.0/8`, `::1/128` |
| `link_local` | `169.254.0.0/16`, `fe80::/10` |
| `cgnat` | `100.64.0.0/10` |
| `unique_local` | `fc00::/7` |

`custom` holds up to 64 IPv4 or IPv6 CIDRs, each at most 64 characters (the text box is capped at 2048). `PUT` accepts `classes` as an object of class name to `true`/`false` and `custom` as the text (one CIDR per line, blanks and `#` comments skipped) or as a JSON list; anything that is not a CIDR is refused with `422` and the offending line. `DELETE` removes the override (reset to defaults). A refused save stores nothing. Matching is family-strict, so an IPv4 range never matches an IPv6 address or an IPv4-mapped one (`::ffff:192.0.2.1`).

### Notification grouping

See [Notifications](../guides/notifications.md).

| Key | Default | UI location | Read by | What it does |
|---|---|---|---|---|
| `notify_group_window_hours` | `24` (not seeded; code default) | Settings > Notification Grouping > Burst Window | web, worker, ping monitor | A new notification joins its group's current entry when the group's last event is within this many hours; later it starts a new entry. 1 to 720. |
| `notify_dedupe_minutes` | `{"ping_failed": 10, "ping_recovered": 10}` (not seeded; code default) | Settings > Notification Grouping > Repeat Suppression | web, worker, ping monitor | JSON object of notification type to minutes (0 to 1440; 0 = off) during which a repeat of the same event is suppressed. Types: `ping_failed`, `ping_recovered`, `ip_offline`, `guest_anomaly`, `guest_stopped`, `virtualizor`, `proxmox`, `exposure`, `reservation`, `ip_request`, `port_opened`, `port_closed`, `service_changed`, `version_changed`, `tls_changed`, `title_changed`, `banner_changed`, `os_changed`, `cert_expiry`, `scan_completed`, `scan_failed`, and any other type the organisation has had. |
| `guest_stopped_alerts` | `suppress` (not seeded; code default) | Settings > Stopped Guests | web, worker, ping monitor | What an unreachable address of a stopped hypervisor guest does. `suppress`: nothing is raised and the address is marked expected offline. `notify`: also one `guest_stopped` info notification per transition into expected offline. Any other value is refused with 400. An address that answers while its guest is stopped always raises one `guest_anomaly` warning per transition. See [Stopped guests](../guides/notifications.md#stopped-guests-and-guest-power). |
| `service_change_alerts` | not seeded; code default | Settings > Service Changes and Certificates | worker | JSON: `enabled`, and per kind of change (`opened`, `closed`, `service`, `version`, `tls`, `title`, `banner`, `os`) `on` and `severity` (`info`, `warning`, `danger`). Saved through `PUT /api/settings/scan-alerts`. See [Service change alerts](../guides/inventory.md#service-change-alerts) for the defaults. |
| `cert_expiry_alerts` | `{"enabled": true, "expired": true, "days": [30, 14, 7]}` (not seeded; code default) | Settings > Service Changes and Certificates | worker | When certificate expiry alerts are raised: up to 10 thresholds of 1 to 365 days, and whether to alert once more after expiry. Saved through `PUT /api/settings/scan-alerts`. See [Certificate expiry alerts](../guides/inventory.md#certificate-expiry-alerts). |

### Notification delivery

Edited on **Settings > Notification Delivery** or with `PUT /api/settings/notification-delivery` (Settings write). Not seeded, not returned by `GET /api/settings`, not accepted by `PUT /api/settings`, and refused by `bin/tenant.php copy-settings`. See [Sending notifications by email or webhook](../guides/notifications.md#sending-notifications-by-email-or-webhook).

| Key | Default | Read by | What it does |
|---|---|---|---|
| `notify_delivery` | absent: both channels off | web, worker, ping monitor | One JSON object with the fields below. A field that is missing or of the wrong type counts as its default. |
| `notify_delivery_url` | empty | web, worker | The webhook URL, sealed for this organisation under `DEPLOY_SECRET_KEY`. Never returned; set it through the page or the API, never with SQL. |
| `notify_delivery_secret` | empty | web, worker | The webhook signing secret, sealed the same way. |
| `timezone` | `UTC` | web, worker | The time zone of the digest time, quiet hours and the times in notification emails, such as `Europe/Bucharest`. An unknown name counts as UTC. Everything else in the app stays in UTC or the browser's zone. |

The fields of `notify_delivery`:

| Field | Default | Values |
|---|---|---|
| `email.enabled` | `false` | `true`, `false` |
| `email.mode` | `immediate` | `immediate`, `digest` |
| `email.digest_time` | `08:00` | `HH:MM` in `timezone` |
| `email.min_severity`, `webhook.min_severity` | `any` | `any`, `warning` (and danger), `danger` |
| `email.new_types`, `webhook.new_types` | `true` | Whether types without their own choice go out |
| `email.max_per_hour` | `10` | 1 to 60 emails (one to several recipients counts once) |
| `email.admins` | `true` | Send to every admin with a verified address |
| `email.users` | `[]` | Up to 50 user ids; a client user, or one whose role cannot read alerts, is refused |
| `email.addresses` | `[]` | Up to 20 other addresses |
| `webhook.enabled` | `false` | `true`, `false` |
| `webhook.format` | `json` | `json`, `discord`, `slack` |
| `webhook.timeout` | `10` | 1 to 30 seconds |
| `webhook.retries` | `5` | 0 to 8 |
| `webhook.max_per_hour` | `60` | 1 to 600 requests |
| `quiet.enabled` | `false` | `true`, `false` |
| `quiet.start`, `quiet.end` | `22:00`, `07:00` | `HH:MM` in `timezone`; may span midnight |
| `quiet.email`, `quiet.webhook` | `true` | Which channels quiet hours hold |
| `quiet.danger_bypass` | `true` | Send critical notifications anyway |
| `types` | `{}` | Type to `{"email": true, "webhook": false}`, for each type someone chose about. Known types are on, except `scan_completed`. |
| `scan_alerts` | `off` | `off`, `failed`, `all`: whether a finished scan raises a notification at all |
| `log_days` | `30` | 1 to 365 days the delivery log is kept |

### Sign-in policy

Changed on **Settings > Sign-in Policy** (`GET` and `PUT /api/settings/sign-in-policy`). Reading needs `settings` read; changing needs the role `admin`, not just `settings` write. Read by the web app and the console relay on every request. See [Require two-factor sign-in](../guides/account-security.md#require-two-factor-sign-in).

| Key | Default | What it does |
|---|---|---|
| `require_2fa` | `off` | `off`, `admins` (the admin role and this tenant's super-admins) or `all`. |
| `require_2fa_clients` | `true` | With `all`: whether client accounts are covered. |
| `require_2fa_email` | `true` | Whether emailed sign-in codes count as a second step. |
| `require_2fa_grace_days` | `0` | Days (0 to 30) an account without a second step can still be used. |
| `require_2fa_since` | (none) | Unix time from which the days count; set by the app when the policy starts to cover more accounts. |
| `session_lifetime_hours` | `0` | How long a sign-in lasts; 0 for the server's `SESSION_LIFETIME`, which it can only shorten. |

### Single sign-on

Changed on **Settings > Single sign-on** (`PUT /api/settings/sso`; the admin role and your password, not Settings write). The providers and their switches are rows of `oidc_providers`, not settings. See [Single sign-on](../guides/single-sign-on.md).

| Key | Default | Read by | What it does |
|---|---|---|---|
| `sso_password_login` | `true` (not seeded; code default) | web | `false`: only super-admins may sign in with a password or passkey. Has no effect while no provider is enabled. Not returned by `GET /api/settings` and not accepted by `PUT /api/settings`. |

### Virtualizor

Changed on the **Virtualizor** page (`PUT /api/virtualizor/settings`, needs `virtualizor` write) or the **Proxmox VE** page (`PUT /api/proxmox/settings`, needs `proxmox` write). Both integrations use the same two keys. See [Virtualizor](../guides/virtualizor.md) and [Proxmox VE](../guides/proxmox.md).

| Key | Default | Read by | What it does |
|---|---|---|---|
| `virtualizor_sync_interval` | `15` (not seeded) | worker | Minutes between automatic syncs; `0` turns automatic sync off. 0 to 1440. |
| `virtualizor_stale_policy` | `orphan` (not seeded) | worker, web | What happens to an IP whose VPS link disappeared after a complete sync: `orphan` (flag for review), `free` (release the IP), `leave` (do nothing). |
| `proxmox_ip_stale_hours` | `24` (not seeded; code default) | web | Proxmox VE page > Addresses older than (hours). How old a guest's cached address set may be before the guest list and the guest panel mark it stale. `0` never marks one stale. Changed with `PUT /api/proxmox/settings` (needs `proxmox` write). |

### Seeded but unused

These are created for every tenant (or accepted by the API) but nothing in the current code reads them, and most have no field in the UI:

| Key | Default | Notes |
|---|---|---|
| `date_format` | `YYYY-MM-DD HH:mm` | Accepted by the API, no UI field, not read. |
| `site_url` | not seeded | Accepted by the API, no UI field, not read (`APP_URL` in `.env` is what is used). |
| `theme` | `dark` | Seeded only; not writable through the API, not read. |
| `alert_offline_critical` | `true` | Seeded only; not writable, not read. |
| `discord_webhook` | empty | Only on installs older than schema version 15, and not read. A webhook URL someone had put there by hand was moved to [Notification delivery](#notification-delivery), turned off. |

### Internal keys

Written by the app itself; do not edit.

| Key | Purpose |
|---|---|
| `branding_*` | The tenant's branding (site name, colours, logo, favicon). Changed on the **Branding** page. Never returned by `/api/settings` and refused by `copy-settings`. |
| `branding_d_<domain>_*` | Per-domain branding overrides. See [Branding and domains](../guides/branding-and-domains.md). |
| `virtualizor_last_sync`, `virtualizor_sync_started_at` | Sync bookkeeping. |
| `proxmox_last_sync`, `proxmox_sync_started_at`, `proxmox_last_result` | Proxmox VE sync bookkeeping. |
| `exposure_policy_seeded` | When the default exposure rules were created. |

## System settings (super-admin)

Stored in the global `settings` table and shared by all tenants. **Who can change:** super-admins only, on **System Settings** (`/system`) or with `PUT /api/system/settings`. Values must be whole numbers within the range. The unseeded keys below are set with SQL only.

| Key | Default | Range | UI location | Read by | What it does |
|---|---|---|---|---|---|
| `max_concurrent_scans` | `3` | 1 to 50 | System Settings > Concurrent scans | worker (every loop) | How many scan jobs (and local multi-node assignments) the worker runs at once, across all tenants. |
| `scan_timeout` | `30` | 1 to 1440 (minutes) | System Settings > Scan timeout | **nothing** | Stored only; the daemons do not read it. The real stuck-scan timeout is `STUCK_SCAN_TIMEOUT_MIN` in `.env` (default 30). |
| `max_foreign_running` | `2` (not seeded) | 0 or more | none | worker, web (node claims) | On a shared scanner node, the most assignments of *other* tenants that may run at once. Not in the UI or API; see below how to set it. |
| `virtualizor_verify_tls` | `true` (not seeded) | `true` or `false` | none | web, worker | Verify each Virtualizor panel's TLS certificate. Only `false` turns it off (for Virtualizor's stock self-signed certificate). Applies to every tenant's servers. |
| `virtualizor_vps_act` | `managevps` (not seeded) | lowercase letters and `_` | none | web | Virtualizor action name used in "manage VPS" links; anything else falls back to the default. |
| `virtualizor_page_size` | `50` (not seeded) | 5 to 500 (clamped) | none | web, worker | VPS per Admin API page during a sync. |
| `virtualizor_max_pages` | `100` (not seeded) | 1 to 1000 (clamped) | none | web, worker | Page cap per server per sync. Hitting it marks that server's sync incomplete, so stale links are not reconciled. |

The unseeded keys are not in the UI or API. To change one, run this against the ROXIPAM database (for example with `mysql roxy_ipam`); the next request and the next sync read it, no restart needed:

```sql
INSERT INTO settings (`key`, value) VALUES ('max_foreign_running', '4')
  ON DUPLICATE KEY UPDATE value = VALUES(value);
INSERT INTO settings (`key`, value) VALUES ('virtualizor_verify_tls', 'false')
  ON DUPLICATE KEY UPDATE value = VALUES(value);
```

Deleting the row (``DELETE FROM settings WHERE `key` = 'virtualizor_verify_tls'``) goes back to the default. Until schema version 6 the four `virtualizor_*` keys were `.env` variables; an upgrade does not copy them over (see [upgrading](../operations/upgrading.md#moving-virtualizor-servers-from-env-to-the-app)).

### Mail relay

The Main SMTP: the relay every organisation without [its own](#organisation-mail-relay) sends through, edited on **System > Mail** or with `PUT /api/system/mail` (super-admins only; see [Mail](../operations/mail.md)). These keys are not seeded and are not accepted by `PUT /api/system/settings`. Running `migrate.php` never moves them into a tenant.

| Key | Default | Allowed | What it does |
|---|---|---|---|
| `smtp_host` | empty | a host name or IP address | The relay. Empty means mail is off. |
| `smtp_port` | `587` | 1 to 65535 | Its port. |
| `smtp_encryption` | `starttls` | `starttls`, `tls`, `none` | STARTTLS after connecting, TLS from the first byte, or none (then no username or password may be stored). |
| `smtp_verify_tls` | `true` | `true`, `false` | Check the relay's certificate and name against the system CA store. |
| `smtp_username` | empty | up to 191 characters | The SMTP account; empty for a relay without sign-in. |
| `smtp_password` | empty | sealed | The password, sealed under `DEPLOY_SECRET_KEY` with the username and bound to the host (`v1:` prefix). Never returned; set it through the page or the API, never with SQL. |
| `smtp_from_address` | empty | an email address | The sender. Required once a host is set. |
| `smtp_from_name` | empty | up to 100 characters | The sender's display name. |

### Organisation mail relay

An organisation's own SMTP relay, in its `tenant_settings`, edited on **Settings > Mail** or with `PUT /api/settings/mail` (Settings write in that organisation; see [Mail](../operations/mail.md#an-organisations-own-smtp)). Not seeded, not returned by `GET /api/settings` and not accepted by `PUT /api/settings`. When `tenant_smtp_host` and `tenant_smtp_from_address` are set, all of the organisation's mail goes through this relay; otherwise through the Main SMTP.

| Key | Default | Values | Meaning |
|---|---|---|---|
| `tenant_smtp_host`, `tenant_smtp_port`, `tenant_smtp_encryption`, `tenant_smtp_verify_tls`, `tenant_smtp_username`, `tenant_smtp_from_address`, `tenant_smtp_from_name` | as the `smtp_*` keys above | as above | The organisation's relay. |
| `tenant_smtp_password` | empty | sealed | As `smtp_password`, but sealed for this organisation (its id is part of the sealing), so it does not open in another organisation or as the Main SMTP. `bin/tenant.php copy-settings` refuses these keys. |

The System Settings page itself labels `scan_timeout` as "not read yet". The ping interval is a tenant setting: see [Ping monitor](#ping-monitor).
