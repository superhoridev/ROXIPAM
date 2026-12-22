# Configuration (.env reference)

This page lists every environment setting ROXIPAM reads, what it does, which part of ROXIPAM reads it, and what you have to restart after changing it.

ROXIPAM keeps its install-wide configuration in a file called `.env` in the install directory (for example `/var/www/ipam/.env`). Each line is `NAME=value`. The installer writes it for you (see [installer reference](installer.md)); `.env.example` in the repository is the template. Settings you change in the web UI (scan defaults, RIPE Atlas key, ping monitor on/off and so on) are not here: they live in the database and are described in [Settings](settings.md).

A few things to know before you edit `.env`:

- **Real environment variables win.** Every setting is read from the process environment first (Docker `environment:`, a systemd `Environment=` line, a PHP-FPM pool `env[...]`, a `fastcgi_param`, a shell `export`), and from `.env` only when the process has no value for it (or an empty one). This holds the same way under PHP-FPM, Apache, the CLI and `php -S`, so an exported hardening value (`TENANT_GUARD=enforce`, `HYPERVISOR_ALLOW_LOOPBACK=false`, `APP_DEBUG=false`) cannot be undone by a line in `.env`.
- **Empty means default.** A setting that is missing or set to an empty string uses the default shown below. `true`/`false` (any case) are read as booleans.
- **Who reads it** matters for restarts:
  - **web**: the PHP app behind nginx/Apache (PHP-FPM). On a bare-metal install `.env` is re-read on every request, so a change applies to the next page load. In Docker, `.env` is passed in as container environment at creation time, so run `docker compose up -d` (which recreates changed containers) after editing it.
  - **worker**: `bin/worker.php` (the scan queue daemon, `ipam-worker` service). Reads its settings once at start: restart it.
  - **ping monitor**: `bin/ping-monitor.php` (`ipam-ping-monitor` service). Restart it.
  - **deploy runner**: `bin/deploy.php`, started by the web app for each "Deploy node over SSH". It inherits the web app's environment, so a change applies to the next deploy.
  - **agent**: `bin/agent.php` on a remote scanner node. Reads `/etc/roxipam-agent.env`, not the server's `.env`. Restart with `sudo systemctl restart roxipam-agent`.

Restart commands on a bare-metal install are usually `sudo systemctl restart php8.3-fpm ipam-worker ipam-ping-monitor ipam-console-relay` (service names depend on how you installed; see [Upgrading](../operations/upgrading.md)).

## Application

| Name | Default (in code) | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `APP_URL` | empty | The public base URL of the app, for example `https://ipam.example.com`. When it starts with `https://` the session cookie gets the `Secure` flag and the app sends an HSTS header. It is also the URL scanner nodes are told to call (`AGENT_URL`) for the "public" transport, and the host the `local` node's public address is learned from for [exposure analysis](../guides/exposure.md). | web, worker | web: next request; worker: restart |
| `APP_DEBUG` | `false` | `true` turns on PHP `display_errors` and adds the raw database error text to the "Database setup failed" page. Leave `false` in production. | web, worker, ping monitor, CLI | per process |
| `CORS_ORIGINS` | empty (no cross-origin access) | Comma-separated list of browser origins allowed to call the API with cookies (for a separately hosted frontend in development). The installer sets it to the app's own URL. | web | next request |
| `TRUSTED_PROXIES` | empty (the connection's own address is the client) | Comma-separated addresses or CIDRs (IPv4 or IPv6) of reverse proxies in front of ROXIPAM. Only from these is `X-Forwarded-For` read (right to left, skipping trusted hops) and `X-Forwarded-Host` accepted. Leave it empty when nginx or Apache on the same host serves PHP; never list addresses you do not control. The client address is what the audit log records and what sign-in throttling and the agent lockout count. | web | next request |
| `TENANT_GUARD` | `enforce` | Safety net for multi-tenancy. `enforce` refuses any SQL statement that is not tied to the current tenant and logs it to `storage/logs/tenant-guard.log`. `log` only logs and lets the statement run: an emergency switch, not a normal setting. Any other value means `enforce`. See [Tenant guard](../developers/tenant-guard.md). | web, worker, ping monitor, CLI | web, worker and ping monitor |

## Sessions and first-run setup

| Name | Default | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `APP_KEY` | empty; `database/migrate.php` and the installer generate it when missing | 32 random bytes, base64 (a `base64:` prefix is accepted). Encrypts users' authenticator-app (TOTP) secrets at rest. Back it up with the database and never change it: without it TOTP codes stop working (recovery codes and passkeys still do). Without a key, setting up an authenticator app answers 503. See [Account security](../guides/account-security.md). | web, CLI | next request |
| `SESSION_LIFETIME` | `86400` (24 h) | How long a sign-in lasts, in seconds (at least 60). The login cookie expires after it, and the server also ends the session that long after its sign-in, however active it was. An organisation can set a shorter limit for its own users (**Settings > Sign-in Policy**). How long PHP keeps an idle session's file is PHP's own `session.gc_maxlifetime`. | web | next request |
| `SESSION_COOKIE` | `roxy_ipam_sid` | Name of the session cookie. Changing it logs everyone out. | web | next request |
| `SETUP_TOKEN` | empty | When set, the first-run page `/setup` asks for this value before it creates the first admin. Useful when the server is reachable from the internet before you have logged in. Has no effect once an admin exists. See [First login](../getting-started/first-login.md). | web | next request |

## Database

| Name | Default | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `DB_HOST` | `127.0.0.1` | MySQL/MariaDB host. Docker Compose overrides it to `db`. | web, worker, ping monitor, CLI | all |
| `DB_PORT` | `3306` | Database port. Docker Compose overrides it to `3306`. | same | all |
| `DB_DATABASE` | `roxy_ipam` | Database name. Created automatically on first start if the database user is allowed to. | same | all |
| `DB_USERNAME` | `root` | Database user. The code default is `root`; `.env.example` and the installer use a dedicated `roxy_ipam` user. | same | all |
| `DB_PASSWORD` | empty | Database password. | same | all |
| `DB_CHARSET` | `utf8mb4` | Connection character set. Leave it alone. | same | all |

## Scanner tools (main server)

| Name | Default | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `NMAP_PATH` | `/usr/bin/nmap` | Path to `nmap`. | worker, agent | worker / agent |
| `SUDO_PATH` | `/usr/bin/sudo` | Path to `sudo`, used by domain auto-provisioning. (`NMAP_SUDO` is gone: nmap never runs through sudo, and the setting is ignored with a log line. Remove it.) | web | next request |
| `PING_PATH` | `/bin/ping` | Path to `ping`, used for the scanner's ICMP check and by the ping monitor. | worker, agent, ping monitor | each |
| `MTR_PATH` | `/usr/bin/mtr` | Path to `mtr`, used by the traceroute network tool. | web | next request |
| `NMAP_SERVICES` | empty | Optional path to nmap's `nmap-services` file. Only used to work out which ports a "Top 100"/"Top 1000" custom scan covered (for exposure "closed from outside" logic). If empty, ROXIPAM looks next to `NMAP_PATH`, then in `/usr/share/nmap/` and `/usr/local/share/nmap/`. | worker, web | each |
| `SCAN_CHUNK_SIZE` | `16` | How many IPs go into one nmap run. Also sent to scanner nodes with each assignment (the node uses the server's value, not its own). | worker, web | worker restart; web next request |
| `WORKER_POLL_SECONDS` | `5` (minimum 2) | How often the worker checks the scan queue. | worker | worker |
| `STUCK_SCAN_TIMEOUT_MIN` | `30` (minimum 1) | A single-node scan still pending or running after this many minutes is marked failed. For multi-node scans it applies per node: an assignment that is not claimed, or sends no progress, for this long is timed out. | worker | worker |
| `MAX_SUBNET_HOSTS` | `65536` (a `/16` fits, a `/15` does not) | The most addresses one subnet, scan target or multi-node scan may expand to. A larger CIDR is refused before anything is stored or allocated: creating the subnet or starting the scan answers 400 with the size and this setting's name, and a worker never expands one. Raise it only with the PHP `memory_limit` and database room for one row per address (about 100 bytes of PHP memory per address while a scan runs). | web, worker | web: next request; worker: restart |
| `AGENT_ONLINE_SECONDS` | `90` (minimum 30) | A scanner node shows as online on the Scanners page if it sent a heartbeat within this many seconds. (Automatic scans use a separate fixed 10-minute window.) | web | next request |

## Scanner node deploys over SSH

Used by **Scanners > Deploy**. See [Scanner nodes](../guides/scanner-nodes.md).

| Name | Default | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `DEPLOY_SECRET_KEY` | empty | 32 random bytes, base64. Encrypts SSH credentials you choose to "Remember for redeploys", the API credentials of every Virtualizor server, the API tokens of Proxmox VE servers and the SMTP relay's password (servers are added on their pages and stored in the database only; see [Virtualizor](../guides/virtualizor.md#rotating-the-encryption-key) for rotating this key). Empty (or not exactly 32 bytes) means those features are off: no Virtualizor or Proxmox VE server can be added or synced. Generate one with `php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'`. Back it up separately from database dumps: losing it makes stored credentials unreadable. Needs the PHP `sodium` extension. | web, deploy runner, worker | web: next request; worker restart |
| `PHP_CLI_PATH` | auto | PHP command-line binary used to start `bin/deploy.php` from the web app. When empty: the running PHP if it is the CLI, else `php` next to it, `/usr/bin/php`, `/usr/local/bin/php`. | web | next request |
| `TAILSCALE_PATH` | auto | `tailscale` binary for tailnet address detection and Tailscale SSH deploys. When empty it is searched in `PATH`, `/usr/bin`, `/usr/local/bin`, `/usr/sbin`. | web, deploy runner | next request |
| `DEPLOY_HEARTBEAT_TIMEOUT` | `120` (minimum 30) | Seconds a deploy waits for the newly installed agent's first heartbeat. | deploy runner | next deploy |
| `DEPLOY_SCRIPT_TIMEOUT` | `900` (minimum 120) | Seconds the remote install script may run. | deploy runner | next deploy |

## Mail

The relay itself is set in the app (**System > Mail**, see [Mail](../operations/mail.md)); its password needs `DEPLOY_SECRET_KEY`.

| Name | Default | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `MAIL_TIMEOUT` | `15` (clamped 1 to 60) | Seconds one message may take from connecting to the relay to its last answer, TLS and sign-in included. The request that sends it waits at most this long. | web | next request |
| `TENANT_SMTP_ALLOWED_NETWORKS` | empty (public mail servers only) | Comma-separated CIDRs where an organisation's own SMTP relay may be although they are loopback or private (RFC 1918, CGNAT/Tailscale, ULA), for example `10.20.0.25/32` for an internal relay all organisations share. Link-local and cloud metadata addresses are refused whatever this says. Leave it empty unless every organisation admin may use that relay: anything listed here can be reached by them. The Main SMTP is not limited. See [Mail](../operations/mail.md#where-an-organisations-relay-may-be). | web | next request |
| `TENANT_SMTP_ALLOWED_PORTS` | `25,465,587,2525` | Ports an organisation's own SMTP relay may use; `*` allows any. | web | next request |

## Single sign-on

Providers are set up in the app (**Settings > Single sign-on**, see [Single sign-on](../guides/single-sign-on.md)); their client secrets need `DEPLOY_SECRET_KEY`.

| Name | Default | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `OIDC_ALLOWED_NETWORKS` | empty (public servers only) | Comma-separated CIDRs where an identity provider may be although they are loopback or private, for example `10.20.0.30/32` for an internal Keycloak. Every organisation's admins can then point a provider there. Link-local and cloud metadata addresses are refused whatever this says. | web | next request |

## Notification webhooks

Where an organisation's [notification webhook](../guides/notifications.md#webhook) may point. The URL itself is set in the app; storing it needs `DEPLOY_SECRET_KEY`.

| Name | Default | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `NOTIFY_WEBHOOK_ALLOWED_NETWORKS` | empty (public HTTPS hosts only) | Comma-separated CIDRs a webhook may reach although they are loopback or private (RFC 1918, CGNAT/Tailscale, ULA), for example `10.20.0.30/32` for an internal chat server. Private addresses listed here also accept `http://`. Link-local and cloud metadata addresses are refused whatever this says. Every organisation's admins can post to anything listed here. | web, worker | next request; restart the worker |
| `NOTIFY_WEBHOOK_ALLOWED_PORTS` | `443,8443` | Ports a webhook may use; `*` allows any. | web, worker | next request; restart the worker |

## Proxmox VE

See [Proxmox VE guide](../guides/proxmox.md). Servers are added in the UI only (needs `DEPLOY_SECRET_KEY`); these settings tune every server.

| Name | Default | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `PROXMOX_TIMEOUT` | `15` (clamped 2 to 120) | Seconds each Proxmox API call may take (connecting at most 10 of them). A read that times out, fails to connect, comes back cut off or answers 5xx is retried once. | web, worker | web next request; worker restart |
| `PROXMOX_MAX_GUESTS` | `2000` (clamped 1 to 20000) | Guests read per server per sync. More guests than this marks the server's sync incomplete, so stale links are not reconciled. | web, worker | as above |
| `PROXMOX_CA_FILE` | empty | A PEM file of CA certificates to verify Proxmox servers against when their **Verify the TLS certificate** box is on (for example your own CA). Empty uses the system CA store. | web, worker | as above |

## Hypervisor integrations

These apply to every Virtualizor and Proxmox VE server. See [Hypervisor security](../developers/hypervisor-security.md) for why each exists.

| Name | Default | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `HYPERVISOR_ALLOWED_NETWORKS` | empty (any address not refused below) | Comma-separated CIDRs (IPv4 or IPv6). When set, ROXIPAM connects to a hypervisor only if every address its host resolves to is inside one of them. Loopback, link-local, cloud metadata, multicast and reserved addresses are refused whatever this says. | web, worker | web next request; worker restart |
| `HYPERVISOR_ALLOWED_PORTS` | empty (any port) | Comma-separated ports a Proxmox server may use (Virtualizor is always 4085, so list it too when you set this). | web, worker | as above |
| `HYPERVISOR_ALLOW_LOOPBACK` | `false` | `true` allows hypervisors on this server itself (`127.0.0.0/8`, `::1`, `localhost`), for an SSH tunnel or the test suites. | web, worker | as above |
| `HYPERVISOR_MAX_RESPONSE_MB` | `16` (clamped 1 to 256) | Largest API answer accepted; a larger one fails that request. Raise it only for very large Proxmox clusters. | web, worker | as above |
| `HYPERVISOR_STATS_CACHE` | `20` (clamped 5 to 300) | Seconds a guest's detail figures are reused before the hypervisor is asked again. Raising it lowers the load on the hypervisors when many people watch the same guests. | web | next request |
| `HYPERVISOR_SYNC_BUDGET` | `600` (clamped 30 to 7200) | Seconds one server's sync may spend talking to it. Past it the remaining requests are not sent and the sync is incomplete. | web, worker | as above |

## Domain auto-provisioning

One-click nginx + Let's Encrypt for tenant domains. See [Branding and domains](../guides/branding-and-domains.md).

| Name | Default | What it does | Read by | Restart needed |
|---|---|---|---|---|
| `PROVISION_ENABLED` | `false` | Master switch. Only the value `true` enables it. | web | next request |
| `PROVISION_WEBROOT` | `/var/www/ipam/public` | The app's document root, written into generated nginx server blocks. The helper requires a root-owned directory holding `index.php`. | web | next request |
| `PROVISION_FPM` | `unix:/run/php/php8.3-fpm.sock` | `fastcgi_pass` target in generated configs: `unix:/run/...sock` (or `/var/run/...`) or `127.0.0.1:<port>`. | web | next request |
| `PROVISION_LE_EMAIL` | empty | Email certbot registers with. Empty registers without an email. | web | next request |
| `PROVISION_HELPER` | `<install dir>/bin/provision-domain.sh` | Absolute path of the root helper. Must match the sudoers rule exactly. | web | next request |
| `PROVISION_LISTEN_ADDR` | auto-detect | IPv4 address generated server blocks `listen` on. Empty: detected from your existing nginx sites (`/etc/nginx/sites-enabled`, `/etc/nginx/conf.d`). | web | next request |
| `PROVISION_LISTEN_ADDR6` | auto-detect | Same for IPv6. | web | next request |

## Scanner node agent (`/etc/roxipam-agent.env`)

These live on the scanner node, not on the main server. The deploy (or the manual install snippet) writes the file with mode 600; systemd loads it with `EnvironmentFile=`. The agent also reads a `.env` in its own directory and, if `AGENT_ENV_FILE` is set, that file first; real environment variables always win.

| Name | Default | What it does | Restart needed |
|---|---|---|---|
| `AGENT_URL` | none (required) | Base URL of the main server, for example `https://ipam.example.com`. Written by the deploy. | agent |
| `AGENT_TOKEN` | none (required) | The node token (`rxa_...`). Without `AGENT_URL` and `AGENT_TOKEN` the agent exits with code 2. | agent |
| `AGENT_POLL_SECONDS` | `10` (minimum 2) | Seconds between polls when there is no work. | agent |
| `AGENT_RESULT_RETRY_MINUTES` | `30` (minimum 1) | How long the agent keeps retrying to post results while the server is unreachable. | agent |
| `AGENT_AUTO_UPDATE` | `true` | `false` stops the node from updating itself to the server's agent version. | agent |
| `AGENT_ENV_FILE` | unset | Path of an extra env file to read (set as a real environment variable). | agent |
| `NMAP_PATH` | `/usr/bin/nmap` | Same as on the server. A privileged deploy sets it to the agent's own raw-socket copy of nmap. | agent |
| `PING_PATH` | `/bin/ping` | Same as on the server. | agent |
| `NMAP_SERVICES` | empty | Same as on the server. | agent |

A redeploy rewrites `AGENT_URL` and `AGENT_TOKEN`, adds `AGENT_POLL_SECONDS=10` if missing, and keeps your other lines.

## Docker Compose only

These are read by `docker-compose.yml`, not by the PHP code.

| Name | Default | What it does |
|---|---|---|
| `APP_PORT` | `8080` | Host port the `app` container is published on. |
| `DB_ROOT_PASSWORD` | `change-me-root` | Root password of the bundled MariaDB container. |
| `DB_DATABASE`, `DB_USERNAME`, `DB_PASSWORD` | `roxy_ipam`, `roxy_ipam`, `change-me` | Also used by Compose to create the database and user. |

Compose sets `DB_HOST=db` and `DB_PORT=3306` in each service's `environment:`, which overrides `.env`. See [Docker Compose](../operations/docker-compose.md).

## Advanced: .env.example versus the code

Keys in `.env.example` (or written by `install.sh`) that **no PHP code reads**:

| Key | Notes |
|---|---|
| `APP_ENV` | Not read anywhere. Harmless. |
| `SESSION_SECRET` | Not read anywhere. PHP sessions use random session ids; nothing is signed with this value. `install.sh` still generates one. |
| `APP_PORT` | Only used by `docker-compose.yml` (host port), not by the app. |

Keys the code reads that **`.env.example` does not list**:

| Key | Notes |
|---|---|
| `NMAP_SERVICES` | Optional nmap-services path (see above). |
| `AGENT_ENV_FILE` | Agent only. |
| `DB_ROOT_PASSWORD` | Compose only. |

Variables the code reads from the web server itself (not configuration): `HTTP_HOST` (picks the tenant, see [Tenants](../guides/tenants.md)), `HTTP_X_FORWARDED_FOR` / `REMOTE_ADDR` (client IP for audit and rate limits), `HTTP_ORIGIN` (CORS), `HTTP_AUTHORIZATION` / `REDIRECT_HTTP_AUTHORIZATION` (agent token).

Installer-only variables such as `ROXIPAM_DOMAIN` or `ROXIPAM_ADMIN_USER` are documented in the [installer reference](installer.md).

## Console relay

Read by the console relay (`bin/console-relay.php`, service `ipam-console-relay`) and, for the first two, by the web app's Console button. Restart the relay after a change (`sudo systemctl restart ipam-console-relay`). See [Proxmox VE, Console](../guides/proxmox.md#console) and [Virtualizor, Console](../guides/virtualizor.md#console).

| Variable | Default | What it does |
|---|---|---|
| `CONSOLE_RELAY` | `on` | `off` turns the relay off: it exits at start, and the Console button opens the guest's page in Proxmox. |
| `CONSOLE_RELAY_LISTEN` | `127.0.0.1:8095` | Where the relay listens. Loopback only (`127.x.x.x:port` or `[::1]:port`); anything else turns the relay off. Keep it equal to the `proxy_pass` port of the nginx block. |
| `CONSOLE_RELAY_RECHECK` | `10` (1 to 300) | Seconds between the re-checks of an open console (session, role, switch, guest). |
| `CONSOLE_RELAY_MAX_FRAME` | `1048576` | Largest websocket frame, in bytes, the relay accepts from a browser. |
| `CONSOLE_RELAY_MAX_SESSIONS` | `20` | Consoles open at once; more get `503`. |
| `CONSOLE_RELAY_MAX_SECONDS` | `28800` | Longest a console stays open (8 h). |
