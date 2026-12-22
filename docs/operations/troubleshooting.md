# Troubleshooting

Fixes for the problems people hit most, where the logs are, and the emergency switch for tenant-guard errors. Start with [Where to look](#where-to-look) if your problem is not listed.

## Where to look

| What | Command or file |
|---|---|
| Everything at a glance | **Administration → Health** (`/health`): last worker and ping monitor runs, queues, disk, database, scanner nodes and warnings. See [Health](../guides/health.md). |
| Scan worker | `journalctl -u ipam-worker -f` (Docker: `docker compose logs -f worker`) |
| Ping monitor | `journalctl -u ipam-ping-monitor -f` |
| Console relay | `journalctl -u ipam-console-relay -f` |
| Web app errors | the PHP-FPM log (`/var/log/php8.3-fpm.log`) and nginx's `/var/log/nginx/ipam.app-error.log` |
| Database upgrades | `storage/logs/schema.log` in the install folder |
| Tenant guard | `storage/logs/tenant-guard.log` |
| A scanner node | on the node: `journalctl -u roxipam-agent -f`; in the app: the Scanners page (Transport, Version, errors) |
| A node deploy | the deploy dialog's log (Scanners → Deploy) |
| Who did what | Administration → Audit Log |

Check that the services run:

```bash
systemctl status ipam-worker ipam-ping-monitor ipam-console-relay php8.3-fpm nginx mariadb
```

For more detail in error responses while debugging, set `APP_DEBUG=true` in `.env` and restart PHP-FPM. Turn it off again afterwards.

## Health page warnings

Open **Administration → Health** (admins and operators) before reading logs: it shows the last run of the scan worker and ping monitor, their stale thresholds, queue counts, scanner nodes, disk and database size, schema version and uptime. Each warning code names what to check:

| Warning | First thing to check |
|---|---|
| `worker_never`, `worker_stale` | `systemctl status ipam-worker`. The threshold is on **Settings → Health** (default 60 seconds; the worker beats every loop, 5 seconds by default). |
| `ping_monitor_never`, `ping_monitor_stale` | `systemctl status ipam-ping-monitor`, and **Settings → Ping Monitor → Enable ping monitoring** if you expect alerts. Threshold on **Settings → Health** (default 60 seconds). |
| `node_offline` | The node's `roxipam-agent` service, its Server URL and token; see [Scanner nodes](../guides/scanner-nodes.md). |
| `agent_queue_stuck` | A pending remote agent task has waited more than 10 minutes: the nodes may be offline or unable to claim work. |
| `deploy_stuck` | A pending or running SSH deploy is older than 30 minutes: read its log on the Scanners page; restarting PHP-FPM mid-deploy kills it. |
| `disk_low` | Under 500 MB or 10% free on the install disk: clear `storage/logs` or enlarge the disk. |
| `schema_mismatch` | Run `sudo -u www-data php database/migrate.php` and read `storage/logs/schema.log`. |

The page is read-only and shows no tokens, credentials or addresses. See [Health](../guides/health.md) for every panel and the [API reference](../reference/api.md#health) for the data.

## Installing and signing in

**The installer says "An earlier apt or dpkg run was interrupted".** A previous `apt` run (often an unattended upgrade cut off by a reboot) left packages unpacked or half-configured; `dpkg -l | grep -v '^ii'` shows them as `iU`, `iF` or `it`. apt cannot install anything until that is finished, so the installer stops before apt with nothing changed. Run `sudo DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confold`, then the installer again. It keeps your config files and restarts the PHP-FPM services it configures, so the sites they serve pause for a moment.

**The installer picked the wrong PHP version.** On an existing install it uses the PHP that serves the app: the `fastcgi_pass` socket of its nginx site, then the running PHP-FPM whose pool serves it, then the newest installed `phpX.Y-fpm`. The pre-flight list and `--dry-run` show the version and its source. To switch on purpose, pass `--php-version X.Y`. See [Which PHP](../reference/installer.md#which-php).

**Every page shows a setup page with SQL on it.** The app could not create its database (the database user lacks the right). Run the SQL it shows as the MySQL root user (`sudo mysql`), then reload. The password is never shown on that page.

**"The database is being upgraded; retry in a few seconds" / 503.** Another process is migrating the schema after an update. Wait; it normally takes seconds. If it lasts, look at `storage/logs/schema.log` and run `sudo -u www-data php database/migrate.php` to see the error.

**"Invalid credentials" with the right password.** You are probably on another tenant's address: users can only sign in at their own tenant's domains (or, for the default tenant, the server's IP). Try your tenant's domain. See [Tenants](../guides/tenants.md).

**"Too many attempts. Try again in N minute(s)."** Five wrong passwords for one username from one address, or 30 from one address for any usernames, within 15 minutes pause sign-in there for 15 minutes; other addresses are not affected. Two-factor codes and passkeys have their own limits (5 per user and address, 20 per address). See [Account security](../guides/account-security.md).

**"This organisation is suspended."** A super-admin suspended your tenant (Platform → Tenants → Resume).

**Lost the only admin password.** See [First login → Locked out](../getting-started/first-login.md#locked-out).

## Scans

### Scans stay *Pending*

Scans are run by the worker service, not the web page.

1. Open **Administration → Health**: the scan worker warning and the Scan queue show whether the worker is running and how many jobs wait. Then `systemctl status ipam-worker`. If it is not running: `sudo systemctl enable --now ipam-worker` and read `journalctl -u ipam-worker`.
2. Docker with the worker on the host network: it cannot reach the database as `db`; see [Docker Compose](docker-compose.md#scanning-your-lan-from-a-container).
3. The worker runs a limited number of scans at once (3 by default, Platform → System). Others wait their turn.
4. A multi-node scan waits for every node. Offline nodes time out after `STUCK_SCAN_TIMEOUT_MIN` (30 minutes).

### "No scanner available: ask an administrator to share a node"

This tenant has no usable scanner node (its `local` node is missing or was moved). A super-admin can share a node with every tenant (see [Shared nodes](../guides/scanner-nodes.md#shared-nodes-several-tenants)).

### "Target ... is outside your subnets"

The tenant may only scan its own subnets and pools. Add the range as a subnet first, or have a super-admin turn on **May scan any target** for the tenant.

### "You are not root" / custom scans fail

The custom scan uses a raw-socket option (SYN/ACK/FIN/Null/Xmas, OS detection, ICMP or TCP ping discovery). Give the worker those rights: [Privileged scans](manual-install.md#privileged-scans-syn-os-detection-icmp-ping). On a remote node, use the node's **Privileged scans** switch.

### "nmap exited with code 127" on every scan

The worker's systemd unit gives nmap fewer capabilities than nmap's file capabilities need. `CapabilityBoundingSet` must include every capability set on nmap (`CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE`).

### "NMAP_SUDO is set but no longer used" in the log

nmap never runs through sudo any more (a sudoers rule for nmap is root for the web user). Remove `NMAP_SUDO` from `.env` and `/etc/sudoers.d/ipam-nmap`, and give nmap file capabilities instead: [Privileged scans](manual-install.md#privileged-scans-syn-os-detection-icmp-ping). Running the installer again (`--repair`) does both for an install it made.

### "nmap could not open raw sockets on this node" in a scan's output

A custom scan asked for a raw-socket option, nmap could not open raw sockets, and the chunk ran again as a TCP connect scan. Give nmap its capabilities back (see the previous entries; on a remote node, deploy again with **Privileged scans** on).

### A logo upload is refused: "this SVG was refused because ..."

The SVG contains something that could run script or load another document (see [Branding](../guides/branding-and-domains.md)). Export it as a plain SVG (most editors have an "optimized" or "plain" option) or upload a PNG.

### Automatic scans do not run

Both **Enable automatic scans** and an **Auto-scan Interval** other than *Disabled* must be set (Settings → Automation). The daily time is in UTC.

### Everything shows Free after a scan, but hosts are up

The server cannot reach the range (routing, firewall), or the hosts drop everything from it. Try a Traceroute from an IP's page, scan from a [scanner node](../guides/scanner-nodes.md) in another place, or enable RIPE Atlas for a third opinion.

## Scanner nodes

**Node stays offline.** On the node: `systemctl status roxipam-agent` and `journalctl -u roxipam-agent -n 50`. Common causes: the node cannot reach its Server URL (test with `curl -I <url>/login` from the node), a firewall, a wrong or rotated token (redeploy), or five bad tokens from its IP locked it out for 15 minutes.

**"Cannot reach <url>" in red under Transport.** The node tried a new Server URL and it did not answer. It keeps using the old one and retries every ten minutes. Fix the URL or the listener (for a tailnet URL, the [tailnet listener](../guides/scanner-nodes.md#server-url-and-private-transport-tailnet)).

**Deploy fails with `host_key_changed`.** The node's SSH host key differs from the pinned one. If you reinstalled the node, press **Re-trust** and deploy again. If you did not, find out why before trusting it.

**Deploy fails with `tailscale_policy`.** The tailnet policy does not let the main server SSH to the node with action `accept`. The error says what to add.

**Deploy dies halfway.** PHP-FPM was restarted during the deploy (this kills it), or the script ran past `DEPLOY_SCRIPT_TIMEOUT`. Deploy again.

**Version column shows an update error.** The self-update failed and the old version keeps running; it retries after an hour. Details in the node's journal. A redeploy always works.

## Ping monitor and alerts

**No ping alerts.** Check Settings → Ping Monitor is enabled for the tenant, the IP's Ping Monitor switch is on, and `systemctl status ipam-ping-monitor`. **Administration → Health** shows the monitor's last run and warns when it is stale.

**Ping history grows too large or disappears too soon.** Check Settings → Ping Monitor → Ping history retention: keep days (default 30), max rows (default no limit) and automatic pruning. The scan worker runs pruning every 5 minutes; **Prune now** applies the limits immediately. See [Ping history retention](../guides/monitoring-and-tools.md#ping-history-retention).

## Branding and domains

**Logo or favicon does not change.** Your nginx config serves `/logo.png` or `/favicon.ico` as static files. Remove that alias; those paths must go through PHP. Then hard-refresh the browser.

**Phone does not offer to install the app, or the app shows the wrong icon.** Open `/manifest.webmanifest` and `/sw.js` on that domain: the first must answer `application/manifest+json`, the second `application/javascript` with `Cache-Control: no-cache`, and both must come from PHP (an nginx rule that serves `.js` or `.png` files statically breaks them). Installing needs HTTPS. A new icon or name reaches an installed app only when the phone next checks it; reinstall to see it at once. See [Installing it as an app](../guides/branding-and-domains.md#installing-it-as-an-app).

**Wrong branding or tenant on a domain.** The real `Host` header is not reaching PHP. Keep `fastcgi_param HTTP_HOST $host;` (nginx) or `ProxyPreserveHost On` (Apache proxies).

**Provision fails to get a certificate.** DNS must already point at this server and port 80 must be reachable. The domain still works over HTTP; press Provision again once DNS has propagated.

## Virtualizor

**Test or sync fails.** Check the API key's IP restriction includes this server, that the key has the `vs` permission, and that port 4085 is reachable. For a self-signed panel certificate set the system setting `virtualizor_verify_tls` to `false`. **Incomplete** means the page cap was hit (raise `virtualizor_max_pages`). **No API credentials are stored** or **cannot be decrypted**: edit the server and enter the key and password again. See [Virtualizor](../guides/virtualizor.md#troubleshooting).

## Proxmox VE

**Test or sync fails.** The error says what Proxmox answered: a 401 is a wrong token ID or secret, a 403 names the missing privilege and where to grant it, a TLS error means verification is on against Proxmox's self-signed certificate, and "Cannot connect" or "No answer" means port 8006 is not reachable from this server. **Incomplete** means a node was offline or a guest could not be read; nothing is removed or orphaned until a complete sync. See [Proxmox VE](../guides/proxmox.md#troubleshooting).

## Tenant guard errors

ROXIPAM checks every database statement for the current tenant before it runs (see [Tenant guard](../developers/tenant-guard.md)). If a statement is not tied to a tenant, it is refused with a `TenantScopeError`: the request fails with HTTP 500, and the error is written to the PHP error log and to `storage/logs/tenant-guard.log`:

```text
[2026-12-10 05:54:12] TenantScopeError: unscoped subnets at src/Controllers/ExampleController.php:42: SELECT * FROM subnets WHERE id = ?
```

That is a bug in ROXIPAM (or in a local change). Please report it with that line.

### The emergency switch: `TENANT_GUARD=log`

If such an error blocks something you need right now, you can switch the guard from refusing to only logging:

```bash
echo 'TENANT_GUARD=log' | sudo tee -a /var/www/ipam/.env    # check the file ends with a newline first: tail -c1 .env | xxd
sudo systemctl restart php8.3-fpm ipam-worker ipam-ping-monitor ipam-console-relay
```

In `log` mode the statements run as before, and each distinct statement is written **once** to `storage/logs/tenant-guard.log`:

```text
[2026-12-10 05:54:12] src/Controllers/ExampleController.php:42 unscoped subnets: SELECT * FROM subnets WHERE id = ?
```

(Each statement is logged once per call site; delete `storage/cache/tenant-guard/` to log them again.)

This weakens the protection between tenants, so treat it as temporary: report the logged lines, update to a fixed release, then remove the line from `.env` (or set `TENANT_GUARD=enforce`) and restart the same three services.
