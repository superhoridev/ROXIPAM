# Virtualizor integration

Connect ROXIPAM to your [Virtualizor](https://www.virtualizor.com/) hypervisors so every VPS address is filed automatically, with its VPS name, state and usage, and admins get a one-click login into the panel. Optional: skip this page if you do not run Virtualizor. Running Proxmox VE? See [Proxmox VE integration](proxmox.md); both can be used side by side.

![The Virtualizor page](../assets/virtualizor.png)

## What it does

- **Sync:** for each server, ROXIPAM reads the full VPS list from the Virtualizor Admin API and links every VPS IPv4 address to its VPS: VM id, VPS hostname, server and OS are recorded on the address. An address not in ROXIPAM yet is added to whichever subnet contains it; addresses outside every subnet are skipped and counted. An address that moved to another VPS or server is relinked, with the move in its history. An empty hostname is filled from the VPS; a hostname that is already set (by hand or by a scan) is never overwritten.
- **VPS records:** each VPS is stored with its name, hostname, state (running, stopped, suspended, network-suspended, bandwidth-suspended, locked, rescue, unknown), suspend reason, plan, vCPU/RAM/disk, bandwidth used and limit, owner email, OS, IPv6 addresses and prefixes, and live usage. The Virtualizor page lists them per server with All / Running / Stopped / Suspended / Orphaned filters (plus Unknown when any VPS has no power state); an IP's page shows its VPS.
- **Power state and usage:** CPU %, RAM, disk, bandwidth and the last network in/out sample are shown in the **Usage** column and on the IP page. A VPS at 80% of its bandwidth limit is flagged **Near limit** (**Over limit** at 100%). If the panel does not answer this part, the VPS reads **unknown** (never "stopped") and keeps its last sample.
- **IPv6** addresses are kept on the VPS record and shown with it. ROXIPAM's subnets are IPv4-only, so IPv6 is not filed as IPs.
- **Stale links:** after a server returns its **complete** VPS list, addresses still linked to a VPS it no longer reports (deleted VPS, removed IP) follow the **stale policy**:
  - **Flag orphaned for review** (default): the link stays, the address gets an **Orphaned** badge, and the Orphaned filter lists them with **Free** / **Unlink** buttons. **Free** asks the server first and only frees the address when the VPS really no longer exists (see [Setting an address free](ip-addresses.md#setting-an-address-free)); **Unlink** drops the link and keeps the status.
  - **Unlink and mark free.**
  - **Leave linked:** nothing changes (the count shows in the sync result).

  Each change is written to the address's history, each server's batch to the audit log, and one notification summarises the run. A server whose list came back incomplete (a page error, a repeated page, the page cap) is never reconciled, and neither is one that reports zero VPS while addresses are linked to it.
- **Reserved addresses are never changed** by sync: not their status, link or hostname.
- **Ignored address ranges** (Settings > Ignored Address Ranges, see [Proxmox VE integration](proxmox.md#ignored-address-ranges)) filter addresses *read from guests and interfaces*. They never filter the **primary address Virtualizor's Admin API declares for a VPS**: a VPS whose only address is private (say `10.0.0.5`) keeps that real, linked entry, because the API statement is the authority for the VPS rather than a guest's interface list.
- **Scheduled sync:** the worker syncs every **Scheduled sync** minutes (15 by default, `0` = off) in the background, so scans are not held up. A scheduled and a manual sync never overlap (the second is refused with "already running"). Each server's last sync time, result (OK / Incomplete / Failing) and error are shown. A notification fires when a server starts failing and once more when it recovers.
- **Admin SSO:** on an address linked to a VPS, users with `virtualizor` **execute** (admins by default) get a button that opens a Virtualizor admin session in a new tab. It logs you into the panel as the API key's owner, which is why other roles do not get it by default. It opens the panel, not a specific VM. It is the server's **console** feature, so it is only offered when the server's console switch is on (see [Power and console switches](#power-and-console-switches)); otherwise the button opens the panel's login page.
- **Login on a server's row:** the same admin session, straight from the **Servers** list. See [Signing in to the panel](#signing-in-to-the-panel).
- **VPS detail:** click a VPS's hostname (or the chart button on its row) for live usage, a usage chart, power buttons, the console, notes and tags. See [VPS detail](#vps-detail).
- **Open in Virtualizor:** each server row opens the panel's admin page and each VPS row its manage page, in a new tab. You sign in to Virtualizor there; these links carry no credential.
- **Nothing destructive:** ROXIPAM cannot delete, rebuild or reinstall a VPS, change its disks, backups, ISOs or plan, or ask for its VNC password. Its API client refuses any such call before it is sent.

## Allocation, power state and alerts

A sync records which guest holds each address (**allocation**) and each guest's **power state**; it never changes an address's status, which is reachability and belongs to scans and the ping monitor (an address the sync adds starts as In Use). Both are shown as badges apart from the status on the IP list, the IP page and alerts (see [Allocation and guest power](ip-addresses.md#allocation-and-guest-power)), and are read live from the last sync.

Before any offline, recovery or flap alert about a linked address, ROXIPAM reads the guest's power state at that moment, mapped the same way for every provider: `running` (vs_status 1) is **running**; `stopped` (0) and `suspended` (2, or the suspended flag) is **stopped**; anything else is **unknown**. A stopped guest's unreachable address is **expected offline** (no outage, no flap count; one info alert per change if the tenant chose *Notify and mark*), a stopped guest's answering address raises one warning, and a running guest's outage names the guest. Unknown, which includes a failing or incomplete sync of this server (a revoked token or missing permission too) and a state no sync confirmed within two sync intervals plus five minutes, never suppresses an alert. See [Stopped guests and guest power](notifications.md#stopped-guests-and-guest-power).

**Setting a linked address free asks Virtualizor first.** ROXIPAM reads the VPS's power state (`act=vs&vs_status=<id>`): running (1) refuses the change, stopped (0) or suspended (2) keeps the address as offline, and anything else is refused. A VPS with no status entry is looked up in the full VPS list: it counts as gone, and the address is freed, only when it is absent from a **complete** list. No power, edit or delete call is ever sent. See [Setting an address free](ip-addresses.md#setting-an-address-free).

## Setup

1. In the Virtualizor master admin panel, go to **Configuration → API Credentials** (or **Server Info** on older builds) and create an **Admin API** key and password.
2. Give the key these permissions: `vs` (List Virtual Servers) for sync and the live figures, `sso` (Single Sign On) for the **Login** and SSO buttons, and `vnc` (Launch VNC) for the relayed console. Virtualizor grants these to the API key's admin user, so that user must have **Launch VNC** (its user/API key permissions in the admin panel); for the console, VNC must also be enabled for the VPS itself. If your Virtualizor version restricts keys per action, also allow the VPS statistics call (`vps_stats`) for the usage chart, and starting, stopping, restarting and powering off VPS for the power buttons. Leave out the ones whose feature you do not want.
3. If the key has an **IP restriction**, add the ROXIPAM server's outgoing IP, or every call is rejected.
4. Make sure `DEPLOY_SECRET_KEY` is set in `.env` (the installer generates one; by hand: `php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'`). It encrypts the API credentials, so without it the **Add Server** button is disabled and the page says why.
5. On the Virtualizor page press **Add Server**, enter a name, the host and the key/password, press **Test** (it says how many VPS the API returned), then **Add**.

The name is the label shown in the app and stored as the server each address belongs to. The host is the hostname or IP the panel is reached at (`https://` and the port are stripped); ROXIPAM always uses HTTPS on port **4085** (the Admin API port, not the end-user API on 4083). Servers belong to the [tenant](tenants.md) you add them in.

Servers can be edited, tested and removed on the same page. Set the sync interval and stale policy under **Servers** there too.

Power controls and console access start **off** on a new server: see [Power and console switches](#power-and-console-switches).

### How the credentials are stored

Servers live only in the database (`virtualizor_servers`); nothing about them is read from `.env`. The API key and password are encrypted with `DEPLOY_SECRET_KEY` (XChaCha20-Poly1305), bound to the server's id and host, and never shown again: a copy pasted onto another server row, or a host changed in the database, no longer opens. Changing the host in the app asks for the key and password again; a name-only edit keeps them. Back up `DEPLOY_SECRET_KEY` apart from your database dumps ([backups](../operations/backups.md)).

A server that shows **no API credentials are stored for this server** (for example one that came from `.env` before the upgrade described in [upgrading](../operations/upgrading.md#moving-virtualizor-servers-from-env-to-the-app)) keeps its VPS records and IP links; edit it and enter the key and password to bring it back.

### Rotating the encryption key

There is no re-encryption step: a new key makes every stored credential unreadable until it is entered again.

1. Have each panel's Admin API key and password at hand (create a new key pair in Virtualizor if you no longer have them).
2. Generate a new key (`php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'`), replace `DEPLOY_SECRET_KEY` in `.env`, and restart PHP-FPM (or the container) and the worker.
3. Every server now shows **stored credentials cannot be decrypted** and its syncs fail. Press **Edit** on each, enter the key and password, **Test**, **Save**. Their VPS records and IP links are kept.

The same key also encrypts remembered [scanner deploy credentials](scanner-nodes.md); they stop opening too, so enter them again on the next redeploy.

## VPS detail

Click a VPS's hostname on the Virtualizor page (or the chart button at the end of its row). Each row also has a console button with the same rule as the panel's; on a phone each VPS is a card with labelled buttons (**Stats & power**, **Console** or **Console off** with the reason, **Open in Virtualizor**). The panel shows:

- **State**, and whether the figures are live, from the cache (with their age), or from the last sync because the live read failed.
- **CPU**, **memory** and **disk** use, the last **network** in/out sample and the month's **bandwidth** against its limit, from `act=vs&vs_status=<id>`.
- **Usage over time:** CPU, memory or network for the last hour, day or week, from `act=vps_stats` (Virtualizor's own samples, about every 5 minutes; the chart thins them to at most 240 points).
- **Addresses**, then **power**, **console**, **tags** and **notes**.

Virtualizor does not report uptime through the Admin API; the panel says so instead of showing a zero. Each open makes at most two requests, cached for 20 seconds (`HYPERVISOR_STATS_CACHE`), and each user can make 30 reads that reach the panel per minute.

## Power and console switches

Each server has two switches in its settings (**Edit** on the server's row): **Power controls** and **Console access**. **Both are off on every newly added server, and on every existing server after the upgrade to this release.** An admin turns each one on per server. While a switch is off the VPS panel shows the control as locked with the reason, and the API answers 403 before anything is sent to the panel. Turning a switch on or off is audited.

Because **Login** on a server's row and the IP page's **Admin SSO** button open the same admin session as the console, they follow the console switch too: an install that used SSO before must turn **Console access** on again for those servers.

## Signing in to the panel

**Login** on a server's row opens that server's Virtualizor admin panel in a new tab, already signed in as the API key's owner. **Admin SSO** on an address does the same for the server that address belongs to. Both need `virtualizor` **execute** and the server's **Console access** switch.

ROXIPAM asks the panel for a session (`act=sso`) and opens it only when it is an HTTPS link on that same server. The link is never stored or logged; the audit log records who asked, for which server, and whether a session was handed out (`virtualizor.server.sso` for a row, `virtualizor.sso` for an address).

When there is no session, the panel's login page opens instead and the message says why:

- **Console access is turned off:** turn it on under **Edit** on the server's row.
- **Virtualizor handed out no admin session:** usually the API key lacks the `sso` permission (see [Setup](#setup)). An unreachable panel gives the same message; press **Test** to tell them apart.
- **Stored credentials cannot be decrypted**, or none are stored: edit the server and enter them again.

**Open in Virtualizor** (the arrow icon next to it) is the plain link: no session, you sign in yourself. Proxmox VE has no such button, [because its API tokens cannot open a web session](proxmox.md#open-in-proxmox).

## Power actions

From a VPS's panel (users with `virtualizor` **execute**, on a server whose power switch is on):

| Button | Virtualizor call | What happens |
|---|---|---|
| Start | `act=vs&action=start` | Starts the VPS. |
| Shut down | `act=vs&action=stop` | Asks the VPS to shut down. Asks for confirmation. |
| Reboot | `act=vs&action=restart` | Restarts the VPS. Asks for confirmation. |
| Stop | `act=vs&action=poweroff` | Powers the VPS off immediately. Asks for confirmation. |

ROXIPAM counts an action as done only when the panel answers with `done`, then records the new state; anything else is reported as failed and changes nothing. Every attempt is audited (`virtualizor.vps.<action>`, with the user, VPS, server and outcome). One action per VPS every 10 seconds.

## Console

**Open console** on a VPS's panel, or **Console** on its row (users with `virtualizor` **execute**, on a server whose console switch is on, for a VPS Virtualizor still reports), opens the VPS's VNC console in a new tab **on ROXIPAM's own address**, with no Virtualizor login: the same console relay and page as [Proxmox's](proxmox.md#console) carry it. The tab shows the VPS's screen and the keys a phone lacks (**Keyboard**, **Esc**, **Tab**, **Ctrl+Alt+Del**, **Full screen**, **Disconnect**; on a phone they fold behind **Controls**). There are no power or configuration buttons in it.

When the relay cannot be used (it is not installed or not running, or the VPS is a container: OpenVZ, Virtuozzo containers or LXC have no VNC; Virtuozzo KVM is a VM and is relayed), the button falls back to what it did before: a Virtualizor admin session (SSO) on that panel in a new tab, without a link back to ROXIPAM (`noopener`), and says why. From there, open the VPS and its VNC console. The SSO link is used once and never stored or logged.

### How Virtualizor's console is reached

Virtualizor's Admin API **Launch VNC** call (`act=vnc&novnc=<vpsid>`, see [Virtualizor's API docs](https://www.virtualizor.com/docs/admin/api/vnc)) returns the host and port of the VPS's VNC server (QEMU's, `59xx`) and its VNC password. Its own browser console is noVNC behind a websocket on the panel's SSL ports 4083/4085 (nginx there proxies to websockify on the master or on the VPS's node, see [Virtualizor's noVNC guide](https://www.virtualizor.com/docs/admin/novnc)); that websocket needs no Virtualizor session, only the VNC password inside the VNC handshake. So the relay never needs an SSO session:

```mermaid
sequenceDiagram
    participant B as Browser (ROXIPAM session)
    participant R as Console relay
    participant V as Virtualizor (port 4085)
    participant Q as VPS's VNC server
    B->>R: websocket /console-relay/virtualizor/<id>, session cookie, Origin
    R->>R: session, role, tenant, console switch, VPS, rate limit
    R->>V: act=vnc&novnc=<vpsid> (API key, server-side)
    V-->>R: VNC host, port, password
    R->>V: wss://<server>:4085/novnc/?virttoken=<vpsid>
    V->>Q: websockify
    R->>Q: RFB handshake, VNC password
    R-->>B: RFB session (no password), screen and keys both ways
```

- **First**, the relay opens Virtualizor's noVNC websocket on the server you added (port 4085, TLS, with the server's TLS setting). This needs **noVNC enabled** in Virtualizor (**Settings → Master Settings → Enable noVNC**). For a VPS on a slave node, turn on **Master Proxy Only** there, so the master's websocket reaches every node.
- **Otherwise** (noVNC off, absent or refused), it connects to the VNC port itself, but only when Virtualizor reports that port on an address the server's own host resolves to. A VNC port on another node of a cluster is never dialled, and a port outside 5900-65535 is refused. That connection is plain VNC (the password exchange is a challenge, the screen is not encrypted), so prefer noVNC over the internet. The `/novnc/?virttoken=<vpsid>` websocket path is **optional**: it comes from Virtualizor's nginx/websockify setup (or a third-party module) and some installs answer 404 on it on both 4083 and 4085; the relay then falls back to the direct VNC port, which may be the only route available, as long as that port is reachable from ROXIPAM on the server's own address.
- The relay asks for the VNC details afresh on every connection. The API key, its pass and the VNC password stay in the relay process: never in the browser, the page, logs, audit rows or error text. If anything Virtualizor sends carries one of them, the session ends instead.
- Each connection is checked like the button (a ROXIPAM session in this tenant, `virtualizor` **execute**, the console switch, a VPS still reported, the egress policy and the action rate limit) and again every `CONSOLE_RELAY_RECHECK` seconds: signing out, turning the switch off or revoking the role ends an open console. The audit log gets `virtualizor.vps.console.denied`, or `.open` (with `upstream`: `novnc` or `vnc`) and `.close`. The `.denied` line carries the same scrubbed reason the console page shows.
- Through the relay, anyone who can open a console in ROXIPAM reaches the VPS's screen without Virtualizor's login; Virtualizor sees only an API call by the key's owner. Turn the console switch off where that is not acceptable, or set `CONSOLE_RELAY=off`.
- The Admin API key's user needs the **Launch VNC** (`vnc`) permission for this, in addition to `sso` for the fallback. Grant it in Virtualizor's admin panel under the API key user's permissions (API Credentials); ROXIPAM never changes the VNC password.

### What the panel shows for each console failure

- **Launch VNC missing:** Virtualizor answers `act=vnc` with HTTP 200 and a page like `{"title":"Access Denied","fatal_error_text":"You do not have enough access privileges for this page."}` because the API key's admin user lacks Launch VNC. The console page (and the `virtualizor.vps.console.denied` audit line) shows `Grant Launch VNC in Virtualizor admin (API key user permissions): "<server message>"`, quoting the server message with any credentials scrubbed. Grant **Launch VNC** to the API key's user in Virtualizor's admin panel, then open the console again.
- **VNC not enabled for the VPS:** a clean `act=vnc` success with an empty `info` block shows `the vnc answer has no VNC details (is VNC enabled for this VPS?)`. Enable the VNC console for that VPS in Virtualizor (or check that its plan/OS offers one); the "is VNC enabled" wording is used only for this answer.
- **noVNC absent or refusing:** a 404/403/off answer on `/novnc/?virttoken=<vpsid>` is not fatal: the relay tries the VPS's VNC port next. If that port is on another cluster node the page says `Its VNC port is on another host, which the relay does not dial.`; if it does not answer, `Its VNC port does not answer either.`. VNC details without a usable host, port or password show `the vnc answer has no usable VNC port or host`.
- **Other Virtualizor failures** (connection, TLS, API error, HTTP status) show `Virtualizor did not hand out the console: ...` with the scrubbed reason; a container VPS, the relay being off or not running, or the console switch being off are explained on the button/page and fall back to the SSO session or the VPS page.

## Notes and tags

On a VPS's panel (users with `virtualizor` **write**): notes (up to 8 KiB) and tags (up to 16, each up to 32 characters of letters, digits and `_ - + .`). They are **kept in ROXIPAM only**: Virtualizor is not changed, because its only way to set them (`editvs`) can also change the VPS's resources, and ROXIPAM never sends it. Every change is audited (for notes, the size, not the text). Tags also show on the VPS's row.

## Security notes

- **Least privilege:** give the Admin API key only `vs` (List Virtual Servers), plus the statistics call for the chart. Add the power permissions, `vnc` and `sso` only if you want power buttons, the console and the Login and SSO buttons: an SSO session is a full admin session as the key's owner, and `vnc` hands out the VNC password (to the relay only). Turn on the key's **IP restriction** with the ROXIPAM server's outgoing address, so a leaked key cannot be used from anywhere else.
- **The credentials travel in the URL.** Virtualizor's Admin API accepts the key and password only as query parameters. ROXIPAM never logs or shows those URLs, but the panel's own web server logs them, and so does any TLS-terminating proxy in front of it. Keep those logs as private as the key, and keep port 4085 reachable only from ROXIPAM's address.
- **TLS:** the panel ships a self-signed certificate, so many installs set `virtualizor_verify_tls` to `false`. With verification off, anyone who can intercept traffic between ROXIPAM and the panel can read the key and password. Use a management network or VPN, or give the panel a trusted certificate and leave verification on.
- **What ROXIPAM will connect to:** HTTPS on port 4085, with no redirects (the console relay also opens a websocket there, and, when noVNC is off, the VPS's VNC port on that same server's address). It never connects to loopback, link-local or cloud metadata addresses, multicast or reserved ranges. Private networks are allowed; `HYPERVISOR_ALLOWED_NETWORKS` restricts further ([Configuration](../reference/configuration.md#hypervisor-integrations)). Answers larger than 16 MiB are refused, as are VPS ids that are not numbers. A VPS that reports more than 1024 addresses makes the sync incomplete.
- **SSO** only opens a link that points back at the same panel over HTTPS; anything else falls back to the panel's login page.
- **Limits:** 20 SSO, power, console, note and tag actions per user per minute, one power action per VPS every 10 seconds, 30 VPS detail reads that reach the panel per user per minute, and 20 connection tests per user per 5 minutes. A server whose scheduled syncs keep failing (for example after a password change) is retried less and less often, up to every 6 hours, so it does not trip the panel's login lockout. A manual **Sync** always tries.

The full threat model, and what was and was not tested, is in [Hypervisor security](../developers/hypervisor-security.md).

## Troubleshooting

These are install-wide [system settings](../reference/settings.md#system-settings-super-admin) without a UI field; set them with SQL as shown there.

- **Self-signed panel certificate:** set `virtualizor_verify_tls` to `false`.
- **"Manage VPS" link opens the wrong page:** set `virtualizor_vps_act` to `vpsmanage` (the default is `managevps`; it differs between Virtualizor versions).
- **Sync marked Incomplete:** the server has more VPS than `virtualizor_page_size` × `virtualizor_max_pages` (50 × 100 by default); raise the page cap.
- **"Virtualizor returned an empty VPS list … Nothing was reconciled":** the panel answered without an error but listed no VPS, while VPS from earlier syncs are stored. A sync never removes everything on one empty read, so the stored VPS, their links and the **VPS** count on the server row are kept. Check that the panel really has no VPS and that the API key belongs to an admin who can list them. The **VPS** and **Linked IPs** figures always count what ROXIPAM has stored for the server.

## Permissions

`virtualizor` **read** shows the page and the VPS detail panel; **write** adds, edits and removes servers (including their power and console switches), edits notes and tags and changes the sync settings; **execute** runs Test and Sync, and power actions, the console, **Login** and Admin SSO on servers whose switch is on.

## For developers

- Virtualizor only accepts the Admin API key and password as URL query parameters (a POST body is ignored), so every request URL carries them. ROXIPAM never writes those URLs to logs, error messages, audit entries or API responses; errors are reduced to a status or a scrubbed message.
- The VPS list (`act=vs`) is paged 50 at a time (`virtualizor_page_size`) until a short page, capped at `virtualizor_max_pages`. The list does not carry power state, so the sync then asks `act=vs&vs_status=<ids>` (GET, 50 ids per request): `1` running, `0` stopped, `2` suspended; suspension and lock flags (`suspended`, `nw_suspended`/`network_status`, `band_suspend`, `locked`/`lock_status`) win over power. This call is display data only and never fails a sync.
- Each linked address stores the id of the server it came from. Older links are moved to server ids by the migration, matching the link's host against a server host, then the server name; unmatched links are counted and left alone.
- A MySQL named lock keeps scheduled and manual syncs apart. Code: `src/Virtualizor/`.
- `Client::allowedCall` lists every Admin API call the client may make (the VPS list and status, `vps_stats`, `sso`, `vnc` with one numeric `novnc` id for the console relay, and `vs` with `action=start|stop|restart|poweroff` for one numeric VPS id); `call()` refuses anything else before a request is built. The VPS detail is `GET /api/virtualizor/guests/{id}/detail?timeframe=hour|day|week`, power `POST …/power`, console `POST …/console`, the server row's Login `POST /api/virtualizor/servers/{id}/sso`, notes and tags `PUT …/notes` and `…/tags` (`{id}` is ROXIPAM's record id, not the VPS id). Schema version 7 adds the switches and the `notes`, `stats_cache` and `stats_at` columns.
- Not verified against a real panel: the `done` key in a power answer and the `vps_stats` field names (`time`, `cpu`, `ram`, `disk`, `net_in`, `net_out`) follow Virtualizor's API documentation; the test stub answers in that shape.
