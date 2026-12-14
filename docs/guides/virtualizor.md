# Virtualizor integration

Connect ROXIPAM to your [Virtualizor](https://www.virtualizor.com/) hypervisors so every VPS address is filed automatically, with its VPS name, state and usage, and admins get a one-click login into the panel. Optional: skip this page if you do not run Virtualizor. Running Proxmox VE? See [Proxmox VE integration](proxmox.md); both can be used side by side.

![The Virtualizor page](../assets/virtualizor.png)

## What it does

- **Sync:** for each server, ROXIPAM reads the full VPS list from the Virtualizor Admin API and links every VPS IPv4 address to its VPS: VM id, VPS hostname, server and OS are recorded on the address. An address not in ROXIPAM yet is added to whichever subnet contains it; addresses outside every subnet are skipped and counted. An address that moved to another VPS or server is relinked, with the move in its history. An empty hostname is filled from the VPS; a hostname that is already set (by hand or by a scan) is never overwritten.
- **VPS records:** each VPS is stored with its name, hostname, state (running, stopped, suspended, network-suspended, bandwidth-suspended, locked, rescue, unknown), suspend reason, plan, vCPU/RAM/disk, bandwidth used and limit, owner email, OS, IPv6 addresses and prefixes, and live usage. The Virtualizor page lists them per server with All / Running / Stopped / Suspended / Orphaned filters (plus Unknown when any VPS has no power state); an IP's page shows its VPS.
- **Power state and usage:** CPU %, RAM, disk, bandwidth and the last network in/out sample are shown in the **Usage** column and on the IP page. A VPS at 80% of its bandwidth limit is flagged **Near limit** (**Over limit** at 100%). If the panel does not answer this part, the VPS reads **unknown** (never "stopped") and keeps its last sample.
- **IPv6** addresses are kept on the VPS record and shown with it. ROXIPAM's subnets are IPv4-only, so IPv6 is not filed as IPs.
- **Stale links:** after a server returns its **complete** VPS list, addresses still linked to a VPS it no longer reports (deleted VPS, removed IP) follow the **stale policy**:
  - **Flag orphaned for review** (default): the link stays, the address gets an **Orphaned** badge, and the Orphaned filter lists them with **Free** / **Unlink** buttons.
  - **Unlink and mark free.**
  - **Leave linked:** nothing changes (the count shows in the sync result).

  Each change is written to the address's history, each server's batch to the audit log, and one notification summarises the run. A server whose list came back incomplete (a page error, a repeated page, the page cap) is never reconciled, and neither is one that reports zero VPS while addresses are linked to it.
- **Reserved addresses are never changed** by sync: not their status, link or hostname.
- **Scheduled sync:** the worker syncs every **Scheduled sync** minutes (15 by default, `0` = off) in the background, so scans are not held up. A scheduled and a manual sync never overlap (the second is refused with "already running"). Each server's last sync time, result (OK / Incomplete / Failing) and error are shown. A notification fires when a server starts failing and once more when it recovers.
- **Admin SSO:** on an address linked to a VPS, users with `virtualizor` **execute** (admins by default) get a button that opens a Virtualizor admin session in a new tab. It logs you into the panel as the API key's owner, which is why other roles do not get it by default. It opens the panel, not a specific VM.

## Setup

1. In the Virtualizor master admin panel, go to **Configuration → API Credentials** (or **Server Info** on older builds) and create an **Admin API** key and password.
2. Give the key these permissions: `vs` (List Virtual Servers) for sync, `sso` (Single Sign On) for the SSO button.
3. If the key has an **IP restriction**, add the ROXIPAM server's outgoing IP, or every call is rejected.
4. Make sure `DEPLOY_SECRET_KEY` is set in `.env` (the installer generates one; by hand: `php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'`). It encrypts the API credentials, so without it the **Add Server** button is disabled and the page says why.
5. On the Virtualizor page press **Add Server**, enter a name, the host and the key/password, press **Test** (it says how many VPS the API returned), then **Add**.

The name is the label shown in the app and stored as the server each address belongs to. The host is the hostname or IP the panel is reached at (`https://` and the port are stripped); ROXIPAM always uses HTTPS on port **4085** (the Admin API port, not the end-user API on 4083). Servers belong to the [tenant](tenants.md) you add them in.

Servers can be edited, tested and removed on the same page. Set the sync interval and stale policy under **Servers** there too.

### How the credentials are stored

Servers live only in the database (`virtualizor_servers`); nothing about them is read from `.env`. The API key and password are encrypted with `DEPLOY_SECRET_KEY` (XChaCha20-Poly1305), bound to the server's id and host, and never shown again: a copy pasted onto another server row, or a host changed in the database, no longer opens. Changing the host in the app asks for the key and password again; a name-only edit keeps them. Back up `DEPLOY_SECRET_KEY` apart from your database dumps ([backups](../operations/backups.md)).

A server that shows **no API credentials are stored for this server** (for example one that came from `.env` before the upgrade described in [upgrading](../operations/upgrading.md#moving-virtualizor-servers-from-env-to-the-app)) keeps its VPS records and IP links; edit it and enter the key and password to bring it back.

### Rotating the encryption key

There is no re-encryption step: a new key makes every stored credential unreadable until it is entered again.

1. Have each panel's Admin API key and password at hand (create a new key pair in Virtualizor if you no longer have them).
2. Generate a new key (`php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'`), replace `DEPLOY_SECRET_KEY` in `.env`, and restart PHP-FPM (or the container) and the worker.
3. Every server now shows **stored credentials cannot be decrypted** and its syncs fail. Press **Edit** on each, enter the key and password, **Test**, **Save**. Their VPS records and IP links are kept.

The same key also encrypts remembered [scanner deploy credentials](scanner-nodes.md); they stop opening too, so enter them again on the next redeploy.

## Security notes

- **Least privilege:** give the Admin API key only `vs` (List Virtual Servers). Add `sso` only if you want the SSO button: an SSO session is a full admin session as the key's owner. Turn on the key's **IP restriction** with the ROXIPAM server's outgoing address, so a leaked key cannot be used from anywhere else.
- **The credentials travel in the URL.** Virtualizor's Admin API accepts the key and password only as query parameters. ROXIPAM never logs or shows those URLs, but the panel's own web server logs them, and so does any TLS-terminating proxy in front of it. Keep those logs as private as the key, and keep port 4085 reachable only from ROXIPAM's address.
- **TLS:** the panel ships a self-signed certificate, so many installs set `virtualizor_verify_tls` to `false`. With verification off, anyone who can intercept traffic between ROXIPAM and the panel can read the key and password. Use a management network or VPN, or give the panel a trusted certificate and leave verification on.
- **What ROXIPAM will connect to:** HTTPS on port 4085, with no redirects. It never connects to loopback, link-local or cloud metadata addresses, multicast or reserved ranges. Private networks are allowed; `HYPERVISOR_ALLOWED_NETWORKS` restricts further ([Configuration](../reference/configuration.md#hypervisor-integrations)). Answers larger than 16 MiB are refused, as are VPS ids that are not numbers. A VPS that reports more than 1024 addresses makes the sync incomplete.
- **SSO** only opens a link that points back at the same panel over HTTPS; anything else falls back to the panel's login page.
- **Limits:** 20 SSO and other hypervisor actions per user per minute, and 20 connection tests per user per 5 minutes. A server whose scheduled syncs keep failing (for example after a password change) is retried less and less often, up to every 6 hours, so it does not trip the panel's login lockout. A manual **Sync** always tries.

The full threat model, and what was and was not tested, is in [Hypervisor security](../developers/hypervisor-security.md).

## Troubleshooting

These are install-wide [system settings](../reference/settings.md#system-settings-super-admin) without a UI field; set them with SQL as shown there.

- **Self-signed panel certificate:** set `virtualizor_verify_tls` to `false`.
- **"Manage VPS" link opens the wrong page:** set `virtualizor_vps_act` to `vpsmanage` (the default is `managevps`; it differs between Virtualizor versions).
- **Sync marked Incomplete:** the server has more VPS than `virtualizor_page_size` × `virtualizor_max_pages` (50 × 100 by default); raise the page cap.
- **"Virtualizor returned an empty VPS list … Nothing was reconciled":** the panel answered without an error but listed no VPS, while VPS from earlier syncs are stored. A sync never removes everything on one empty read, so the stored VPS, their links and the **VPS** count on the server row are kept. Check that the panel really has no VPS and that the API key belongs to an admin who can list them. The **VPS** and **Linked IPs** figures always count what ROXIPAM has stored for the server.

## Permissions

`virtualizor` **read** shows the page; **write** adds, edits and removes servers and changes the sync settings; **execute** runs Test, Sync and SSO.

## For developers

- Virtualizor only accepts the Admin API key and password as URL query parameters (a POST body is ignored), so every request URL carries them. ROXIPAM never writes those URLs to logs, error messages, audit entries or API responses; errors are reduced to a status or a scrubbed message.
- The VPS list (`act=vs`) is paged 50 at a time (`virtualizor_page_size`) until a short page, capped at `virtualizor_max_pages`. The list does not carry power state, so the sync then asks `act=vs&vs_status=<ids>` (GET, 50 ids per request): `1` running, `0` stopped, `2` suspended; suspension and lock flags (`suspended`, `nw_suspended`/`network_status`, `band_suspend`, `locked`/`lock_status`) win over power. This call is display data only and never fails a sync.
- Each linked address stores the id of the server it came from. Older links are moved to server ids by the migration, matching the link's host against a server host, then the server name; unmatched links are counted and left alone.
- A MySQL named lock keeps scheduled and manual syncs apart. Code: `src/Virtualizor/`.
