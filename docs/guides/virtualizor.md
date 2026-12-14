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
4. Add the server, **in the app** or **in `.env`**.

### In the app (recommended)

Needs `DEPLOY_SECRET_KEY` in `.env` (it encrypts the credentials). On the Virtualizor page press **Add Server**, enter a name, the host and the key/password, press **Test** (it says how many VPS the API returned), then **Add**. Servers can be edited, tested and removed there. The key and password are encrypted at rest (XChaCha20-Poly1305, bound to the server and its host) and never shown again; changing the host asks for them again. Without `DEPLOY_SECRET_KEY` the Add button is disabled and the page says why.

### In `.env`

One block per server, numbered 1 to 10:

```ini
VIRTUALIZOR_1_NAME=Hypervisor A
VIRTUALIZOR_1_IP=hv-a.example.com
VIRTUALIZOR_1_KEY=your_admin_api_key
VIRTUALIZOR_1_PASS=your_admin_api_pass

VIRTUALIZOR_2_NAME=Hypervisor B
VIRTUALIZOR_2_IP=hv-b.example.com
VIRTUALIZOR_2_KEY=...
VIRTUALIZOR_2_PASS=...
```

- `_NAME` is the label shown in the app and stored as the server each address belongs to.
- `_IP` is the hostname or IP the panel is reached at (no `https://`, no port). ROXIPAM always uses HTTPS on port **4085** (the Admin API port, not the end-user API on 4083).
- `_TENANT` (optional) is the slug of the [tenant](tenants.md) that owns this server; without it the default tenant owns it.
- `.env` servers appear marked **from .env** and are read-only in the app. Their credentials stay in `.env`.

Restart PHP-FPM (or the container) and the worker after changing `.env`. Set the sync interval and stale policy under **Servers** on the Virtualizor page.

## Troubleshooting

- **Self-signed panel certificate:** set `VIRTUALIZOR_VERIFY_TLS=false`.
- **"Manage VPS" link opens the wrong page:** set `VIRTUALIZOR_VPS_ACT=vpsmanage` (the default is `managevps`; it differs between Virtualizor versions).
- **Sync marked Incomplete:** the server has more VPS than `VIRTUALIZOR_PAGE_SIZE` × `VIRTUALIZOR_MAX_PAGES` (50 × 100 by default); raise the page cap.

## Permissions

`virtualizor` **read** shows the page; **write** adds, edits and removes servers and changes the sync settings; **execute** runs Test, Sync and SSO.

## For developers

- Virtualizor only accepts the Admin API key and password as URL query parameters (a POST body is ignored), so every request URL carries them. ROXIPAM never writes those URLs to logs, error messages, audit entries or API responses; errors are reduced to a status or a scrubbed message.
- The VPS list (`act=vs`) is paged 50 at a time until a short page, capped at `VIRTUALIZOR_MAX_PAGES`. The list does not carry power state, so the sync then asks `act=vs&vs_status=<ids>` (GET, 50 ids per request): `1` running, `0` stopped, `2` suspended; suspension and lock flags (`suspended`, `nw_suspended`/`network_status`, `band_suspend`, `locked`/`lock_status`) win over power. This call is display data only and never fails a sync.
- Each linked address stores the id of the server it came from. Older links are moved to server ids by the migration, matching the link's host against a server host, then the server name; unmatched links are counted and left alone.
- A MySQL named lock keeps scheduled and manual syncs apart. Code: `src/Virtualizor/`.
