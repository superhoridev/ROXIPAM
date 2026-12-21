# Proxmox VE integration

Connect ROXIPAM to your [Proxmox VE](https://www.proxmox.com/en/products/proxmox-virtual-environment/overview) nodes or clusters so every VM and container address is filed automatically, with its guest, node and state. Each guest also gets a detail panel with live usage and a usage chart, notes and tags, and, where an admin turns them on for that server, power buttons and a console. Optional: skip this page if you do not run Proxmox VE.

![The Proxmox VE page](../assets/proxmox/guests.png)

## What it does

- **Sync:** for each server (one node, or any node of a cluster: the whole cluster is read through it), ROXIPAM reads the nodes and every QEMU VM and LXC container, works out each guest's addresses (see [IP discovery](#ip-discovery)) and links every IPv4 address to its guest: VM id, guest name, server and OS are recorded on the address. An address not in ROXIPAM yet is added to whichever subnet contains it. An address no subnet or pool owns is not added: it is listed with a **not in IPAM** badge on its guest and counted in the **Not in IPAM** tile, so you can create the subnet or pool it belongs to. An address that moved to another guest is relinked, with the move in its history. An empty hostname is filled from the guest; a hostname that is already set (by hand or by a scan) is never overwritten.
- **Guest records:** each guest is stored with its type (QEMU or LXC), node, state (running, stopped, suspended, unknown), vCPU, memory and disk, current CPU and memory use, tags, pool, OS type, IPv6 addresses and where its addresses came from. The Proxmox VE page lists them per server with All / Running / Stopped / Suspended / VMs / Containers / Not in IPAM / No IPs / Orphaned filters; an IP's page shows its guest. Templates are skipped.
- **Nodes:** each server shows its nodes with their online state, CPU and memory. Guests on a node that is offline cannot be read; see [Incomplete syncs](#incomplete-and-failing-syncs).
- **IPv6** addresses are kept on the guest record and shown with it. ROXIPAM's subnets are IPv4-only, so IPv6 is not filed as IPs.
- **Stale links:** after a server is read **completely**, addresses still linked to a guest it no longer reports (deleted guest, removed IP) follow the same **stale policy** as Virtualizor:
  - **Flag orphaned for review** (default): the link stays, the address gets an **Orphaned** badge, and the Orphaned filter lists them with **Free** / **Unlink** buttons. **Free** asks the server first and only frees the address when the guest really no longer exists (see [Setting an address free](ip-addresses.md#setting-an-address-free)); **Unlink** drops the link and keeps the status.
  - **Unlink and mark free.**
  - **Leave linked:** nothing changes (the count shows in the sync result).

  A guest whose addresses could not be read completely this time **keeps** its links: a VM with the guest agent enabled whose agent did not answer (or that is stopped), or a DHCP container whose live interfaces could not be read (or that is stopped), even when a static or cloud-init address was found. The server row says how many links were kept. Set the addresses by hand (IP override) to make such a guest reconcile normally.

  ![The Orphaned filter: a removed container's address with Free and Unlink](../assets/proxmox/orphans.png)

- **Reserved addresses are never changed** by sync: not their status, link or hostname. An address that is linked to a Virtualizor VPS is not taken over either; it is counted as a conflict.
- **Guest detail:** click a guest's name (or the chart button on its row) to open its panel: state, uptime and node, CPU, memory and disk use, network rate and totals, a chart of the last hour, day or week, its addresses, notes and tags. See [Guest detail](#guest-detail).
- **Power actions:** **Start**, **Shut down** (clean, through ACPI or the container's init), **Reboot** and **Stop** (immediate power off) for VMs and containers, from the guest's panel. **Off on every new server** until an admin turns them on in the server's settings. See [Power and console switches](#power-and-console-switches).
- **Console:** opens a VM's console in a new tab on ROXIPAM's own address, through the console relay, with no Proxmox login. Containers, and installs without the relay, get the guest's page in the Proxmox web UI instead, with a one-line why. Off on every new server, like power. ROXIPAM never hands its token, a console ticket or the console password to the browser. See [Console](#console).
- **Open in Proxmox:** on every server row, guest row and guest panel, opening the server's web UI or the guest's page there. They land on Proxmox's sign-in page unless you are already signed in.
- **Notes and tags:** the guest's Proxmox description (its notes) and tags, read and written from the guest's panel. They are saved to Proxmox, so they show in the Proxmox web UI too.
- **Nothing destructive:** ROXIPAM cannot delete a guest, touch its disks or volumes, take or roll back snapshots, back up or restore, reinstall, or change ISOs or storage. Its API client refuses any such request before it is sent, whatever the token would allow.
- **Scheduled sync:** the worker syncs every **Scheduled sync** minutes, the same interval and stale policy as Virtualizor (15 minutes by default, `0` = off). Each server's last sync time, result (OK / Incomplete / Failing) and error are shown. A notification fires when a server starts failing and once more when it recovers.
- **Per tenant:** a Proxmox server belongs to the [tenant](tenants.md) that added it. Its guests and links are invisible to every other tenant.

## Allocation, power state and alerts

A sync records which guest holds each address (**allocation**) and each guest's **power state**; it never changes an address's status, which is reachability and belongs to scans and the ping monitor (an address the sync adds starts as In Use). Both are shown as badges apart from the status on the IP list, the IP page and alerts (see [Allocation and guest power](ip-addresses.md#allocation-and-guest-power)), and are read live from the last sync.

Before any offline, recovery or flap alert about a linked address, ROXIPAM reads the guest's power state at that moment, mapped the same way for every provider: `running` is **running**; `stopped` and `suspended` (hibernated) is **stopped**; anything else is **unknown**. A stopped guest's unreachable address is **expected offline** (no outage, no flap count; one info alert per change if the tenant chose *Notify and mark*), a stopped guest's answering address raises one warning, and a running guest's outage names the guest. Unknown, which includes a failing or incomplete sync of this server (a revoked token or missing permission too) and a state no sync confirmed within two sync intervals plus five minutes, never suppresses an alert. See [Stopped guests and guest power](notifications.md#stopped-guests-and-guest-power).

**Setting a linked address free asks Proxmox first.** ROXIPAM reads `/cluster/resources?type=vm` (and, for a running VM, `status/current`, because a paused VM is still listed as running): a running guest refuses the change, a stopped or paused one keeps the address as offline, and the address is freed only when the guest is no longer listed **and** the token holds `VM.Audit` on `/` or `/vms` with Propagate (or on that guest). A token that only sees part of the cluster cannot tell a deleted guest from a hidden one, so the change is refused. Only GET requests are sent. See [Setting an address free](ip-addresses.md#setting-an-address-free).

## What you need on the Proxmox side

ROXIPAM signs in with an **API token**, never with a password. Create a dedicated user, a role with only what ROXIPAM needs, and a token.

### Required privileges

This table is the authoritative list. ROXIPAM's own error messages name the missing privilege and point here.

| Capability in ROXIPAM | Privilege | Path | Without it |
|---|---|---|---|
| Guest list and stats (sync, guest detail, chart) | `VM.Audit` | `/vms` (or `/`) | Proxmox hides every guest the token cannot audit: the guest list is empty, and **Test** shows 0 guests |
| Node figures (CPU, memory, uptime of each node) | `Sys.Audit` | `/nodes` (or `/`) | Nodes are listed without figures; the server row warns |
| Storage figures | `Datastore.Audit` | `/storage` (or `/`) | Nothing today: this release reads no storage figures, the privilege keeps the role ready for them |
| Power buttons (start, shut down, reboot, stop) | `VM.PowerMgmt` | `/vms` (or `/`) | A power action fails with a 403 naming `VM.PowerMgmt` |
| Console | `VM.Console` | `/vms` (or `/`) | The relay closes the console with *Proxmox did not open a console*; without the relay, the guest's page in the Proxmox UI opens with the reason added |
| Notes and tags (editing) | `VM.Config.Options` | `/vms` (or `/`) | Notes and tags are shown but read-only; a save fails with a 403 naming `VM.Config.Options` |

Proxmox has **no notes-only privilege**. `VM.Config.Options` is the privilege for the description and tags, and Proxmox also lets it change a guest's other general options (name, start at boot, boot order, protection and the like). ROXIPAM only ever sends `description`, `tags` and the config digest: its client refuses any other config key before it is sent. If your policy refuses config writes to an outside tool, leave `VM.Config.Options` out: notes and tags then stay read-only in ROXIPAM.

**Never grant** ROXIPAM's role any of: `VM.Allocate`, `VM.Config.Disk`, `VM.Config.CPU`, `VM.Config.Memory`, `VM.Config.Network`, `VM.Config.HWType`, `VM.Snapshot`, `VM.Snapshot.Rollback`, `VM.Backup`, `VM.Migrate`, `VM.Monitor`, `Datastore.Allocate`, `Datastore.AllocateSpace`, `Datastore.AllocateTemplate`, `Datastore.Configure`, `Sys.PowerMgmt`, `Sys.Modify`. ROXIPAM uses none of them, and each one widens what a leaked token could do. Do not use the built-in **PVEVMUser** or **PVEVMAdmin** roles for it: both include backup or configuration rights from that list.

Run this on any node as root (or do the same under **Datacenter → Permissions** in the web UI):

```bash
# 1. The role, with exactly the privileges in the table
pveum role add ROXIPAM -privs "VM.Audit Sys.Audit Datastore.Audit VM.PowerMgmt VM.Console VM.Config.Options"

# 2. A user that cannot log in with a password (realm pve, no password set)
pveum user add roxipam@pve --comment "ROXIPAM IPAM"

# 3. A privilege-separated token (the Proxmox default): it gets only what is granted to it
pveum user token add roxipam@pve sync --privsep 1

# 4. Grant the role on / with propagation, to the token and to its user
#    (a privilege-separated token can never have more than its user)
pveum acl modify / -token 'roxipam@pve!sync' -role ROXIPAM -propagate 1
pveum acl modify / -user roxipam@pve -role ROXIPAM -propagate 1
```

The token command prints the token ID (`roxipam@pve!sync`) and its secret (a UUID) **once**. Copy both. An existing user and token work the same way: grant the role to that token (and its user) on `/` with **Propagate** on.

**Read-only install** (stats, sync and notes shown, no power, no console, no edits): create the role with only `VM.Audit Sys.Audit Datastore.Audit`, and leave the server's power and console switches off.

**Guest-agent addresses** are optional and outside the set above: on Proxmox VE 9, adding `VM.GuestAgent.Audit` to the role lets the sync read the addresses a VM's QEMU guest agent reports. Without it, VMs fall back to cloud-init and a warning names the privilege. (On Proxmox VE 8 the agent needs `VM.Monitor`, which is on the never-grant list above; use cloud-init, static container addresses or IP overrides there instead.)

To sync only part of a cluster, grant the role on a pool (`/pool/<name>`) or on single guests (`/vms/<vmid>`) instead of `/`. ROXIPAM sees exactly what the token may see. If you later narrow it, the guests that drop out of view count as gone and their addresses are flagged orphaned. If you narrow it so far that no guest is visible at all, nothing is removed: see [0 guests but the box has VMs](#0-guests-but-the-box-has-vms).

**Check what a token holds:** **Test** on the server's row reads the token's effective permissions (`/access/permissions`) and lists each privilege of the table as held or missing, with what to grant. On the node, `pveum user token permissions roxipam@pve sync` shows the same.

## Adding it in ROXIPAM

Needs `DEPLOY_SECRET_KEY` in `.env` (it encrypts the token). On the **Proxmox VE** page (sidebar, under admin) press **Add Server** and fill in:

- **Name:** a label, for example `pve-cluster`. Shown on every linked address.
- **Host:** the IP or hostname of any node, optionally with a port: `pve1.example.com`, `192.0.2.10`, `192.0.2.10:8006`. Port 8006 is used when you leave it out. For a cluster, any one node is enough.
- **API token ID:** `roxipam@pve!sync`.
- **Token secret:** the UUID from `pveum user token add`.
- **Verify the TLS certificate:** off by default, because Proxmox VE ships a self-signed certificate. Turn it on when the API has a certificate this ROXIPAM server trusts (Proxmox's ACME integration under **Datacenter → ACME**, or a certificate from your own CA with `PROXMOX_CA_FILE` pointing at it, see [Configuration](../reference/configuration.md#proxmox-ve)).

Press **Test**: it shows the Proxmox VE version, how many guests and nodes the token sees and which [required privileges](#required-privileges) it holds, or the exact error. Then **Add**, and **Sync All**.

Power controls and console access start **off** on a new server. To use them, edit the server after adding it: see [Power and console switches](#power-and-console-switches).

![Adding a server](../assets/proxmox/add-server.png)

Servers can be edited, tested and removed on the same page. Changing the host or the token ID asks for the secret again. Removing a server deletes its guest records; its addresses keep their status and lose the link.

## What gets synced

| From Proxmox | Shown as |
|---|---|
| `/cluster/resources?type=vm` | every VM and container: id, name, node, type, state, vCPU, memory, disk, CPU and memory use, tags, pool |
| `/nodes` | the nodes on the server row, with online state, CPU and memory |
| `/nodes/{node}/{qemu,lxc}/{vmid}/config` | addresses (LXC `netN`, cloud-init `ipconfigN`), OS type, MAC, whether the guest agent is enabled |
| `/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces` | addresses of running VMs with the guest agent |
| `/nodes/{node}/lxc/{vmid}/interfaces` | addresses of running DHCP containers |
| `/nodes/{node}/qemu/{vmid}/status/current` | whether a running VM is paused (shown as suspended) |

The guest detail panel reads, on demand and for one guest only:

| From Proxmox | Shown as |
|---|---|
| `/nodes/{node}/{qemu,lxc}/{vmid}/status/current` | state, uptime, CPU %, memory, disk, network totals |
| `/nodes/{node}/{qemu,lxc}/{vmid}/rrddata?timeframe=hour\|day\|week` | the usage chart (CPU, memory, network rate) and the current network rate |
| `/nodes/{node}/{qemu,lxc}/{vmid}/config` | notes (the description) and tags |

A hibernated VM (suspended to disk) is shown as suspended too.

An IP's page shows the guest it belongs to: server and node, state, resources, tags, where the address came from and the guest's IPv6 addresses.

![An IP's page with its Proxmox guest panel](../assets/proxmox/ip-detail.png)

## IP discovery

Each guest's addresses come from the best source that answers, in this order:

1. **Containers (LXC):** the `ip=` and `ip6=` of every `net0`…`netN` in the container config. A NIC without an address (or bridged to nothing) adds nothing. When a NIC uses DHCP or SLAAC and the container is running, the addresses the container really has are read from its interfaces.
2. **VMs with the QEMU guest agent:** the addresses the agent reports, from inside the guest.
3. **VMs without the agent:** the cloud-init `ipconfig0`…`ipconfigN` (`ip=` / `ip6=`) from the config. DHCP entries carry no address and are skipped.
4. **Set by hand:** an operator override replaces all of the above for that guest.

Every address read by 1–3 is then checked against the tenant's **ignored address ranges** (below). The guest row says where its addresses came from (*guest agent*, *container config*, *container interfaces*, *cloud-init*, *set by hand*, *all reported addresses ignored*, or *no agent, static IP or cloud-init* when it found nothing).

### Ignored address ranges

A guest agent reports more than the address you reach the VM on: Docker bridges (`172.17.0.1`, `172.18.0.1`, …), link-local IPv6 (`fe80::…`), unique-local IPv6 (`fdba::…`), and sometimes loopback. **Settings > Ignored Address Ranges** decides which of those ROXIPAM drops. Five built-in classes are on for every tenant, including installs that predate the setting:

| Class | Ranges |
|---|---|
| Private IPv4 | `10.0.0.0/8`, `172.16.0.0/12` (this covers Docker's `172.17.0.0/16` … `172.31.0.0/16`), `192.168.0.0/16` |
| Loopback | `127.0.0.0/8`, `::1/128` |
| Link-local | `169.254.0.0/16`, `fe80::/10` |
| Carrier-grade NAT | `100.64.0.0/10` |
| IPv6 unique-local | `fc00::/7` |

Turn a class off to let its ranges through again, or add your own IPv4 and IPv6 CIDRs in the text box (one per line; blank lines and `#` comments are skipped; anything that is not a CIDR is refused with the line number). **Reset to defaults** turns every class back on and empties the box; that removes the tenant override entirely, so the defaults in the code apply.

An address inside an enabled range is dropped **as it is read** from the guest agent, the LXC config or interfaces, and cloud-init: it is never stored, linked, counted in the **Not in IPAM** stat or the guest's *not in IPAM* count, and never appears in the guests list. A guest whose every reported address is ignored shows one line saying so instead of an empty cell. Nothing else changes: reserved addresses and the stale-link policy are untouched, and an address that was already linked stays linked until the guest stops reporting it or you unlink it (an address hidden by the filter is not treated as a stale link). Discovery keeps the existing links of a guest it could only partly read, as before.

The setting is per tenant and stored as one `ignored_ranges` row in `tenant_settings`; there is no schema change. **Virtualizor's API-declared primary VPS address is never filtered** — only addresses read from guests and interfaces are — so a private-addressed VPS keeps its one real entry.

### When Proxmox cannot read a guest

Proxmox reports a guest's addresses only when it can read them: the agent may be absent, stopped or slow, an ACL can refuse the read, or the config can be unreadable. A guest therefore keeps its **last known address set**, with the source that reported it and the time of that read. When a read fails or reports nothing at all, the stored set and its timestamp stay exactly as they were, and the row keeps working from it.

- A read that **answers** replaces the set immediately, so an address the guest no longer has disappears in that same run and its link follows the stale policy.
- An explicit **empty answer from a working agent** is a real empty set: the guest has no address, the previous set is replaced, and its links follow the policy.
- An **operator override** always wins over discovery and survives every refresh.

The guest row shows where the set came from and how old it is (`from guest agent · reported 3h ago`), and the guest panel shows the same next to **Addresses**, so a cached answer is visibly not a live one. A set older than the staleness window (Proxmox VE page, **Addresses older than (hours)**, default 24, `0` never) is marked **stale**. Cached addresses are filtered again whenever they are shown, so an address that an ignored range excludes can never reappear from the cache when you switch a class back on.

### When it finds none

The **No IPs** filter lists guests with no address. For a VM, the usual fix is the guest agent:

```bash
# On the Proxmox node: enable the agent device for the VM (then fully stop and start it once)
qm set <vmid> --agent enabled=1

# Inside the VM:
# Debian / Ubuntu
apt install qemu-guest-agent && systemctl enable --now qemu-guest-agent
# Alpine
apk add qemu-guest-agent && rc-update add qemu-guest-agent && rc-service qemu-guest-agent start
# RHEL, Rocky, AlmaLinux, Fedora
dnf install qemu-guest-agent && systemctl enable --now qemu-guest-agent
```

A reboot from inside the guest is not enough after `qm set --agent`: the VM needs a stop and start from Proxmox so the agent's serial device appears.

Or give the VM a static cloud-init address, which ROXIPAM reads from the config even while the VM is stopped:

```bash
qm set <vmid> --ipconfig0 ip=192.0.2.20/24,gw=192.0.2.1
```

Or set the addresses by hand: the pencil button on the guest's row opens **IPs of …**, one address per line. The override is used from the next sync on, also for VMs that are stopped. **Use discovery** removes it. Saving an empty list declares that the guest has no addresses, so its old links are reconciled.

## Guest detail

Click a guest's name on the Proxmox VE page (or the chart button at the end of its row). Each row also has a console button: it opens the console when the server's console switch is on, your role may run actions and the guest is reachable, and otherwise is greyed out with the reason in its tooltip. On a phone (or any screen up to 960 px wide) each guest is a card with labelled buttons: **Stats & power**, **Console** (or **Console off** with the reason underneath), **Open in Proxmox** and **Set IPs**. The panel shows:

- **State, uptime and node**, and whether the figures are live, served from the cache (with their age), or from the last sync because the live read failed.
- **CPU** (percent of its vCPUs), **memory** and **disk** used against their size, **network** in and out: the current rate and the totals since the guest started.
- **Usage over time:** CPU, memory or network for the last hour, day or week, from Proxmox's own history (`rrddata`). Hover to read a point.
- **Addresses**, linked to their IP pages, then **power**, **console**, **tags** and **notes**.

When a figure is missing the panel says why instead of showing a zero, for example:

- *Proxmox does not see how full a VM's disks are*: Proxmox reports 0 disk use for QEMU VMs. Only the allocated size is known; check inside the guest. Containers report their real use.
- *No live figures: The API token … lacks the VM.Audit privilege …*: the token cannot read this guest. The panel shows the last synced figures, marked as such, and names the privilege and where to grant it.
- *The guest is stopped*: no CPU, memory or network use.

The panel never polls the whole fleet. Each open reads one guest, with at most three requests, and the answer is cached for 20 seconds (`HYPERVISOR_STATS_CACHE`, 5 to 300): reopening it, or several people looking at the same guest, sends nothing more in that time. Each user can make 30 reads that reach Proxmox per minute; past that the panel answers from the cache or asks to wait.

## Power and console switches

Each server has two switches in its settings (**Edit** on the server's row, **Guest controls on this server**):

- **Power controls:** start, shut down, reboot and stop.
- **Console access.**

**Both are off on every newly added server.** An admin turns each one on for the servers where it is wanted. While a switch is off, the guest panel shows the control as locked with the reason, and the API refuses the action with a 403 before anything is sent to Proxmox. Stats, notes and tags have no switch: they are always available to users with the permission. The server row shows the state of both switches. Turning one on or off is written to the audit log.

Upgrading to this release turns both switches **off** on existing servers too, including servers where power and console were available before: turn them on again where you want them.

## Power actions

From a guest's panel (users with `proxmox` **execute**, admins by default, on a server whose power switch is on):

| Button | Proxmox call | What happens |
|---|---|---|
| Start | `status/start` | Starts the guest. |
| Shut down | `status/shutdown` | Asks the guest OS to shut down (ACPI for VMs, init for containers). Asks for confirmation. |
| Reboot | `status/reboot` | Asks the guest OS to reboot. Asks for confirmation. |
| Stop | `status/stop` | Powers the guest off immediately, like pulling the plug. Asks for confirmation. |

Proxmox runs each action as a task; ROXIPAM records the new state only after Proxmox accepted the action and reported the state, so a failed action changes nothing in ROXIPAM. Every attempt, successful or not, is written to the audit log with the user, guest, server, node and outcome.

## Console

**Open console** on a guest's panel, or **Console** on its row (users with `proxmox` **execute**, on a server whose console switch is on, for a guest Proxmox still reports), opens the console of a VM in a new tab **on ROXIPAM's own address**, with no Proxmox login: the console relay carries it. The tab shows the guest's screen and a bar with **Keyboard** (brings up a phone's on-screen keyboard), **Esc**, **Tab**, **Ctrl+Alt+Del**, **Full screen** and **Disconnect**. On a phone (600 px wide or less) those keys fold behind one **Controls** button so the screen gets the room: one tap opens the list, one tap on a key sends it and closes the list, a tap anywhere else closes it (Full screen is left out on phones). There are no power or configuration buttons in it: power stays in the guest's panel, behind its own switch.

When the relay cannot be used (it is not installed or not running, nginx has no route to it, or the guest is a container), the button opens **the guest's page in the Proxmox web UI** instead and says why in one line: *Opening the guest's page in Proxmox: its console needs the console relay or a Proxmox login in this browser.* Sign in there with your own Proxmox account and press **Console** on that page. ROXIPAM never opens Proxmox's own console viewer directly: it authenticates with the browser's Proxmox session cookie and shows **Error 401: No ticket** in a browser that has none (a phone, say).

### How the relay works

```mermaid
sequenceDiagram
    participant B as Browser (ROXIPAM session)
    participant N as nginx /console-relay/
    participant R as Console relay (bin/console-relay.php)
    participant P as Proxmox (pveproxy)
    B->>N: websocket /console-relay/proxmox/<id>, session cookie, Origin
    N->>R: same, on 127.0.0.1:8095
    R->>R: session, role, tenant, console switch, guest, rate limit
    R->>P: POST .../qemu/<vmid>/vncproxy (API token, websocket=1)
    P-->>R: port, ticket, one-time VNC password
    R->>P: GET .../vncwebsocket?port&vncticket (API token)
    R->>P: RFB handshake, VNC password
    R-->>B: RFB session (no password), screen and keys both ways
```

- The relay is a small PHP daemon (`ipam-console-relay`), next to the worker. nginx hands it `/console-relay/` on a loopback port; the installer writes both.
- Each connection is checked like the button: a signed-in ROXIPAM session in this tenant, `proxmox` **execute**, the server's console switch on, a VM Proxmox still reports, a host the egress policy allows, and the user's action rate limit (opening a console counts as one action, the click another). The websocket must come from ROXIPAM's own page (its `Origin`).
- A **fresh ticket per connection**: the relay mints it with the server's API token, opens Proxmox's console websocket with the token and the ticket, and does the console's password exchange itself. The token, the ticket and the one-time password stay on the server: never in the browser, the page, a log or the audit log.
- Every 10 seconds (`CONSOLE_RELAY_RECHECK`) an open console is checked again: signing out, a role losing **execute**, the console switch turned off or the guest vanishing ends it within that time. An open console counts as activity for the session, like a page request.
- What the viewer may send is limited to screen updates, keys, the pointer and clipboard text up to 256 KiB. The VNC power messages (XVP shutdown, reboot, reset) are dropped, so even a modified page cannot power a guest through the console. Frames over 1 MiB end the session.
- The audit log has one line per console: `proxmox.guest.console.open` and `.close` (with why and how long), or `.denied` with the reason. Clicks are `proxmox.guest.console`.
- **Containers (LXC)** are not relayed: their console is a text terminal (`termproxy` and xterm.js) with a different protocol. Their button opens the container's page in Proxmox.

### Setting it up

A new install, an upgrade or a **Repair** with the installer writes and starts everything: the `ipam-console-relay` service and the nginx block. If your nginx site was edited by hand, the installer keeps it and saves its own version under `/etc/roxipam/proposed/`; add the block from `deploy/nginx-console-relay.conf` to your site's `server { }` yourself and reload nginx. A manual install follows [Manual install](../operations/manual-install.md#console-relay).

Check it: `systemctl status ipam-console-relay`, and `curl -s http://127.0.0.1:8095/health` answers `roxipam-console-relay`. Without the nginx block the console page says *This server's web server has no route to the console relay* and links the guest in Proxmox. `CONSOLE_RELAY=off` in `.env` turns the relay off: the button then always opens the guest's page in Proxmox. The other settings are in [Configuration](../reference/configuration.md#console-relay).

## Open in Proxmox

Each server row has **Open in Proxmox** (`https://<host>:<port>/`, the server's web UI), and each guest row and guest panel one that deep-links the guest's page (`#v1:0:=qemu%2F<vmid>…`, or `lxc%2F<vmid>` for a container). Both open in a new tab with `noopener`, and both **land on Proxmox's sign-in page** unless the browser already has a Proxmox session: an API token cannot mint a web session, so ROXIPAM opens the right page and stops there. Proxmox's web UI signs in with a ticket from `POST /access/ticket`, which needs a user's password; Proxmox refuses that call to API tokens (`allowtoken => 0` in its source). That is why there is no **Login** button like [Virtualizor's](virtualizor.md#signing-in-to-the-panel). The links carry no token or ticket, and are not shown for a server whose host fails the [egress policy](#security-notes).

## Notes and tags

On a guest's panel (users with `proxmox` **write**):

- **Notes** are the guest's Proxmox description, up to 8 KiB of text (Proxmox's own limit). A longer description written in Proxmox is shown cut at 8 KiB, marked, and read-only in ROXIPAM (saving the excerpt would delete the rest; edit it in Proxmox). Clearing the notes removes the description.
- **Tags** are the guest's Proxmox tags: up to 16, each up to 32 characters, starting with a letter, digit or underscore and made of letters, digits and `_ - + .` (Proxmox's own rule). Duplicates (ignoring case) are dropped. They also show on the guest's row and in the filter.

Both are written to Proxmox (`PUT …/config` with the description or tags, and the config digest so a change made in Proxmox meanwhile is not overwritten), and need `VM.Config.Options`. ROXIPAM's copy changes only after Proxmox accepted the change. Every write is audited (for notes, the size, not the text).

## Security notes

- **The token is stored encrypted**, with XChaCha20-Poly1305 under `DEPLOY_SECRET_KEY`, bound to the server row and its host, so a copied database value does not open for another server or host. It is never shown again, never returned by the API and never written to a log, an error or the audit log. The token ID is stored in clear (it is not a secret) and shown on the server row.
- **Least privilege:** the role above can read, power guests on and off, open consoles and change a guest's general options (ROXIPAM uses that only for notes and tags). It cannot create, delete, migrate, snapshot or back up guests, touch their disks, CPU, memory or network, storage, users or the host. ROXIPAM's client also refuses every request outside start, shut down, reboot, stop, a console ticket (for a VM's relay, with `websocket=1` and nothing else) and a description or tags change, so even a broader token would not be used for more.
- **Why not a root token:** a token of `root@pam`, or any token without privilege separation of a user with **Administrator**, can do everything on the cluster: delete VMs, change the firewall, run commands on the nodes. Anyone who got hold of ROXIPAM's database and `.env` would own the cluster. A dedicated user with a small role limits what a leak can do, and you can revoke it with `pveum user token remove roxipam@pve sync` without touching anything else.
- **TLS:** with verification off, a machine that can intercept the traffic between ROXIPAM and Proxmox could read the token. Keep the API on a management network or VPN, or give Proxmox a trusted certificate and turn verification on.
- **Console:** the relay carries a VM's console over ROXIPAM's own address and keeps the token, the ticket and the console password on the server; every connection is checked and audited, and re-checked while it is open. Without the relay the button opens the guest's page in the Proxmox web UI, where you sign in with your own Proxmox account. Console access is off per server until an admin turns it on.
- **Scope the token to a pool** when ROXIPAM should only see some guests: grant the role on the pool instead of `/` (`pveum acl modify /pool/roxipam --tokens 'roxipam@pve!sync' --roles ROXIPAM`, plus `Sys.Audit` on `/nodes` if you want the node list). The sync then reads, links and powers only the guests in that pool. Never use a token of `root@pam`.
- **Guest-agent addresses come from inside the guest.** Whoever has root in a VM decides what its agent reports. If guests belong to people you do not trust, leave the guest-agent privilege out of the role and use cloud-init, static container addresses or an IP override instead.
- **What ROXIPAM will connect to:** only HTTPS, with no redirects. It never connects to loopback, link-local or cloud metadata addresses, multicast or reserved ranges, so a server cannot be pointed at `169.254.169.254`. Private networks are allowed. To restrict further, set `HYPERVISOR_ALLOWED_NETWORKS` and `HYPERVISOR_ALLOWED_PORTS` ([Configuration](../reference/configuration.md#hypervisor-integrations)). Answers larger than 16 MiB are refused, and one server's sync stops after 10 minutes.
- **What to open on the Proxmox side:** only port 8006 (or your proxy's port), and only from the ROXIPAM server's address. ROXIPAM needs nothing else on the nodes.
- **Limits:** one power action per guest every 10 seconds, 20 power, console, note or tag actions per user per minute, 30 guest detail reads that reach Proxmox per user per minute (answers from the 20-second cache are free), and 20 connection tests per user per 5 minutes. A server whose scheduled syncs keep failing is retried less and less often (up to every 6 hours) until it answers again. A manual **Sync** always tries.

The full threat model, and what was and was not tested, is in [Hypervisor security](../developers/hypervisor-security.md).

## Incomplete and failing syncs

- **Failing:** nothing usable came back (unreachable, refused, timed out, not JSON). Nothing changes in ROXIPAM: no guest, link or address is touched. The error is on the server row.
- **Incomplete:** the guest list came back, but some guests could not be read (an offline node, an error on one guest) or there were more guests than `PROXMOX_MAX_GUESTS`. Guests that were read are updated, but nothing is marked removed and no address is orphaned or freed until a complete sync.
- **No permission:** the guest list came back empty and the token has no `VM.Audit` on `/vms`. This is treated as a failure, never as an empty cluster: nothing changes, and the server row shows the privilege and the commands that grant it.
- **An empty list:** a sync never removes guests or orphans addresses because one read came back empty. If the token does hold `VM.Audit`, the sync is **OK** and the row says nothing was reconciled and why. If the permissions cannot be checked and guests are stored, the sync is **Incomplete**.

The **Guests** figure, the VMs and CTs under it, and **Linked IPs** on a server row count what ROXIPAM has stored for that server, so they match the guest list below even when the last sync failed or was incomplete.

Every call has a timeout (`PROXMOX_TIMEOUT`, 15 seconds) and a read is retried once, so a slow or unreachable Proxmox never holds up the rest of ROXIPAM: the sync runs in the worker's background process, and a manual sync answers with the error.

## Troubleshooting

| What you see | Why | Fix |
|---|---|---|
| `Proxmox rejected the API token (HTTP 401 …)` | Wrong token ID or secret, or the token or user was removed or expired. | Check the ID is `user@realm!tokenid` and paste the secret again. `pveum user token list roxipam@pve` shows the tokens. |
| `The API token … lacks the VM.PowerMgmt privilege on /vms/101 (HTTP 403)` | The token is not allowed to do that. The message names the privilege and the path. | Add the privilege to the role from [Required privileges](#required-privileges) (`pveum role modify ROXIPAM -append 1 -privs "VM.PowerMgmt"`), or grant it under **Datacenter → Permissions → Add → API Token Permission**. With a privilege-separated token the user needs it too. |
| `Power controls are turned off for this server` / `Console access is turned off for this server` | The server's switch is off (the default for every server). | An admin edits the server and turns on **Power controls** or **Console access**. |
| Console opens the guest's page in Proxmox with *the console relay is not running* | The `ipam-console-relay` service is stopped or not installed. | `systemctl status ipam-console-relay`; run the installer's **Repair**, or see [Setting it up](#setting-it-up). |
| The console tab says *no route to the console relay* | nginx has no `/console-relay/` block (a site edited by hand). | Add `deploy/nginx-console-relay.conf` to the site's `server { }`, `nginx -t`, reload. |
| The console tab says *Proxmox did not open a console* or *refused the console ticket* | The token lacks `VM.Console`, or Proxmox refused the ticket. | Grant `VM.Console` (see [Required privileges](#required-privileges)); the reason is also in the audit log (`proxmox.guest.console.denied`). |
| Notes and tags are read-only, *lacks the VM.Config.Options privilege* | Editing needs `VM.Config.Options`. | Add it to the role, or keep notes read-only on purpose (see [Required privileges](#required-privileges)). |
| A warning naming `VM.GuestAgent.Audit` or `VM.Monitor` | Guest agent addresses are not allowed. | Add the privilege for your Proxmox version (see the table above). |
| `Test` shows 0 guests | The token sees no guest: no `VM.Audit` on `/` (or the pool). Test says so when it can check. | See [0 guests but the box has VMs](#0-guests-but-the-box-has-vms). |
| **No permission**: `The API token … lacks VM.Audit on /vms and on every pool and guest` | Proxmox answers an empty list instead of a 403 when the token may not see guests. | See [0 guests but the box has VMs](#0-guests-but-the-box-has-vms). |
| A warning `node figures: … lacks Sys.Audit on /nodes` | The node list comes back without CPU, memory and uptime. | `pveum acl modify /nodes --tokens 'roxipam@pve!sync' --roles PVEAuditor` (and `--users roxipam@pve` with a privilege-separated token). Sync works without it. |
| `TLS certificate check failed … self-signed certificate` | Verification is on and Proxmox uses its self-signed certificate. | Turn off **Verify the TLS certificate**, or install a trusted certificate. |
| `Cannot connect to 192.0.2.10:8006` / `No answer from … within 15s` | Port 8006 blocked by a firewall, wrong host or port, or `pveproxy` not running. | From the ROXIPAM server: `curl -k https://192.0.2.10:8006/api2/json/version` should answer `401`. On the node: `systemctl status pveproxy`. |
| `… is not Proxmox API JSON` | Something other than the Proxmox API answered on that port (a reverse proxy login page, another service). | Point the host at the node itself, or check the proxy. |
| A guest says *no agent, static IP or cloud-init* | No agent, no cloud-init, no static LXC address. | See [When it finds none](#when-it-finds-none). |
| Sync marked **Incomplete**: `node pve2 is offline` | A node of the cluster is down; its guests cannot be read. | Nothing is removed or orphaned meanwhile. Bring the node back, or remove its guests in Proxmox. |

### 0 guests but the box has VMs

Proxmox filters `/cluster/resources` by the token's permissions and answers **HTTP 200 with an empty list** when the token may not see any guest. It does not answer 403, so the list alone cannot tell an empty cluster from a token without permission. When a sync gets an empty list (not even a template), ROXIPAM asks Proxmox which privileges the token has (`GET /access/permissions`, which every token may ask about itself):

- **`VM.Audit` reaches no guest:** not on `/` or `/vms` with **Propagate** on, and not on any pool or single guest. A non-propagating grant on `/vms` reaches no guest either. The sync is marked **No permission** with the message `The API token … lacks VM.Audit on /vms …` and the commands below. Nothing is read or reconciled. The stored guests, their links and the counters on the server row stay as they were.
- **`VM.Audit` reaches guests somewhere** (on `/`, `/vms`, a pool or a guest): the cluster, or the part of it the token may see, really is empty. A token scoped to a pool whose guests were all deleted lands here, not under No permission. With nothing stored, the row reads 0 guests and **OK**, with no warning. With guests stored from earlier syncs, they are kept, and the row says the list was empty although the token can see guests, and that nothing was reconciled.
- **The check itself fails:** with guests stored, the sync is **Incomplete** and nothing is reconciled. With nothing stored, it is **OK** with a warning that it could not tell.

To fix it, grant the read-only privileges. On any node, as root (use your token ID; `roxipam@pve!sync` is the example from above):

```bash
# See what the token has now
pveum user token permissions roxipam@pve sync

# VM.Audit on /vms lists the guests; Sys.Audit on /nodes gives node CPU, memory and uptime.
# PVEAuditor holds both. Granting on / instead covers both paths at once.
pveum acl modify /vms --tokens 'roxipam@pve!sync' --roles PVEAuditor
pveum acl modify /nodes --tokens 'roxipam@pve!sync' --roles PVEAuditor

# A privilege-separated token never has more than its user, so the user needs them too
pveum acl modify /vms --users roxipam@pve --roles PVEAuditor
pveum acl modify /nodes --users roxipam@pve --roles PVEAuditor
```

Or in the web UI: **Datacenter → Permissions → Add → API Token Permission**, path `/vms` (and `/nodes`, or just `/`), the token, role **PVEAuditor**, **Propagate** on. If you use the `ROXIPAM` role from [Required privileges](#required-privileges), grant that instead of PVEAuditor: it also carries power, console and notes. Then run **Sync** again.

## Permissions

`proxmox` **read** shows the page, the guest detail panel and an IP's guest panel; **write** adds, edits and removes servers (including their power and console switches), sets IP overrides, edits notes and tags, changes the sync settings and resolves orphans; **execute** runs Test, Sync, power actions and the console link, on servers whose switch is on. Admins have all three; other roles have none by default ([Users, roles and ACL](users-roles-acl.md)).

## For developers

- Code: `src/Proxmox/` (`Client` transport and error messages, `Inventory` reads one server, `Discovery` parses addresses, `Sync` links and reconciles, `Servers` the registry, `Provider` the scheduler hook). Shared with Virtualizor through `src/Hypervisor/` (`Sealer`, `ServerRegistry`, `SyncProvider`, `Scheduler`, `Orphans`).
- Proxmox servers are rows of `virtualizor_servers` with `provider = 'proxmox'`, their guests rows of `virtualizor_vps`, and links the same `ip_addresses.virt_*` columns (schema version 5). `php database/migrate.php --down 4` drops those columns, and refuses while any Proxmox server is still configured (remove them on this page first).
- Schema version 7 adds `virtualizor_servers.power_enabled` and `console_enabled` (default 0) and `virtualizor_vps.notes`, `stats_cache` and `stats_at`. `php database/migrate.php --down 6` drops them (the descriptions stay on Proxmox). The guest detail is `GET /api/proxmox/guests/{id}/detail?timeframe=hour|day|week` (`GuestDetail`), notes and tags `PUT /api/proxmox/guests/{id}/notes` and `/tags`. `Client::allowedCall` is the list of every request the client may send.
- Authentication is `Authorization: PVEAPIToken=<id>=<secret>` only; no tickets, no passwords. A 403's privilege is parsed from Proxmox's `Permission check failed (<path>, <privilege>)`.
- `tests/fake-proxmox.php` is a fake API with a fixture cluster and fault injection; `scripts/check-proxmox.sh` drives the whole flow against it. See [Testing](../developers/testing.md).
