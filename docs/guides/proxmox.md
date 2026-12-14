# Proxmox VE integration

Connect ROXIPAM to your [Proxmox VE](https://www.proxmox.com/en/products/proxmox-virtual-environment/overview) nodes or clusters so every VM and container address is filed automatically, with its guest, node and state, and so you can start, stop and reboot guests from ROXIPAM. Optional: skip this page if you do not run Proxmox VE.

![The Proxmox VE page](../assets/proxmox/guests.png)

## What it does

- **Sync:** for each server (one node, or any node of a cluster: the whole cluster is read through it), ROXIPAM reads the nodes and every QEMU VM and LXC container, works out each guest's addresses (see [IP discovery](#ip-discovery)) and links every IPv4 address to its guest: VM id, guest name, server and OS are recorded on the address. An address not in ROXIPAM yet is added to whichever subnet contains it. An address no subnet or pool owns is not added: it is listed with a **not in IPAM** badge on its guest and counted in the **Not in IPAM** tile, so you can create the subnet or pool it belongs to. An address that moved to another guest is relinked, with the move in its history. An empty hostname is filled from the guest; a hostname that is already set (by hand or by a scan) is never overwritten.
- **Guest records:** each guest is stored with its type (QEMU or LXC), node, state (running, stopped, suspended, unknown), vCPU, memory and disk, current CPU and memory use, tags, pool, OS type, IPv6 addresses and where its addresses came from. The Proxmox VE page lists them per server with All / Running / Stopped / Suspended / VMs / Containers / Not in IPAM / No IPs / Orphaned filters; an IP's page shows its guest. Templates are skipped.
- **Nodes:** each server shows its nodes with their online state, CPU and memory. Guests on a node that is offline cannot be read; see [Incomplete syncs](#incomplete-and-failing-syncs).
- **IPv6** addresses are kept on the guest record and shown with it. ROXIPAM's subnets are IPv4-only, so IPv6 is not filed as IPs.
- **Stale links:** after a server is read **completely**, addresses still linked to a guest it no longer reports (deleted guest, removed IP) follow the same **stale policy** as Virtualizor:
  - **Flag orphaned for review** (default): the link stays, the address gets an **Orphaned** badge, and the Orphaned filter lists them with **Free** / **Unlink** buttons.
  - **Unlink and mark free.**
  - **Leave linked:** nothing changes (the count shows in the sync result).

  A guest whose addresses could not be read completely this time **keeps** its links: a VM with the guest agent enabled whose agent did not answer (or that is stopped), or a DHCP container whose live interfaces could not be read (or that is stopped), even when a static or cloud-init address was found. The server row says how many links were kept. Set the addresses by hand (IP override) to make such a guest reconcile normally.

  ![The Orphaned filter: a removed container's address with Free and Unlink](../assets/proxmox/orphans.png)

- **Reserved addresses are never changed** by sync: not their status, link or hostname. An address that is linked to a Virtualizor VPS is not taken over either; it is counted as a conflict.
- **Power actions:** **Start**, **Shut down** (clean, through ACPI or the container's init), **Reboot** and **Stop** (immediate power off) for VMs and containers, from the guest's row.
- **Console:** opens the guest's noVNC (VM) or xterm.js (container) console in the Proxmox web UI. If the token is not allowed to open a console, ROXIPAM opens the guest's page in the Proxmox web UI instead and says why. Either way you sign in to Proxmox in that tab as usual; ROXIPAM never hands its token to the browser.
- **Scheduled sync:** the worker syncs every **Scheduled sync** minutes, the same interval and stale policy as Virtualizor (15 minutes by default, `0` = off). Each server's last sync time, result (OK / Incomplete / Failing) and error are shown. A notification fires when a server starts failing and once more when it recovers.
- **Per tenant:** a Proxmox server belongs to the [tenant](tenants.md) that added it. Its guests and links are invisible to every other tenant.

## What you need on the Proxmox side

ROXIPAM signs in with an **API token**, never with a password. Create a dedicated user, a role with only what ROXIPAM needs, and a token. Run this on any node as root (or do the same under **Datacenter → Permissions** in the web UI):

```bash
# 1. A user that cannot log in with a password (realm pve, no password set)
pveum user add roxipam@pve --comment "ROXIPAM IPAM sync"

# 2. A role with the read-only privileges sync needs
#    Proxmox VE 9:
pveum role add ROXIPAM -privs "VM.Audit Sys.Audit VM.GuestAgent.Audit"
#    Proxmox VE 8 (no VM.GuestAgent.* privileges yet; VM.Monitor covers the guest agent):
pveum role add ROXIPAM -privs "VM.Audit Sys.Audit VM.Monitor"

# 3. Optional: power actions and the console link
pveum role modify ROXIPAM -append 1 -privs "VM.PowerMgmt VM.Console"

# 4. Give the user the role on the whole cluster
pveum acl modify / -user roxipam@pve -role ROXIPAM

# 5. A token that carries exactly the user's privileges
pveum user token add roxipam@pve sync --privsep 0
```

The last command prints the token ID (`roxipam@pve!sync`) and its secret (a UUID) **once**. Copy both.

What each privilege is for:

| Privilege | Needed for | Without it |
|---|---|---|
| `VM.Audit` | Listing guests, reading their config, LXC interfaces | Guests are not listed (Proxmox only lists what the token may audit). With no guest visible at all, the sync fails as **No permission** and names `VM.Audit` |
| `Sys.Audit` | Node CPU, memory and uptime | Nodes are listed without figures; a warning names `Sys.Audit` |
| `VM.GuestAgent.Audit` (PVE 9) / `VM.Monitor` (PVE 8) | Addresses from the QEMU guest agent | VMs fall back to cloud-init; a warning names the privilege |
| `VM.PowerMgmt` | Start, shut down, reboot, stop | The action fails with a 403 naming `VM.PowerMgmt` |
| `VM.Console` | The console link | The guest's page opens instead |

You can use the built-in **PVEAuditor** role instead of the custom read-only role: it has `VM.Audit` and `Sys.Audit`, which is enough for sync with LXC config and cloud-init addresses. Guest agent addresses need the guest agent privilege on top, and power actions need **PVEVMUser** (or `VM.PowerMgmt` in a custom role).

To sync only part of a cluster, grant the role on a pool (`/pool/<name>`) or on single guests (`/vms/<vmid>`) instead of `/`. ROXIPAM sees exactly what the token may see. If you later narrow it, the guests that drop out of view count as gone and their addresses are flagged orphaned. If you narrow it so far that no guest is visible at all, nothing is removed: see [0 guests but the box has VMs](#0-guests-but-the-box-has-vms).

If you prefer a privilege-separated token (`--privsep 1`, the Proxmox default), the token gets nothing by itself: grant the role to the token as well (`pveum acl modify / -token 'roxipam@pve!sync' -role ROXIPAM`). A privilege-separated token can never have more than its user.

## Adding it in ROXIPAM

Needs `DEPLOY_SECRET_KEY` in `.env` (it encrypts the token). On the **Proxmox VE** page (sidebar, under admin) press **Add Server** and fill in:

- **Name:** a label, for example `pve-cluster`. Shown on every linked address.
- **Host:** the IP or hostname of any node, optionally with a port: `pve1.example.com`, `192.0.2.10`, `192.0.2.10:8006`. Port 8006 is used when you leave it out. For a cluster, any one node is enough.
- **API token ID:** `roxipam@pve!sync`.
- **Token secret:** the UUID from `pveum user token add`.
- **Verify the TLS certificate:** off by default, because Proxmox VE ships a self-signed certificate. Turn it on when the API has a certificate this ROXIPAM server trusts (Proxmox's ACME integration under **Datacenter → ACME**, or a certificate from your own CA with `PROXMOX_CA_FILE` pointing at it, see [Configuration](../reference/configuration.md#proxmox-ve)).

Press **Test**: it shows the Proxmox VE version and how many guests and nodes the token sees, or the exact error. Then **Add**, and **Sync All**.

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

A hibernated VM (suspended to disk) is shown as suspended too.

An IP's page shows the guest it belongs to: server and node, state, resources, tags, where the address came from and the guest's IPv6 addresses.

![An IP's page with its Proxmox guest panel](../assets/proxmox/ip-detail.png)

## IP discovery

Each guest's addresses come from the best source that answers, in this order:

1. **Containers (LXC):** the `ip=` and `ip6=` of every `net0`…`netN` in the container config. A NIC without an address (or bridged to nothing) adds nothing. When a NIC uses DHCP or SLAAC and the container is running, the addresses the container really has are read from its interfaces.
2. **VMs with the QEMU guest agent:** the addresses the agent reports, from inside the guest. Loopback (`127.0.0.0/8`, `::1`) and link-local (`169.254.0.0/16`, `fe80::/10`) are always skipped.
3. **VMs without the agent:** the cloud-init `ipconfig0`…`ipconfigN` (`ip=` / `ip6=`) from the config. DHCP entries carry no address and are skipped.
4. **Set by hand:** an operator override replaces all of the above for that guest.

The guest row says where its addresses came from (*guest agent*, *container config*, *container interfaces*, *cloud-init*, *set by hand*, or *no agent, static IP or cloud-init* when it found nothing).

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

## Power actions

On a guest's row (users with `proxmox` **execute**, admins by default):

| Button | Proxmox call | What happens |
|---|---|---|
| Start | `status/start` | Starts the guest. |
| Shut down | `status/shutdown` | Asks the guest OS to shut down (ACPI for VMs, init for containers). |
| Reboot | `status/reboot` | Asks the guest OS to reboot. |
| Stop | `status/stop` | Powers the guest off immediately, like pulling the plug. Asks for confirmation. |

Proxmox runs each action as a task; ROXIPAM shows the new state as soon as Proxmox reports it. Every action is written to the audit log with who did it.

## Security notes

- **The token is stored encrypted**, with XChaCha20-Poly1305 under `DEPLOY_SECRET_KEY`, bound to the server row and its host, so a copied database value does not open for another server or host. It is never shown again, never returned by the API and never written to a log, an error or the audit log. The token ID is stored in clear (it is not a secret) and shown on the server row.
- **Least privilege:** the role above can read and, if you add the optional privileges, power guests on and off and open consoles. It cannot create, delete, migrate or reconfigure guests, touch storage, users or the host.
- **Why not a root token:** a token of `root@pam`, or any token without privilege separation of a user with **Administrator**, can do everything on the cluster: delete VMs, change the firewall, run commands on the nodes. Anyone who got hold of ROXIPAM's database and `.env` would own the cluster. A dedicated user with a small role limits what a leak can do, and you can revoke it with `pveum user token remove roxipam@pve sync` without touching anything else.
- **TLS:** with verification off, a machine that can intercept the traffic between ROXIPAM and Proxmox could read the token. Keep the API on a management network or VPN, or give Proxmox a trusted certificate and turn verification on.
- **Console:** the console link opens the Proxmox web UI, where you sign in with your own Proxmox account. ROXIPAM's token is never passed to the browser.
- **Scope the token to a pool** when ROXIPAM should only see some guests: grant the role on the pool instead of `/` (`pveum acl modify /pool/roxipam --tokens 'roxipam@pve!sync' --roles ROXIPAM`, plus `Sys.Audit` on `/nodes` if you want the node list). The sync then reads, links and powers only the guests in that pool. Never use a token of `root@pam`.
- **Guest-agent addresses come from inside the guest.** Whoever has root in a VM decides what its agent reports. If guests belong to people you do not trust, leave the guest-agent privilege out of the role and use cloud-init, static container addresses or an IP override instead.
- **What ROXIPAM will connect to:** only HTTPS, with no redirects. It never connects to loopback, link-local or cloud metadata addresses, multicast or reserved ranges, so a server cannot be pointed at `169.254.169.254`. Private networks are allowed. To restrict further, set `HYPERVISOR_ALLOWED_NETWORKS` and `HYPERVISOR_ALLOWED_PORTS` ([Configuration](../reference/configuration.md#hypervisor-integrations)). Answers larger than 16 MiB are refused, and one server's sync stops after 10 minutes.
- **What to open on the Proxmox side:** only port 8006 (or your proxy's port), and only from the ROXIPAM server's address. ROXIPAM needs nothing else on the nodes.
- **Limits:** one power action per guest every 10 seconds, 20 power or console actions per user per minute, and 20 connection tests per user per 5 minutes. A server whose scheduled syncs keep failing is retried less and less often (up to every 6 hours) until it answers again. A manual **Sync** always tries.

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
| `The API token … lacks the VM.PowerMgmt privilege on /vms/101 (HTTP 403)` | The token is not allowed to do that. The message names the privilege and the path. | `pveum role modify ROXIPAM -append 1 -privs "VM.PowerMgmt"`, or grant it under **Datacenter → Permissions → Add → API Token Permission**. With a privilege-separated token the user needs it too. |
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

Or in the web UI: **Datacenter → Permissions → Add → API Token Permission**, path `/vms` (and `/nodes`, or just `/`), the token, role **PVEAuditor**, **Propagate** on. If you use the custom `ROXIPAM` role from above, grant that instead of PVEAuditor: it also carries the guest agent privilege. Then run **Sync** again.

## Permissions

`proxmox` **read** shows the page and an IP's guest panel; **write** adds, edits and removes servers, sets IP overrides, changes the sync settings and resolves orphans; **execute** runs Test, Sync, power actions and the console link. Admins have all three; other roles have none by default ([Users, roles and ACL](users-roles-acl.md)).

## For developers

- Code: `src/Proxmox/` (`Client` transport and error messages, `Inventory` reads one server, `Discovery` parses addresses, `Sync` links and reconciles, `Servers` the registry, `Provider` the scheduler hook). Shared with Virtualizor through `src/Hypervisor/` (`Sealer`, `ServerRegistry`, `SyncProvider`, `Scheduler`, `Orphans`).
- Proxmox servers are rows of `virtualizor_servers` with `provider = 'proxmox'`, their guests rows of `virtualizor_vps`, and links the same `ip_addresses.virt_*` columns (schema version 5). `php database/migrate.php --down 4` drops those columns, and refuses while any Proxmox server is still configured (remove them on this page first).
- Authentication is `Authorization: PVEAPIToken=<id>=<secret>` only; no tickets, no passwords. A 403's privilege is parsed from Proxmox's `Permission check failed (<path>, <privilege>)`.
- `tests/fake-proxmox.php` is a fake API with a fixture cluster and fault injection; `scripts/check-proxmox.sh` drives the whole flow against it. See [Testing](../developers/testing.md).
