# IP addresses, groups, tags, history and search

Everything you can do with a single address, and the tools for finding and organising many of them.

## The IP page

Click any address (in a subnet, on the dashboard, in search) to open it.

![IP detail](../assets/ip-detail.png)

- **Details:** status, allocation and guest power, hostname, operating-system guess, last seen, response time, notes. Edit them from the subnet page's pencil.
- **Open Ports:** what the last scan found, with service and product names. Names come from nmap and from your **Custom Ports** (Settings).
- **Change History:** every change to this address: status, hostname, ports, Virtualizor links.
- **Exposure:** findings for this address (see [Exposure analysis](exposure.md)).
- **Scanner Perspective:** per-node inside/outside overrides for this one address.
- **Virtualizor VPS:** when the address belongs to a VPS, its state, plan and live usage (see [Virtualizor](virtualizor.md)).
- **Traceroute** and **Ping Monitor:** see [Monitoring and tools](monitoring-and-tools.md).

### Statuses

| Status | Set by | Meaning |
|---|---|---|
| In Use | scans, you (a hypervisor sync only for an address it adds) | Something answered. |
| Free | scans, you | Nothing answered and nobody reserved it. An address a hypervisor guest holds is shown as **Offline** instead: it does not answer, but it is not free. |
| Reserved | you | Held on purpose. Scans and Virtualizor sync never change a reserved address. |

When a scan finds nothing on an address that was In Use, it goes back to Free (Offline when a guest holds it), its open ports and latency are cleared, and (if it was seen online before) an "went offline" alert is raised.

### Setting an address free

An address linked to a [Virtualizor](virtualizor.md) VPS or a [Proxmox VE](proxmox.md) guest may still belong to that guest even when it does not answer: the guest may only be powered off. So every way of setting an address free (the edit form, the **Set free** button of the subnet's selection bar, `PUT /api/ips/{id}`, `PUT /api/ips/bulk` and the **Free** button of an orphan review) first asks the server that owns the guest, live:

| The server says | What happens |
|---|---|
| no guest link | Freed. Nobody is asked. |
| the guest is **running** | Refused (409), naming the server, the guest and its state. Nothing changes. |
| the guest is **stopped** or **suspended** | Not freed. The address stays allocated to the guest and is marked **Offline** (*Expected offline*, so no outage is raised for it), and the answer says so. |
| the guest **no longer exists** | Freed, and the dead link is dropped. |
| the link points at a server no longer configured in ROXIPAM | Freed, and the leftover link is dropped: there is nobody left to ask. |
| no answer, a refused token, or a state that is neither running nor stopped | Refused with the reason. ROXIPAM never frees an address on an unknown. |

When the live question fails (the server is unreachable or refuses the token) and the last sync of that guest is recent enough to be trusted (two sync intervals plus five minutes, 30 minutes with manual syncs, and the server's last sync succeeded), that sync's state is used instead and the answer says *From the last sync, because the live check failed*. A fallback never frees an address: only a live answer can say a guest is gone.

"In use" is decided on the guest, not on whether the address is in the guest's discovered address list: [ignored address ranges](proxmox.md#ignored-address-ranges) and a missing guest-agent privilege can legitimately leave an address out of that list while the guest still holds it.

A bulk change is all or nothing: every selected address is checked first, and if any one cannot be freed nothing is changed, and the answer lists each blocked address with its reason. Each answer from a hypervisor is written to the audit log (`ip.free_check`, with what the server said), and each change to the address's history. Each user can make 30 of these checks per minute (one per edit or bulk change), and at most 200 guest-linked addresses per bulk change.

Scans and the ping monitor never free an address: when it stops answering they record that (Free, shown as Offline for a guest's address), and the guest link stays.

### Allocation and guest power

Status is reachability only. Two more facts come from the [Virtualizor](virtualizor.md) and [Proxmox VE](proxmox.md) syncs and are shown as their own badges on the subnet's IP list (the **Guest** column), on the IP page and on alerts:

| Badge | Meaning |
|---|---|
| Guest name · server (blue) | **Allocated:** a VPS or guest on that server holds the address. |
| Orphaned (amber) | The sync no longer reports the guest or the address on it (see the stale policy in the hypervisor guides). |
| Unallocated (gray) | No guest holds it. |
| Running / Stopped / Unknown | The guest's **power state**, as the last sync saw it. Unknown when the state is neither, the server's sync is failing, the guest was removed, or no sync confirmed it recently (hover for the reason). |
| Expected offline | The guest is stopped and the address does not answer: no outage is raised. |
| Answers while stopped (amber) | The guest is stopped but the address answers: it may be in use elsewhere. |

They are read from the sync when the page loads, so a sync that changes a guest's state changes the badge without a rescan, and they never change the status. How they change alerts: [Stopped guests and guest power](notifications.md#stopped-guests-and-guest-power).

## Groups

**Groups** collect addresses from any subnet under one name and colour, for example a customer, a rack, or "public web servers".

- **Groups → Add Group:** name, colour, description.
- Open a group and use **Add IPs to group** to search and tick addresses; remove them with the bin.
- Groups also decide what a **client** user sees: a client account is tied to one group and sees only its addresses. See [Users, roles and permissions](users-roles-acl.md#the-client-role).

## Tags

**Tags** are coloured labels (Administration → **Tags**). A fresh tenant starts with a few defaults. Tags show on the subnet's IP list. Creating and deleting tags is on the Tags page; putting a tag on an address is currently done through the API (`POST /api/tags/ip/{ipId}` with `{"tag_ids": [...]}`), there is no button for it yet.

## History

**History** lists recent changes across all your subnets (status changes, new hosts, hostnames, ports), newest first, with the scan that caused them. Each IP page shows its own history. The API can export history and scan-to-scan differences (CSV or JSON) (`/api/history/export`, `/api/export/subnet/{id}`, `/api/history/scan-diff`); see the [API reference](../reference/api.md).

## Search

The search box in the top bar (`Ctrl K`) looks through addresses, hostnames, OS names, open ports, Virtualizor VPS names, VM ids and server names, and subnet names and CIDRs. Results link straight to the IP or subnet.

## Dashboard

The dashboard summarises the tenant: totals per status, subnet utilisation, OS distribution, a searchable list of all addresses, network changes over the last seven days, scanner health, and recent activity. Client users get a reduced dashboard showing only their group's addresses.

## Audit log

Administration → **Audit Log** records who did what: logins, edits, scans, deploys, exposure decisions, tenant moves. Admins can export it as CSV through the API (`/api/audit/export`).

## Advanced

- Bulk changes: the subnet page's checkboxes open a selection bar (**Reserve**, **Set free**); `PUT /api/ips/bulk` sets status or notes on many addresses at once. Setting free asks the hypervisors first, see [Setting an address free](#setting-an-address-free).
- Import: `POST /api/ips/import` with a `subnet_id` and a list of addresses (optionally with hostname, notes and status).
- Permissions: `ips`, `groups`, `tags`, `history` and `audit` resources. See [Permissions](../reference/permissions.md).
