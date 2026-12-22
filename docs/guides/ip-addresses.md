# IP addresses, groups, tags, history and search

Everything you can do with a single address, and the tools for finding and organising many of them.

## The IP page

Click any address (in a subnet, on the dashboard, in search) to open it.

![IP detail](../assets/ip-detail.png)

- **Details:** status, allocation and guest power, hostname, operating system (with where it came from), last seen, response time, notes. After a Deep scan on a privileged node or a scan that saw the host's MAC address, also nmap's best OS match and its accuracy, the MAC address and vendor, uptime and network distance. Edit hostname, notes and OS from the subnet page's pencil.
- **Open Ports:** what the last scan found: port and protocol (TCP and UDP), service, product and version, and a Details column with the most telling fact (HTTP title, TLS certificate, the service's banner). **more** on a row opens everything else: CPE names, how nmap identified the service and how sure it was, TLS validity, SSH host keys, Windows and SMB names, and the raw output of each service metadata script. Names come from nmap and from your **Custom Ports** (Settings). See [Scan types](../reference/scan-types.md#what-a-scan-stores-per-port-and-per-host) for what each scan type collects.
- **Change History:** every change to this address: status, hostname, OS, ports opened, closed or changed by a rescan (with service, product and version), new TLS certificates, page titles and banners, Virtualizor links.
- **Exposure:** findings for this address (see [Exposure analysis](exposure.md)).
- **Scanner Perspective:** per-node inside/outside overrides for this one address.
- **Virtualizor VPS:** when the address belongs to a VPS, its state, plan and live usage (see [Virtualizor](virtualizor.md)).
- **Traceroute** and **Ping Monitor:** see [Monitoring and tools](monitoring-and-tools.md).

### Operating system

The OS is one of a fixed list, each with its own icon and colour family (Windows, Apple, Linux, BSD, appliance, network device):

| Family | Operating systems |
|---|---|
| Windows | Windows |
| Apple | macOS, iOS / iPadOS |
| Linux | Linux, Debian, Ubuntu, Linux Mint, Kali Linux, Raspberry Pi OS, Red Hat Enterprise Linux, CentOS, Fedora, Rocky Linux, AlmaLinux, Oracle Linux, SUSE / openSUSE, Arch Linux, Alpine Linux, Gentoo, NixOS, Android, ChromeOS |
| BSD and Unix | FreeBSD, OpenBSD, NetBSD, Solaris / illumos |
| Appliance | Proxmox VE, Synology DSM, Unraid, QNAP QTS, TrueNAS, VMware ESXi, and "Virtualizor guest" (older Virtualizor rows whose template named no known OS) |
| Network | OpenWrt, MikroTik RouterOS, pfSense, OPNsense, Cisco IOS, Juniper Junos, FortiOS |

The badge says the name and its tooltip and screen-reader label say "Operating system: <name>". A scan, a Virtualizor or Proxmox sync, or you can set it, and the IP remembers which:

- A **scan** sets the OS it detects, the most specific reading winning (an SSH banner saying Ubuntu beats nmap's generic "Linux").
- A **Virtualizor or Proxmox sync** fills in an unknown OS from the guest's template or OS type and keeps the value it set up to date (after a reinstall), but never replaces an OS a scan detected or you entered. It may only make a scan's generic "Linux" more specific ("Debian").
- A later scan replaces a hypervisor's OS when it detects something else, except that its generic "Linux" keeps a more specific value.
- **You** can set the OS from the subnet page's pencil; syncs then leave it alone (a later scan still updates it).

Older rows whose source is not known yet are treated as scan-detected when they were scanned and not linked to a guest. See [Scan types](../reference/scan-types.md#os-detection).

### Statuses

| Status | Set by | Meaning |
|---|---|---|
| In Use | scans, you (a hypervisor sync only for an address it adds) | Something answered. |
| Free | scans, you | Nothing answered and nobody reserved it. An address a hypervisor guest holds is shown as **Offline** instead: it does not answer, but it is not free. |
| Offline (shown for a Free address held by a guest) | scans, hypervisor sync, you | An address linked to a Virtualizor VPS or Proxmox VE guest that is not in use. It is counted as **Offline**, not **Free**; the API's `status=offline` selects it. |
| Reserved | you, an approved [IP request](subnets-and-pools.md#ip-requests-from-clients) | Held on purpose, with or without an [end date](#reservations-and-end-dates). Scans and Virtualizor sync never change a reserved address. |

When a scan finds nothing on an address that was In Use, it goes back to Free (Offline when a guest holds it), its open ports and latency are cleared, and (if it was seen online before) an "went offline" alert is raised.

### Reservations and end dates

A reservation can have a last day. Reserve an address with the subnet page's pencil, or several with the selection bar's **Reserve**, and fill in **Reserved until**; leave it empty for no end date. The address is reserved through the whole of that day, in UTC. A date can be today up to 3650 days ahead. The subnet page shows the date beside each reserved address, and its status filter has **Reservation ended**.

**Settings → Reservations** decides what happens, per organisation:

| Setting | Default | What it does |
|---|---|---|
| **New reservations last (days)** | 0 (no end date) | The end date filled in when somebody reserves an address. It can be changed each time. |
| **Remind before a reservation ends** | on | One alert per subnet, naming the addresses. |
| **Remind this many days before** | 3 | 1 to 90. |
| **When a reservation has ended** | Keep the address reserved | Or **Set the address free**. |
| **Alert when a reservation has ended** | on | Says which reservations ended, and whether the addresses were freed. |

With **Set the address free**, the worker frees an address once its last day is over, also those that ended before you switched it on. Freeing removes it from the group an approved IP request put it in, and leaves its other groups alone. It is written to the address's history and to the audit log (`ip.reservation_expired`).

An address a hypervisor guest uses, or may use, is **never** freed this way, even while the guest is stopped. It stays reserved, and one alert says why (also with the ended alert switched off). That is the case when:

- the address is linked to a guest, or a guest's synced address list or IP override contains it;
- one of the organisation's Virtualizor or Proxmox VE servers is failing to sync, or has had no successful sync in the last 24 hours, so nobody can tell;
- the organisation has a Proxmox VE guest whose addresses ROXIPAM cannot fully read: a virtual machine without a working guest agent and without cloud-init addresses, a stopped one whose agent has not reported its addresses, or a stopped container on DHCP. One such guest holds up every ended reservation, and the alert names it. Turn on its guest agent, or enter its addresses on the [Proxmox VE](proxmox.md) page;
- the address is in an [ignored address range](proxmox.md#ignored-address-ranges) and the organisation has a Proxmox VE server. Private IPv4 ranges are ignored by default, so reserved private addresses are kept until you switch that class off or free them yourself.

The worker keeps checking, and frees the address once the reason is gone. ROXIPAM can only go by what the hypervisors tell it: a guest the API token may not see, or an address somebody typed into a guest that has only its cloud-init addresses to go by, is not noticed. Keep addresses like that reserved without an end date.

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

**History** lists recent changes across all your subnets (status changes, new hosts, hostnames, ports), newest first, with the scan that caused them. Each IP page shows its own history. Service changes can also raise [alerts](inventory.md#service-change-alerts). The API can export history and scan-to-scan differences (CSV or JSON) (`/api/history/export`, `/api/export/subnet/{id}`, `/api/history/scan-diff`); see the [API reference](../reference/api.md).

## Search

The search box in the top bar (`Ctrl K`) looks through addresses, hostnames, OS names, open ports, Virtualizor VPS names, VM ids and server names, and subnet names and CIDRs. Results link straight to the IP or subnet.

## Dashboard

The dashboard summarises the tenant: totals per status (In Use, Reserved, Offline held by guests, and Free, which add up to Total IPs), subnet utilisation with the same breakdown, OS distribution, **Services Found** (the most common services on in-use addresses with their products and host counts; a click filters the address list), a searchable list of all addresses, network changes over the last seven days, scanner health, and recent activity. Client users get a reduced dashboard showing only their group's addresses.

## Audit log

Administration → **Audit Log** records who did what: logins, edits, scans, deploys, exposure decisions, tenant moves. Admins can export it as CSV through the API (`/api/audit/export`).

## Advanced

- Bulk changes: the subnet page's checkboxes open a selection bar (**Reserve**, **Set free**); `PUT /api/ips/bulk` sets status, notes or a reservation's end date on many addresses at once. Setting free asks the hypervisors first, see [Setting an address free](#setting-an-address-free).
- Import: `POST /api/ips/import` with a `subnet_id` and a list of addresses (optionally with hostname, notes and status).
- Permissions: `ips`, `groups`, `tags`, `history` and `audit` resources. See [Permissions](../reference/permissions.md).
