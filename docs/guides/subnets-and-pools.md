# Subnets and pools

How to organise your address space: ranges (subnets), hand-made lists of addresses (pools), and what each column on the Subnets page means.

## Subnets

A **subnet** is a contiguous block of IPv4 addresses written as CIDR, for example `198.51.100.0/24`. The number after the slash says how big it is:

| CIDR | Usable addresses | Typical use |
|---|---|---|
| `/30` | 2 | a point-to-point link |
| `/29` | 6 | a small block from a hosting provider |
| `/27` | 30 | a small office or a VLAN |
| `/24` | 254 | a home or office LAN, a VPS block |
| `/22` | 1,022 | a provider allocation |
| `/16` | 65,534 | a large private network |

A subnet can hold at most 65,536 addresses by default (a `/16`); a larger one, and a scan of a larger range, is refused with the reason. The server's administrator can change the limit with `MAX_SUBNET_HOSTS` (see [Configuration](../reference/configuration.md#scanner-tools-main-server)).

ROXIPAM leaves out the network and broadcast addresses (the first and last of the block), except for `/31` and `/32`, where every address counts.

### Add, edit, delete

- **Subnets → Add Subnet**: a **Name**, the **CIDR**, and an optional **Description**. ROXIPAM creates one row per usable address, all **Free**.
- **Pencil:** change the name or description. The CIDR cannot be changed after creation; make a new subnet instead.
- **Bin:** deletes the subnet **and every IP record, history entry and ping target in it**. This cannot be undone.
- The same CIDR cannot be added twice in one tenant. Two different [tenants](tenants.md) may hold the same CIDR.

> Every address becomes a row in the database. A `/16` is fine; anything much larger (a `/8` is 16 million rows) will make the page slow and the database big. Add the ranges you actually use.

### The Subnets list

![Subnets](../assets/subnets.png)

| Column | Meaning |
|---|---|
| **Utilization** | In-use, reserved and offline addresses as a share of all addresses. |
| **In Use** | Addresses where something answered the last scan (or that Virtualizor reports as assigned to a VPS). |
| **Reserved** | Addresses you marked as taken. Scans never touch them. |
| **Offline** | Addresses linked to a [Virtualizor](virtualizor.md) VPS or [Proxmox VE](proxmox.md) guest that are not in use: held by the guest, so they do not answer, but they are **not free**. |
| **Free** | Free addresses that no hypervisor guest holds. |

The four state columns add up to the subnet's total addresses: In Use + Reserved + Offline + Free = total (Tracked IPs). The same split appears on the Dashboard cards and per-subnet breakdown, on the subnet page stats and in the API (`used_ips`, `reserved_ips`, `offline_ips`, `free_ips`), and the status filter offers both **Offline (guest's address)** and **Free** with the same meaning.

Click a row to open the subnet.

## Inside a subnet

![Subnet detail](../assets/subnet-detail.png)

- **Filter** by status, search, and page through the addresses.
- **Scan** starts a Standard scan of the whole subnet.
- **Add IP** adds a single address (useful for pools, below).
- **Pencil on a row:** set the hostname, status (In Use, Free, Reserved), OS and notes. A guest-held address shown as **Offline** keeps its guest link; see [Setting an address free](ip-addresses.md#setting-an-address-free).
- **Scanning nodes and perspective:** which scanner nodes run this subnet's *scheduled* scans, and whether each node sees the subnet from inside or outside. See [Exposure analysis](exposure.md#continuous-coverage).

## Pools: addresses that are not one range

Sometimes the addresses you care about are scattered: a handful of floating IPs from a cloud provider, single addresses from different blocks, a list a customer gave you. Use a **pool**:

1. **Add Subnet**, and in the CIDR field type `custom:` followed by a name, for example `custom:floating-ips`.
2. Open the new pool and use **Add IP** for each address.

A pool behaves like a subnet everywhere: you can scan it (from the Scan page, pick it as the target), group it, auto-scan it and run exposure analysis on it. Because it has no CIDR, exposure works out whether each scanner node is inside or outside **per address** instead of per range.

## Scanning limits per tenant

A tenant may only scan inside its own subnets and pools unless a super-admin has switched on **May scan any target** for it (Tenants page). The first tenant created at setup may scan anything. With the restriction on, a scan of an address outside your subnets is refused with "Target ... is outside your subnets".

## Advanced

- **API:** `GET/POST /api/subnets`, `PUT/DELETE /api/subnets/{id}`, `GET /api/subnets/{id}/ips`, and `POST /api/ips/import` to load many addresses into a subnet or pool at once. See the [API reference](../reference/api.md).
- **Permissions:** viewing needs `subnets` read; adding, editing and deleting need `subnets` write. See [Permissions](../reference/permissions.md).
- **VLAN:** the API accepts a `vlan_id` on subnets; the page does not show it yet.
