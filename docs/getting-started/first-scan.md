# Your first scan

A ten-minute walk-through: add an IP range, scan it, and read what ROXIPAM found. Do this right after [your first login](first-login.md).

## 1. Add a subnet

A *subnet* is a block of IP addresses written in CIDR notation, like `192.0.2.0/24` (the 254 usable addresses from `192.0.2.1` to `192.0.2.254`). If you are not sure, `/24` is a typical office or homelab network and `/29` is a small block of 6 addresses from a hosting provider.

1. Open **Subnets** in the sidebar and press **Add Subnet**.
2. Give it a **Name** (for example `Homelab LAN` or `Customer VPS`) and the **CIDR**, for example `192.0.2.0/24`.
3. Press **Create**.

ROXIPAM creates one row for every usable address in the range, all marked **Free**. You can also make a *pool* of loose addresses that are not one neat range; see [Subnets and pools](../guides/subnets-and-pools.md).

![The subnet list](../assets/subnets.png)

> Big ranges create a lot of rows: a `/16` is 65,534 addresses. Add the ranges you actually use.

## 2. Run a scan

Either press the terminal icon next to the subnet (this starts a *Standard* scan straight away), or use the **Scan** page for more control:

1. Open **Scan**.
2. Under **Target**, pick **Subnet** and choose yours, or pick **Single IP** and type an address or a CIDR.
3. Choose a **Scan Type**. **Standard** is a good start (Quick currently runs the same check). **Deep** checks more ports and takes longer. See [Scan types](../reference/scan-types.md).
4. Leave **Scanner Nodes** on `local` (the server itself).
5. Press **Start Scan**.

![Running a scan](../assets/gif-run-scan.gif)

The scan appears under **Recent Scans** and its progress bar fills as the worker goes through the addresses in small batches. A `/24` with a Standard scan usually takes a few minutes.

**Nothing happens, the scan stays *Pending*?** The scan worker is not running. Scans are queued by the web page and executed by a separate background service. See [Troubleshooting](../operations/troubleshooting.md#scans-stay-pending).

## 3. Read the results

- **Recent Scans → Info** opens the scan details: **Overview** (hosts up, open ports, OS breakdown), **Results** (each host with its open ports, services and latency), **Parameters** (exactly what was run) and, when available, the raw **Nmap Output**.
- **Subnets → your subnet** now shows which addresses are **In Use** (something answered), with hostname, operating-system guess, open ports and response time. The bar on the Subnets list shows how full the range is.
- **Click an IP** for its detail page: open ports with the service names, the change history, a **Traceroute** button, and a **Ping Monitor** switch that checks the address every 30 seconds (or the tenant's **Ping interval**).

![Scan results](../assets/scan-details.png)

### What the statuses mean

| Status | Meaning |
|---|---|
| **In Use** | Something answered on this address during the last scan. |
| **Free** | Nothing answered. The address looks available. |
| **Reserved** | You marked it as taken (for a gateway, a switch, a future server). Scans never change a reserved address back to free. |

To reserve an address, or to add a hostname and notes, open the subnet, press the pencil on the IP row, and change its **Status**.

### How ROXIPAM decides "up"

A host can ignore ping but still run a web server, and a firewall can make a live host look dead. So ROXIPAM does not trust one test: it combines nmap's own host discovery, direct TCP connections to common ports (reading any greeting banner), and ICMP ping into a confidence score, and can optionally ask RIPE Atlas probes around the world for a second opinion on unclear cases. Details: [Scans and consensus](../guides/scans-and-consensus.md).

## 4. Keep it up to date (optional)

- **Settings → Automation:** tick **Enable automatic scans** *and* pick an **Auto-scan Interval** (every hour, 6 hours, 12 hours, or daily). The worker then re-scans every subnet with your **Default Scan Type**. A subnet can have [its own schedule and scan type](../guides/scans-and-consensus.md#automatic-scans). The **Daily Scan Time** is in UTC, whatever timezone you set.
- **Settings → Ping Monitor → Enable ping monitoring**, then switch the monitor on for the IPs you care about, to get an alert when one stops answering.

## Where next

- See what answers from the internet that should not: [Exposure analysis](../guides/exposure.md).
- Scan from more than one place: [Scanner nodes and agents](../guides/scanner-nodes.md).
- Invite your team: [Users, roles and permissions](../guides/users-roles-acl.md).
