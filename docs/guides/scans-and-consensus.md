# Scans and consensus

How scans work, which scan type to pick, how ROXIPAM decides whether an address is in use, and what happens when several scanner nodes disagree.

## Starting a scan

There are three ways:

- **Scan page:** pick a target (a subnet/pool, or any IP or CIDR you type), a scan type and the scanner nodes, then **Start Scan**.
- **Terminal icon** on the Subnets list or **Scan** on a subnet page: a Standard scan from the local server.
- **Automatic scans:** on a schedule, for every subnet or per subnet. See [Automatic scans](#automatic-scans).

Scans never run inside the web page. The page puts a job in a queue; the **scan worker** (`ipam-worker` service, or the `worker` container) picks it up, runs nmap in batches of a few addresses at a time (`SCAN_CHUNK_SIZE`, 16 by default) and writes the results. The worker runs up to **3 scans at the same time** by default (System settings, super-admin). A scan that makes no progress for `STUCK_SCAN_TIMEOUT_MIN` minutes (30 by default) is marked failed.

## Automatic scans

**Settings → Automation** holds the schedule and **Settings → Scanning** the scan type for every subnet that has none of its own. A subnet can differ: use the pencil on the Subnets list, or the subnet page's **Automatic scans, nodes and perspective** panel.

| Automatic scans | What happens |
|---|---|
| **Follow Settings** (default) | The organisation's schedule applies, and nothing runs while **Enable automatic scans** is off. |
| **Own schedule** | Every hour, 6 hours or 12 hours, daily at a time you pick (UTC), or weekly. It runs even while **Enable automatic scans** is off. |
| **Never** | No automatic scans of this subnet. You can still scan it by hand. |

**Scan type** is separate: choose Quick, Standard or Deep for this subnet, or leave **Default from Settings**. It applies to both **Follow Settings** and **Own schedule**. The panel says what is in effect and when the next scan is due.

Changing a schedule needs `subnets` write and `scans` execute. Which nodes run the scans is chosen in the same panel; see [Continuous coverage](exposure.md#continuous-coverage).

## Scan types

| Type | Good for | What it does |
|---|---|---|
| **Quick** | A regular "what is alive" pass | A TCP connect scan of about 30 common, service and game-server ports, with light version detection. Unchanged and the fastest. |
| **Standard** | Everyday use (the default) | The same 30 ports with thorough version detection and nmap's safe service metadata scripts: HTTP titles and server headers, TLS certificates, SSH host keys, Windows/SMB names, database and mail server details. Every open port's banner is read too. |
| **Deep** | The most complete picture | nmap's top 1000 TCP ports (1011 with ROXIPAM's own list), every version probe, the metadata scripts and, on a node with privileged nmap, OS fingerprinting (OS match, uptime, distance) and a UDP scan of 20 common UDP services. Several minutes per batch. |
| **Custom** | Anything specific | Every nmap option as a form field, with a live preview of the command. |

The exact ports and nmap flags of each preset, and every Custom field, are in the [Scan types reference](../reference/scan-types.md).

![The custom scan builder](../assets/scan-custom.png)

Custom scans are checked on the server against a strict list of allowed values (known flags, valid ports and ranges, bounded numbers), and nmap is started with an argument list, never through a shell, so nothing can be injected. Some custom options (SYN/ACK/FIN/Null/Xmas techniques, OS detection, ICMP or TCP ping discovery) need **raw-socket rights** for nmap; without them nmap answers "You are not root". The installer sets this up by default; by hand, see [Privileged scans](../operations/manual-install.md#privileged-scans-syn-os-detection-icmp-ping). Remote nodes have their own switch: [Privileged scans on a node](scanner-nodes.md#privileged-scans-on-a-node).

## Reading a scan

**Recent Scans → Info** opens the details:

- **Overview:** hosts up, open ports, OS breakdown, duration.
- **Results:** each live host with ports, services, banners and latency, and each port's most telling detail (page title, TLS certificate, banner).
- **Parameters:** exactly what ran.
- **Nmap Output:** nmap's raw output, when kept.
- For scans on more than one node, also **Nodes** (per-node progress and errors) and **Comparison** (see below).

![Scan details](../assets/scan-details.png)

Everything a scan learns about a port (CPE names, TLS certificate, SSH host keys, script output) and about the host (OS matches, MAC address, uptime) is kept on the IP and shown on its page; see [IP addresses](ip-addresses.md#the-ip-page). A rescan that opens, closes or changes a service writes that into the IP's change history and can raise an [alert](inventory.md#service-change-alerts). **Inventory** and **Certificates** list what scans found across all addresses; see [Inventory](inventory.md). Tenants that do not want the scripts turn off **Settings > Scanning > Collect service metadata**.

## How "in use" is decided: the confidence score

A single test lies easily: hosts drop ping, firewalls swallow probes, a load balancer answers for a dead server. Each scan therefore collects several kinds of evidence per address and adds them into a score:

| Evidence | Points |
|---|---|
| nmap's host discovery proved the host is up | 40 |
| at least one open port with an identified product or version | 30 |
| open ports without identification | 15 each, up to 30 |
| some ports answered *closed* (a real TCP stack is there) | 5 |
| ROXIPAM's own TCP connections (banner grab) and ICMP ping | extra points from each |

- **30 or more:** the address is **In Use**.
- **15 to 29:** *ambiguous*. It stays Free unless RIPE Atlas confirms it.
- **Below 15:** **Free**.

An address that was In Use and now looks Free is also treated as ambiguous, so a single bad scan does not flip it.

### RIPE Atlas (optional third opinion)

[RIPE Atlas](https://atlas.ripe.net/) is a network of thousands of small probes run by volunteers around the world. With an API key (Settings → RIPE Atlas), ROXIPAM asks a few probes to ping each *ambiguous* address. If enough of them get an answer (score 50 or more), the address is marked In Use with the reason `atlas-confirmed`. Atlas calls cost credits on your RIPE account and only run for unclear cases. **Probe Count** and **Min Confirmations** tune it.

## Scanning from several nodes

If you run [scanner nodes](scanner-nodes.md), tick more than one under **Scanner Nodes** on the Scan page. `local` (the main server) is preselected; leaving only `local` runs the classic single-node scan.

```mermaid
sequenceDiagram
    participant U as You (Scan page)
    participant S as Main server
    participant W as Local worker
    participant A as Remote agents
    U->>S: Start scan on local + 2 nodes
    S->>S: Create job + one assignment per node
    W->>S: Claim the local assignment
    A->>S: Claim their assignment on next poll
    W->>S: Post observations per batch
    A->>S: Post observations per batch
    S->>S: All assignments done: reconcile
    S-->>U: Final status, Nodes and Comparison tabs
```

1. The server creates the job plus one *assignment* per node.
2. Each node scans the target in chunks and posts what it saw per address: up or down, open ports with service and banner, latency, OS guess, nmap's reason, and the confidence inputs. The job's progress is the average of its nodes.
3. When every assignment has finished, failed, been cancelled or timed out, the worker **reconciles** the observations into the final IP statuses, writes history and an audit entry, and stores the result summary.
4. An assignment a node never claims, or one with no progress for `STUCK_SCAN_TIMEOUT_MIN` minutes, is marked *timeout*; the nodes that finished still count. If none finished, the job fails.

The **Comparison** tab is a grid of addresses × nodes, showing status, open ports and latency in each cell, highlighting disagreements, with a "disagreements only" toggle and the reconciled result.

![The comparison matrix](../assets/scan-comparison.png)

### Consensus modes

Set under **Settings → Scanning → Multi-node Consensus**. The mode is captured when the scan is created.

| Mode | An address is In Use when | Notes |
|---|---|---|
| **Majority** (default) | more than half of the nodes that finished saw it up | On a tie, `local` decides; without `local` in the scan, a tie counts as up. |
| **Any node sees it up** | at least one node saw it up | Best for "is this reachable from anywhere". |
| **Local authoritative** | `local` saw it up | Remote nodes only add ports. Falls back to Majority when `local` was not in the scan. |

In every mode:

- The stored open ports are the **union** of what all nodes saw, and each port records which nodes saw it (for example "22/tcp open from 2 of 3 nodes").
- An address is reset to Free (ports and latency cleared) only when **no** node saw it up.
- Reserved addresses stay reserved.

Multi-node scans that include a node looking from outside also feed [Exposure analysis](exposure.md).

## Advanced

- **API:** `POST /api/scans` (`target`, `scan_type`, `scan_params` for custom scans, and `nodes` (a list of node ids)), `GET /api/scans`, `GET /api/scans/{id}`, `GET /api/scans/{id}/comparison`, and `GET /api/scans/{id}/stream` for live output. See the [API reference](../reference/api.md).
- **Permissions:** viewing scans needs `scans` read; starting one needs `scans` execute; using more than one node also needs `scanners` execute.
- **Under the hood:** [Architecture](../developers/architecture.md) has the worker, FanOut and reconcile flow.
