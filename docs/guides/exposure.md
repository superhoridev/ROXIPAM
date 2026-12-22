# Exposure analysis

Find out what answers from the internet that should only answer from inside your network, and what has *started* answering from outside since the last check.

## The idea in one minute

A database port open on your private network is normal. The same port answering from the public internet is an incident. To tell the two apart, you need to look from both sides. ROXIPAM does that with [scanner nodes](scanner-nodes.md): when a scan runs on several nodes, it works out for each node whether it sees the target from **inside** or from **outside**, compares what the two sides saw, and raises **findings** on the **Exposure** page.

![Exposure findings](../assets/exposure.png)

What you need:

1. At least one scanner node that looks at your addresses **from outside**: a cheap VPS at a different provider, a home connection, a node in another cloud.
2. A **multi-node scan** that includes it (pick it on the Scan page, or let the subnet's schedule include external nodes, see [Continuous coverage](#continuous-coverage)).

Single-node scans and local-only scheduled scans produce no findings.

## Findings

For every TCP port a scan covered, on every address that at least one outside node reported on, ROXIPAM can raise one of three kinds of finding:

| Finding | Severity | Meaning |
|---|---|---|
| **Exposed sensitive** | alert (warn for SSH) | A port on the sensitive list (databases, admin panels, remote desktop, ...) is open from at least one outside node. |
| **New external** | warn | Some other port is open from outside and was **not** open from outside at the previous outside check of that address. The first outside check of an address is its baseline and raises nothing. |
| **Internal only** | info | Open from inside, closed or filtered from every outside node. This is the healthy state; it is shown but never alerts. |

Each finding keeps the **evidence** of its last scan: every node, whether it was inside or outside and why, whether the port was open, and the service and banner it saw. It also keeps when it was first seen, last seen, opened and resolved.

A finding **resolves on its own** once a scan that covered the port shows it closed or filtered from every outside node. A scan that did not cover the port, or had no outside node, leaves it alone.

**Only a node that looked can clear what it saw.** If an outside node saw a port open and in the next scan that node failed, timed out, was not part of the scan, or never actually port-scanned the host, the port stays as it was (counted as *indeterminate* in the scan summary) until that node reports it closed, or the node is disabled, deleted or no longer outside.

### How sure is "open"

- **Service identified:** nmap recognised the service, or it sent a greeting (banner).
- **Handshake, no banner:** the connection opened but nothing identified the service (nmap guessed from its port table, or the other side closed straight away, which nmap calls `tcpwrapped`). This can be the real service waiting for you to speak first, a load balancer with no backend, or a tarpit. A MariaDB that accepts the connection on a public IP but never greets lands here. Treat it as reachable until you know otherwise.

## Acting on findings

![Accepting a finding](../assets/gif-exposure-accept.gif)

- **Acknowledge:** "I have seen this", with an optional note. It stays open.
- **Accept as intended:** for something that is meant to be public. Takes an optional reason, records who accepted it and the service fingerprint at that moment, and moves the finding out of the open list. An accepted finding does not alert again while it closes and reopens, **unless the service changes** (an outside node identifies a product, version or banner that was not in the fingerprint; compared only on scans with version detection). Then it reopens and alerts. A node dropping out, or seeing only a handshake, is not a change.
- **Reopen:** undoes an accept.
- **Many at once:** tick findings (the header box selects everything the current filters show) and use **Acknowledge** or **Accept as intended** in the bar that appears. One note or reason goes on all of them. Findings the action does not apply to are skipped and counted.

Every action is written to the audit log (bulk actions per finding, marked `bulk`).

## Policy: what must not be public

The **Policy** tab holds the list of sensitive ports. Every tenant starts with:

| Ports | Service | Severity |
|---|---|---|
| 3306, 5432, 6379, 27017, 9200, 11211 | MySQL/MariaDB, PostgreSQL, Redis, MongoDB, Elasticsearch, Memcached | alert |
| 2375, 2376 | Docker API (plain, TLS) | alert |
| 4081-4085 | Virtualizor panel | alert |
| 8006, 10000, 9090 | Proxmox VE, Webmin, Cockpit | alert |
| 3389, 5900 | RDP, VNC | alert |
| 10250, 10255, 2379-2380 | Kubelet API and read-only port, etcd | alert |
| 22 | SSH | warn |

![Exposure policy](../assets/exposure-policy.png)

You can add rules at three levels: **global**, **subnet** and **single IP**. Each rule is either *sensitive* (alert or warn) or *allowed public*, an exception for a service that is meant to be public (a web server, a public DNS). The **narrowest** level with a rule for a port decides (IP, then subnet, then global), and within one level an allowed-public exception beats a sensitive rule. An allowed-public port raises no findings at all. SSH is on the list as *warn*, so every host with SSH reachable from outside gets a finding; accept it, or add an *allowed public* rule for port 22, if that is how you run things. Changes apply from the next scan. Port names come from **Custom Ports** (Settings) when a port has one there.

> **Exposure only knows about ports a scan covered.** Quick and Standard scans check about 30 ports, including 22, 3306, 3389, 4085, 5432, 8006, 9090 and 27017. **Deep** adds 5900, 6379 and 10000. For 9200, 11211, 2375/2376, 4081-4084, 10250/10255 and etcd, use a Custom scan with the *Database ports* or *Top 1000* selection, or your own list.

## Inside or outside: worked out per node and target

A node is not "inside" or "outside" in general. It is inside one network and outside another. ROXIPAM works it out for every node and every target (the subnet when it has a CIDR; each address for pools and loose IPs), in this order:

1. An **IP override** (IP page → Scanner Perspective, or a finding's *Node perspectives* button) wins, then a **subnet override** (subnet page → Automatic scans, nodes and perspective).
2. **Inside** when one of the node's own addresses is in the subnet (or is the IP). Its own addresses are its network-card addresses, the address the server sees it connect from, its configured **public addresses**, and for `local` the address `APP_URL` resolves to.
3. **Inside** when the node sits on a link that overlaps the target (for example a hypervisor bridged into its VPS's /24).
4. **Inside** when the node reaches the target through a specific route rather than its default route: a VPN or VPC route, a Tailscale subnet route, a routed hypervisor's per-VPS routes. Routes wider than a /8 do not count. A tailnet address is inside for a node on the tailnet.
5. **Outside** otherwise: traffic leaves through the default route.
6. Only a node that has not reported its network uses its **fallback perspective** from the Scanners page. The explanation says why: the local scanner's worker has not run yet, the node has never connected, it runs an agent older than 1.3.0 (which never reports; update it), or it simply has not sent its next heartbeat. New nodes default to *Auto*: until they report, their results count for neither side.

The comparison grid of a multi-node scan shows each node's perspective in its column header (hover for the reason), and each finding's evidence shows it per address. For a pool, the subnet page summarises each node, for example `internal for 19/19 (on-link)` or `external for 19/19 (default route)`.

### Public addresses (1:1 NAT)

Clouds with 1:1 NAT (Oracle, AWS, GCP and others) do not put the public IP on the network card. Add it under **Scanners → Edit → Public addresses** so the node counts as inside it. Scanning your own public IP from the same machine goes through the provider's NAT and is not an outside view. For `local`, the address `APP_URL` resolves to is counted automatically; it is shown in the same dialog.

## Continuous coverage

Exposure is only as fresh as the last scan with an outside node. Each subnet chooses which nodes run its **scheduled** scan (subnet page → *Automatic scans, nodes and perspective*):

- **Nothing ticked and *Include external nodes* off:** the local worker alone (the default, no exposure analysis).
- **Tick nodes** to run the scheduled scan on them. Anything other than "local only" becomes a multi-node scan, so exposure runs on schedule.
- ***Include external nodes*** adds every enabled, online node (heartbeat in the last 10 minutes) that is outside for that subnet when the scan is due (for a pool: outside for at least one of its addresses). Offline, disabled and not-allowed nodes are skipped and logged by the worker. If none are left, the scan falls back to the local worker.

The schedule itself (*when*, and which scan type) is in Settings → Automation, or [the subnet's own](scans-and-consensus.md#automatic-scans) in the same panel. The **Coverage** tab and the subnet page show each subnet's **last external check**.

### Getting real outside coverage

- Run at least one node **on a different provider or network** from your targets. A node in the same VPC or on the same hypervisor bridge is inside, and ROXIPAM will say so.
- Two outside nodes at different providers are better than one: upstream filtering, rate limits and geo-blocking differ, and the evidence shows where they disagree.
- Outside nodes do not need privileged scans; the default connect scan is enough.
- Give outside nodes an allowlist of your public ranges only.

## Alerts

Findings notify through the normal [notifications](notifications.md) (the bell and the Alerts page): *exposed sensitive* as danger (warning for SSH), *new external* as warning. A notification is sent only when a finding opens: when it first appears, when a resolved one reopens, or when an accepted one's service changes. A repeat scan with no change sends nothing.

## Limits

- **Filtered from your outside nodes is not proof it is filtered from the whole internet.** Firewalls can allow some sources (an office, a partner, a country) and not others. ROXIPAM can only say what your nodes saw.
- Only TCP is analysed; UDP exposure (memcached UDP, SNMP, DNS amplification) is out of scope.
- IPv4 only.
- Only ports the scan covered count, and an address no outside node reported on is left as it was.
- Custom scans with the ACK, Null, FIN or Xmas technique never report a port as open, so they do not count as an outside check.

## Permissions

ACL resource `exposure`: **read** shows the Exposure page, the IP badge and the dashboard tile; **write** acknowledges, accepts and reopens findings, edits the policy and sets perspective overrides. Choosing a subnet's scheduled-scan nodes needs `subnets` write. Defaults: operator read + write, viewer read, client none, admin everything.

## For developers

The bulk API is `POST /api/exposure/findings/bulk` with `{"action": "accept" | "acknowledge", "ids": [...], "note": "..."}`, at most 500 ids per call, in one transaction; it returns `updated` and `skipped` counts, `skipped_reasons` and the ids on each side. Every exposure notification carries `group_key = exposure:<ip>:<port>` and links to the finding. The pipeline is drawn in [Architecture](../developers/architecture.md).
