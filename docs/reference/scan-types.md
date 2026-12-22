# Scan types reference

This page lists exactly what each scan type runs (ports, nmap flags), every field of the Custom scan builder and its allowed values, which options need a privileged nmap, and how ROXIPAM decides whether an IP is in use.

A ROXIPAM scan is more than one nmap run. For every batch of IPs it runs **nmap** (layer 1), then its own **TCP and ping checks** (layer 2) and a **UDP game-server probe**, adds the evidence up into a **confidence score**, and, when the score is borderline and you enabled it, asks **RIPE Atlas** probes around the world (layer 3). The score decides whether an IP is marked `in_use` or `free`. For how to start scans and how several scanner nodes vote, see [Scans and consensus](../guides/scans-and-consensus.md).

## Presets: Quick, Standard, Deep

All three presets use a plain TCP connect scan (`-sT`), so they never need root or special capabilities. Deep adds OS detection and a UDP scan only on a node that can run privileged nmap (see below).

| | Quick | Standard | Deep |
|---|---|---|---|
| Technique | `-sT` (TCP connect) | `-sT` | `-sT`, plus `-sU -O --osscan-guess` on a privileged node |
| Host discovery | `-Pn` (skip; treat every IP as up) | `-Pn` | `-Pn` |
| Timing | `-T4 --max-retries 2` | `-T4 --max-retries 2` | `-T4 --max-retries 2` |
| Service detection | `-sV --version-intensity 2` | `-sV --version-intensity 5` | `-sV --version-intensity 9` (every probe) |
| Service metadata scripts | none | the fixed allowlist below | the allowlist, plus the UDP scripts on a privileged node |
| Host timeout | `--host-timeout 5m` | `--host-timeout 5m` | `--host-timeout 10m` |
| TCP ports | the 30 base ports below | the 30 base ports below | nmap's top 1000 TCP ports plus every base and earlier Deep port (1011 ports) |
| UDP ports | none (the UDP probe below still runs) | none (UDP probe) | on a privileged node: 53, 67-69, 123, 135, 137-139, 161-162, 445, 500, 514, 520, 631, 1434, 1900, 4500, 5060, 5353, 49152 |

Quick is the fast liveness check and runs exactly what it always ran. Standard identifies services more thoroughly and collects their metadata; Deep trades time for coverage (a /24 Deep scan takes several minutes per 16-IP chunk, at most 25 minutes per chunk).

Base ports (30):

| Group | Ports |
|---|---|
| Common | 21, 22, 25, 53, 80, 110, 143, 443, 465, 993, 995, 3306, 5432, 27017 |
| Service / infrastructure | 135, 139, 445, 3389, 4085, 8006, 8080, 9090 |
| Game servers | 25565, 19132, 27015, 7777, 30120, 28015, 2456, 2457 |

Deep scans nmap's top 1000 TCP ports (the list is fixed in `ServiceDetails::TOP_1000_TCP`, identical to `nmap --top-ports 1000` of nmap 7.9x, so every node scans the same ports) together with the base ports and 587, 636, 1433, 1521, 5900, 6379, 8443, 8888, 10000.

The full command for a Standard scan of a chunk looks like:

```text
nmap -oX <tmp.xml> -oN <tmp.txt> -T4 --max-retries 2 --host-timeout 5m -Pn -sT -sV --version-intensity 5 \
  --script http-title,http-server-header,...,dns-nsid --script-timeout 30s \
  -p 21,22,25,53,80,110,143,443,465,993,995,3306,5432,27017,135,139,445,3389,4085,8006,8080,9090,25565,19132,27015,7777,30120,28015,2456,2457 \
  192.0.2.1 192.0.2.2 ...
```

### Service metadata scripts (NSE)

Standard and Deep run a fixed allowlist of nmap scripts that only read what a service already tells any client. Every one is in nmap's `safe` or `version` category and in none of `intrusive`, `brute`, `auth`, `vuln`, `exploit`, `dos`, `fuzzer` or `malware`; none logs in, guesses passwords or sends exploit payloads.

| Scripts | What they read |
|---|---|
| `http-title`, `http-server-header`, `http-generator`, `http-headers` | page title and redirect, `Server` header, generator meta tag, response headers |
| `ssl-cert`, `tls-alpn` | certificate subject, issuer, alternative names, validity, key, signature, fingerprint; ALPN protocols |
| `ssh-hostkey` | SSH host key fingerprints |
| `smb-os-discovery`, `rdp-ntlm-info` | Windows version, computer, domain and DNS names the service announces |
| `vnc-info`, `mysql-info`, `redis-info`, `memcached-info`, `mongodb-info` | server version and capabilities from the greeting |
| `smtp-commands`, `pop3-capabilities`, `imap-capabilities`, `ftp-syst` | mail and FTP capabilities, FTP system type |
| `rpcinfo`, `dns-nsid` | RPC programs, DNS server id and version |
| Deep on a privileged node: `ntp-info`, `upnp-info`, `nbstat`, `snmp-info` | NTP, UPnP, NetBIOS and SNMP engine details over UDP |

The list lives in code (`src/Scanner/ServiceDetails.php`). No request, scan profile, agent assignment or setting can add a script, script argument or nmap option: the only control is the per-tenant switch **Settings > Scanning > Collect service metadata** (`scan_nse_metadata`, default on), which turns the scripts off. Each script gets `--script-timeout 30s`. Scripts the node's nmap does not ship are left out of the command; if nmap's script engine still fails to start, the chunk runs again without scripts and the scan's nmap output says so. Quick and Custom scans never run scripts.

### Deep on a privileged node

When the node can run privileged nmap (the main server's worker with file capabilities or in Docker, or a remote node with **Privileged scans**), Deep adds `-sU` with the UDP ports above, OS fingerprinting (`-O --osscan-guess`, which also yields uptime and network distance) and the UDP scripts. On a node without raw sockets Deep stays a TCP connect scan; if nmap refuses raw sockets at run time, the chunk runs again without `-sU`/`-O` and the nmap output says so.

**Exposure coverage.** Exposure analysis credits each node's observation only with the ports it really scanned: a Deep scan from an agent older than 1.4.0 counts for the old Deep ports alone, and a host whose open ports had to be cut to fit the storage budget proves nothing about the ports left out. Neither can resolve a finding on a port it did not check.

### What a scan stores per port and per host

The same data also feeds the tenant-wide [Inventory and Certificates pages](../guides/inventory.md), where a port stays listed until a scan that covers it finds it closed.

Every open port keeps its service, product, version and extra info as before, and can now also carry (all optional, see [API](api.md#open-ports)):

- `cpe` (up to 6 CPE names), `tunnel` (`ssl`), `ostype`, `devicetype`, `conf` (nmap's confidence 0-10), `detect` (`probed` or `table`: whether nmap identified the service or only guessed it from the port number);
- `info`: parsed facts (HTTP title, server header, TLS subject/issuer/expiry/key/fingerprint, SSH host keys, SMB/NTLM names, database versions, `banner`: the first line(s) the service sends);
- `scripts`: the raw output of each script, at most 1024 characters each.

Every open TCP port nmap found also gets its banner read on a short connection that sends nothing (at most 64 ports per host). Per host, the OS matches with accuracy and CPEs, MAC address and vendor, uptime and last boot, network distance and host-script facts are kept as the IP's `host_details`. All of it is cleaned before it is stored (control, zero-width and bidi characters removed, lengths bounded; the ports of one IP stay within 56 KB by dropping raw script output first) and escaped wherever it is shown.

**Change history.** When a rescan of an in-use IP finds ports opened, closed or with a different product or version, the IP's history gets one line such as `Scan #42: Ports opened 5432/tcp postgresql PostgreSQL DB 16.1; closed 3306/tcp mysql MariaDB; changed 22/tcp OpenSSH 9.6p1 → OpenSSH 9.7p1`.

### OS detection

The OS of an IP is one of a fixed set of keys (`windows`, `macos`, `ios`, `android`, `chromeos`, `linux`, `debian`, `ubuntu`, `mint`, `kali`, `raspbian`, `proxmox`, `rhel`, `centos`, `fedora`, `rocky`, `almalinux`, `oracle`, `suse`, `arch`, `alpine`, `gentoo`, `nixos`, `openwrt`, `routeros`, `synology`, `unraid`, `qnap`, `freebsd`, `truenas`, `pfsense`, `opnsense`, `openbsd`, `netbsd`, `solaris`, `esxi`, `cisco`, `junos`, `fortios`, and the legacy `virtualizor`; `src/Scanner/OsCatalog.php`). A scan reads it from product, version, extra info, CPEs and banners of the open ports, then nmap's OS matches (85% or more), then the port pattern. A more specific reading of the same family wins: an OpenSSH banner saying `Ubuntu` makes a host `ubuntu` even when nmap's OS match says `Linux`.

Where the OS came from is kept as the IP's `os_source`: `scan`, `virtualizor`, `proxmox` or `manual`. A scan replaces an OS a hypervisor sync or a person set, except that a generic reading (`linux`) never replaces a more specific one of its family (`ubuntu`). A Virtualizor or Proxmox sync fills an unknown OS and keeps the value it set itself current, but never replaces one a scan detected or a person entered; it may only make a scan's generic reading more specific (`linux` to `debian`). See [IP addresses](../guides/ip-addresses.md#operating-system).

**Stealth retry.** If nmap fails without output and its error mentions "too many", "refused", "blocked", "connection" or "timeout", a preset scan retries that chunk once, slower: `-T2 --max-rate 10 --max-retries 1` (Standard and Deep drop to version intensity 1).

**Defaults.** The Scan page preselects Standard. The API's default when `scan_type` is omitted is `quick`. Automatic (scheduled) scans use the tenant's `default_scan_type` setting (default `standard`) unless the subnet has [its own scan type](../guides/scans-and-consensus.md#automatic-scans), see [Settings](settings.md).

Targets are split into chunks of `SCAN_CHUNK_SIZE` IPs (default 16) per nmap run, see [Configuration](configuration.md#scanner-tools-main-server).

## Custom scans

**Custom** opens a builder where every nmap option is a typed field, toggle or dropdown. The page shows a live preview of the command. On the server every value is checked against an allowlist or clamped to a range, so no other flags or shell input can reach nmap; arguments are passed as an array, never through a shell.

| Field (API key in `scan_params`) | Allowed values | Default (API) | Default (UI) | nmap |
|---|---|---|---|---|
| Technique (`technique`) | `-sT` TCP connect, `-sS` SYN, `-sA` ACK, `-sN` Null, `-sF` FIN, `-sX` Xmas | `-sT` | `-sT` | as given |
| Timing (`timing`) | `0` to `5` (Paranoid ... Insane) | `4` | `4` | `-T<n>` |
| Host discovery (`ping`) | `none`, `icmp`, `tcp-syn`, `tcp-ack` | skip | `none` | `-Pn`, `-PE`, `-PS`, `-PA` (anything else: `-Pn`) |
| Port selection (`port_preset`) | see port presets below | `common` | `common` | `-p <list>` or `--top-ports N` |
| Custom ports (`custom_ports`) | Comma list of ports `1`-`65535` and ranges `a-b`; invalid entries dropped; max 200 entries. Overrides the preset when not empty. | empty | empty | `-p <list>` |
| Service/version detection (`service_detection`) | on/off | off | on | `-sV --version-intensity <n>` |
| Version intensity (`version_intensity`) | `0` to `9` (clamped) | `2` | `2` | |
| OS detection (`os_detection`) | on/off | off | off | `-O` |
| No DNS resolution (`no_dns`) | on/off | off | off | `-n` |
| Host timeout, minutes (`host_timeout`) | `1` to `60` (clamped) | `5` | `5` | `--host-timeout <n>m` |
| Max retries (`max_retries`) | `0` to `5` (clamped) | `2` | `2` | `--max-retries <n>` |

Unknown values fall back to the default. ACK, NULL, FIN and Xmas scans cannot tell "open" from "closed", so ROXIPAM does not use their empty port lists as evidence that ports are closed (relevant for [exposure](../guides/exposure.md)).

Example API body:

```json
{
  "target": "198.51.100.0/24",
  "scan_type": "custom",
  "scan_params": {
    "technique": "-sS", "timing": "4", "ping": "none",
    "port_preset": "web", "custom_ports": "",
    "service_detection": true, "version_intensity": 3,
    "os_detection": false, "no_dns": true,
    "host_timeout": 5, "max_retries": 2
  }
}
```

### Port presets

| Preset (`port_preset`) | UI label | Ports |
|---|---|---|
| `common` | Common services | 21, 22, 25, 53, 80, 110, 143, 443, 465, 993, 995, 3306, 5432, 27017 |
| `service` | Service/infra ports | 135, 139, 445, 3389, 4085, 8006, 8080, 9090 |
| `web` | Web ports | 80, 443, 8080, 8443, 8000, 8888 |
| `db` | Database ports | 3306, 5432, 1433, 1521, 6379, 27017, 5984, 9200 |
| `game` | Game server ports | 25565, 19132, 27015, 7777, 30120, 28015, 2456, 2457 |
| `top100` | Top 100 ports | nmap `--top-ports 100` |
| `top1000` | Top 1000 ports | nmap `--top-ports 1000` |
| `full` | All 65535 ports | 1-65535 |

The preset key for all ports is `full` (not `all`).

## What needs privileged nmap

Some nmap options need raw network sockets, which normally means root. ROXIPAM treats a scan as privileged when its arguments contain any of:

`-sS`, `-sA`, `-sF`, `-sN`, `-sX`, `-sU`, `-O`, `-PE`, `-PP`, `-PM`, `-PS`, `-PA`, `-PO`

In the Custom builder that means: any technique except TCP connect, OS detection, or host discovery other than "Skip discovery". Quick and Standard never need it; Deep uses it only on a node that reported it can.

For a privileged scan ROXIPAM adds nmap's `--privileged` flag, which tells nmap to use raw sockets even when not running as root. That works when nmap actually can open raw sockets:

| Where | How to allow privileged scans |
|---|---|
| Main server, bare metal | Give the nmap binary file capabilities (`setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)`; the installer does it in its default `caps` mode). There is no sudo mode: a sudoers rule for nmap is root for the worker user. See [Manual install](../operations/manual-install.md#privileged-scans-syn-os-detection-icmp-ping). |
| Main server, Docker Compose | The worker container runs as root with `NET_RAW` and `NET_ADMIN` capabilities, so privileged scans work as shipped. |
| Remote scanner node | Turn on **Privileged scans** for the node and redeploy: the deploy gives the `roxipam-agent` user its own copy of nmap with capabilities. A multi-node privileged scan is refused for a node that reported it cannot run privileged nmap. See [Scanner nodes](../guides/scanner-nodes.md). |

Each node reports how it gets raw sockets (`root`, `caps`, or none) in its heartbeat; the check is a real SYN probe of 127.0.0.1. If nmap still cannot open raw sockets when a custom scan asks for them, that chunk runs again as a TCP connect scan (`-sT`, without OS detection or raw-packet host discovery) and the scan's nmap output says so.

## How an IP's status is decided

For each chunk of IPs:

```mermaid
flowchart TD
  A[Layer 1: nmap] --> B[Layer 2: TCP probes + ICMP ping]
  B --> C[UDP game-server probe]
  C --> D[Confidence score per IP]
  D -->|score 30 or more| E[in_use]
  D -->|score 15 to 29| F[ambiguous: free unless confirmed]
  D -->|score under 15| G[free]
  F --> H{RIPE Atlas enabled?}
  H -->|yes, main server only| I[Layer 3: Atlas probes]
  I -->|total 50 or more| E
```

### Layer 1: nmap

The scan above. A host counts as **proven up** only if nmap says it is up for a real reason; with `-Pn` nmap reports every host as up with reason `user-set`, which does not count. Open ports are kept with service, product and version; `tcpwrapped` ports without product or version are ignored. Custom port labels (Settings > Custom Ports) name services nmap cannot identify.

### Layer 2: TCP checks and ping

For every IP in the chunk (also those nmap found nothing on):

- TCP connect to 22 (ssh), 80 (http), 443 (https), 3389 (rdp), 5985 (winrm), 8006 (proxmox), 8080 (http-alt), 2 s timeout, reading a banner if the service sends one.
- ICMP ping: `ping -c 3 -W 2 <ip>` (`PING_PATH`).

An IP nmap did not report but which answers here with a banner or ping is added ("layer2-discovery"), with an OS guess from the open ports (8006: Proxmox, 3389/5985: Windows, 22: Linux).

### UDP probe

A single UDP socket sends protocol queries and listens 1.5 s for replies: 27015 and 27016 (Source engine), 19132 (Minecraft Bedrock), 30120 (FiveM), 7777 (ARK / SA:MP), 53 (DNS `version.bind`), 123 (NTP), 137 (NetBIOS name status), 1900 (UPnP SSDP), 5353 (mDNS) and 443 (QUIC version negotiation). Only a reply that looks like that protocol adds the UDP port, with what it says (DNS version, NTP stratum, NetBIOS name, SSDP server) in its `info`. Every scan type runs it; it needs the PHP `sockets` extension, and without it the probe is skipped.

### Confidence score

| Evidence | Points |
|---|---|
| nmap proved the host up (not `user-set`) | +40 |
| At least one open port with a product or version (once) | +30 |
| Open ports without product/version (tcpwrapped-style guesses) | +15 each, at most +30 |
| nmap saw closed ports and at least one open port | +5 |
| Layer 2: each probe port that connected and sent a banner | +25 |
| Layer 2: each probe port that connected without a banner | +5 |
| Layer 2: no banners but 4 or more bare connects (looks like a firewall or proxy answering everything) | TCP points capped at 10 |
| Layer 2: ping answered | +30 |
| RIPE Atlas (layer 3): confirmed by at least "min confirmations" probes / by 2 or more probes | +50 / +30 |

| Score | Result |
|---|---|
| 30 or more | `in_use` |
| 15 to 29 | ambiguous: `free`, unless RIPE Atlas lifts it to 50 or more |
| under 15 | `free`, OS reset to unknown |

The score and its parts (`nmap`, `tcp`, `ping`, `atlas`) are stored with each observation and shown in scan details. When an IP that was `in_use` before now looks free, the change is logged with the score and an "went offline" notification is raised. Reserved IPs stay reserved.

### Layer 3: RIPE Atlas

Optional external confirmation through [RIPE Atlas](https://atlas.ripe.net/), configured per tenant under **Settings > RIPE Atlas** (see [Settings](settings.md#tenant-settings)). It runs when it is enabled and an API key longer than 10 characters is set, for:

- ambiguous IPs (score 15 to 29), and
- IPs that were `in_use` before this scan but now look free or did not answer ("anti-flip").

For each IP it creates a one-off IPv4 ping measurement (3 packets) from `ripe_atlas_probe_count` worldwide probes (default 5), in batches of 10 IPs, waits 35 seconds, then up to 30 seconds more for results. Each Atlas measurement uses your Atlas credits and makes the scan slower.

RIPE Atlas only runs on the main server (the `local` node). Remote scanner nodes run layers 1 and 2 and the UDP probe but never Atlas.

## Advanced

- Nodes and the server share one scanner implementation (`src/Scanner/Scanner.php`, `ScanProfile.php`, `UdpScanner.php`, `RipeAtlas.php`). A remote node gets the tenant's custom port labels with each assignment.
- Several nodes' observations are combined by the tenant's consensus mode (`scanner_consensus`), see [Scans and consensus](../guides/scans-and-consensus.md).
- Which TCP ports a custom scan covered is computed for exposure analysis; for `top100`/`top1000` this reads nmap's `nmap-services` file (`NMAP_SERVICES`).
