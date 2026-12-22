# Inventory, certificates and change alerts

Every scan reads which services an address runs. ROXIPAM keeps that per open port, for the whole tenant, and uses it three ways: **Inventory** answers "where does this run?", **Certificates** shows what expires when, and **alerts** tell you when either changes.

## Inventory

**Inventory** in the sidebar has two tabs:

- **Services:** one row per open port, with the service, product, version, page title or banner, operating system and when it was last seen.
- **Software:** one row per service, product and version, with the number of addresses that run it. Click the number to see them.

Filter by service, product, start of the version, port, operating system, subnet or tag, or search everything at once. The filters are part of the page address, so a filtered list can be bookmarked or shared. **CSV** and **JSON** export the services the filters select, on both tabs, up to 50,000 rows; a larger export is refused with a hint to narrow it.

**Reachable from outside.** With the `exposure` read permission, each port also shows whether an [exposure finding](exposure.md) says it answers from outside your network, and the exposure filter lists only those. For example, service `mysql` with *Reachable from outside* answers "where is MySQL exposed?".

Addresses that did not answer their last scan are hidden until you tick **Include offline addresses**. What was known about them is kept.

## Certificates

**Certificates** lists the TLS certificate of every port that serves one: its name and alternative names, issuer, validity, key, signature and where it was found, soonest to expire first. The tiles count expired, soon expiring (30 days) and self-signed certificates.

Certificates come from the `ssl-cert` script of [Standard and Deep scans](../reference/scan-types.md#service-metadata-scripts-nse). Quick and Custom scans do not read them, and neither does any scan while **Settings > Scanning > Collect service metadata** is off. ROXIPAM sees the certificate a server sends for a connection by IP address; other names on the same server (SNI) are not checked.

## Service change alerts

Each scan is compared with what earlier scans found on the same address. Every difference is written to the address's [change history](ip-addresses.md#history). Choose which ones also raise a notification, and how severe it is, in **Settings > Service Changes and Certificates**:

| Change | Notification type | Default |
|---|---|---|
| New open port | `port_opened` | on, warning |
| Port closed | `port_closed` | off, info |
| Different service or product on a port | `service_changed` | on, warning |
| Another version of the same product | `version_changed` | on, info |
| Another TLS certificate, or TLS removed | `tls_changed` | on, info |
| Page title changed | `title_changed` | off, info |
| Banner changed | `banner_changed` | off, info |
| Operating system changed | `os_changed` | on, warning |

What does **not** count as a change:

- **The first scan of an address.** It only records what is there.
- **A port no earlier scan looked at.** The first Deep scan finds ports a Standard scan never checks; they are added quietly. This is tracked per scanner node.
- **A port this scan did not check.** A Quick scan never closes a port only Deep covers, and a host that timed out closes nothing. A port only one node can reach is not closed because another node cannot. If the node that found it no longer scans the address, other nodes close it after 30 days.
- **An address that went silent.** That is the `ip_offline` alert. Its services are compared again when it is back.
- **Two nodes that get different answers** (a load balancer, NAT, split networks). Each node is compared with its own last answer, and the pages keep showing the first node's.
- **One lost UDP answer.** A UDP port closes after two scans in a row miss it.
- **Details a scan did not read**, and the parts of a greeting that differ every time, such as dates and message ids.

The alerts of one address form one group. A scan that finds more than 20 changes on one address raises 19 alerts and one that sums up the rest; the history lists them all.

## Certificate expiry alerts

The scan worker checks the known certificates every minute and raises `cert_expiry`:

- once at each threshold, by default **30, 14 and 7 days** before the certificate expires;
- once more when it **has expired** (this has its own switch).

Thresholds are whole numbers from 1 to 365, up to ten of them. There is one alert per certificate, port and threshold, however often you scan. A certificate found late, past several thresholds, is told about once, for the nearest. When the port serves another certificate, or closes and opens again, counting starts over. Alerts at 7 days or less and for expired certificates are critical, the others warnings.

An address that does not answer raises no certificate alerts until it is back. The alert follows the last scan: after you renew a certificate, scan the address (or let the automatic scan do it) so ROXIPAM sees the new one.

## Advanced

- **After an upgrade** the inventory is filled from the open ports already stored. The next scan of each address compares against that, but reports nothing as newly opened, because ROXIPAM does not know which ports the earlier scans covered. Ports last found by a scan from several nodes start with a new baseline. Certificates that already expired, or are past a threshold, raise their one alert within a minute of the upgrade.
- **Permissions:** both pages need `ips` read and are not available to clients, who see their own addresses' ports on the IP page. The alert settings need `settings` read and write.
- **API:** `GET /api/inventory/services`, `/software`, `/certificates`, `/filters`, the two exports, and `GET` and `PUT /api/settings/scan-alerts`. See the [API reference](../reference/api.md#inventory-and-certificates).
