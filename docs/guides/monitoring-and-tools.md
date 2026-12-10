# Ping monitor and network tools

Keep an eye on important addresses between scans, and trace the network path to any address from the browser.

## Ping monitor

The ping monitor pings chosen addresses every **30 seconds** and raises a notification when one stops answering and again when it comes back.

1. **Settings → Ping Monitor → Enable ping monitoring** (per tenant) and **Save Changes**.
2. On an IP's page, switch **Ping Monitor** on.

![Ping monitor on the IP page](../assets/ip-detail.png)

The IP page then shows the recent response times. Seven days of ping history are kept.

It needs the **ping monitor service** running (`ipam-ping-monitor`, or the `ping-monitor` container). The installer sets it up; if alerts never come, check it with `systemctl status ipam-ping-monitor` (see [Troubleshooting](../operations/troubleshooting.md)).

Changes are written as `ping_failed` and `ping_recovered` [notifications](notifications.md), grouped per address, with repeats within 10 minutes folded together by default.

## Traceroute

**Traceroute** on an IP's page runs `mtr` from the main server to that address and streams the result into the page as it arrives: each hop, its address and name, packet loss and latency. It sends 60 probes per hop, so it takes about a minute. This shows where on the path traffic stops, which helps when an address looks down from one place but not another.

Traceroute needs `mtr` installed on the main server (`mtr-tiny` on Debian/Ubuntu; `MTR_PATH` in `.env` if it lives elsewhere).

## Permissions

- `ping` read shows ping data; `ping` write turns monitoring on or off for an address.
- `tools` execute runs traceroute.

## Advanced

- API: `GET/POST /api/ping/targets`, `DELETE /api/ping/targets/{id}`, `GET /api/ping/history/{ipId}`, `GET /api/tools/traceroute?ip=...` (a streamed text response).
- The monitor is `bin/ping-monitor.php`; it uses `PING_PATH` (default `/bin/ping`). The *Ping monitor interval* system setting is not read by the monitor today; it always checks every 30 seconds.
