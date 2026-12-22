# Ping monitor and network tools

Keep an eye on important addresses between scans, and trace the network path to any address from the browser.

## Ping monitor

The ping monitor pings chosen addresses on a fixed interval (every **30 seconds** unless you change it) and raises a notification when one stops answering and again when it comes back.

1. **Settings → Ping Monitor → Enable ping monitoring** (per tenant), pick the **Ping interval**, and **Save Changes**.
2. On an IP's page, switch **Ping Monitor** on.

![Ping monitor on the IP page](../assets/ip-detail.png)

The IP page then shows the recent response times. Ping history is kept for 30 days by default and pruned in the background; see [Ping history retention](#ping-history-retention).

### Ping interval

**Settings → Ping Monitor → Ping interval** sets how often each monitored address of this tenant is pinged: 10 seconds to 60 minutes, entered in seconds or minutes, default 30 seconds. It belongs to the tenant: another organisation on the same install keeps its own interval, and only users who may change Settings (admins by default) can change it. The change is audited and takes effect within a few seconds, with no restart; saving it never pings anything or raises an alert by itself. Each address's next ping is due one interval after its last one. A shorter interval gives faster alerts and more ping history rows (one per address per ping, kept according to [Ping history retention](#ping-history-retention)); the repeat suppression under **Notification Grouping** still folds a flapping address into one alert.

It needs the **ping monitor service** running (`ipam-ping-monitor`, or the `ping-monitor` container). The installer sets it up; if alerts never come, check it with `systemctl status ipam-ping-monitor`, or open **Administration → Health**, which shows the monitor's last run and warns when it is stale (see [Health](health.md)).

Changes are written as `ping_failed` and `ping_recovered` [notifications](notifications.md), grouped per address, with repeats within 10 minutes folded together by default.

### Ping history retention

Every ping result is a row in `ping_history`. To keep the table from growing forever, each organisation controls its own retention on **Settings → Ping Monitor**:

- **Automatic ping history pruning** (default on): while on, the scan worker prunes this organisation's old rows every 5 minutes. The ping monitor no longer prunes history; stopping the worker pauses automatic pruning.
- **Keep ping history (days)** (default 30): 1 to 3650 whole days. Rows checked before `now` minus this many days are deleted first. A row exactly at the cutoff is kept.
- **Max rows (0 = no limit)** (default 0): 0 to 10,000,000. When above 0, the oldest rows beyond the newest this many rows are deleted too; rows with the same timestamp keep the higher ids.

**Prune now** runs the **saved** limits immediately, even while automatic pruning is off, and never uses unsaved edits still sitting in the form: it asks you to **Save Changes** first. A confirmation dialog names the exact saved limits and says what will be deleted; the result toast reports how many rows were deleted and how many remain. The action is audited as `ping_history.prune`. Pruning only touches the organisation you are signed in to, and the normal ping views, IP pages and targets keep working afterwards.

The limits are validated on the server: a non-whole number, a value outside the range, a boolean, a list or hostile text is refused with 400 and nothing is saved. Saving takes effect on the worker's next sweep (or immediately with **Prune now**), with no restart. Deleting history cannot be undone; take a [backup](../operations/backups.md) first if you need to keep it. The Health page shows the current row count, oldest and newest row, and the retention settings in force. The retention keys are code defaults and are not seeded into `tenant_settings`; see [Settings](../reference/settings.md#ping-history-retention).

Changes are written as `ping_failed` and `ping_recovered` [notifications](notifications.md), grouped per address, with repeats within 10 minutes folded together by default.

## Traceroute

**Traceroute** on an IP's page runs `mtr` from the main server to that address and streams the result into the page as it arrives: each hop, its address and name, packet loss and latency. It sends 60 probes per hop, so it takes about a minute. This shows where on the path traffic stops, which helps when an address looks down from one place but not another.

Traceroute needs `mtr` installed on the main server (`mtr-tiny` on Debian/Ubuntu; `MTR_PATH` in `.env` if it lives elsewhere).

## Permissions

- `ping` read shows ping data; `ping` write turns monitoring on or off for an address.
- Pruning ping history (automatic settings and **Prune now**) needs `settings` write, because it is a Settings page action.
- `tools` execute runs traceroute.

## Advanced

- API: `GET/POST /api/ping/targets`, `DELETE /api/ping/targets/{id}`, `GET /api/ping/history/{ipId}`, `POST /api/ping/history/prune` (settings write; audited), `GET /api/tools/traceroute?ip=...` (a streamed text response).
- The scan worker (`bin/worker.php`) owns automatic pruning, every 5 minutes; the ping monitor only pings and records heartbeats. See [CLI](../reference/cli.md).
- The monitor is `bin/ping-monitor.php`; it uses `PING_PATH` (default `/bin/ping`).
