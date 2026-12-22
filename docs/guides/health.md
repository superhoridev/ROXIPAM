# Health

The Health page is a read-only view of how the install is running: background services, queues, scanner nodes, storage, database and version. Use it when a scan or ping alert seems stuck, or after an upgrade, before digging through logs.

Open **Administration → Health**, or the **Health** button on **Settings** or **System Settings**. The page refreshes itself every 30 seconds; **Refresh** reloads it at once. On a phone it is laid out as a single column.

## What the page shows

- **Overall**: **OK** when there are no warnings, otherwise **WARNINGS** with the list underneath.
- **Version**: the server version, the schema version the code expects and the schema version the database holds (if they differ, there is a warning), and the PHP version.
- **Uptime**: how long the database server has been running.
- **Database**: whether the database answers, its latency and its size (all organisations).
- **Services**: the scan worker and ping monitor, each with its last run, its stale threshold and **OK**, **Stale** or **Never ran**. A daemon that has not run for longer than its tenant's threshold raises a warning.
- **Storage & Disk**: the size of the storage folder (uploads, cache, branding and logs), the logs folder, the database, and the server's free disk space and percentage.
- **Queues**: scan jobs (pending, running and failed in the last 24 hours), remote agent tasks (also the oldest pending task and its age) and SSH scanner deploys (pending, running, failed in the last 24 hours, the oldest active deploy and the last deploy's node and result).
- **Ping History**: how many ping results the organisation has, the oldest and newest, and the retention settings in force (see [Ping monitor and network tools](monitoring-and-tools.md#ping-history-retention)).
- **Scanner Nodes**: the organisation's own nodes and any nodes shared with it, with kind, owner, online state, last heartbeat, version and active assignments. Another organisation's shared node shows only its name and owner; no token, address, credential or version is shown.

Everything tenant-specific is read for the organisation you are signed in to. The daemons, database size, disk usage and schema version are install-wide.

## Warnings

| Code | What it means | What to check |
|---|---|---|
| `worker_never`, `worker_stale` | The scan worker has not recorded a heartbeat, or its last one is older than the worker threshold. | The `ipam-worker` service (Docker: the `worker` container) and its log; see [Troubleshooting](../operations/troubleshooting.md). |
| `ping_monitor_never`, `ping_monitor_stale` | The ping monitor has not recorded a heartbeat, or its last one is older than its threshold. | The `ipam-ping-monitor` service, and that it is enabled if you expect ping alerts. |
| `node_offline` | An enabled scanner node of the organisation (or shared with it) has not sent a heartbeat recently. | The node's agent service and its connection to the server; see [Scanner nodes](scanner-nodes.md). |
| `agent_queue_stuck` | The oldest pending remote agent task has waited more than 10 minutes. | That the scanner nodes are running and can reach the server. |
| `deploy_stuck` | A pending or running SSH scanner deploy has been active for more than 30 minutes. | The deploy log on the Scanners page, and that PHP-FPM was not restarted during the deploy. |
| `disk_low` | Free disk space is under 500 MB or under 10% of the disk. | The logs and storage folders; clean up if needed, or enlarge the disk. |
| `schema_mismatch` | The database schema version is not the version this code expects. | Run `php database/migrate.php` on the server and read `storage/logs/schema.log` if it fails; see [Upgrading](../operations/upgrading.md). |

The History row of [Troubleshooting](../operations/troubleshooting.md#where-to-look) lists the logs behind each service. Warnings never change anything; the page is read-only.

## Stale thresholds

Each organisation can tune how long it waits before calling the scan worker or ping monitor stale. Open **Settings → Health**:

| Setting | Default | Range |
|---|---|---|
| Worker stale after (seconds) | 60 | 10 to 3600 |
| Ping monitor stale after (seconds) | 60 | 10 to 3600 |

Both are saved with **Save Changes** and apply on the next Health refresh or API call; no restart is needed. They affect warnings and the **Services** panel for that organisation only; the daemons themselves run for the whole install. The worker writes its heartbeat once per loop (every 5 seconds by default), and the ping monitor once per round (at least every 5 seconds), so the defaults leave room for a normal poll before warning.

## Permissions and API

- The page is for **admins** and **operators** (and super-admins, who act as admins in the organisation they switched to). Viewers and client users do not see the menu item, are redirected away from `/health`, and get `403` from `GET /api/health`; signed-out requests get `401`.
- Reading Health does not need an ACL permission. It is read-only and has no write endpoint.
- The same data is at `GET /api/health`; see the [API reference](../reference/api.md#health).
- No tokens, credentials, host names, IP addresses, file paths or deploy logs are included in the page or the API answer.

## Advanced

- The page is `public/assets/pages/health.js`; the data comes from `App\Support\Health::collect()`, served by `HealthController`.
- Daemon heartbeats are stored in the global `daemon_heartbeats` table, which is outside the tenant guard; see [Tenant guard](../developers/tenant-guard.md#system-wide-tables).
- The API fields and warning codes are listed under [Health](../reference/api.md#health).
