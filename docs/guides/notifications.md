# Notifications and alerts

What ROXIPAM tells you about, where you see it, and how to keep a flapping host from flooding you.

## Where notifications appear

- **The bell** in the top bar shows the unread count and the latest groups.
- **Alerts** in the sidebar lists everything, grouped by subject, with filters for severity, type, unread only, and dismissed.

![The Alerts page](../assets/alerts.png)

Notifications are per tenant and shown inside the app only. ROXIPAM does not send email or chat messages today. (A `discord_webhook` setting exists in the database but nothing reads it yet.)

Client users do not see the Alerts page; their dashboard is limited to their own addresses.

## What raises a notification

| Type | When | Severity |
|---|---|---|
| `ping_failed` | A monitored IP stops answering ping (see [Monitoring](monitoring-and-tools.md)). | danger |
| `ping_recovered` | It answers again. | success |
| `ip_offline` | A scan finds an address that was online is now unreachable. | warning |
| `exposure` | An [exposure finding](exposure.md) opens: first seen, reopened, or an accepted service changed. | danger (warning for SSH and new external ports) |
| `virtualizor` | A [Virtualizor](virtualizor.md) server starts failing to sync, recovers, or a sync changed stale links. | varies |
| `proxmox` | A [Proxmox VE](proxmox.md) server starts failing to sync (or comes back incomplete), recovers, or a sync changed stale links. | varies |

## Groups, bursts and repeats

Notifications about the same subject (for example "ping 192.0.2.10", or "exposure 198.51.100.23:3306") are shown as **one group**, with a count, the current state, and how often it flapped between states. Every single event is still stored and visible when you expand the group.

Two settings under **Settings → Notification Grouping** control this:

- **Burst Window (hours, default 24):** a new event joins its group's current entry if the group's last event was within this window; after a quiet period longer than that, it starts a new entry.
- **Repeat Suppression (minutes, per type):** an identical repeat (same group, type and title) within this many minutes is counted on the existing notification instead of creating a new one. `0` turns it off. Ping alerts default to 10 minutes, because the monitor checks every 30 seconds and a flapping host could otherwise produce over a hundred alerts an hour.

## Actions

- **Mark read / Mark All Read**, **Dismiss** (hides it unless you tick *Show dismissed*), **Delete**, and **Clear Read** (deletes everything already read). Each works on one notification or a whole group.

## Advanced

- API: `GET /api/notifications`, `GET /api/notifications/preview` (the bell), `PUT .../read`, `PUT .../dismiss`, `DELETE ...` for single items and for groups, `PUT /api/notifications/read-all`, `DELETE /api/notifications/clear`, `GET /api/notifications/settings`. See the [API reference](../reference/api.md).
- Producers may give an explicit group key (exposure uses `exposure:<ip>:<port>`, ping uses `ping:<ip>`); otherwise the key is derived from the type and title.
