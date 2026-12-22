# Notifications and alerts

What ROXIPAM tells you about, where you see it, and how to keep a flapping host from flooding you.

## Where notifications appear

- **The bell** in the top bar shows the unread count and the latest groups.
- **Alerts** in the sidebar lists everything, grouped by subject, with filters for severity, type, unread only, dismissed, and flapping.

![The Alerts page](../assets/alerts.png)

Notifications are per tenant and shown inside the app only. ROXIPAM does not send email or chat messages today. (A `discord_webhook` setting exists in the database but nothing reads it yet.)

Client users do not see the Alerts page; their dashboard is limited to their own addresses.

## What raises a notification

| Type | When | Severity |
|---|---|---|
| `ping_failed` | A monitored IP stops answering ping (see [Monitoring](monitoring-and-tools.md)). | danger |
| `ping_recovered` | It answers again. | success |
| `ip_offline` | A scan finds an address that was online is now unreachable. | warning |
| `guest_anomaly` | An address answers although the hypervisor guest it belongs to is stopped: the address may already be in use elsewhere. Once per transition. See [Stopped guests](#stopped-guests-and-guest-power). | warning |
| `guest_stopped` | Only with *Notify and mark*: an address of a stopped guest went quiet, which is expected. Once per transition. | info |
| `exposure` | An [exposure finding](exposure.md) opens: first seen, reopened, or an accepted service changed. | danger (warning for SSH and new external ports) |
| `reservation` | A [reservation](ip-addresses.md#reservations-and-end-dates) ends soon, has ended, was set free, or was kept because a guest uses or may use the address. One per subnet and check, listing the addresses. | info or warning |
| `ip_request` | A client user [asked for an address](subnets-and-pools.md#ip-requests-from-clients) or cancelled the request, or a colleague approved or rejected it. | info (success when approved) |
| `virtualizor` | A [Virtualizor](virtualizor.md) server starts failing to sync, recovers, or a sync changed stale links. | varies |
| `proxmox` | A [Proxmox VE](proxmox.md) server starts failing to sync (or comes back incomplete), recovers, or a sync changed stale links. | varies |
| `port_opened`, `port_closed`, `service_changed`, `version_changed`, `tls_changed`, `title_changed`, `banner_changed`, `os_changed` | A scan finds an address's services different from before. Each type has its own switch and severity. See [Service change alerts](inventory.md#service-change-alerts). | your choice |
| `cert_expiry` | A TLS certificate is about to expire or has expired, once per threshold. See [Certificate expiry alerts](inventory.md#certificate-expiry-alerts). | warning, danger from 7 days |

## Groups, bursts and repeats

Notifications about the same subject (for example "ping 192.0.2.10", or "exposure 198.51.100.23:3306") are shown as **one group**, with a count, the current state, and how often it flapped between states. Every single event is still stored and visible when you expand the group.

Two settings under **Settings → Notification Grouping** control this:

- **Burst Window (hours, default 24):** a new event joins its group's current entry if the group's last event was within this window; after a quiet period longer than that, it starts a new entry.
- **Repeat Suppression (minutes, per type):** an identical repeat (same group, type and title) within this many minutes is counted on the existing notification instead of creating a new one. `0` turns it off. Ping alerts default to 10 minutes, because the monitor checks every 30 seconds by default (the tenant's **Ping interval**) and a flapping host could otherwise produce over a hundred alerts an hour.

### Flapping

An address that keeps going up and down (ping, scan or guest alerts about one IP) does not add an item per change. Its first down and first up are kept as items; from the next change on, every further change is counted on one **"<address> is flapping"** item, inside the same burst window, so there is no separate timer. The group shows **flapping, N cycles** (one cycle is a down and an up) and its total events, and the current state stays live.

Counting a flap never marks the group unread again, so a flapping host stops relighting the bell once you have read it. To find these groups later, tick **Flapping** on Alerts: it lists every flapping group, including dismissed ones, with their count beside the box. A flapping address also shows a **Flapping, N cycles** badge on its IP page, linking to the group. Hypervisor sync alerts are not folded this way: each failure keeps its own item because each carries its own cause and fix.

## Stopped guests and guest power

When an address is linked to a [Virtualizor](virtualizor.md) VPS or a [Proxmox VE](proxmox.md) guest, every offline, recovery and flap decision first reads the guest's power state from the last sync, at the moment of the decision (not when the probe ran):

| Guest | Address | What happens |
|---|---|---|
| Stopped | Does not answer | **Expected offline.** No outage, no group, no flap count. With *Notify and mark*, one `guest_stopped` info alert each time the address goes expected offline, never one per probe. |
| Stopped | Answers | One `guest_anomaly` warning per transition, naming the guest, because the address may be in use by something else now. |
| Running | Does not answer | The normal outage (`ip_offline`, `ping_failed`), with the guest named in the message. A guest that is started while its address still does not answer raises the outage then. |
| Running | Comes back after being expected offline | Nothing: no recovery for an outage that was never raised, whether a scan or the ping monitor sees it answer first. |
| Unknown | Either | Exactly as without a guest. Unknown never suppresses anything: an address that was expected offline and still does not answer raises its outage as soon as the guest's power turns unknown (or the guest is removed or unlinked), without waiting for a new up/down change. |
| No guest | Either | Unchanged. |

Power is **unknown** when the hypervisor reports a state that is neither running nor stopped (locked, rescue, network or bandwidth suspended), when the server's last sync failed or was incomplete (a revoked token or missing permission included), when the guest was removed or its link orphaned, or when no sync confirmed the state within two sync intervals plus five minutes (30 minutes when the schedule is off). A suspended VPS or a hibernated Proxmox guest counts as stopped.

Each alert about a guest stores which guest and which power state it was about; the alert row shows both as badges. Choose what an unreachable address of a stopped guest does in **Settings → Stopped Guests** (`guest_stopped_alerts`, per tenant): **Suppress** (the default) or **Notify and mark**. Either way the address shows an **Expected offline** badge on the IP list and its IP page.

## Actions

- **Mark read / Mark All Read**, **Dismiss** (hides it unless you tick *Show dismissed*), **Delete**, and **Clear Read** (deletes everything already read). Each works on one notification or a whole group.

## Advanced

- API: `GET /api/notifications`, `GET /api/notifications/preview` (the bell), `PUT .../read`, `PUT .../dismiss`, `DELETE ...` for single items and for groups, `PUT /api/notifications/read-all`, `DELETE /api/notifications/clear`, `GET /api/notifications/settings` (window, repeat suppression and `guest_stopped_alerts`). `GET /api/notifications?flapping=true` lists flapping groups, dismissed ones included; each group carries `cycles`, `guest` and `guest_power`. See the [API reference](../reference/api.md).
- Producers may give an explicit group key (exposure uses `exposure:<ip>:<port>`, ping uses `ping:<ip>`, guest alerts `guest:<ip>`, service changes `changes:<ip>`, certificates `cert:<ip>:<protocol>/<port>`); otherwise the key is derived from the type and title.
