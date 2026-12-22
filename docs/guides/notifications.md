# Notifications and alerts

What ROXIPAM tells you about, where you see it, and how to keep a flapping host from flooding you.

## Where notifications appear

- **The bell** in the top bar shows the unread count and the latest groups.
- **Alerts** in the sidebar lists everything, grouped by subject, with filters for severity, type, unread only, dismissed, and flapping.

![The Alerts page](../assets/alerts.png)

Notifications are per tenant. They always appear in the app; each organisation can also have them sent [by email or to a webhook](#sending-notifications-by-email-or-webhook) (Discord and Slack included). Both are off until an admin turns them on.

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
| `scan_failed` | A scan ends without a result. Only with **Settings → Notification Delivery → Raise a notification when a scan ends** on *When it fails* or *Always*; off by default. | warning |
| `scan_completed` | A scan finishes. Only with the same setting on *Always*. | success |
| `delivery_failed` | A notification email or webhook could not be delivered. Once until one succeeds again; shown in the app only, never sent out. | warning |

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

## Sending notifications by email or webhook

Open **Settings** and scroll to **Notification Delivery** (needs Settings write; with Settings read you see it, with addresses masked). Turn on **Email**, **Webhook** or both, choose what goes out, and press **Save notification delivery**.

Only new notifications leave the app. A repeat that is only counted on an existing notification, and the changes of a [flapping](#flapping) address after its "is flapping" item, are not sent again.

### Email

Mail goes through the organisation's own SMTP when it has one, else through the server's Main SMTP (see [Mail](../operations/mail.md)), with the organisation's name, logo and colours. See both layouts under **Branding → Preview the emails**.

| Setting | Default | What it does |
|---|---|---|
| **Send** | As it happens | *As it happens*: what arrives within a minute shares one email, so a whole subnet going down is one message. *One daily digest*: one email a day at **Digest time** (default 08:00) with everything since the last one. A day without notifications sends nothing. |
| **Severity** | Any | Any, warning and critical, or critical only. *Critical only* also leaves out recoveries. |
| **Emails per hour, at most** | 10 | Past it, notifications wait and go out together in the next email. 1 to 60. |
| **Recipients** | Every admin | Every admin, chosen users, and up to 20 other addresses. Admins and users get mail only at an address they have [verified](account-security.md#email-address-and-email-codes). Client users and roles without Alerts read cannot be chosen, and a chosen user whose role loses it gets no more: they have no notifications in the app either. |

Every email links to this panel, so whoever finds them too many can change or stop them there.

### Webhook

ROXIPAM posts to one URL within seconds of an event.

| Setting | Default | What it does |
|---|---|---|
| **Format** | JSON | *JSON* for your own service (see [What a receiver gets](#what-a-receiver-gets)), *Discord*, or *Slack* (Mattermost and Rocket.Chat take it too). For Discord and Slack, paste the webhook URL the channel gives you. |
| **Webhook URL** | none | Must be `https://` on a public host, port 443 or 8443. Private, loopback and cloud metadata addresses are refused, also when a name resolves to one; a server administrator can [allow internal networks](../reference/configuration.md#notification-webhooks). Stored encrypted and never shown again, because a chat webhook URL is itself a password. |
| **Signing secret** | none | Signs every request, so your service can tell it came from here. **Generate** makes one. At least 16 characters, stored encrypted, never shown again. |
| **Severity** | Any | As for email. |
| **Timeout** | 10 s | How long to wait for an answer. 1 to 30. |
| **Retries after a failure** | 5 | After no answer, 408, 425, 429 or any 5xx: again after 30 s, 2 min, 10 min, 30 min, 1 h, 2 h, 4 h and 8 h, as many as you allow (0 to 8). `Retry-After` is honoured up to an hour. Any other answer, a redirect included, is final. |
| **Requests per hour, at most** | 60 | Every request counts, retries too. Past it, notifications and retries wait. 1 to 600. |

While one request is being retried, later ones wait behind it, so they arrive in order.

### Events, quiet hours and time zone

- **Events** has a switch per notification type and channel. **Any other event** decides about types nobody has chosen yet, such as those a later version adds; it is on. *Scan completed* starts off.
- **Quiet hours** hold emails, the webhook or both from one time to another, also across midnight, then send what waited together. A retry that comes due in quiet hours waits too. **Let critical ones through** (on by default) sends critical notifications anyway. The daily digest keeps its own time.
- **Time zone** applies to the digest time, quiet hours and the times in emails. Webhook times are always UTC.

### Tests and the delivery log

**Send test email** and **Send test to the webhook** send one message at once with the saved settings, also while the channel is off, and say what the other side answered. Ten tests per user per 15 minutes.

The **Delivery log** lists every email recipient and webhook request with its status, attempts and reason; addresses, but never the webhook's full URL or the secret. It is kept for 30 days unless you change it (1 to 365).

| Status | Means |
|---|---|
| Sent | The mail server or the receiver accepted it. |
| Waiting | It failed and will be tried again at the time shown, or later when quiet hours or the hourly limit hold it. |
| Failed | Given up; the reason is beside it. The first failure after a success also raises a `delivery_failed` notification in the app. |
| Cancelled | The channel was turned off while it waited. |
| Dropped | More than 2,000 notifications were waiting for one channel, and the oldest were let go. They are still on Alerts. |

Turning a channel off forgets everything that waited for it. The scan worker does the sending: if nothing goes out, check that it runs (see [Troubleshooting](../operations/troubleshooting.md)).

### What a receiver gets

A `POST` with `Content-Type: application/json`, up to 25 notifications in one request:

```json
{
  "version": 1,
  "event": "notifications",
  "delivery_id": "9f2c41d07ab35e18-42",
  "created_at": "2026-12-22T09:14:03Z",
  "organization": {"id": 1, "name": "Example Org", "url": "https://ipam.example.com"},
  "count": 1,
  "notifications": [
    {
      "id": 1287,
      "type": "ping_failed",
      "severity": "danger",
      "title": "198.51.100.23 unreachable",
      "message": "db-01.example.net failed ping",
      "subject": "198.51.100.23",
      "guest": null,
      "url": "https://ipam.example.com/ip/detail?id=57",
      "occurred_at": "2026-12-22T09:14:00Z"
    }
  ]
}
```

`severity` is `info`, `success`, `warning` or `danger`. `subject`, `guest` and `url` can be `null`. **Send test** sends `"event": "test"`. Accept types you do not know: new ones appear with new versions. Titles and messages can contain text from scanned hosts, so escape them before showing them.

| Header | Value |
|---|---|
| `X-ROXIPAM-Event` | `notifications` or `test` |
| `X-ROXIPAM-Delivery` | The `delivery_id`. A retry keeps it, so use it to ignore a request you already handled. |
| `X-ROXIPAM-Timestamp` | Unix time of this attempt. Only with a signing secret. |
| `X-ROXIPAM-Signature` | `sha256=` and the hex HMAC-SHA256 of the timestamp, a dot and the raw body. Only with a signing secret. |

To check the signature, compute it from the raw body before parsing it, and refuse old timestamps:

```php
$body = file_get_contents('php://input');
$time = $_SERVER['HTTP_X_ROXIPAM_TIMESTAMP'] ?? '';
$want = 'sha256=' . hash_hmac('sha256', $time . '.' . $body, $secret);
if (!hash_equals($want, $_SERVER['HTTP_X_ROXIPAM_SIGNATURE'] ?? '') || abs(time() - (int) $time) > 300) {
    http_response_code(401);
    exit;
}
```

Answer with any 2xx status. The body of your answer is ignored.

## Actions

- **Mark read / Mark All Read**, **Dismiss** (hides it unless you tick *Show dismissed*), **Delete**, and **Clear Read** (deletes everything already read). Each works on one notification or a whole group.

## Advanced

- API: `GET /api/notifications`, `GET /api/notifications/preview` (the bell), `PUT .../read`, `PUT .../dismiss`, `DELETE ...` for single items and for groups, `PUT /api/notifications/read-all`, `DELETE /api/notifications/clear`, `GET /api/notifications/settings` (window, repeat suppression and `guest_stopped_alerts`). `GET /api/notifications?flapping=true` lists flapping groups, dismissed ones included; each group carries `cycles`, `guest` and `guest_power`. See the [API reference](../reference/api.md).
- Delivery: `GET` and `PUT /api/settings/notification-delivery`, `POST .../test`, `GET .../log`. See the [API reference](../reference/api.md#settings-users-roles-and-api-keys).
- A new kind of notification needs no delivery code: `Audit::notify()` with a new type is captured, sent and listed under **Events** like the others. Give it a readable name in `DeliveryConfig::LABELS`.
- Producers may give an explicit group key (exposure uses `exposure:<ip>:<port>`, ping uses `ping:<ip>`, guest alerts `guest:<ip>`, service changes `changes:<ip>`, certificates `cert:<ip>:<protocol>/<port>`); otherwise the key is derived from the type and title.
