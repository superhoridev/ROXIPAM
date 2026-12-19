# Moving to a new server

How to move a ROXIPAM install to another machine (a new VPS, a bigger box, another provider) without losing data or re-adding your scanner nodes.

## Before you start

- Read [Backups and restore](backups.md); a move is a backup on one server and a restore on another.
- Lower the DNS TTL of your ROXIPAM domain(s) a day ahead, so the switch is quick.
- Note the old server's Tailscale name if nodes reach it over the tailnet.

## Steps

1. **Install ROXIPAM on the new server**, same version or newer, with the [installer](../getting-started/install.md) or [by hand](manual-install.md). Use the same domain. Skip the setup page.
2. **Stop the old server's services** so nothing changes during the copy:

   ```bash
   sudo systemctl stop ipam-worker ipam-ping-monitor php8.3-fpm
   ```

3. **Back up** the database, `.env` and `storage/branding/` (older versions: `public/uploads/`) on the old server ([how](backups.md#taking-a-backup)) and copy them over (`scp`, `rsync`).
4. **Restore** them on the new server ([how](backups.md#restoring)). Keep the new server's database password in `.env`, but bring over `APP_KEY`, `DEPLOY_SECRET_KEY`, `APP_URL`, `PROVISION_*` and anything else you set.
5. **Point DNS** at the new server and, if you use HTTPS, get certificates there (the installer does it; by hand `certbot --nginx -d <domain>`). Domains provisioned from the app: press **Provision** for each on Platform → Domains once DNS has moved.
6. **Check:** sign in, open Scanners (nodes come online within a minute or two), run a small scan.

## Scanner nodes

Agents talk to their **Server URL**. What to do depends on it:

- **Public URL with the same domain:** nothing. Once DNS points at the new server, agents follow.
- **Tailnet URL:** the new server has a different tailnet name or 100.x address. Before stopping the old server, set each node's Server URL to the new address (Scanners → Edit). Agents keep the old URL as a fallback and switch once the new one answers. Alternatively redeploy them after the move. Turn on the tailnet listener on the new server (installer `--with-tailnet-listener`).
- **A different domain:** same as tailnet: change the Server URL first, or redeploy afterwards.

Saved deploy credentials keep working only if `DEPLOY_SECRET_KEY` came along. Pinned SSH host keys belong to the nodes, so they stay valid.

## Other things that notice a new server

- **Virtualizor API keys with an IP restriction:** add the new server's outgoing IP in each Virtualizor panel before the move.
- **Exposure:** the `local` node is now somewhere else. If the old and new servers are in different networks, `local`'s inside/outside view of your subnets changes too; check the subnet pages.
- **Firewalls** that allowed the old server's IP to scan, or to be reached by agents.
- **Sessions:** everyone signs in again.
