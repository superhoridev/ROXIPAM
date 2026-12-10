# Uninstalling

How to remove ROXIPAM from a server, and how to remove an agent from a scanner node. Back up first if you might want the data again (see [Backups](backups.md)).

## Main server (installed with the installer or by hand)

The installer has no uninstall mode. Remove things by hand:

```bash
sudo systemctl disable --now ipam-worker ipam-ping-monitor
sudo rm -f /etc/systemd/system/ipam-worker.service /etc/systemd/system/ipam-ping-monitor.service
sudo rm -rf /etc/systemd/system/nginx.service.d/roxipam-tailnet.conf
sudo systemctl daemon-reload
sudo rm -f /etc/nginx/sites-enabled/ipam /etc/nginx/sites-available/ipam \
           /etc/nginx/sites-enabled/ipam-agent-tailnet /etc/nginx/sites-available/ipam-agent-tailnet
sudo systemctl reload nginx
sudo rm -f /etc/sudoers.d/ipam-nmap /etc/sudoers.d/ipam-provision /etc/apt/apt.conf.d/99roxipam-nmap-caps
sudo setcap -r "$(readlink -f "$(command -v nmap)")" 2>/dev/null || true
sudo mysql -e "DROP DATABASE roxy_ipam; DROP USER 'roxy_ipam'@'localhost', 'roxy_ipam'@'127.0.0.1';"
sudo certbot delete --cert-name ipam.example.com      # if a certificate was issued
sudo rm -rf /var/www/ipam /etc/roxipam
```

- Adjust names if you chose other ones (database, user, install folder, domain).
- Domains added through one-click provisioning have their own nginx files and certificates; unmap them in the app first, or remove `/etc/nginx/sites-*/<domain>` and run `certbot delete --cert-name <domain>` for each.
- Packages (nginx, PHP, MariaDB, nmap, certbot) stay installed; remove them with `apt` if nothing else uses them.
- Backups in `/root/ipam-backup-*` are left for you to delete.

## Docker Compose

```bash
docker compose down -v     # -v also deletes the database volume
```

## A scanner node

Remove the node on the Scanners page first (this kills its token), then on the node:

```bash
sudo systemctl disable --now roxipam-agent
sudo rm -f /etc/systemd/system/roxipam-agent.service /etc/roxipam-agent.env
sudo systemctl daemon-reload
sudo rm -rf /opt/roxipam-agent /usr/local/lib/roxipam-agent
sudo userdel roxipam-agent
```

Remove `/etc/sudoers.d/` rules you added for the agent yourself, if any.
