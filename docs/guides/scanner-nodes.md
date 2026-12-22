# Scanner nodes and agents

How to scan from more than one place: what a scanner node is, how to add one (from the browser or by hand), privileged scans, private transport over Tailscale, automatic updates, and how nodes are kept safe.

## Why more than one vantage point

By default every scan runs from one place: the main server. A firewall, a routing quirk or a rate limit between that server and the target looks exactly like "the host is down". **Scanner nodes** add more places to look from. Any Linux box with systemd, `php-cli` and `nmap` (another server, a cheap VPS at a different provider, a Raspberry Pi inside a customer's network) runs a small **agent**, takes scan jobs from the main server, and reports what *it* sees. ROXIPAM keeps every node's view separately, shows them side by side, and combines them into the final status (see [consensus](scans-and-consensus.md#consensus-modes)). Nodes that look from *outside* also power [Exposure analysis](exposure.md).

```mermaid
flowchart LR
    subgraph Main server
      UI[Web app] --> Q[(Scan queue)]
      W[Local worker = node 'local'] --> Q
    end
    A1[Agent: edge-ams-1] -- HTTPS: heartbeat, claim, results --> UI
    A2[Agent: lab-pi via tailnet] -- HTTP over WireGuard --> UI
    A1 -. scans .-> T1((Targets))
    A2 -. scans .-> T1
    W -. scans .-> T1
```

Key ideas:

- **The agent calls home; nothing calls the agent.** It connects to the main server over HTTPS (or your tailnet), so it works behind NAT and opens no ports on the node. It never holds database credentials, only its own token.
- **Same scanner everywhere.** The agent runs the same nmap, TCP banner, ICMP and UDP probes as the main server's worker. It only observes; the server stores. RIPE Atlas checks stay on the main server.
- **The server decides what gets scanned.** An agent cannot pick targets. It only receives jobs created on the Scan page or by a subnet's schedule, and each node can be limited to a list of allowed ranges, checked when it claims a job and again for every result it sends.
- **`local` is a node too.** The main server's worker shows up on the Scanners page as `local` (online while the worker runs) and in every comparison.

![The Scanners page](../assets/scanners.png)

## Add a node

**Administration → Scanners → Add Node.**

| Field | What to put |
|---|---|
| **Name** | Something you will recognise, for example `edge-ams-1`. |
| **Public addresses** | Optional. Public IPs that are *not* on the node's own network card, such as a cloud provider's 1:1 NAT or floating IP. See [Exposure](exposure.md#public-addresses-11-nat). |
| **Fallback perspective** | Leave it on **Auto**. Inside or outside is worked out per target once the node reports its network. |
| **Subnet allowlist** | Optional. One CIDR or IP per line. Empty means the node may scan any target your tenant may scan. |
| **Server URL** | How the node reaches the main server: Public (`APP_URL`), Tailnet, or Custom. See [Server URL and tailnet](#server-url-and-private-transport-tailnet). |

All of these, and on/off, can be changed later with **Edit**. Then pick:

- **Create & deploy** to install the agent over SSH from the browser (recommended), or
- **Create & show install snippet** to paste the commands yourself.

![Adding a node](../assets/gif-add-node.gif)

## Deploy from the browser

**Deploy** (rocket icon) on a node, or **Create & deploy**, installs or updates the agent on a Linux box over SSH.

![The deploy dialog](../assets/scanner-deploy.png)

| Method | You give | Notes |
|---|---|---|
| **SSH key** | host, port, user, the private key (OpenSSH, PEM or PuTTY) and its passphrase if any | Add a sudo password if the user is not root and sudo asks for one. |
| **SSH password** | host, port, user, password | The same password is used for `sudo` when the user is not root. |
| **Tailscale SSH** | tailnet name or 100.x address, user | No secret: the main server connects through its own `tailscaled`, and your tailnet policy decides. |

The dialog streams the progress and log. On the node, one script runs as root (directly, through passwordless `sudo`, or `sudo -S` with your password) and:

1. checks for systemd and the PHP extensions the agent uses, and installs whatever is missing: `php-cli`, `php-xml`, `php-mbstring`, `php-curl` and `nmap` (`apt-get` on Debian/Ubuntu, for the node's PHP version when `php` is already there; `dnf`/`yum` on RHEL, Rocky, Alma and Fedora, plus `php-process`; Alpine is refused because it has no systemd). SimpleXML, Phar, JSON, filter, PCRE and SPL are required and the deploy fails without them. mbstring, curl, sockets, posix and pcntl are installed when the package manager has them; if it does not (or the package manager fails on a node that already has every required extension and nmap), the deploy goes on and its log names the ones missing, because the agent runs without them (without sockets it skips the extra UDP probes, without curl it cannot use RIPE Atlas),
2. creates the `roxipam-agent` system user,
3. downloads the agent from the node's Server URL with a fresh token (which also proves the node can reach the server), checks the PHP syntax, runs the agent's self-test, unpacks it into `/opt/roxipam-agent/releases/<version>-<timestamp>` and switches the `current` link to it (older releases beyond the last three are removed),
4. writes `AGENT_URL` and `AGENT_TOKEN` into `/etc/roxipam-agent.env` (mode 600), keeping any other lines you added,
5. installs, enables and restarts `roxipam-agent.service`.

The deploy succeeds only when the new agent sends its first heartbeat with its new token (within `DEPLOY_HEARTBEAT_TIMEOUT`, 120 seconds by default). If it never does, the last lines of `journalctl -u roxipam-agent` are added to the log. Redeploying over an existing install updates it in place: the old agent keeps working with its old token until the new one connects.

### What happens to your SSH credentials

- **They are used once.** They travel from your browser to the deploy job over a pipe, are used for that one SSH session, and are dropped. They are never written to the database, a file, the audit log or a process list, and every log line is scrubbed of passwords, keys and tokens before it is stored. The audit log records who deployed which node, how, to which host and user, and the host key fingerprint.
- **Remember for redeploys** (optional) stores them encrypted (XChaCha20-Poly1305 under `DEPLOY_SECRET_KEY` from `.env`), bound to that node, method, host, port, user and pinned host key. The option is greyed out until `DEPLOY_SECRET_KEY` is set. **Forget saved credentials** deletes them; removing the node does too. Keep `DEPLOY_SECRET_KEY` out of your database backups; losing it only means you type the credentials again.
- **Host keys are trusted on first use.** The first successful login pins the node's SSH host key fingerprint (`SHA256:...`), shown in the dialog. A later deploy that sees a different key stops before sending anything (`host_key_changed`). If you reinstalled the node yourself, **Re-trust** clears the pin and also forgets the saved credentials.
- **Tailscale SSH needs a policy rule** letting the main server's Tailscale identity SSH to the node as that user with action `accept` (not `check`, which needs a browser). Without it the deploy fails with `tailscale_policy` and says what to add. Enable Tailscale SSH on the node with `tailscale up --ssh`.

Root never runs anything from the agent-owned folder: the bundle is checked and its systemd unit installed from a root-owned staging folder first, so a compromised agent cannot use a redeploy to gain root.

## Install by hand

**Create & show install snippet** shows the token **once** together with commands like these (Debian/Ubuntu):

```bash
sudo apt-get install -y php-cli php-xml php-mbstring php-curl nmap iputils-ping curl
sudo useradd --system --home-dir /opt/roxipam-agent --shell /usr/sbin/nologin roxipam-agent
sudo mkdir -p '/opt/roxipam-agent/releases/1.4.2-manual'
curl -fsSL -H 'Authorization: Bearer <token>' 'https://ipam.example.com/api/agent/bundle' | sudo tar -xz -C '/opt/roxipam-agent/releases/1.4.2-manual'
sudo ln -sfn '/opt/roxipam-agent/releases/1.4.2-manual' /opt/roxipam-agent/current
sudo chown -R roxipam-agent:roxipam-agent /opt/roxipam-agent
sudo tee /etc/roxipam-agent.env >/dev/null <<'ENV'
AGENT_URL=https://ipam.example.com
AGENT_TOKEN=<token>
AGENT_POLL_SECONDS=10
ENV
sudo chmod 600 /etc/roxipam-agent.env
sudo cp /opt/roxipam-agent/current/deploy/roxipam-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now roxipam-agent
journalctl -u roxipam-agent -f
```

Use the snippet the page shows: it carries your real URL, token and the current agent version. Every value in it is shell-quoted, and a Server URL may only contain the characters a host, port and plain path need (no `$`, backticks, quotes, `;`, `|`, `&`, braces or spaces), so pasting it runs nothing that came from the URL. The `releases/<version>` folders plus the `current` link are what let the agent [update itself](#agent-self-update). Agents installed with the older flat layout (`/opt/roxipam-agent/bin/agent.php`) keep working but cannot update themselves; one **Deploy** converts them.

The bundle holds only what the agent needs (`bin/agent.php`, `src/Scanner/*`, `src/Support/IpUtils.php`, `helpers.php` and the systemd unit): no Composer, no `vendor/`, no database driver. A full git checkout also works: `php bin/agent.php` with `AGENT_URL` and `AGENT_TOKEN` in the environment or in the checkout's `.env`.

## What the agent does

It sends a heartbeat with its version and abilities (nmap version, whether nmap is privileged, IPv6 route, UDP probe support, and from 1.3.0 its network addresses and routes), claims a job, runs it, posts results, and repeats every `AGENT_POLL_SECONDS` (10 by default). If the server is unreachable it backs off (up to 5 minutes) and keeps trying; results for a running job are retried for up to `AGENT_RESULT_RETRY_MINUTES` (30). If it restarts in the middle of a scan, it claims the job again and starts it over.

The agent treats the panel's answers as untrusted input: it scans only entries that are plain IPv4 addresses (and logs how many it dropped), refuses a scan type other than `quick`, `standard`, `deep` and `custom`, and re-checks a custom profile against the same allowlist the panel uses before building the nmap command, so a compromised panel or a tampered answer cannot put nmap options such as `--script` or `-oN` on the node's command line. nmap's output files go to a new private (0700) temporary directory per run, removed after the parse.

A node counts as **online** if it sent a heartbeat in the last `AGENT_ONLINE_SECONDS` (90 by default).

## Privileged scans on a node

By default the agent runs unprivileged. That covers Quick, Standard and Deep scans (TCP connect scans) and ping. Custom scans that need raw sockets (SYN scans, OS detection, ICMP discovery) are only sent to nodes that report *privileged*.

Each node has a **Privileged scans** switch (Capabilities column; needs `scanners` write). It is applied by a deploy, which:

- installs `libcap2-bin` (Debian/Ubuntu) or `libcap` (RHEL family) if `setcap` is missing,
- copies the node's nmap to `/usr/local/lib/roxipam-agent/nmap`, owned `root:roxipam-agent`, mode `0750`, with the `cap_net_raw,cap_net_admin,cap_net_bind_service+eip` capabilities,
- points `NMAP_PATH` at that copy in `/etc/roxipam-agent.env`,
- checks that the agent user can run a SYN probe with it, that other users cannot run it at all, and that the service does not run with `NoNewPrivileges` (which would disable the capabilities),
- succeeds only when the agent's next heartbeat reports privileged nmap.

Only the agent user gets raw sockets; `/usr/bin/nmap` and every other user are unchanged, and nothing runs as root. The copy does not follow nmap upgrades, so deploy again after upgrading nmap. Turning the switch off and deploying removes the copy and the `NMAP_PATH` line.

With privileged nmap a node's Deep scans also run OS fingerprinting and a UDP scan ([Scan types](../reference/scan-types.md#deep-on-a-privileged-node)). Standard and Deep scans on every node run the fixed list of service metadata scripts unless the tenant turned **Collect service metadata** off; an assignment only carries that on/off switch, never script names or nmap options, and the agent takes the script list from its own code. A node whose nmap lacks one of the scripts leaves it out.

When the node can be redeployed without typing a secret (Tailscale SSH, or saved credentials) and you have `scanners` execute, flipping the switch starts that deploy at once; otherwise the Deploy dialog opens. Until a deploy applies it, the switch shows **pending**.

The badge always shows what the agent *reports* (checked every ten minutes and whenever the nmap binary changes): `root` when the agent runs as root, `caps` when `NMAP_PATH` can really open a raw socket. (Agents older than 1.3.2 could also report `sudo`.)

If a custom scan asks for a raw-socket option and the node's nmap turns out not to have raw sockets after all (the switch is off, or the copy lost its capabilities), the agent does not fail the chunk: it runs it again as a TCP connect scan (`-sT`, no OS detection, no raw-packet host discovery) and says so in the scan's nmap output.

**No sudo for nmap.** Agents no longer run nmap through sudo (from 1.3.2 on, `NMAP_SUDO` is ignored). Earlier versions documented a manual alternative, `NMAP_SUDO=true` plus a sudoers rule `roxipam-agent ALL=(root) NOPASSWD: /usr/bin/nmap`; that rule makes the agent user root (nmap runs any NSE script and writes any file it is told to). If a node still has it, remove it and use the switch above instead:

```bash
sudo rm -f /etc/sudoers.d/<the file with the roxipam-agent nmap rule>
sudo sed -i '/^NMAP_SUDO=/d' /etc/roxipam-agent.env
```

Every deploy removes `NMAP_SUDO` from `/etc/roxipam-agent.env` (whether the switch is on or off) and names any sudoers file that still mentions `roxipam-agent` and nmap; it does not edit sudoers files itself.

The built-in `local` node's rights come from the main server's worker setup ([Privileged scans](../operations/manual-install.md#privileged-scans-syn-os-detection-icmp-ping)); its switch only shows what it reports.

## Agent self-update

Every heartbeat reply carries the server's agent version (`NodeInfo::VERSION`, 1.4.2 at the time of writing). When it differs, an agent installed with the release layout downloads the new bundle, unpacks it next to the running one, checks every file, runs the new agent's self-test, switches the `current` link and restarts into it. Any failure leaves the old version running and shows in the **Version** column (it retries that version after an hour). If the new version crashes three times in a row before reaching the server, the agent switches back and leaves that version alone for a day.

So once a node is deployed, **upgrading the main server is enough**. Agent 1.4.0 brings the deeper scans (service metadata scripts, banners on every open port, the extra UDP probes, host details and, on a privileged node, Deep's OS detection and UDP scan); until a node has updated, it scans as before and its results simply lack those details. Agent 1.4.1 fixes 1.4.0 on nodes whose PHP has no mbstring (every scan failed there with `Call to undefined function App\Scanner\mb_scrub()`): the agent bundle uses nothing beyond PHP's core, SimpleXML and Phar, and its self-test runs the scan sanitising on hostile bytes, so a release that needs something the node lacks is never switched to. Agent 1.4.2 no longer counts a host nmap gave up on (host timeout) as fully scanned, so its open ports are not reported as closed. To opt a node out, put `AGENT_AUTO_UPDATE=false` in its `/etc/roxipam-agent.env`.

## Server URL and private transport (tailnet)

Each node has a **Server URL**, the `AGENT_URL` it talks to:

- **Public** (default): `APP_URL` from the main server's `.env`.
- **Tailnet:** the main server's [Tailscale](https://tailscale.com/) address. **Detect** fills it from `tailscale status --json` (the MagicDNS name, for example `http://ipam.tailnet-name.ts.net`) or `tailscale ip -4`; you can edit it.
- **Custom:** any URL the node can reach.

The Scanners page shows each node's transport, the URL it uses, the address it last connected from, and any problem it reports.

Changing the Server URL needs no redeploy. The new URL goes out in the next heartbeat reply; the agent tries it and only switches when it works, keeping the old one as a fallback. If it does not answer, the agent stays on the working URL, reports `Cannot reach <url> (...)` (in red under Transport) and retries every ten minutes. If the URL in use later fails three times in a row, the agent falls back to the previous working URL or the one it was installed with. It keeps this state in `/opt/roxipam-agent/state.json`. Nodes never talk to each other.

**Plain `http://` over the tailnet is fine:** Tailscale already encrypts and authenticates the traffic end to end (WireGuard). Use `https://` (for example with `tailscale cert`) if you prefer.

To serve agents on the tailnet, give nginx a listener on the main server's tailnet address that exposes **only** the agent API. The installer can add it for you (`--with-tailnet-listener`, see the [installer reference](../reference/installer.md)). By hand, with `100.x.y.z` replaced by `tailscale ip -4` and the PHP-FPM socket of your PHP version:

```nginx
server {
    listen 100.x.y.z:80;
    server_name _;

    root /var/www/ipam/public;

    access_log /var/log/nginx/ipam.agent-tailnet-access.log;
    error_log  /var/log/nginx/ipam.agent-tailnet-error.log error;

    client_max_body_size 8m;

    location ^~ /api/agent/ {
        fastcgi_pass unix:/run/php/php8.3-fpm.sock;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root/index.php;
        fastcgi_param SCRIPT_NAME /index.php;
        fastcgi_param HTTP_PROXY "";
        fastcgi_read_timeout 300;
    }

    location / {
        return 404;
    }
}
```

nginx must start after `tailscaled` has brought the address up. If `nginx -t` cannot bind, add `After=tailscaled.service` in an nginx drop-in, or set `net.ipv4.ip_nonlocal_bind=1`.

## Managing nodes

- **Rotate** issues a new token and kills the old one at once (the agent must get the new one, normally by a deploy).
- **Revoke** clears the token, disables the node, and cancels its pending and running jobs. Disabling a node also cancels its jobs.
- **Remove** takes the node off the list and kills its token. A node with scan history is kept in the database so old comparisons still show its column; adding a node with the same name later brings it back with a fresh token.

### Shared nodes (several tenants)

On installs with several [tenants](tenants.md), a super-admin can **share** a node with every tenant (share icon on the Scanners page, or `php bin/tenant.php node share <name>`). Every tenant can then scan with it; only the owning tenant can edit, deploy or remove it. Results of a scan land in the tenant that started it. A shared node runs at most 2 jobs from other tenants at the same time (`max_foreign_running`, a system setting). Stopping sharing fails other tenants' queued and running work on it with "Node no longer shared" and removes their overrides and schedule picks of it.

## Security model (advanced)

- Tokens are 48 random hex characters with the prefix `rxa_`, stored only as a SHA-256 hash.
- `/api/agent/*` accepts only node tokens (`Authorization: Bearer` or `X-Agent-Token`). Sessions and user API keys do not work there, and node tokens work nowhere else. No session is started for agent requests.
- A node only ever receives its own jobs. A claim for a target outside its allowlist is refused and the job fails. Results are accepted only for a job the node itself claimed and that is still running; every IP must belong to that job's target **and** the node's allowlist, otherwise the whole batch is rejected (HTTP 422) and an audit entry is written.
- Payloads are validated (IPv4 only, `up`/`down`, ports 1-65535 tcp/udp, text fields truncated, at most 1024 observations and 512 ports per host, 4 MB per request). Each node may make 120 requests per minute, and five bad tokens from one IP lock that IP out of the agent API for 15 minutes.
- A deploy issues a new token but stores only its hash as *pending*. The pending token can download the bundle; the agent's first heartbeat with it promotes it and retires the old one. A failed deploy discards the pending token.

### Permissions

ACL resource `scanners`:

- **read:** see the Scanners page and the comparison grids.
- **write:** add, edit, rotate, revoke and remove nodes, change their Server URL, re-trust host keys, forget saved credentials, toggle privileged scans.
- **execute:** scan on more than one node, deploy over SSH.

Defaults: operator read + execute, viewer read, client none, admin everything.

### Runner settings

`PHP_CLI_PATH`, `TAILSCALE_PATH`, `DEPLOY_HEARTBEAT_TIMEOUT` and `DEPLOY_SCRIPT_TIMEOUT` (900 s) tune deploys; see the [configuration reference](../reference/configuration.md). Deploys run as a background job (`bin/deploy.php`), never inside a web request. The worker fails deploys whose job never started or died. **Restarting PHP-FPM kills a running deploy**, so do not restart it mid-deploy.
