# Project structure

This page is a map of the repository: every directory and the important files in it, with one line on what each is for. Use it to find where something lives before you change it. How the parts work together is in [Architecture](architecture.md).

The repository root is also the deployable root: `composer.json` autoloads the `App\` namespace from `src/`, and `public/` is the only directory the web server serves.

## Tree

```text
roxipam/
├── public/                         the web root: the only directory served to browsers
│   ├── index.php                   front controller: bootstrap, session, headers, static files, setup, tenant, router
│   ├── .htaccess                   Apache: send every request that is not a file to index.php
│   ├── assets/
│   │   ├── app.css                 the app's styles (brand colours, layout, components)
│   │   ├── app.js                  shared browser code: API helper, toasts, modals, delegated actions (act/onAction), search, notifications bell, tenant switcher, sidebar
│   │   ├── login.js, login-2fa.js  the sign-in pages (busy button, passkeys, code countdown); no page has inline script
│   │   ├── pwa.js                  every page: registers the service worker, clears its caches at logout, the offline notice
│   │   ├── brand/                  default logo.png, logo.gif and favicon.ico; mark-512.png, the source of the app icons
│   │   ├── pages/                  one script per page (dashboard.js, subnets.js, scan.js, exposure.js, help.js, ...)
│   │   └── vendor/                 pinned third-party files, each with its licence and a README; nothing loads from a CDN
│   │       ├── fontawesome/        Font Awesome Free: the icons
│   │       ├── fonts/              the web fonts (Michroma, Rajdhani, Share Tech Mono, Titillium Web)
│   │       ├── mermaid/            Mermaid, for diagrams in /help
│   │       └── novnc/              noVNC, for the guest consoles
│   └── uploads/branding/           where older versions kept uploaded logos; never served, emptied into storage/ on boot
├── src/                            PHP code, namespace App\
│   ├── routes.php                  the route table: every URL, mapped to Controller@method
│   ├── Controllers/                one class per area of the API and UI
│   │   ├── AgentController.php     /api/agent/*: what scanner agents call (heartbeat, claim, progress, results, bundle)
│   │   ├── FrontendController.php  renders the HTML pages, including /help
│   │   ├── HelpController.php      /help search index and documentation images
│   │   ├── PwaController.php       the installable app: /manifest.webmanifest, /sw.js, /offline, icons
│   │   ├── PlatformController.php  super-admin: domains, users, super-admins, install-wide settings
│   │   ├── TenantController.php    super-admin: tenants, switching, suspend/resume, moves, platform audit
│   │   ├── ScannerController.php   scanner node admin (tokens, sharing, allowed subnets)
│   │   ├── ScannerDeployController.php  SSH deploys of scanner nodes
│   │   ├── SetupController.php     the /setup first-admin page
│   │   └── ...                     Acl, ApiKey, Audit, Auth, Branding, Dashboard, Exposure, Group, History, Ip,
│   │                               Notification, NotificationDelivery, Ping, Port, Scan, Search, Settings, Subnet, Tag, Tool, User, Virtualizor
│   ├── Notify/                     sending notifications out: DeliveryConfig (settings), Outbox (capture), Dispatcher (worker),
│   │                               Webhook (body, signature, request), WebhookTarget (URL policy)
│   ├── Sso/                        single sign-on: providers, the OpenID Connect and GitHub exchange, ID token checks, account links
│   ├── Support/                    shared plumbing
│   │   ├── Database.php            PDO wrapper; runs TenantGuard on every statement
│   │   ├── Tenant.php              the current tenant and @tenant; run(), system(), boot()
│   │   ├── TenantGuard.php         refuses SQL not tied to the current tenant; the list of tenant tables
│   │   ├── Scoped.php              find / findOr404 / exists by id inside the current tenant
│   │   ├── Scope.php               the client role's narrowing to its group's IPs
│   │   ├── Auth.php                sessions, API keys, roles, super-admins, which tenant a request acts in
│   │   ├── Acl.php                 role permissions (resource x read/write/execute)
│   │   ├── Setup.php               automatic database creation and schema upgrade, the first admin
│   │   ├── Migrator.php            schema version and migration steps (up and --down)
│   │   ├── TenancyMigration.php    schema version 2: adds tenants to an older database, and reverses it
│   │   ├── TenantMover.php         moves users, nodes, groups, subnets between tenants (bin/tenant.php)
│   │   ├── Tenants.php             creating and seeding tenants
│   │   ├── Uuid.php                the version 4 UUIDs of tenants and users
│   │   ├── Settings.php            per-tenant settings (tenant_settings)
│   │   ├── SystemSettings.php      install-wide settings (settings)
│   │   ├── Branding.php            names, colours, logos, per-domain branding, moving legacy uploads out of public/
│   │   ├── SvgGuard.php            refuses SVG uploads with script, links, entities or CSS imports
│   │   ├── Pwa.php                 the installable app: manifest, icons (cached in storage/cache/pwa), service worker, head tags
│   │   ├── Png.php                 PNG decode, scale and encode without GD, for the app icons
│   │   ├── Notifications.php       notifications and their grouping
│   │   ├── Reservations.php        reservation end dates: settings, reminders, what happens when one ends
│   │   ├── IpRequests.php          client requests for an address: settings, approve, reject
│   │   ├── Audit.php               audit log entries and the notify() shortcut
│   │   ├── Docs.php                renders docs/*.md for /help (path checks, link rewriting, cache, nav, search)
│   │   ├── Provisioner.php         one-click domain provisioning (nginx + certbot through bin/provision-domain.sh)
│   │   ├── Http.php                JSON responses, input, headers, client IP
│   │   ├── IpUtils.php             IPv4 and CIDR helpers
│   │   ├── Utf8.php                UTF-8 scrub, length and truncation without mbstring (shipped to scanner nodes)
│   │   ├── RateLimiter.php         login and agent-auth lockouts
│   │   ├── helpers.php             env(), base_path(), render(), e()
│   │   └── ...                     RunResult, SetupError, TenantScopeError
│   ├── Scanner/                    scanning
│   │   ├── Scanner.php             one scan: nmap, TCP and ping checks, scoring, saving results
│   │   ├── FanOut.php              multi-node scans: assignments, claims, timeouts, reconciliation
│   │   ├── Consensus.php           deciding per IP when nodes disagree
│   │   ├── Exposure.php            inside-versus-outside findings
│   │   ├── ExposurePolicy.php      which ports must not be public (exposure_rules)
│   │   ├── Perspective.php         is a node inside or outside a target
│   │   ├── PerspectiveMap.php      perspectives of all nodes for one scan target
│   │   ├── Nodes.php               which nodes a tenant may use (own and shared)
│   │   ├── NodeInfo.php            the local machine's capabilities and network
│   │   ├── AutoScan.php            when a subnet's scheduled scan is due, its type, and which nodes run it
│   │   ├── ScanProfile.php         custom scan options
│   │   ├── ServiceTracker.php      what is known per open port (ip_services) and what a scan changed
│   │   ├── ServiceAlerts.php       service-change and certificate-expiry alerts and their settings
│   │   ├── UdpScanner.php          UDP game-server probes
│   │   ├── PingMonitor.php         the ping monitor's per-tenant interval and due-time schedule
│   │   ├── PingRecorder.php        one ping monitor probe: history and its notification
│   │   └── RipeAtlas.php           optional external checks through RIPE Atlas
│   ├── Deploy/                     installing the agent on a node over SSH
│   │   ├── Launcher.php            starts bin/deploy.php detached
│   │   ├── Deployer.php            runs one deploy
│   │   ├── SshSession.php          SSH connection (phpseclib), including through Tailscale
│   │   ├── RemoteScript.php        the script run on the node
│   │   ├── Credentials.php         optional encrypted credentials for redeploys
│   │   ├── ServerUrl.php           the URL a node uses to reach this server
│   │   ├── Tailnet.php             this server's tailnet identity
│   │   └── DeployError.php
│   ├── Virtualizor/                Virtualizor integration
│   │   ├── Client.php              Admin API transport
│   │   ├── Parser.php              normalising API answers
│   │   ├── Sync.php                linking VPS records to IP addresses
│   │   ├── Scheduler.php           when each tenant's sync runs (called by the worker)
│   │   ├── Servers.php             the server list and its sealed credentials
│   │   ├── Migration.php           its part of the schema upgrade
│   │   └── Provider.php            its hook into the hypervisor scheduler
│   ├── Proxmox/                    Proxmox VE integration
│   │   ├── Client.php              API transport (token auth), error messages, URLs
│   │   ├── Inventory.php           reads one server: nodes, guests, addresses
│   │   ├── Discovery.php           addresses from LXC config, guest agent, cloud-init
│   │   ├── Sync.php                linking guests to IP addresses, reconciling stale links
│   │   ├── Servers.php             the server list (sealed API tokens)
│   │   └── Provider.php            its hook into the hypervisor scheduler
│   ├── Hypervisor/                 shared by Virtualizor and Proxmox VE
│   │   ├── Sealer.php              credentials at rest (XChaCha20-Poly1305 under DEPLOY_SECRET_KEY)
│   │   ├── ServerRegistry.php      interface: one provider's servers
│   │   ├── SyncProvider.php        interface: what the scheduler needs from a provider
│   │   ├── Scheduler.php           starts due syncs from the worker
│   │   ├── Backoff.php             scheduled syncs wait longer for a failing server
│   │   ├── Egress.php              where hypervisor requests may go (metadata, loopback, allowlists)
│   │   ├── Transport.php           the one HTTPS request path: pinning, no redirects, size and time caps
│   │   ├── ActionLimit.php         rate limits for power, console, SSO and connection tests
│   │   ├── Orphans.php             resolving an orphaned IP link
│   │   ├── GuestState.php          an IP's allocation and guest power state, read from the sync
│   │   ├── GuestAlerts.php         what an offline or recovery means given the guest's power state
│   │   ├── HeldAddresses.php       which addresses guests hold, or may hold, according to the last syncs
│   │   └── FreeGuard.php           setting an IP free asks its hypervisor first (running refuses, stopped keeps it offline)
│   └── views/
│       ├── app/                    page shell (layout.php), login, and one view per page; pwa-head.php, the app's head tags
│       ├── pwa/                    sw.js (the service worker template) and offline.php (the offline page)
│       └── setup/                  admin.php (the /setup form), status.php (database problems, upgrading)
├── bin/                            command-line programs
│   ├── worker.php                  scan worker daemon (--once for one pass)
│   ├── ping-monitor.php            ping monitor daemon (--once for one pass)
│   ├── agent.php                   scanner node agent (runs on other hosts; no database, no Composer)
│   ├── deploy.php                  runs one scanner node deploy (started by the web app)
│   ├── create-admin.php            creates or resets an admin; password on stdin
│   ├── tenant.php                  tenant administration: create, map domains, share nodes, move data, apply-plan
│   └── provision-domain.sh         root helper for one-click domain provisioning (nginx + certbot)
├── database/
│   ├── schema.sql                  the complete current schema (fresh installs)
│   └── migrate.php                 run the migration by hand; --schema-only, --down N
├── deploy/
│   ├── ipam-provision.sudoers      sudoers rule letting the web user run only provision-domain.sh
│   └── roxipam-agent.service       systemd unit for a scanner node agent
├── docs/                           this documentation (also shown in the app under /help)
│   ├── index.md                    the documentation home page
│   ├── getting-started/ guides/ operations/ reference/ developers/
│   ├── assets/                     screenshots and GIFs (regenerated by scripts/docs/regenerate.sh)
│   └── examples/
│       └── tenant-split.plan.json  example plan for bin/tenant.php apply-plan (operations/tenant-split-example.md)
├── scripts/
│   ├── check-fresh-install.sh      fresh-install check in a throwaway MariaDB
│   ├── check-tenancy-migration.sh  schema up / down / up check on the version 1 fixture
│   ├── check-tenant-split.sh       tenant split rehearsal with the example plan
│   ├── check-tenant-isolation.sh   tenant isolation suite
│   ├── check-proxmox.sh            Proxmox VE end to end
│   ├── check-guest-alerts.sh       guest-aware alerting against the fake Proxmox API
│   ├── check-free-guard.sh         setting an IP free asks the hypervisor first (fake Proxmox, Virtualizor stub)
│   ├── check-ip-lifecycle.sh       reservation expiry, IP requests and subnet scan schedules, with a render check
│   ├── check-hypervisor-security.sh  secret scan, hostile-hypervisor checks and the render check
│   ├── check-sql-injection.sh      SQL injection fuzz of every route
│   ├── check-pwa.sh                the installable app: manifest, icons, service worker, offline, logout, safe areas
│   ├── check-browser-security.sh   CSRF, sessions, privileges, redirects, headers and stored/reflected XSS in Chromium
│   ├── check-server-security.sh    the ROX-103 server-side checks: provisioning helper, uploads, agent input, temp files
│   ├── docs/                       demo data, screenshot/GIF capture and the docs link checker
│   └── brand/                      make-logo.py and sheen.json: regenerate the default logo and favicon
├── tests/
│   ├── fresh-install-check.php     run by check-fresh-install.sh
│   ├── tenancy-migration-check.php run by check-tenancy-migration.sh
│   ├── tenant-split-check.php      run by check-tenant-split.sh
│   ├── tenant-isolation.php        run by check-tenant-isolation.sh; holds the per-route case table
│   ├── tenant-sql-lint.php         static tenant check of every SQL statement (no database)
│   ├── sql-injection-lint.php      static check that SQL strings splice in nothing but reviewed parts (no database)
│   ├── sql-injection-fuzz.php      run by check-sql-injection.sh; holds the per-route fuzz case table
│   ├── lib/sql-statements.php      the SQL tokeniser both lints share
│   ├── help-docs-check.php         /help path guards, link rewriting and cache (no database)
│   ├── proxmox-e2e.php             run by check-proxmox.sh: Proxmox VE end to end against the fake API
│   ├── guest-alerts.php            run by check-guest-alerts.sh: guest-aware alerting and flap coalescing
│   ├── free-guard.php              run by check-free-guard.sh: setting an IP free asks the hypervisor first
│   ├── ip-lifecycle.php            run by check-ip-lifecycle.sh: reservation expiry, IP requests, subnet scan schedules
│   ├── ip-lifecycle-render-check.mjs  their pages in Chromium, phone and desktop
│   ├── pwa.php                     run by check-pwa.sh: manifest, icons, service worker and offline page per host
│   ├── pwa-render-check.mjs        the installable app in Chromium: worker, caches, offline, logout, update, safe areas
│   ├── browser-security.php        run by check-browser-security.sh: CSRF, sessions, privileges, redirects, headers, email headers
│   ├── browser-security-render-check.mjs  hostile stored and reflected values, forged requests, framing, caches, in Chromium
│   ├── agent-bundle-check.php      the agent bundle needs no mbstring or other optional extension; the deploy's package step (no database)
│   ├── xss-sink-lint.php           no script in markup: on*= handlers, javascript: URLs, inline <script> (no database)
│   ├── vendored-assets-lint.php    nothing loads from another host; the vendored fonts and icons are complete (no database)
│   ├── provision-helper-check.sh   run by check-server-security.sh in a container: the root helper attacked as www-data
│   ├── server-security.php         run by check-server-security.sh: uploads, agent input, nmap temp files, install command, errors
│   ├── server-security-render-check.mjs  branding image URLs opened as pages in Chromium
│   ├── fake-proxmox.php            fake Proxmox VE API (TLS server, fixture cluster, fault injection)
│   ├── hypervisor-security.php     run by check-hypervisor-security.sh: the integrations against hostile APIs
│   ├── hypervisor-render-check.mjs Chromium render of hostile hypervisor strings (Playwright)
│   ├── hypervisor-secret-scan.php  credential-shaped strings in the tracked tree (no database)
│   ├── virtualizor-snapshot.php    Virtualizor behaviour snapshot, to diff two checkouts
│   ├── console-relay.php           run by check-console-relay.sh: the Proxmox console relay end to end
│   ├── virtualizor-console.php     run by check-virtualizor-console.sh: the Virtualizor console through the relay
│   ├── lib/ws-client.php           the websocket + RFB test client both relay tests share
│   ├── fixtures/
│   │   ├── v1-sample.sql           synthetic schema-version-1 database (documentation IP ranges, made-up names)
│   │   ├── make-v1-sample.php      how that fixture was generated
│   │   └── png/                    small PNGs of every colour type and bit depth, with Pillow's RGBA checksums
│   └── stubs/
│       ├── nmap                    fake nmap (PHP script)
│       ├── ping                    fake ping (PHP script)
│       ├── agent-panel.php         hostile panel for the scanner agent (php -S router)
│       ├── virtualizor-api.php     fake Virtualizor Admin API (TLS server or php -S router), with act=vnc and its noVNC websocket proxy
│       ├── pve-console.php         stub Proxmox console (vncproxy, vncwebsocket, RFB)
│       └── vnc-server.php          stub VNC server (RFB 3.8, VNC Authentication) for the Virtualizor console
├── storage/                        writable by the app (contents not in git)
│   ├── cache/                      rate-limit counters, tenant guard markers, app icons (pwa/)
│   ├── branding/                   logos and favicons uploaded on the Branding page, served only by /logo.png and /favicon.ico
│   ├── branding-quarantine/        legacy uploads that were not plain images (created only when needed, never served)
│   └── logs/                       schema.log, tenant-guard.log
├── vendor/                         Composer packages (not in git; run composer install)
├── install.sh                      one-command installer and upgrader
├── bootstrap.php                   Composer autoload, .env loading, error settings, storage directories, legacy upload move
├── composer.json / composer.lock   PHP dependencies: bramus/router, vlucas/phpdotenv, phpseclib, league/commonmark
├── .env.example                    every setting, with defaults; copy to .env
├── Dockerfile                      PHP 8.3 + Apache image with nmap, mtr and ping
├── docker-compose.yml              MariaDB 11, the app, the worker and the ping monitor
├── .dockerignore / .gitignore
└── README.md                       the original single-file documentation
```

## Where to look when you want to...

| You want to | Look in |
|---|---|
| Add or change an API endpoint | `src/routes.php`, then the controller in `src/Controllers/`; add an isolation case in `tests/tenant-isolation.php` ([Tenant guard](tenant-guard.md)) and a fuzz case in `tests/sql-injection-fuzz.php` |
| Change a page | `src/views/app/<page>.php` and `public/assets/pages/<page>.js`; the menu is in `src/views/app/layout.php` |
| Change the database | `database/schema.sql` and `src/Support/Migrator.php` ([Migrations](migrations.md)) |
| Change how scans run | `src/Scanner/Scanner.php` (single node), `src/Scanner/FanOut.php` and `Consensus.php` (multi-node), `bin/worker.php` (the loop) |
| Change exposure findings | `src/Scanner/Exposure.php`, `ExposurePolicy.php`, `Perspective.php`; the UI is `src/Controllers/ExposureController.php` and `public/assets/pages/exposure.js` |
| Change what an agent does | `bin/agent.php` and `src/Controllers/AgentController.php` |
| Add a setting | `src/Support/Settings.php` (per tenant) or `SystemSettings.php` (install-wide), plus `.env.example` if it is an environment variable |
| Add a permission | `Acl::RESOURCES` in `src/Support/Acl.php` |
