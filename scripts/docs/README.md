# Documentation screenshots and GIFs

This folder rebuilds every image in `docs/assets/` from a demo install filled with made-up data. Run it after a UI change so the docs keep matching the app.

```bash
scripts/docs/regenerate.sh                  # everything (about 5 minutes)
scripts/docs/regenerate.sh dashboard gif-   # only assets whose name contains "dashboard" or "gif-"
```

The script never touches your real install: it starts its own MariaDB container, builds a database called `roxipam_demo` in it, serves the app with PHP's built-in web server on `127.0.0.1:8080` (and an empty install on `:8081` for the first-run page), and stops everything when it is done. It never writes to `public/uploads/branding`, and refuses to run when that folder already holds uploaded files (run it from a clean checkout, not from a live install).

## What you need

| Tool | Why | Ubuntu / Debian |
| --- | --- | --- |
| PHP 8.1+ CLI with `pdo_mysql`, `mbstring`, `curl`, `sodium` | runs the app and the seed | `apt install php-cli php-mysql php-mbstring php-curl php-xml` |
| Composer | `vendor/` (installed automatically when missing) | `apt install composer` |
| Docker | the throwaway MariaDB 10.6 | see docs.docker.com |
| Node.js 18+ and npm | Playwright | `apt install nodejs npm` or nvm |
| ffmpeg | recordings to GIF | `apt install ffmpeg` |
| pngquant, gifsicle (optional) | smaller PNGs and GIFs | `apt install pngquant gifsicle` |
| oxipng (optional) | lossless PNG squeeze | `cargo install oxipng` |

The first run downloads Playwright's Chromium (`npx playwright install chromium`; on a bare server add `--with-deps` once to get its system libraries). Node packages stay in `scripts/docs/node_modules/`, never in the repository root.

## What the demo contains

Everything comes from `demo/world.php`. Only documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and `example.com` / `example.net` names are used.

- Two tenants: **Acme Hosting** (`acme`, the default, mapped to `ipam.example.com`) and **Globex Labs** (`globex`, `ipam.globex.example.net`, with its own teal branding).
- Users (password `demo-password` for all): `demo-admin` (super-admin), `ops-alice` (operator), `noc-viewer` (viewer), `client-initech` (client limited to the "Customer: Initech" group), `globex-admin`, `globex-viewer`.
- Subnets "Frontend DMZ", "Customer VPS", "Lab", a custom pool "Migration pool", and two Globex subnets, with hostnames, groups, tags, reserved addresses and notes.
- Scanner nodes `local`, `edge-ams-1` (external, shared with every tenant), `edge-nyc-1` (external), `lab-pi` (internal, limited to the Lab) and Globex's `globex-office`.
- A scan history spread over the last week. The scans go through the app's own code (`FanOut` and `Exposure`), with each node answering from the made-up world, so consensus, the node comparison, IP history, exposure findings (MySQL 3306 open from outside, a new external 8443, an accepted SSH, a resolved Redis, internal-only ports) and notifications are all real results.
- One made-up Virtualizor server with eight VPS, a day of ping-monitor history, and audit entries.

## How it works

1. `seed-demo.php` drops and recreates the demo database, runs `database/migrate.php` and `bin/create-admin.php`, creates the second tenant with `bin/tenant.php`, then fills both tenants. Every row is written inside `Tenant::run()`, so the tenant guard checks it like any other query. It refuses to drop a database whose name does not contain `demo` unless `DEMO_FORCE=1` is set.
2. `fake-agents.php` stands in for the scanner nodes and the worker while the pictures are taken. It keeps the nodes online, picks up multi-node scans started in the UI, reports progress slowly enough to film, and posts made-up results. Nothing is really scanned. A local-only scan (only `local` ticked) needs the real worker, so the recordings always tick extra nodes.
3. `capture.mjs` logs in as `demo-admin` and takes the PNGs: desktop at 1440x900, phone at 390x844 (2x pixels). It also records four short videos at 1200x750. It fails with a list of problems when a page shows "undefined", "NaN", a PHP error or an error toast.
4. `make-gifs.sh` turns the videos into 800 px GIFs (10 to 12 fps, one palette per GIF, repeated frames dropped). It steps the quality down until each GIF is under 2.5 MB.
5. `regenerate.sh` runs all of the above, then shrinks the PNGs with pngquant and oxipng when they are installed.

`/help` (and `phone-help`) are captured only when that page exists. Until then they are skipped with a message.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `DEMO_DB` | `docker` | set to anything else to use an existing MariaDB/MySQL instead of starting a container |
| `DEMO_DB_HOST`, `DEMO_DB_PORT`, `DEMO_DB_USER`, `DEMO_DB_PASSWORD` | `127.0.0.1`, `3307`, `root`, `demo-root` | the database server |
| `DEMO_DB_NAME` | `roxipam_demo` | the demo database (dropped and recreated each run); `<name>_setup` is used for the empty install |
| `DEMO_DB_CONTAINER` | `roxipam-docs-db` | container name; it is left running for the next run (`docker rm -fv roxipam-docs-db` removes it) |
| `DEMO_PORT`, `DEMO_SETUP_PORT` | `8080`, `8081` | ports of the two PHP dev servers |
| `DEMO_SCAN_SECONDS` | `4` | how long a fake node takes for one scan |
| `GIF_MAX_BYTES`, `GIF_WIDTH` | `2500000`, `800` | GIF limits |

The `.env` file is not read for the database: the script exports its own `DB_*` values, which take precedence over `.env`.

## Adding a screenshot

Add a block to `desktopShots()` or `phoneShots()` in `capture.mjs` (a name and a URL is enough for a plain page), run `scripts/docs/regenerate.sh <name>`, and open the PNG to check it. Use kebab-case names; phone shots start with `phone-` and GIFs with `gif-`.
