#!/usr/bin/env bash
# One command for all documentation images: throwaway MariaDB -> demo seed -> PHP dev servers and
# fake scanner nodes -> Playwright screenshots and recordings -> GIFs -> PNG optimisation.
# Everything it creates is made-up demo data. See scripts/docs/README.md.
#
#   scripts/docs/regenerate.sh                 everything
#   scripts/docs/regenerate.sh dashboard gif-  only assets whose name contains an argument
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
cd "$root"

export DB_HOST="${DEMO_DB_HOST:-127.0.0.1}"
export DB_PORT="${DEMO_DB_PORT:-3307}"
export DB_USERNAME="${DEMO_DB_USER:-root}"
export DB_PASSWORD="${DEMO_DB_PASSWORD:-demo-root}"
export DB_DATABASE="${DEMO_DB_NAME:-roxipam_demo}"
setup_db="${DB_DATABASE}_setup"
port="${DEMO_PORT:-8080}"
setup_port="${DEMO_SETUP_PORT:-8081}"
container="${DEMO_DB_CONTAINER:-roxipam-docs-db}"

# Values the screenshots show. The key only seals the made-up Virtualizor credentials.
export APP_URL="https://ipam.example.com"
export APP_DEBUG=false
export APP_ENV=production
export DEPLOY_SECRET_KEY="ZGVtby1vbmx5LWtleS1uZXZlci11c2UtZm9yLXJlYWw="
export SESSION_SECRET="demo-session-secret-for-screenshots-only"
export PHP_CLI_SERVER_WORKERS=6
export NMAP_PATH=/usr/bin/nmap

need() { command -v "$1" >/dev/null || { echo "regenerate: '$1' is required (see scripts/docs/README.md)" >&2; exit 1; }; }
need php; need node; need npm; need ffmpeg

if [ "${DEMO_DB:-docker}" = docker ]; then
  need docker
  if ! docker ps --format '{{.Names}}' | grep -qx "$container"; then
    docker rm -fv "$container" >/dev/null 2>&1 || true
    echo "regenerate: starting MariaDB 10.6 in docker ($container on 127.0.0.1:$DB_PORT)"
    docker run -d --name "$container" -e MARIADB_ROOT_PASSWORD="$DB_PASSWORD" -p "127.0.0.1:$DB_PORT:3306" mariadb:10.6 >/dev/null
  fi
  for _ in $(seq 1 60); do
    docker exec "$container" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1 && break
    sleep 2
  done
fi

[ -f vendor/autoload.php ] || composer install --no-interaction --no-progress

# The demo serves this checkout's storage/branding (and moves anything left in the old
# public/uploads/branding there). It never writes there, but files already in it (a real install's
# logos) would show up in the pictures, so run from a clean checkout instead.
for d in "$root/storage/branding" "$root/public/uploads/branding"; do
  if [ -d "$d" ] && find "$d" -mindepth 1 -maxdepth 1 ! -name .gitkeep | grep -q .; then
    echo "regenerate: ${d#"$root"/} holds uploaded files; run this from a clean checkout so they stay out of the screenshots" >&2
    exit 1
  fi
done
stamp="$(mktemp "${TMPDIR:-/tmp}/roxipam-docs.XXXXXX")"

pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap 'cleanup; rm -f "$stamp"' EXIT

php scripts/docs/seed-demo.php

# A second, empty install for the first-run page (/setup).
php -r '$p = new PDO("mysql:host=".getenv("DB_HOST").";port=".getenv("DB_PORT"), getenv("DB_USERNAME"), getenv("DB_PASSWORD"));
  $d = $argv[1]; $p->exec("DROP DATABASE IF EXISTS `$d`"); $p->exec("CREATE DATABASE `$d` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");' "$setup_db"
DB_DATABASE="$setup_db" php database/migrate.php >/dev/null

logs="$here/.out/logs"
mkdir -p "$logs"
php -S "127.0.0.1:$port" -t public public/index.php >"$logs/server.log" 2>&1 & pids+=($!)
DB_DATABASE="$setup_db" php -S "127.0.0.1:$setup_port" -t public public/index.php >"$logs/setup-server.log" 2>&1 & pids+=($!)
php scripts/docs/fake-agents.php --seconds-per-scan="${DEMO_SCAN_SECONDS:-4}" >"$logs/fake-agents.log" 2>&1 & pids+=($!)
for _ in $(seq 1 40); do
  curl -fs -o /dev/null "http://127.0.0.1:$port/login" && break
  sleep 0.5
done

cd "$here"
[ -d node_modules/playwright ] || npm ci --no-audit --no-fund
npx playwright install chromium >/dev/null
DEMO_URL="http://127.0.0.1:$port" DEMO_SETUP_URL="http://127.0.0.1:$setup_port" node capture.mjs "$@"
if [ $# -eq 0 ] || printf '%s\n' "$@" | grep -q gif; then
  ./make-gifs.sh
fi
cleanup
pids=()

assets="$root/docs/assets"
if command -v pngquant >/dev/null; then
  for f in "$assets"/*.png; do [ "$f" -nt "$stamp" ] || continue; pngquant --quality=75-95 --speed 1 --strip --skip-if-larger --force --ext .png "$f" || true; done
fi
if command -v oxipng >/dev/null; then
  find "$assets" -maxdepth 1 -name '*.png' -newer "$stamp" -exec oxipng -o 3 --strip safe -q {} + || true
fi
echo "regenerate: done; docs/assets is $(du -sh "$assets" | cut -f1)"
ls -l "$assets" | awk 'NR>1 {printf "  %-28s %6d KB\n", $9, $5/1024}'
