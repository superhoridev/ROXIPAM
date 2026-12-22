#!/usr/bin/env bash
# Runs tests/small-finishes.php against a throwaway MariaDB in Docker: guest-held Free addresses
# counted as Offline everywhere with totals that add up, per-tenant ping_history retention (settings,
# manual prune, worker pruning, heartbeats), and the read-only Health page (permissions, warnings,
# queues, nodes, no secrets) including real Chromium renders at desktop and phone widths.
# Needs docker, PHP 8.1+ with pdo_mysql, curl, openssl and sodium, composer install done, and
# Playwright with Chromium (cd scripts/docs && npm ci && npx playwright install chromium).
# Pass --no-browser to skip the Chromium render check.
# MARIADB_IMAGE overrides the image (default mariadb:10.6, the live version).
set -euo pipefail

cd "$(dirname "$0")/.."
image="${MARIADB_IMAGE:-mariadb:10.6}"
name="roxipam-small-finishes-$$"
volume="${name}-data"
pidns="$(readlink /proc/self/ns/pid 2>/dev/null | tr -dc '0-9' || true)"
password="$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"

trap 'docker rm -fv "$name" >/dev/null 2>&1 || true; docker volume rm "$volume" >/dev/null 2>&1 || true' EXIT

docker volume create --label roxipam.check=1 "$volume" >/dev/null
docker run -d --name "$name" --label roxipam.check=1 --label "roxipam.pid=$$" --label "roxipam.pidns=$pidns" -v "$volume:/var/lib/mysql" -e MARIADB_ROOT_PASSWORD="$password" -p 127.0.0.1::3306 "$image" >/dev/null
port="$(docker port "$name" 3306/tcp | head -n1 | sed 's/.*://')"

printf 'Waiting for %s on 127.0.0.1:%s' "$image" "$port"
for _ in $(seq 1 90); do
    if docker exec "$name" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then
        echo
        env -u TENANT_GUARD -u DEPLOY_SECRET_KEY DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE=roxipam_small_finishes DB_USERNAME=root DB_PASSWORD="$password" \
            php tests/small-finishes.php "$@"
        exit $?
    fi
    printf '.'
    sleep 2
done
echo
echo "MariaDB did not become ready" >&2
docker logs --tail 30 "$name" >&2
exit 1
