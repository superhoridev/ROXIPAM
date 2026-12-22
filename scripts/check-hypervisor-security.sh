#!/usr/bin/env bash
# The hypervisor security check (docs/developers/hypervisor-security.md):
#  1. a scan of the tree for anything credential-shaped (tests/hypervisor-secret-scan.php);
#  2. tests/hypervisor-security.php against a throwaway MariaDB in Docker, with tests/fake-proxmox.php
#     and tests/stubs/virtualizor-api.php behaving like hostile hypervisors;
#  3. tests/hypervisor-render-check.mjs: the Proxmox, Virtualizor, IP, audit and alert pages rendered
#     in Chromium with the hostile names those syncs stored, asserting no injected markup runs.
#     It needs Playwright from scripts/docs (cd scripts/docs && npm ci && npx playwright install chromium);
#     HVSEC_NO_BROWSER=1 skips it (and says so).
# Needs docker, PHP 8.1+ with pdo_mysql, curl, openssl and sodium, `composer install`, and a free
# 127.0.0.1:4085 for the Virtualizor stub. MARIADB_IMAGE overrides the image (default mariadb:10.6).
set -euo pipefail

cd "$(dirname "$0")/.."
php tests/hypervisor-secret-scan.php

browser=1
if [ "${HVSEC_NO_BROWSER:-}" = "1" ]; then
    browser=0
elif [ ! -d scripts/docs/node_modules/playwright ]; then
    echo "Playwright is not installed: run 'cd scripts/docs && npm ci && npx playwright install chromium', or set HVSEC_NO_BROWSER=1 to skip the render check." >&2
    exit 1
fi

image="${MARIADB_IMAGE:-mariadb:10.6}"
name="roxipam-hvsec-check-$$"
volume="${name}-data"
pidns="$(readlink /proc/self/ns/pid 2>/dev/null | tr -dc '0-9' || true)"
password="$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
render="$(mktemp -u)"
php_pid=""

trap 'rm -f "$render"; if [ -n "$php_pid" ]; then kill "$php_pid" 2>/dev/null || true; fi; docker rm -fv "$name" >/dev/null 2>&1 || true; docker volume rm "$volume" >/dev/null 2>&1 || true' EXIT

docker volume create --label roxipam.check=1 "$volume" >/dev/null
docker run -d --name "$name" --label roxipam.check=1 --label "roxipam.pid=$$" --label "roxipam.pidns=$pidns" -v "$volume:/var/lib/mysql" -e MARIADB_ROOT_PASSWORD="$password" -p 127.0.0.1::3306 "$image" >/dev/null
port="$(docker port "$name" 3306/tcp | head -n1 | sed 's/.*://')"

printf 'Waiting for %s on 127.0.0.1:%s' "$image" "$port"
for _ in $(seq 1 90); do
    if docker exec "$name" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then
        echo
        args=()
        [ "$browser" = "1" ] && args+=("--render-state=$render")
        env -u TENANT_GUARD -u DEPLOY_SECRET_KEY -u HYPERVISOR_ALLOW_LOOPBACK -u HYPERVISOR_ALLOWED_NETWORKS -u HYPERVISOR_ALLOWED_PORTS \
            DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE=roxipam_hvsec_check DB_USERNAME=root DB_PASSWORD="$password" \
            php tests/hypervisor-security.php "${args[@]}" &
        php_pid=$!
        status=0
        if [ "$browser" = "1" ]; then
            for _ in $(seq 1 600); do
                [ -s "$render" ] && break
                kill -0 "$php_pid" 2>/dev/null || break
                sleep 0.5
            done
            if [ -s "$render" ]; then
                NODE_PATH="$PWD/scripts/docs/node_modules" node tests/hypervisor-render-check.mjs "$render" ${RENDER_SHOTS:+"$RENDER_SHOTS"} || status=1
                rm -f "$render"
            else
                echo "the PHP check ended before the render check could start" >&2
                status=1
            fi
        else
            echo "Render check SKIPPED (HVSEC_NO_BROWSER=1): escaping of hypervisor strings was not exercised in a browser." >&2
        fi
        wait "$php_pid" || status=1
        php_pid=""
        exit "$status"
    fi
    printf '.'
    sleep 2
done
echo
echo "MariaDB did not become ready" >&2
docker logs --tail 30 "$name" >&2
exit 1
