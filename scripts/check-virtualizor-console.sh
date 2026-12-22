#!/usr/bin/env bash
# The Virtualizor console relay check (docs/developers/testing.md): tests/virtualizor-console.php
# against a throwaway MariaDB in Docker, with the real relay daemon, the fake Virtualizor Admin API
# and noVNC proxy (tests/stubs/virtualizor-api.php on 127.0.0.1:4085, so never next to another
# check that uses that port), a stub VNC server (tests/stubs/vnc-server.php) and, when nginx is
# installed, nginx in front with deploy/nginx-console-relay.conf.
# Needs docker, PHP 8.1+ with pdo_mysql, curl, openssl, pcntl and posix, `composer install`.
# MARIADB_IMAGE overrides the image (default mariadb:10.6).
set -euo pipefail

cd "$(dirname "$0")/.."
image="${MARIADB_IMAGE:-mariadb:10.6}"
name="roxipam-vzconsole-check-$$"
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
        status=0
        env -u TENANT_GUARD -u DEPLOY_SECRET_KEY -u HYPERVISOR_ALLOW_LOOPBACK -u CONSOLE_RELAY -u CONSOLE_RELAY_LISTEN \
            DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE=roxipam_vzconsole_check DB_USERNAME=root DB_PASSWORD="$password" \
            php tests/virtualizor-console.php || status=1
        exit "$status"
    fi
    printf '.'
    sleep 2
done
echo
echo "MariaDB did not become ready" >&2
docker logs --tail 30 "$name" >&2
exit 1
