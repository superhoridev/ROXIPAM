#!/usr/bin/env bash
# Runs tests/free-guard.php against a throwaway MariaDB in Docker: setting an IP free asks the
# hypervisor first. Every branch (no guest, running, stopped, suspended, gone, no server, unreachable,
# permission refused, hidden, unknown), bulk all-or-nothing, every route and tenant isolation, against
# tests/fake-proxmox.php and the Virtualizor stub (127.0.0.1:4085), with TENANT_GUARD enforcing.
# Needs docker and PHP 8.1+ with pdo_mysql, curl, openssl and sodium, and `composer install` done.
# MARIADB_IMAGE overrides the image (default mariadb:10.6, the live version).
set -euo pipefail

cd "$(dirname "$0")/.."
image="${MARIADB_IMAGE:-mariadb:10.6}"
name="roxipam-free-guard-$$"
password="$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"

trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

docker run -d --name "$name" -e MARIADB_ROOT_PASSWORD="$password" -p 127.0.0.1::3306 "$image" >/dev/null
port="$(docker port "$name" 3306/tcp | head -n1 | sed 's/.*://')"

printf 'Waiting for %s on 127.0.0.1:%s' "$image" "$port"
for _ in $(seq 1 90); do
    if docker exec "$name" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then
        echo
        env -u TENANT_GUARD -u DEPLOY_SECRET_KEY DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE=roxipam_free_guard DB_USERNAME=root DB_PASSWORD="$password" \
            php tests/free-guard.php "$@"
        exit $?
    fi
    printf '.'
    sleep 2
done
echo
echo "MariaDB did not become ready" >&2
docker logs --tail 30 "$name" >&2
exit 1
