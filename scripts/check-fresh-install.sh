#!/usr/bin/env bash
# Runs tests/fresh-install-check.php against a throwaway MariaDB in Docker.
# Needs docker and PHP 8.1+ with pdo_mysql, and `composer install` done.
# MARIADB_IMAGE overrides the image (default mariadb:11).
set -euo pipefail

cd "$(dirname "$0")/.."
image="${MARIADB_IMAGE:-mariadb:11}"
name="roxipam-fresh-check-$$"
password="$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"

cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$name" -e MARIADB_ROOT_PASSWORD="$password" -p 127.0.0.1::3306 "$image" >/dev/null
port="$(docker port "$name" 3306/tcp | head -n1 | sed 's/.*://')"

printf 'Waiting for %s on 127.0.0.1:%s' "$image" "$port"
for _ in $(seq 1 90); do
    if docker exec "$name" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then
        echo
        DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE=roxipam_fresh_check DB_USERNAME=root DB_PASSWORD="$password" \
            php tests/fresh-install-check.php
        exit $?
    fi
    printf '.'
    sleep 2
done
echo
echo "MariaDB did not become ready" >&2
docker logs --tail 30 "$name" >&2
exit 1
