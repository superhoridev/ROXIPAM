#!/usr/bin/env bash
# Runs tests/tenancy-migration-check.php against a throwaway MariaDB in Docker:
# loads tests/fixtures/v1-sample.sql, then migrates up, re-runs, migrates down and up again.
# Needs docker and PHP 8.1+ with pdo_mysql, and `composer install` done.
# MARIADB_IMAGE overrides the image (default mariadb:10.6, the live version).
# Extra arguments go to the check, e.g. --scale=live to time a live-size database.
set -euo pipefail

cd "$(dirname "$0")/.."
image="${MARIADB_IMAGE:-mariadb:10.6}"
name="roxipam-tenancy-check-$$"
db=roxipam_tenancy_check
password="$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"

trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

docker run -d --name "$name" -e MARIADB_ROOT_PASSWORD="$password" -p 127.0.0.1::3306 "$image" >/dev/null
port="$(docker port "$name" 3306/tcp | head -n1 | sed 's/.*://')"

printf 'Waiting for %s on 127.0.0.1:%s' "$image" "$port"
for _ in $(seq 1 90); do
    if docker exec "$name" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then
        echo
        docker exec "$name" mariadb -uroot -p"$password" -e "CREATE DATABASE $db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        docker exec -i "$name" mariadb -uroot -p"$password" "$db" <tests/fixtures/v1-sample.sql
        # The fixture's two Virtualizor servers come from .env slots; without them the
        # migration would remove the servers like on a box whose .env lost them.
        DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE="$db" DB_USERNAME=root DB_PASSWORD="$password" \
            VIRTUALIZOR_1_IP=virt1.example.test VIRTUALIZOR_1_KEY=fixture VIRTUALIZOR_1_PASS=fixture VIRTUALIZOR_1_NAME=Virt-1 \
            VIRTUALIZOR_2_IP=virt2.example.test VIRTUALIZOR_2_KEY=fixture VIRTUALIZOR_2_PASS=fixture VIRTUALIZOR_2_NAME=Virt-2 \
            php tests/tenancy-migration-check.php "$@"
        exit $?
    fi
    printf '.'
    sleep 2
done
echo
echo "MariaDB did not become ready" >&2
docker logs --tail 30 "$name" >&2
exit 1
