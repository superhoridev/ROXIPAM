#!/usr/bin/env bash
# Runs tests/acme-split-check.php against a throwaway MariaDB in Docker: loads the live-shaped
# v1 fixture (tests/fixtures/v1-sample.sql), migrates it, then applies docs/acme-split.plan.json
# (mapped onto the fixture's names) with bin/tenant.php: dry run, apply, re-run, reverse, apply
# again, then logs in per host and runs scans, the agent, ping and a Virtualizor sync.
# Needs docker and PHP 8.1+ with pdo_mysql, and `composer install` done.
# MARIADB_IMAGE overrides the image (default mariadb:10.6, the live version).
set -euo pipefail

cd "$(dirname "$0")/.."
image="${MARIADB_IMAGE:-mariadb:10.6}"
name="roxipam-split-check-$$"
db=roxipam_split_check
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
        # The fixture's Virtualizor servers are .env slots 1 and 2; the check points both at the
        # local API stub (127.0.0.1 and localhost) and rewrites the fixture rows to match before
        # migrating, so the migration keeps them with their VPS.
        docker exec "$name" mariadb -uroot -p"$password" "$db" -e \
            "UPDATE virtualizor_servers SET host = '127.0.0.1' WHERE env_slot = 1; UPDATE virtualizor_servers SET host = 'localhost' WHERE env_slot = 2"
        env -u TENANT_GUARD -u VIRTUALIZOR_1_TENANT -u VIRTUALIZOR_2_TENANT \
            DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE="$db" DB_USERNAME=root DB_PASSWORD="$password" \
            VIRTUALIZOR_1_IP=127.0.0.1 VIRTUALIZOR_1_KEY=k-virt1 VIRTUALIZOR_1_PASS=fixture VIRTUALIZOR_1_NAME=Virt-1 \
            VIRTUALIZOR_2_IP=localhost VIRTUALIZOR_2_KEY=k-virt2 VIRTUALIZOR_2_PASS=fixture VIRTUALIZOR_2_NAME=Virt-2 \
            VIRTUALIZOR_VERIFY_TLS=false \
            php tests/acme-split-check.php "$@"
        exit $?
    fi
    printf '.'
    sleep 2
done
echo
echo "MariaDB did not become ready" >&2
docker logs --tail 30 "$name" >&2
exit 1
