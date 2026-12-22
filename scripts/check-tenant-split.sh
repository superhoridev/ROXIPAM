#!/usr/bin/env bash
# Runs tests/tenant-split-check.php against a throwaway MariaDB in Docker: loads the synthetic
# v1 fixture (tests/fixtures/v1-sample.sql), migrates it, then applies the example plan
# docs/examples/tenant-split.plan.json with bin/tenant.php: dry run, apply, re-run, reverse, apply
# again, then logs in per host and runs scans, the agent, ping and a Virtualizor sync.
# Needs docker and PHP 8.1+ with pdo_mysql, and `composer install` done.
# MARIADB_IMAGE overrides the image (default mariadb:10.6, the live version).
set -euo pipefail

cd "$(dirname "$0")/.."
image="${MARIADB_IMAGE:-mariadb:10.6}"
name="roxipam-split-check-$$"
volume="${name}-data"
pidns="$(readlink /proc/self/ns/pid 2>/dev/null | tr -dc '0-9' || true)"
db=roxipam_split_check
password="$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"

trap 'docker rm -fv "$name" >/dev/null 2>&1 || true; docker volume rm "$volume" >/dev/null 2>&1 || true' EXIT

docker volume create --label roxipam.check=1 "$volume" >/dev/null
docker run -d --name "$name" --label roxipam.check=1 --label "roxipam.pid=$$" --label "roxipam.pidns=$pidns" -v "$volume:/var/lib/mysql" -e MARIADB_ROOT_PASSWORD="$password" -p 127.0.0.1::3306 "$image" >/dev/null
port="$(docker port "$name" 3306/tcp | head -n1 | sed 's/.*://')"

printf 'Waiting for %s on 127.0.0.1:%s' "$image" "$port"
for _ in $(seq 1 90); do
    if docker exec "$name" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then
        echo
        docker exec "$name" mariadb -uroot -p"$password" -e "CREATE DATABASE $db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        docker exec -i "$name" mariadb -uroot -p"$password" "$db" <tests/fixtures/v1-sample.sql
        # The fixture's UI-added Virtualizor server is sealed under this test key (see
        # tests/fixtures/make-v1-sample.php); the check re-points both servers at the local API stub.
        env -u TENANT_GUARD \
            DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE="$db" DB_USERNAME=root DB_PASSWORD="$password" \
            DEPLOY_SECRET_KEY=cm94aXBhbS12MS1maXh0dXJlLW5vdC1hLXNlY3JldCE= \
            php tests/tenant-split-check.php "$@"
        exit $?
    fi
    printf '.'
    sleep 2
done
echo
echo "MariaDB did not become ready" >&2
docker logs --tail 30 "$name" >&2
exit 1
