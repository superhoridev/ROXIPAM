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
volume="${name}-data"
pidns="$(readlink /proc/self/ns/pid 2>/dev/null | tr -dc '0-9' || true)"
db=roxipam_tenancy_check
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
        # tests/fixtures/make-v1-sample.php); the check opens it after every migration step.
        DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE="$db" DB_USERNAME=root DB_PASSWORD="$password" \
            DEPLOY_SECRET_KEY=cm94aXBhbS12MS1maXh0dXJlLW5vdC1hLXNlY3JldCE= \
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
