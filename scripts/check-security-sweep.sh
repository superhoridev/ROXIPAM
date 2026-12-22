#!/usr/bin/env bash
# Runs tests/security-sweep.php against a throwaway MariaDB in Docker: the regression checks for
# the ZOR-1104 security sweep (SMTP egress and probe limits, re-authentication for credentials, the
# CIDR cap, the CSV writer, IPv6 throttles, verification mail caps, sign-in timing, environment
# precedence, the link check). Needs docker, PHP 8.1+ with pdo_mysql and pcntl, Node.js with
# Playwright from scripts/docs (SWEEP_NO_BROWSER=1 skips the Chromium passkey check, loudly), and
# `composer install` done. The PHP-FPM part runs when php-fpm and cgi-fcgi (libfcgi-bin) exist.
# MARIADB_IMAGE overrides the image (default mariadb:10.6, the live version).
set -euo pipefail

cd "$(dirname "$0")/.."
if [ "${SWEEP_NO_BROWSER:-}" != "1" ] && [ ! -d scripts/docs/node_modules/playwright ]; then
    echo "Playwright is not installed: run 'cd scripts/docs && npm ci && npx playwright install chromium', or set SWEEP_NO_BROWSER=1 to skip the passkey check." >&2
    exit 1
fi

image="${MARIADB_IMAGE:-mariadb:10.6}"
name="roxipam-sweep-$$"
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
        env -u TENANT_GUARD -u DEPLOY_SECRET_KEY -u MAIL_TIMEOUT -u APP_DEBUG -u HYPERVISOR_ALLOW_LOOPBACK -u MAX_SUBNET_HOSTS \
            -u TENANT_SMTP_ALLOWED_NETWORKS -u TENANT_SMTP_ALLOWED_PORTS -u TRUSTED_PROXIES \
            DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE=roxipam_sweep_check DB_USERNAME=root DB_PASSWORD="$password" \
            php tests/security-sweep.php
        exit $?
    fi
    printf '.'
    sleep 2
done
echo
echo "MariaDB did not become ready" >&2
docker logs --tail 30 "$name" >&2
exit 1
