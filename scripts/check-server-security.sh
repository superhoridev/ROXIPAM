#!/usr/bin/env bash
# The ROX-103 server-side findings, attacked the way the audit proved them.
#
# The cheap preflight also fails unless bin/provision-domain.sh is tracked 100755 and
# executable in the working tree: sudo refuses it if a git pull drops the exec bit.
#
# 1. tests/provision-helper-check.sh in a throwaway Ubuntu container (real nginx and sudo, stub
#    certbot): the domain-provisioning helper and its sudoers rule, attacked as www-data.
# 2. tests/server-security.php against a throwaway MariaDB: SVG uploads, the scanner agent fed by a
#    hostile panel, nmap temp files, the generated install command, the sudo mode's removal, error
#    leaks and audit rows. Then tests/server-security-render-check.mjs opens the branding image URLs
#    in Chromium (Playwright from scripts/docs; SERVER_SECURITY_NO_BROWSER=1 skips it, loudly).
#
# Needs docker, PHP 8.1+ with pdo_mysql and curl, `composer install`, and nmap for the real-nmap
# part (skipped, loudly, without it). MARIADB_IMAGE overrides the image (default mariadb:10.6).
# SERVER_SECURITY_ONLY=helper|app runs one half.
set -euo pipefail

cd "$(dirname "$0")/.."
only="${SERVER_SECURITY_ONLY:-}"
status=0

helper=bin/provision-domain.sh
mode="$(git ls-files -s -- "$helper" | awk 'NR == 1 { print $1 }')"
if [ "$mode" != "100755" ] || [ ! -x "$helper" ]; then
    echo "FAIL: $helper must be tracked 100755 and executable in the working tree (git mode ${mode:-missing}); sudo refuses it without +x." >&2
    exit 1
fi

if [ "$only" != "app" ]; then
    image_tag="roxipam-provision-test:1"
    if ! docker image inspect "$image_tag" >/dev/null 2>&1; then
        echo "Building $image_tag (ubuntu:24.04 with nginx, sudo, openssl, curl)"
        printf 'FROM ubuntu:24.04\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends nginx-light sudo openssl curl ca-certificates >/dev/null && rm -rf /var/lib/apt/lists/*\n' \
            | docker build -q -t "$image_tag" - >/dev/null
    fi
    echo "== Provisioning helper (container)"
    docker run --rm -v "$PWD":/src:ro "$image_tag" bash /src/tests/provision-helper-check.sh || status=1
fi
[ "$only" = "helper" ] && exit "$status"

browser=1
if [ "${SERVER_SECURITY_NO_BROWSER:-}" = "1" ]; then
    browser=0
elif [ ! -d scripts/docs/node_modules/playwright ]; then
    echo "Playwright is not installed: run 'cd scripts/docs && npm ci && npx playwright install chromium', or set SERVER_SECURITY_NO_BROWSER=1 to skip the render check." >&2
    exit 1
fi

image="${MARIADB_IMAGE:-mariadb:10.6}"
name="roxipam-server-security-$$"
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
        env -u TENANT_GUARD -u DEPLOY_SECRET_KEY -u APP_URL -u NMAP_PATH -u NMAP_SUDO -u SUDO_PATH -u PING_PATH \
            DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE=roxipam_server_security DB_USERNAME=root DB_PASSWORD="$password" \
            php tests/server-security.php "${args[@]}" &
        php_pid=$!
        if [ "$browser" = "1" ]; then
            for _ in $(seq 1 1200); do
                [ -s "$render" ] && break
                kill -0 "$php_pid" 2>/dev/null || break
                sleep 0.5
            done
            if [ -s "$render" ]; then
                NODE_PATH="$PWD/scripts/docs/node_modules" node tests/server-security-render-check.mjs "$render" || status=1
            else
                echo "the PHP check ended before the render check could start" >&2
                status=1
            fi
        else
            echo "Render check SKIPPED (SERVER_SECURITY_NO_BROWSER=1): the branding image URLs were not opened in a browser." >&2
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
