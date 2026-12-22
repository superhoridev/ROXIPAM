#!/usr/bin/env bash
# Runs tests/oidc-sso.php against a throwaway MariaDB in Docker: single sign-on with OpenID Connect
# and the Google, Microsoft and GitHub presets, against tests/stubs/oidc-provider.php (a fake identity
# provider over TLS on a random local port; never a real one) with TENANT_GUARD enforcing. Needs
# docker, PHP 8.1+ with pdo_mysql, curl, openssl, sodium and pcntl, the openssl command, and
# `composer install` done.
# Then tests/oidc-sso-render-check.mjs drives the sign-in buttons, Settings > Single sign-on and the
# Security page in Chromium (Playwright from scripts/docs; OIDC_SSO_NO_BROWSER=1 skips it, loudly;
# RENDER_SHOTS=<dir> keeps the screenshots).
# MARIADB_IMAGE overrides the image (default mariadb:10.6, the live version).
set -euo pipefail

cd "$(dirname "$0")/.."
browser=1
if [ "${OIDC_SSO_NO_BROWSER:-}" = "1" ]; then
    browser=0
elif [ ! -d scripts/docs/node_modules/playwright ]; then
    echo "Playwright is not installed: run 'cd scripts/docs && npm ci && npx playwright install chromium', or set OIDC_SSO_NO_BROWSER=1 to skip the render check." >&2
    exit 1
fi

image="${MARIADB_IMAGE:-mariadb:10.6}"
name="roxipam-oidc-sso-$$"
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
        env -u TENANT_GUARD -u DEPLOY_SECRET_KEY -u OIDC_ALLOWED_NETWORKS -u APP_URL DB_HOST=127.0.0.1 DB_PORT="$port" DB_DATABASE=roxipam_oidc_sso DB_USERNAME=root DB_PASSWORD="$password" \
            php tests/oidc-sso.php "${args[@]}" &
        php_pid=$!
        status=0
        if [ "$browser" = "1" ]; then
            for _ in $(seq 1 600); do
                [ -s "$render" ] && break
                kill -0 "$php_pid" 2>/dev/null || break
                sleep 0.5
            done
            if [ -s "$render" ]; then
                NODE_PATH="$PWD/scripts/docs/node_modules" node tests/oidc-sso-render-check.mjs "$render" ${RENDER_SHOTS:+"$RENDER_SHOTS"} || status=1
                rm -f "$render"
            else
                echo "the PHP check ended before the render check could start" >&2
                status=1
            fi
        else
            echo "Render check SKIPPED (OIDC_SSO_NO_BROWSER=1): the sign-in, settings and Security pages were not exercised in a browser." >&2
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
