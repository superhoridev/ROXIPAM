#!/usr/bin/env bash
# ROXIPAM domain provisioning helper.
#
# The web server user runs this as root through sudo (deploy/ipam-provision.sudoers), so every
# argument is treated as hostile. The helper never reads a file or a path the caller names: it
# writes nginx configuration only from text it generates itself out of strictly validated values,
# keeps its scratch files in a private directory it creates per run, and uses `nginx -t` only as a
# last check, not as the trust boundary.
#
#   provision-domain.sh add    DOMAIN --root DIR --fpm SOCKET [--email ADDR] [--listen4 IPV4] [--listen6 IPV6]
#   provision-domain.sh renew  DOMAIN [--email ADDR]
#   provision-domain.sh remove DOMAIN
#
# DOMAIN   lower-case host name (letters, digits, dashes, dots), at most 253 characters
# DIR      absolute path of the app's public/ directory (root-owned, not group/world-writable,
#          holding index.php)
# SOCKET   unix:/run/... or unix:/var/run/... ending in .sock, or 127.0.0.1:PORT
# ADDR     Let's Encrypt account email; without it the account is registered without one
# IPV4/6   address nginx listens on (default: all addresses)
set -euo pipefail
umask 022
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

SITES_AVAILABLE=/etc/nginx/sites-available
SITES_ENABLED=/etc/nginx/sites-enabled
ACME_ROOT=/var/www/certbot
LE_DIR=/etc/letsencrypt

fail() { echo "ERROR: $*" >&2; exit 1; }

valid_domain() {
    local d=$1 label
    [ "${#d}" -le 253 ] || return 1
    [[ $d =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || return 1
    local IFS=.
    for label in $d; do
        [ "${#label}" -le 63 ] || return 1
    done
}

valid_email() {
    local e=$1
    [ "${#e}" -le 254 ] || return 1
    [[ $e =~ ^[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,63}$ ]]
}

valid_ipv4() {
    local ip=$1 o
    [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    local IFS=.
    for o in $ip; do
        [ "$((10#$o))" -le 255 ] || return 1
    done
}

valid_ipv6() {
    local ip=$1
    [ "${#ip}" -ge 2 ] && [ "${#ip}" -le 39 ] || return 1
    [[ $ip =~ ^[0-9a-f:]+$ ]] && [[ $ip == *:* ]]
}

valid_fpm() {
    local s=$1
    if [[ $s =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]]; then
        local port=${s#127.0.0.1:}
        [ "$((10#$port))" -ge 1 ] && [ "$((10#$port))" -le 65535 ]
        return
    fi
    [ "${#s}" -le 200 ] || return 1
    [[ $s =~ ^unix:/(var/)?run(/[A-Za-z0-9_][A-Za-z0-9._-]*)+\.sock$ ]] || return 1
    [[ $s != *..* ]]
}

# The app's public directory: an absolute, canonical path made only of plain characters, with no
# hidden or parent components, that exists, is owned by root and writable by nobody else (like the
# helper itself), and holds the front controller.
valid_root() {
    local r=$1
    [ "${#r}" -le 200 ] || return 1
    [[ $r =~ ^(/[A-Za-z0-9_][A-Za-z0-9._-]*)+$ ]] || return 1
    [[ $r != *..* ]] || return 1
    [ -d "$r" ] && [ ! -L "$r" ] && [ -f "$r/index.php" ] || return 1
    [ "$(readlink -f -- "$r")" = "$r" ] || return 1
    [ "$(stat -c %u -- "$r")" = 0 ] && [ -z "$(find "$r" -maxdepth 0 -perm /022)" ]
}

ACTION=${1:-}
DOMAIN=${2:-}
[ -n "$ACTION" ] || fail "missing action (add, renew or remove)"
[ -n "$DOMAIN" ] || fail "missing domain"
valid_domain "$DOMAIN" || fail "invalid domain"
shift 2

ROOT="" FPM="" EMAIL="" LISTEN4="" LISTEN6=""
declare -A SEEN=()
case "$ACTION" in
    add) ALLOWED=" --root --fpm --email --listen4 --listen6 " ;;
    renew) ALLOWED=" --email " ;;
    remove) ALLOWED=" " ;;
    *) fail "unknown action (add, renew or remove)" ;;
esac
while [ "$#" -gt 0 ]; do
    opt=$1
    [[ $opt =~ ^--[a-z0-9]+$ ]] || fail "unknown or misplaced option for $ACTION"
    [[ $ALLOWED == *" $opt "* ]] || fail "unknown or misplaced option for $ACTION"
    [ -z "${SEEN[$opt]:-}" ] || fail "option given twice: $opt"
    SEEN[$opt]=1
    [ "$#" -ge 2 ] || fail "option $opt needs a value"
    val=$2
    shift 2
    case "$opt" in
        --root) valid_root "$val" || fail "invalid --root (an existing root-owned absolute directory holding index.php)"; ROOT=$val ;;
        --fpm) valid_fpm "$val" || fail "invalid --fpm (unix:/run/...sock or 127.0.0.1:PORT)"; FPM=$val ;;
        --email) if [ -n "$val" ]; then valid_email "$val" || fail "invalid --email"; fi; EMAIL=$val ;;
        --listen4) if [ -n "$val" ]; then valid_ipv4 "$val" || fail "invalid --listen4"; fi; LISTEN4=$val ;;
        --listen6) if [ -n "$val" ]; then valid_ipv6 "$val" || fail "invalid --listen6"; fi; LISTEN6=$val ;;
    esac
done
if [ "$ACTION" = add ]; then
    [ -n "$ROOT" ] || fail "add needs --root"
    [ -n "$FPM" ] || fail "add needs --fpm"
fi

[ "$(id -u)" = 0 ] || fail "must run as root (through sudo)"

WORK=$(mktemp -d /tmp/roxipam-provision.XXXXXXXXXX)
chmod 0700 "$WORK"
trap 'rm -rf -- "$WORK"' EXIT

CONF_NAME="ipam-${DOMAIN}.conf"
CONF_PATH="${SITES_AVAILABLE}/${CONF_NAME}"
LINK_PATH="${SITES_ENABLED}/${CONF_NAME}"
CERT_LIVE="${LE_DIR}/live/${DOMAIN}/fullchain.pem"
MARKER="# Written by ROXIPAM bin/provision-domain.sh for ${DOMAIN}."

# renew and remove touch only a domain this helper provisioned (its ipam-<domain>.conf exists in the
# root-owned sites-available), never another site's certificate.
ours() {
    [ -f "$CONF_PATH" ] && [ ! -L "$CONF_PATH" ]
}

EMAIL_ARGS=(--register-unsafely-without-email)
if [ -n "$EMAIL" ]; then
    EMAIL_ARGS=(--email "$EMAIL" --no-eff-email)
fi

listen_lines() {
    local port=$1 suffix=${2:-}
    if [ -n "$LISTEN4" ]; then
        printf '    listen %s:%s%s;\n' "$LISTEN4" "$port" "$suffix"
    else
        printf '    listen %s%s;\n' "$port" "$suffix"
    fi
    if [ -n "$LISTEN6" ]; then
        printf '    listen [%s]:%s%s;\n' "$LISTEN6" "$port" "$suffix"
    elif [ -z "$LISTEN4" ]; then
        printf '    listen [::]:%s%s;\n' "$port" "$suffix"
    fi
}

app_locations() {
    cat <<EOF
    root ${ROOT};
    index index.php;

    client_max_body_size 12m;

    location ^~ /uploads/ { return 404; }

    location / {
        try_files \$uri \$uri/ /index.php\$is_args\$args;
    }

    location ~ \\.php\$ {
        include fastcgi_params;
        fastcgi_pass ${FPM};
        fastcgi_param SCRIPT_FILENAME \$document_root/index.php;
        fastcgi_param HTTP_HOST \$host;
    }

    location ~* \\.(?:css|js|gif|png|jpg|jpeg|svg|ico|webp|woff2?)\$ {
        try_files \$uri /index.php\$is_args\$args;
        expires 7d;
        access_log off;
    }

    location ~ /\\.(?!well-known) { deny all; }
EOF
}

write_http_conf() {
    {
        echo "${MARKER} Regenerated on every provision."
        echo "server {"
        listen_lines 80
        echo "    server_name ${DOMAIN};"
        echo
        echo "    location /.well-known/acme-challenge/ { root ${ACME_ROOT}; }"
        echo
        app_locations
        echo "}"
    } >"$1"
}

write_https_conf() {
    {
        echo "${MARKER} Regenerated on every provision."
        echo "server {"
        listen_lines 80
        echo "    server_name ${DOMAIN};"
        echo
        echo "    location /.well-known/acme-challenge/ { root ${ACME_ROOT}; }"
        echo "    location / { return 301 https://\$host\$request_uri; }"
        echo "}"
        echo
        echo "server {"
        listen_lines 443 " ssl http2"
        echo "    server_name ${DOMAIN};"
        echo
        echo "    ssl_certificate     ${LE_DIR}/live/${DOMAIN}/fullchain.pem;"
        echo "    ssl_certificate_key ${LE_DIR}/live/${DOMAIN}/privkey.pem;"
        echo "    ssl_protocols TLSv1.2 TLSv1.3;"
        echo "    ssl_ciphers HIGH:!aNULL:!MD5;"
        echo
        app_locations
        echo "}"
    } >"$1"
}

reload_nginx() {
    if ! nginx -t >"$WORK/nginx-test.log" 2>&1; then
        tail -n 20 "$WORK/nginx-test.log" >&2
        return 1
    fi
    systemctl reload nginx
}

# Installs a generated config as the site and reloads nginx; on a failed test puts back what was
# there before (or nothing) and fails.
activate() {
    local conf=$1 backup=""
    if [ -f "$CONF_PATH" ]; then
        backup="$WORK/previous.conf"
        cp -f -- "$CONF_PATH" "$backup"
    fi
    install -o root -g root -m 0644 -- "$conf" "$CONF_PATH"
    ln -sfn -- "$CONF_PATH" "$LINK_PATH"
    if reload_nginx; then
        return 0
    fi
    if [ -n "$backup" ]; then
        install -o root -g root -m 0644 -- "$backup" "$CONF_PATH"
    else
        rm -f -- "$CONF_PATH" "$LINK_PATH"
    fi
    if nginx -t >/dev/null 2>&1; then systemctl reload nginx || true; fi
    return 1
}

issue_cert() {
    certbot certonly --webroot -w "$ACME_ROOT" -d "$DOMAIN" \
        --non-interactive --agree-tos "${EMAIL_ARGS[@]}" "$@" >"$WORK/certbot.log" 2>&1
}

delete_cert() {
    if command -v certbot >/dev/null 2>&1; then
        certbot delete --cert-name "$DOMAIN" --non-interactive >"$WORK/certbot.log" 2>&1 || true
    fi
    rm -rf -- "${LE_DIR}/live/${DOMAIN}" "${LE_DIR}/archive/${DOMAIN}" "${LE_DIR}/renewal/${DOMAIN}.conf"
}

case "$ACTION" in
    add)
        mkdir -p -- "$ACME_ROOT"
        write_http_conf "$WORK/http.conf"
        write_https_conf "$WORK/https.conf"

        if [ -f "$CERT_LIVE" ]; then
            activate "$WORK/https.conf" || fail "nginx test failed, rolled back"
            echo "PROVISIONED: ${DOMAIN} (HTTPS active, certificate present)"
            exit 0
        fi

        activate "$WORK/http.conf" || fail "nginx test failed, rolled back"
        if ! issue_cert --keep-until-expiring; then
            tail -n 20 "$WORK/certbot.log" >&2
            echo "PARTIAL: ${DOMAIN} (nginx configured, certificate NOT issued; HTTP is live, fix DNS/port 80 and retry)"
            exit 0
        fi
        if [ ! -f "$CERT_LIVE" ]; then
            echo "PARTIAL: ${DOMAIN} (certbot reported success but certificate file missing)"
            exit 0
        fi
        if ! activate "$WORK/https.conf"; then
            activate "$WORK/http.conf" || true
            echo "PARTIAL: ${DOMAIN} (certificate issued but HTTPS config failed nginx test; left on HTTP)"
            exit 0
        fi
        echo "PROVISIONED: ${DOMAIN} (certificate issued, HTTPS active)"
        ;;

    renew)
        ours || fail "${DOMAIN} was not provisioned by this helper"
        mkdir -p -- "$ACME_ROOT"
        if issue_cert --force-renewal; then
            reload_nginx || true
            echo "RENEWED: ${DOMAIN} (certificate regenerated)"
        else
            tail -n 20 "$WORK/certbot.log" >&2
            fail "certificate renewal failed for ${DOMAIN} (check DNS and that port 80 is reachable)"
        fi
        ;;

    remove)
        ours || fail "${DOMAIN} was not provisioned by this helper"
        rm -f -- "$LINK_PATH" "$CONF_PATH"
        reload_nginx || true
        delete_cert
        echo "REMOVED: ${DOMAIN} (nginx config and certificate deleted)"
        ;;
esac
