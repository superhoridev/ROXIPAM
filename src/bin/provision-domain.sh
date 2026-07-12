#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-}"
DOMAIN="${2:-}"
STAGED_CONF="${3:-}"
LE_EMAIL="${4:-}"

SITES_AVAILABLE="/etc/nginx/sites-available"
SITES_ENABLED="/etc/nginx/sites-enabled"
WEBROOT="/var/www/certbot"

fail() { echo "ERROR: $*" >&2; exit 1; }

[ -n "$ACTION" ] || fail "missing action"
[ -n "$DOMAIN" ] || fail "missing domain"

if ! printf '%s' "$DOMAIN" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'; then
    fail "invalid domain: $DOMAIN"
fi
if [ "${#DOMAIN}" -gt 253 ]; then
    fail "domain too long"
fi

CONF_NAME="ipam-${DOMAIN}.conf"
CONF_PATH="${SITES_AVAILABLE}/${CONF_NAME}"
LINK_PATH="${SITES_ENABLED}/${CONF_NAME}"

reload_nginx() {
    if ! nginx -t 2>/tmp/ipam-nginx-test.log; then
        cat /tmp/ipam-nginx-test.log >&2
        return 1
    fi
    systemctl reload nginx
}

email_args() {
    local out="--register-unsafely-without-email"
    if [ -n "$LE_EMAIL" ]; then
        if printf '%s' "$LE_EMAIL" | grep -Eq '^[^@[:space:]]+@[^@[:space:]]+\.[a-z]{2,}$'; then
            out="--email ${LE_EMAIL}"
        fi
    fi
    printf '%s' "$out"
}

delete_cert() {
    if command -v certbot >/dev/null 2>&1; then
        certbot delete --cert-name "$DOMAIN" --non-interactive >/tmp/ipam-certbot.log 2>&1 || true
    fi
    rm -rf "/etc/letsencrypt/live/${DOMAIN}" \
           "/etc/letsencrypt/archive/${DOMAIN}" \
           "/etc/letsencrypt/renewal/${DOMAIN}.conf" 2>/dev/null || true
}

case "$ACTION" in
    add)
        [ -n "$STAGED_CONF" ] || fail "missing staged config path"
        [ -f "$STAGED_CONF" ] || fail "staged config not found: $STAGED_CONF"

        mkdir -p "$WEBROOT"

        BACKUP=""
        if [ -f "$CONF_PATH" ]; then
            BACKUP="${CONF_PATH}.bak.$$"
            cp -f "$CONF_PATH" "$BACKUP"
        fi

        install -m 0644 "$STAGED_CONF" "$CONF_PATH"
        ln -sf "$CONF_PATH" "$LINK_PATH"

        if ! reload_nginx; then
            if [ -n "$BACKUP" ]; then
                mv -f "$BACKUP" "$CONF_PATH"
            else
                rm -f "$CONF_PATH" "$LINK_PATH"
            fi
            nginx -t >/dev/null 2>&1 && systemctl reload nginx || true
            fail "nginx test failed, rolled back"
        fi
        [ -n "$BACKUP" ] && rm -f "$BACKUP" || true

        CERT_LIVE="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
        if [ ! -f "$CERT_LIVE" ]; then
            if certbot certonly --webroot -w "$WEBROOT" -d "$DOMAIN" \
                --non-interactive --agree-tos $(email_args) --keep-until-expiring 2>/tmp/ipam-certbot.log; then
                reload_nginx || true
                echo "PROVISIONED: ${DOMAIN} (certificate issued)"
            else
                cat /tmp/ipam-certbot.log >&2
                echo "PARTIAL: ${DOMAIN} (nginx configured, certificate NOT issued; HTTP is live, fix DNS/port 80 and retry)"
            fi
        else
            reload_nginx || true
            echo "PROVISIONED: ${DOMAIN} (certificate already present)"
        fi
        ;;

    renew)
        mkdir -p "$WEBROOT"
        if certbot certonly --webroot -w "$WEBROOT" -d "$DOMAIN" \
            --non-interactive --agree-tos $(email_args) --force-renewal 2>/tmp/ipam-certbot.log; then
            reload_nginx || true
            echo "RENEWED: ${DOMAIN} (certificate regenerated)"
        else
            cat /tmp/ipam-certbot.log >&2
            fail "certificate renewal failed for ${DOMAIN} (check DNS and that port 80 is reachable)"
        fi
        ;;

    remove)
        rm -f "$LINK_PATH" "$CONF_PATH"
        reload_nginx || true
        delete_cert
        echo "REMOVED: ${DOMAIN} (nginx config and certificate deleted)"
        ;;

    *)
        fail "unknown action: $ACTION"
        ;;
esac
