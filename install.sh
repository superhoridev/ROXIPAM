#!/usr/bin/env bash
#
# ROXIPAM installer and upgrader.
#
#   sudo bash install.sh                      # interactive
#   sudo bash install.sh --yes --domain ipam.example.com --admin-email you@example.com
#   sudo bash install.sh --yes                # re-run on an installed box = upgrade
#
# Run `bash install.sh --help` for every option. Supported: Ubuntu 22.04/24.04
# and Debian 12 on x86_64 or aarch64, with systemd.

set -Eeuo pipefail
umask 022

readonly ROXIPAM_DEFAULT_REPO="https://github.com/superhoridev/roxipam.git"
readonly ROXIPAM_DEFAULT_REF="main"
readonly STATE_DIR="/etc/roxipam"
readonly STATE_FILE="$STATE_DIR/install.conf"
readonly MANAGED_DB="$STATE_DIR/managed.sha256"
readonly PROPOSED_DIR="$STATE_DIR/proposed"
readonly APP_USER="www-data"
readonly APP_GROUP="www-data"
readonly ACME_ROOT="/var/www/certbot"
readonly NGINX_SITE="ipam"
readonly NGINX_TAILNET_SITE="ipam-agent-tailnet"
readonly WORKER_UNIT="ipam-worker"
readonly PING_UNIT="ipam-ping-monitor"

if [ -t 1 ]; then
    C_BOLD=$'\e[1m'; C_GREEN=$'\e[32m'; C_YELLOW=$'\e[33m'; C_RED=$'\e[31m'; C_DIM=$'\e[2m'; C_OFF=$'\e[0m'
else
    C_BOLD=''; C_GREEN=''; C_YELLOW=''; C_RED=''; C_DIM=''; C_OFF=''
fi

NOTICES=()
TMPD=""
PUBD=""
OWND=""
STOPPED_UNITS=()
BACKUP_PATH=""
CURRENT_STEP=""

step() { CURRENT_STEP="$*"; printf '\n%s==> %s%s\n' "$C_BOLD" "$*" "$C_OFF"; }
info() { printf '    %s\n' "$*"; }
ok()   { printf '    %s✓%s %s\n' "$C_GREEN" "$C_OFF" "$*"; }
warn() { printf '    %s! %s%s\n' "$C_YELLOW" "$*" "$C_OFF" >&2; NOTICES+=("$*"); }
die()  { printf '\n%sERROR: %s%s\n' "$C_RED" "$*" "$C_OFF" >&2; restore_on_failure; exit 1; }

usage() {
    cat <<'USAGE'
ROXIPAM installer / upgrader

Usage: sudo bash install.sh [options]

Without --yes the installer asks for anything it needs (it reads answers from
the terminal, so it also works as `curl ... | sudo bash`). With --yes it never
prompts. On a box that already has ROXIPAM it upgrades in place: secrets, the
database, .env and hand-edited config files are kept.

General
  -y, --yes, --non-interactive   Never prompt; take defaults for anything not given.
  --install-dir DIR              Install path (default /var/www/ipam).
  --php-version X.Y              PHP version (default: the one already installed,
                                 else the distro's: 8.1 on 22.04, 8.3 on 24.04, 8.2 on Debian 12).
  --no-backup                    Skip the database dump taken before an upgrade.
  --backup-dir DIR               Parent of the per-run backup dir (default /root).
  -h, --help                     Show this help.

Site and admin (first install)
  --domain NAME                  Domain (or IP with --no-tls) the panel is served on. Required.
  --admin-user NAME              First admin username (default admin).
  --admin-email EMAIL            Used for Let's Encrypt and PROVISION_LE_EMAIL.
  --admin-password PASS          Admin password (min 8 chars). Prefer the
                                 ROXIPAM_ADMIN_PASSWORD env var; default: generated
                                 and printed once.
  --no-tls                       HTTP only, no certbot.
  --tls-email EMAIL              Let's Encrypt account email (default: --admin-email).

Database (first install)
  --db local|external            local (default) installs MariaDB and creates the
                                 database and user with a random password.
                                 external uses an existing MySQL 8+/MariaDB 10.5+.
  --db-host HOST  --db-port N    For external (defaults 127.0.0.1, 3306).
  --db-name NAME  --db-user NAME Database and user (default roxy_ipam for both).
  --db-password PASS             For external; prefer ROXIPAM_DB_PASSWORD.

Optional parts
  --privileged-scans caps|sudo|off
                                 How the local worker gets raw-socket nmap
                                 (default caps: file capabilities on nmap).
  --with-provisioning            Enable one-click domain provisioning
                                 (sudoers rule for bin/provision-domain.sh). Off by default.
  --without-provisioning         Remove that sudoers rule if the installer added it.
  --with-tailnet-listener        Agent-only nginx listener on this host's Tailscale IPv4.
  --without-tailnet-listener     Disable that listener if the installer added it.

Source of the code
  --source git|local|tarball     Default: what the last run used; else git if the
                                 install dir is a git checkout; else local when this
                                 script runs from inside a checkout; else git.
  --repo URL                     Git URL (default https://github.com/superhoridev/roxipam.git).
  --ref REF                      Branch, tag or commit (default main).
  --git-token TOKEN              HTTPS token for a private repo (or ROXIPAM_GIT_TOKEN).
                                 Used for this run only, never written to disk.
  --deploy-key PATH              SSH private key for a git@ URL; remembered for upgrades.
  --tarball-url URL              Release tarball (.tar.gz). --git-token is sent as a
                                 bearer token if given.

Environment variables: ROXIPAM_DOMAIN, ROXIPAM_ADMIN_USER, ROXIPAM_ADMIN_EMAIL,
ROXIPAM_ADMIN_PASSWORD, ROXIPAM_DB_PASSWORD, ROXIPAM_GIT_TOKEN, ROXIPAM_REPO,
ROXIPAM_REF, ROXIPAM_INSTALL_DIR. Flags win over environment variables.
USAGE
}

cleanup() {
    local d
    for d in "$TMPD" "$PUBD" "$OWND"; do
        if [ -n "$d" ] && [ -d "$d" ]; then
            rm -rf "$d"
        fi
    done
}

on_error() {
    local code=$?
    trap - ERR
    printf '\n%sERROR: the installer failed during: %s (exit %s)%s\n' "$C_RED" "${CURRENT_STEP:-startup}" "$code" "$C_OFF" >&2
    restore_on_failure
    exit "$code"
}

restore_on_failure() {
    trap - ERR
    if [ "${#STOPPED_UNITS[@]}" -gt 0 ]; then
        printf 'Starting the services it had stopped again: %s\n' "${STOPPED_UNITS[*]}" >&2
        systemctl start "${STOPPED_UNITS[@]}" >/dev/null 2>&1 || true
    fi
    if [ -n "$BACKUP_PATH" ]; then
        printf 'The database backup taken before this run is in %s\n' "$BACKUP_PATH" >&2
    fi
    printf 'Fix the cause and re-run the installer; it resumes safely.\n' >&2
}

# ---------------------------------------------------------------- helpers

ask() {
    local prompt=$1 default=${2:-} reply
    if [ -n "$default" ]; then
        printf '%s [%s]: ' "$prompt" "$default" >/dev/tty
    else
        printf '%s: ' "$prompt" >/dev/tty
    fi
    IFS= read -r reply </dev/tty || reply=""
    printf '%s' "${reply:-$default}"
}

ask_secret() {
    local prompt=$1 reply
    printf '%s: ' "$prompt" >/dev/tty
    IFS= read -rs reply </dev/tty || reply=""
    printf '\n' >/dev/tty
    printf '%s' "$reply"
}

ask_yn() {
    local prompt=$1 default=$2 reply hint="y/N"
    [ "$default" = "y" ] && hint="Y/n"
    while true; do
        printf '%s [%s]: ' "$prompt" "$hint" >/dev/tty
        IFS= read -r reply </dev/tty || reply=""
        reply=${reply:-$default}
        case "$reply" in
            [Yy]|[Yy][Ee][Ss]) return 0 ;;
            [Nn]|[Nn][Oo]) return 1 ;;
        esac
    done
}

rand_hex() { openssl rand -hex "$1"; }

rand_password() {
    local pw=""
    while [ "${#pw}" -lt 20 ]; do
        pw+=$(openssl rand -base64 24 | tr -d '+/=\n')
    done
    printf '%s' "${pw:0:20}"
}

valid_domain() {
    printf '%s' "$1" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
}

valid_ipv4() {
    printf '%s' "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
}

valid_ident() {
    printf '%s' "$1" | grep -Eq '^[A-Za-z0-9_]{1,32}$'
}

version_ge() {
    [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | sed -n 1p)" = "$2" ]
}

# Read KEY from a dotenv file (handles optional single or double quotes).
env_get() {
    local key=$1 file=$2 line val
    line=$(grep -E "^[[:space:]]*(export[[:space:]]+)?${key}=" "$file" 2>/dev/null | tail -n 1 || true)
    [ -n "$line" ] || return 1
    val=${line#*=}
    val=${val%$'\r'}
    if [[ "$val" == \"*\" && ${#val} -ge 2 ]]; then
        val=${val:1:${#val}-2}
        val=$(printf '%s' "$val" | sed -e 's/\\\(["$\\]\)/\1/g')
    elif [[ "$val" == \'*\' && ${#val} -ge 2 ]]; then
        val=${val:1:${#val}-2}
    else
        val=${val%%[[:space:]]#*}
        val=${val%"${val##*[![:space:]]}"}
    fi
    printf '%s' "$val"
}

# Encode a value for .env the way vlucas/phpdotenv reads it back: plain when
# safe, single quotes (literal) when possible, else double quotes with \ " $
# escaped.
dotenv_value() {
    local v=$1
    if printf '%s' "$v" | grep -Eq '^[A-Za-z0-9_./:@+=,%-]*$'; then
        printf '%s' "$v"
    elif [[ "$v" != *"'"* ]]; then
        printf "'%s'" "$v"
    else
        v=${v//\\/\\\\}
        v=${v//\"/\\\"}
        v=${v//\$/\\\$}
        printf '"%s"' "$v"
    fi
}

sha_of() { sha256sum "$1" | awk '{print $1}'; }

managed_sha() {
    [ -f "$MANAGED_DB" ] || return 0
    awk -v p="$1" '$2 == p {s=$1} END {if (s) print s}' "$MANAGED_DB"
}

managed_record() {
    local path=$1 sha=$2 tmp
    mkdir -p "$STATE_DIR"
    tmp=$(mktemp "$STATE_DIR/.managed.XXXXXX")
    if [ -f "$MANAGED_DB" ]; then
        awk -v p="$path" '$2 != p' "$MANAGED_DB" >"$tmp"
    fi
    if [ -n "$sha" ]; then
        printf '%s %s\n' "$sha" "$path" >>"$tmp"
    fi
    chmod 600 "$tmp"
    mv -f "$tmp" "$MANAGED_DB"
}

# install_managed PATH MODE SOURCE_FILE
# Writes a config file the installer owns. A file that is missing, or that is
# byte-identical to what the installer wrote last time, is (re)written. A file
# changed by hand (or written by someone else) is kept: the installer shows a
# diff, saves its own version under /etc/roxipam/proposed/ and moves on.
MANAGED_CHANGED=()
install_managed() {
    local path=$1 mode=$2 src=$3 owner=${4:-root:root} cur rec new
    new=$(sha_of "$src")
    if [ ! -e "$path" ]; then
        install -D -m "$mode" -o "${owner%%:*}" -g "${owner##*:}" "$src" "$path"
        managed_record "$path" "$new"
        MANAGED_CHANGED+=("$path|")
        ok "wrote $path"
        return 0
    fi
    cur=$(sha_of "$path")
    rec=$(managed_sha "$path")
    if [ "$cur" = "$new" ]; then
        managed_record "$path" "$new"
        info "${C_DIM}unchanged $path${C_OFF}"
        return 0
    fi
    if [ -n "$rec" ] && [ "$rec" = "$cur" ]; then
        local bak
        bak="$TMPD/rollback.$(printf '%s' "$path" | tr '/' '_')"
        cp -p "$path" "$bak"
        install -m "$mode" -o "${owner%%:*}" -g "${owner##*:}" "$src" "$path"
        managed_record "$path" "$new"
        MANAGED_CHANGED+=("$path|$bak")
        ok "updated $path (it had not been edited since the last install)"
        return 0
    fi
    mkdir -p "$PROPOSED_DIR"
    chmod 700 "$PROPOSED_DIR"
    local proposed
    proposed="$PROPOSED_DIR/$(printf '%s' "${path#/}" | tr '/' '_')"
    install -m 600 "$src" "$proposed"
    warn "kept $path: it differs from what this installer would write (edited by hand or not created by it). Proposed version: $proposed"
    diff -u --label "$path (current)" --label "$path (installer)" "$path" "$src" | sed -n '1,40p' | sed 's/^/        /' >&2 || true
}

rollback_managed() {
    local entry path bak
    for entry in "${MANAGED_CHANGED[@]}"; do
        path=${entry%%|*}
        bak=${entry#*|}
        if [ -n "$bak" ] && [ -f "$bak" ]; then
            cp -p "$bak" "$path"
            managed_record "$path" "$(sha_of "$path")"
        else
            rm -f "$path"
            managed_record "$path" ""
        fi
        info "rolled back $path"
    done
    MANAGED_CHANGED=()
}

state_save() {
    local tmp
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
    tmp=$(mktemp "$STATE_DIR/.install.XXXXXX")
    {
        echo "# Written by the ROXIPAM installer. No secrets live here; they are in the app's .env."
        local k
        for k in INSTALL_DIR DOMAIN TLS PHP_VERSION DB_MODE SOURCE LOCAL_DIR REPO REF TARBALL_URL DEPLOY_KEY \
                 PRIV_MODE PROVISIONING TAILNET ADMIN_USER ADMIN_EMAIL TLS_EMAIL \
                 ORIGIN DB_READY ADMIN_READY INSTALLED_AT UPDATED_AT; do
            printf 'S_%s=%q\n' "$k" "${!k-}"
        done
    } >"$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$STATE_FILE"
}

state_load() {
    [ -f "$STATE_FILE" ] || return 0
    [ "$(stat -c %u "$STATE_FILE")" = "0" ] || die "$STATE_FILE is not owned by root; refusing to read it"
    local line key val
    while IFS= read -r line; do
        case "$line" in
            S_*=*) key=${line%%=*}; val=${line#*=} ;;
            *) continue ;;
        esac
        printf -v "$key" '%s' "$(eval "printf '%s' $val")"
    done <"$STATE_FILE"
}

# Run a command as the owner of the code checkout (root on installer-made trees).
as_owner() {
    if [ "$CODE_OWNER" = "root" ]; then
        "$@"
    else
        runuser -u "$CODE_OWNER" -- "$@"
    fi
}

as_app() {
    runuser -u "$APP_USER" -- "$@"
}

gitc() {
    as_owner git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" "$@"
}

# Create an empty mode-600 file before any secret is written to it.
secret_file() {
    install -m 600 /dev/null "$1"
}

mysql_defaults_file() {
    local f="$TMPD/my.cnf"
    secret_file "$f"
    {
        echo "[client]"
        printf 'host=%s\n' "$DB_HOST"
        printf 'port=%s\n' "$DB_PORT"
        printf 'user=%s\n' "$DB_USER"
        printf 'password="%s"\n' "$(printf '%s' "$DB_PASS" | sed 's/\\/\\\\/g; s/"/\\"/g')"
    } >"$f"
    printf '%s' "$f"
}

# ---------------------------------------------------------------- arguments

parse_args() {
    ASSUME_YES=0
    OPT_INSTALL_DIR=${ROXIPAM_INSTALL_DIR:-}
    OPT_DOMAIN=${ROXIPAM_DOMAIN:-}
    OPT_ADMIN_USER=${ROXIPAM_ADMIN_USER:-}
    OPT_ADMIN_EMAIL=${ROXIPAM_ADMIN_EMAIL:-}
    OPT_ADMIN_PASSWORD=${ROXIPAM_ADMIN_PASSWORD:-}
    OPT_TLS=""
    OPT_TLS_EMAIL=""
    OPT_DB=""
    OPT_DB_HOST=""; OPT_DB_PORT=""; OPT_DB_NAME=""; OPT_DB_USER=""
    OPT_DB_PASSWORD=${ROXIPAM_DB_PASSWORD:-}
    OPT_PRIV=""
    OPT_PROVISIONING=""
    OPT_TAILNET=""
    OPT_SOURCE=""
    OPT_REPO=${ROXIPAM_REPO:-}
    OPT_REF=${ROXIPAM_REF:-}
    OPT_GIT_TOKEN=${ROXIPAM_GIT_TOKEN:-}
    OPT_DEPLOY_KEY=""
    OPT_TARBALL=""
    OPT_PHP=""
    OPT_NO_BACKUP=0
    OPT_BACKUP_DIR="/root"

    while [ $# -gt 0 ]; do
        case "$1" in
            --*=*) set -- "${1%%=*}" "${1#*=}" "${@:2}" ;;
        esac
        case "$1" in
            -y|--yes|--non-interactive) ASSUME_YES=1; shift ;;
            -h|--help) usage; exit 0 ;;
            --install-dir) need "$@"; OPT_INSTALL_DIR=$2; shift 2 ;;
            --php-version) need "$@"; OPT_PHP=$2; shift 2 ;;
            --no-backup) OPT_NO_BACKUP=1; shift ;;
            --backup-dir) need "$@"; OPT_BACKUP_DIR=$2; shift 2 ;;
            --domain) need "$@"; OPT_DOMAIN=$2; shift 2 ;;
            --admin-user) need "$@"; OPT_ADMIN_USER=$2; shift 2 ;;
            --admin-email) need "$@"; OPT_ADMIN_EMAIL=$2; shift 2 ;;
            --admin-password) need "$@"; OPT_ADMIN_PASSWORD=$2; shift 2 ;;
            --no-tls) OPT_TLS=no; shift ;;
            --tls) OPT_TLS=yes; shift ;;
            --tls-email) need "$@"; OPT_TLS_EMAIL=$2; shift 2 ;;
            --db) need "$@"; OPT_DB=$2; shift 2 ;;
            --db-host) need "$@"; OPT_DB_HOST=$2; shift 2 ;;
            --db-port) need "$@"; OPT_DB_PORT=$2; shift 2 ;;
            --db-name) need "$@"; OPT_DB_NAME=$2; shift 2 ;;
            --db-user) need "$@"; OPT_DB_USER=$2; shift 2 ;;
            --db-password) need "$@"; OPT_DB_PASSWORD=$2; shift 2 ;;
            --privileged-scans) need "$@"; OPT_PRIV=$2; shift 2 ;;
            --with-provisioning) OPT_PROVISIONING=yes; shift ;;
            --without-provisioning) OPT_PROVISIONING=no; shift ;;
            --with-tailnet-listener) OPT_TAILNET=yes; shift ;;
            --without-tailnet-listener) OPT_TAILNET=no; shift ;;
            --source) need "$@"; OPT_SOURCE=$2; shift 2 ;;
            --repo) need "$@"; OPT_REPO=$2; shift 2 ;;
            --ref) need "$@"; OPT_REF=$2; shift 2 ;;
            --git-token) need "$@"; OPT_GIT_TOKEN=$2; shift 2 ;;
            --deploy-key) need "$@"; OPT_DEPLOY_KEY=$2; shift 2 ;;
            --tarball-url) need "$@"; OPT_TARBALL=$2; shift 2 ;;
            *) die "unknown option: $1 (see --help)" ;;
        esac
    done

    # Secrets came in through the environment; keep them out of every child
    # process (git gets the token back only while it fetches).
    unset ROXIPAM_ADMIN_PASSWORD ROXIPAM_DB_PASSWORD ROXIPAM_GIT_TOKEN

    case "$OPT_PRIV" in ""|caps|sudo|off) ;; *) die "--privileged-scans must be caps, sudo or off" ;; esac
    case "$OPT_DB" in ""|local|external) ;; *) die "--db must be local or external" ;; esac
    case "$OPT_SOURCE" in ""|git|local|tarball) ;; *) die "--source must be git, local or tarball" ;; esac
    if [ -n "$OPT_TARBALL" ] && [ -z "$OPT_SOURCE" ]; then OPT_SOURCE=tarball; fi
}

need() {
    if [ $# -lt 2 ] || [ -z "$2" ]; then die "$1 needs a value"; fi
}

# ---------------------------------------------------------------- preflight

preflight() {
    step "Checking the system"
    [ "$(id -u)" = "0" ] || die "run as root (sudo bash install.sh ...)"
    [ -r /etc/os-release ] || die "cannot read /etc/os-release; unsupported OS"

    local os_id os_ver os_name
    os_id=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')
    os_ver=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"')
    os_name=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"')
    case "$os_id:$os_ver" in
        ubuntu:22.04) DISTRO_PHP=8.1 ;;
        ubuntu:24.04) DISTRO_PHP=8.3 ;;
        debian:12) DISTRO_PHP=8.2 ;;
        *) die "unsupported OS: ${os_name:-$os_id $os_ver}. This installer supports Ubuntu 22.04, Ubuntu 24.04 and Debian 12. Follow the manual bare-metal steps in the README on other systems." ;;
    esac
    OS_LABEL="${os_name:-$os_id $os_ver}"

    ARCH=$(uname -m)
    case "$ARCH" in
        x86_64|aarch64) ;;
        *) die "unsupported CPU architecture: $ARCH (supported: x86_64, aarch64)" ;;
    esac

    if [ ! -d /run/systemd/system ] || ! command -v systemctl >/dev/null 2>&1; then
        die "systemd is not running; the installer needs systemd to manage nginx, PHP-FPM, MariaDB and the workers"
    fi
    ok "$OS_LABEL ($ARCH)"

    INTERACTIVE=0
    if [ "$ASSUME_YES" = "0" ] && (: </dev/tty) 2>/dev/null; then
        INTERACTIVE=1
    fi

    SCRIPT_DIR=""
    local src=${BASH_SOURCE[0]:-}
    if [ -n "$src" ] && [ -f "$src" ]; then
        SCRIPT_DIR=$(cd "$(dirname "$src")" && pwd -P)
        if [ ! -f "$SCRIPT_DIR/composer.json" ] || [ ! -f "$SCRIPT_DIR/bin/worker.php" ]; then
            SCRIPT_DIR=""
        fi
    fi

    exec 9>/run/roxipam-install.lock
    flock -n 9 || die "another run of the installer is in progress"

    # TMPD (root, 700) holds everything secret. PUBD holds the non-secret PHP
    # helper www-data runs; OWND (owned by the code owner) holds git's askpass
    # helper and Composer's home when the checkout is not root's.
    TMPD=$(mktemp -d /tmp/roxipam-install.XXXXXX)
    chmod 700 "$TMPD"
    PUBD=$(mktemp -d /tmp/roxipam-helper.XXXXXX)
    chmod 755 "$PUBD"
}

# ---------------------------------------------------------------- settings

resolve_settings() {
    state_load

    INSTALL_DIR=${OPT_INSTALL_DIR:-${S_INSTALL_DIR:-/var/www/ipam}}
    INSTALL_DIR=${INSTALL_DIR%/}
    case "$INSTALL_DIR" in
        /*) ;;
        *) die "--install-dir must be an absolute path" ;;
    esac

    HAVE_ENV=0
    [ -f "$INSTALL_DIR/.env" ] && HAVE_ENV=1
    FRESH=$(( 1 - HAVE_ENV ))
    # ORIGIN: "installed" when this installer created the install (it may then
    # finish steps a failed first run left undone), "adopted" for an install
    # made by hand (never touch its database users, admin or config).
    ORIGIN=${S_ORIGIN:-}
    if [ "$FRESH" = "1" ]; then
        ORIGIN=installed
    elif [ -z "$ORIGIN" ]; then
        ORIGIN=adopted
    fi
    DB_READY=${S_DB_READY:-}
    ADMIN_READY=${S_ADMIN_READY:-}
    INSTALLED_AT=${S_INSTALLED_AT:-}

    MANAGED=0
    ADOPTED=0
    if [ "$ORIGIN" = "installed" ]; then MANAGED=1; else ADOPTED=1; fi

    DOMAIN=${OPT_DOMAIN:-${S_DOMAIN:-}}
    ADMIN_USER=${OPT_ADMIN_USER:-${S_ADMIN_USER:-admin}}
    ADMIN_EMAIL=${OPT_ADMIN_EMAIL:-${S_ADMIN_EMAIL:-}}
    TLS=${OPT_TLS:-${S_TLS:-}}
    TLS_EMAIL=${OPT_TLS_EMAIL:-${S_TLS_EMAIL:-}}
    DB_MODE=${OPT_DB:-${S_DB_MODE:-}}
    PRIV_MODE=${OPT_PRIV:-${S_PRIV_MODE:-}}
    PROVISIONING=${OPT_PROVISIONING:-${S_PROVISIONING:-no}}
    TAILNET=${OPT_TAILNET:-${S_TAILNET:-no}}
    REPO=${OPT_REPO:-${S_REPO:-}}
    REF=${OPT_REF:-${S_REF:-}}
    TARBALL_URL=${OPT_TARBALL:-${S_TARBALL_URL:-}}
    DEPLOY_KEY=${OPT_DEPLOY_KEY:-${S_DEPLOY_KEY:-}}

    # Existing installs: read what we need from the live .env.
    if [ "$HAVE_ENV" = "1" ]; then
        local env="$INSTALL_DIR/.env" app_url
        DB_HOST=$(env_get DB_HOST "$env" || echo 127.0.0.1)
        DB_PORT=$(env_get DB_PORT "$env" || echo 3306)
        DB_NAME=$(env_get DB_DATABASE "$env" || echo roxy_ipam)
        DB_USER=$(env_get DB_USERNAME "$env" || echo roxy_ipam)
        DB_PASS=$(env_get DB_PASSWORD "$env" || echo "")
        if [ -z "$DB_MODE" ]; then
            case "$DB_HOST" in
                127.0.0.1|localhost|::1) DB_MODE=local ;;
                *) DB_MODE=external ;;
            esac
        fi
        app_url=$(env_get APP_URL "$env" || echo "")
        if [ -z "$DOMAIN" ] && [ -n "$app_url" ]; then
            DOMAIN=$(printf '%s' "$app_url" | sed -E 's#^[a-z]+://##; s#[:/].*$##')
        fi
        if [ -z "$TLS" ]; then
            case "$app_url" in https://*) TLS=yes ;; *) TLS=no ;; esac
        fi
        if [ -z "$PRIV_MODE" ]; then
            local nmap_sudo nmap_bin
            nmap_sudo=$(env_get NMAP_SUDO "$env" || echo false)
            nmap_bin=$(command -v nmap || true)
            if [ "$nmap_sudo" = "true" ]; then
                PRIV_MODE=sudo
            elif [ -n "$nmap_bin" ] && command -v getcap >/dev/null 2>&1 && getcap "$(readlink -f "$nmap_bin")" 2>/dev/null | grep -q cap_net_raw; then
                PRIV_MODE=caps
            else
                PRIV_MODE=off
            fi
        fi
    fi
    PRIV_EXPLICIT=0
    if [ -n "$OPT_PRIV" ] || [ "$FRESH" = "1" ]; then PRIV_EXPLICIT=1; fi

    if [ "$FRESH" = "1" ]; then
        DB_MODE=${DB_MODE:-local}
        DB_HOST=${OPT_DB_HOST:-127.0.0.1}
        DB_PORT=${OPT_DB_PORT:-3306}
        DB_NAME=${OPT_DB_NAME:-roxy_ipam}
        DB_USER=${OPT_DB_USER:-roxy_ipam}
        DB_PASS=""
        PRIV_MODE=${PRIV_MODE:-caps}
        TLS=${TLS:-yes}
        if [ "$INTERACTIVE" = "1" ]; then
            prompt_fresh
        fi
        if [ "$DB_MODE" = "external" ]; then
            DB_PASS=${OPT_DB_PASSWORD:-$DB_PASS}
        fi
    fi
    TLS_EMAIL=${TLS_EMAIL:-$ADMIN_EMAIL}

    # Pick the code source. SOURCE (and LOCAL_DIR) are remembered for later
    # runs; RUN_SOURCE is what this run does, "inplace" meaning "no new code".
    local here
    here=$(readlink -f "$INSTALL_DIR" 2>/dev/null || echo "$INSTALL_DIR")
    LOCAL_DIR=${S_LOCAL_DIR:-}
    SOURCE=${OPT_SOURCE:-${S_SOURCE:-}}
    if [ -z "$SOURCE" ]; then
        if [ -d "$INSTALL_DIR/.git" ]; then
            SOURCE=git
        elif [ -n "$SCRIPT_DIR" ] && [ "$SCRIPT_DIR" != "$here" ]; then
            SOURCE=local
        elif [ -z "$SCRIPT_DIR" ]; then
            SOURCE=git
        fi
    fi
    RUN_SOURCE=${SOURCE:-inplace}
    if [ "$SOURCE" = "local" ]; then
        if [ -n "$SCRIPT_DIR" ] && [ "$SCRIPT_DIR" != "$here" ]; then
            LOCAL_DIR=$SCRIPT_DIR
        elif [ -z "$LOCAL_DIR" ] || [ "$LOCAL_DIR" = "$here" ] \
            || [ ! -f "$LOCAL_DIR/composer.json" ] || [ ! -f "$LOCAL_DIR/bin/worker.php" ]; then
            [ "$FRESH" = "0" ] || die "--source local needs the installer to be run from inside a ROXIPAM checkout"
            RUN_SOURCE=inplace
            warn "the checkout this install was copied from (${LOCAL_DIR:-unknown}) is gone; using the code already in $INSTALL_DIR"
        fi
    fi
    if [ "$RUN_SOURCE" = "tarball" ] && [ -z "$TARBALL_URL" ]; then
        die "--source tarball needs --tarball-url"
    fi
    if [ "$RUN_SOURCE" = "git" ]; then
        if [ -z "$REPO" ] && [ -d "$INSTALL_DIR/.git" ]; then
            REPO=$(git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" remote get-url origin 2>/dev/null || true)
        fi
        REPO=${REPO:-$ROXIPAM_DEFAULT_REPO}
        if [ -z "$REF" ] && [ -d "$INSTALL_DIR/.git" ]; then
            REF=$(git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" symbolic-ref --quiet --short HEAD 2>/dev/null || true)
        fi
        REF=${REF:-$ROXIPAM_DEFAULT_REF}
    fi

    # Validate.
    if [ "$FRESH" = "1" ]; then
        [ -n "$DOMAIN" ] || die "--domain is required for a first install (a hostname, or an IP address together with --no-tls)"
    fi
    if [ -n "$DOMAIN" ]; then
        DOMAIN=$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]')
        if ! valid_domain "$DOMAIN" && ! valid_ipv4 "$DOMAIN" && [ "$DOMAIN" != "localhost" ]; then
            die "invalid domain: $DOMAIN"
        fi
    fi
    if [ "$TLS" = "yes" ] && [ "$FRESH" = "1" ] && ! valid_domain "$DOMAIN"; then
        die "Let's Encrypt needs a real domain name; use --no-tls for an IP address or localhost"
    fi
    valid_ident "$DB_NAME" || die "invalid database name: $DB_NAME (letters, digits, underscore; max 32)"
    valid_ident "$DB_USER" || die "invalid database user: $DB_USER (letters, digits, underscore; max 32)"
    printf '%s' "$ADMIN_USER" | grep -Eq '^[A-Za-z0-9_.@-]{1,64}$' || die "invalid admin username: $ADMIN_USER"
    if [ -n "$OPT_ADMIN_PASSWORD" ] && [ "${#OPT_ADMIN_PASSWORD}" -lt 8 ]; then
        die "the admin password must be at least 8 characters"
    fi
    case "$DB_PASS$OPT_ADMIN_PASSWORD" in
        *$'\n'*|*$'\r'*) die "passwords cannot contain line breaks" ;;
    esac
    if [ "$FRESH" = "1" ] && [ "$DB_MODE" = "external" ] && [ -z "$DB_PASS" ]; then
        die "--db external needs --db-password (or ROXIPAM_DB_PASSWORD)"
    fi
    if [ -n "$DEPLOY_KEY" ] && [ ! -r "$DEPLOY_KEY" ]; then
        die "deploy key not readable: $DEPLOY_KEY"
    fi

    pick_php
}

prompt_fresh() {
    printf '\n%sNew ROXIPAM install%s (press Enter to accept the value in brackets)\n\n' "$C_BOLD" "$C_OFF" >/dev/tty
    local d
    d=$(hostname -f 2>/dev/null || hostname)
    DOMAIN=$(ask "Domain the panel is served on (or the server IP)" "${DOMAIN:-$d}")
    if valid_domain "$DOMAIN" && [ "$TLS" != "no" ]; then
        if ask_yn "Get a Let's Encrypt certificate for $DOMAIN (DNS must already point here)" y; then TLS=yes; else TLS=no; fi
    else
        TLS=no
    fi
    ADMIN_USER=$(ask "Admin username" "$ADMIN_USER")
    ADMIN_EMAIL=$(ask "Admin email (Let's Encrypt notices; optional)" "$ADMIN_EMAIL")
    if [ -z "$OPT_ADMIN_PASSWORD" ]; then
        local p1 p2
        while true; do
            p1=$(ask_secret "Admin password (empty = generate one)")
            [ -z "$p1" ] && break
            if [ "${#p1}" -lt 8 ]; then printf 'At least 8 characters, please.\n' >/dev/tty; continue; fi
            p2=$(ask_secret "Repeat the password")
            [ "$p1" = "$p2" ] && { OPT_ADMIN_PASSWORD=$p1; break; }
            printf 'The passwords do not match.\n' >/dev/tty
        done
    fi
    printf '\nDatabase:\n  1) install MariaDB on this server (recommended)\n  2) use an existing MySQL/MariaDB server\n' >/dev/tty
    local c
    c=$(ask "Choice" "$([ "$DB_MODE" = external ] && echo 2 || echo 1)")
    if [ "$c" = "2" ]; then
        DB_MODE=external
        DB_HOST=$(ask "  Host" "$DB_HOST")
        DB_PORT=$(ask "  Port" "$DB_PORT")
        DB_NAME=$(ask "  Database (must exist)" "$DB_NAME")
        DB_USER=$(ask "  User" "$DB_USER")
        if [ -z "$OPT_DB_PASSWORD" ]; then
            OPT_DB_PASSWORD=$(ask_secret "  Password")
        fi
    else
        DB_MODE=local
    fi
    printf '\nPrivileged scans (SYN, OS detection) for the local worker:\n  caps = file capabilities on nmap (recommended)\n  sudo = passwordless sudo for nmap only\n  off  = preset scans only\n' >/dev/tty
    while true; do
        PRIV_MODE=$(ask "Mode" "$PRIV_MODE")
        case "$PRIV_MODE" in caps|sudo|off) break ;; esac
    done
    if [ -z "$OPT_PROVISIONING" ]; then
        if ask_yn "Enable one-click domain provisioning from the panel (runs a root helper via sudo)" n; then PROVISIONING=yes; else PROVISIONING=no; fi
    fi
    if [ -z "$OPT_TAILNET" ] && command -v tailscale >/dev/null 2>&1; then
        if ask_yn "Tailscale is installed. Add an agent-only nginx listener on the tailnet IP" n; then TAILNET=yes; else TAILNET=no; fi
    fi
    printf '\n' >/dev/tty
    printf '  Domain:            %s (%s)\n' "$DOMAIN" "$([ "$TLS" = yes ] && echo "HTTPS via Let's Encrypt" || echo "HTTP only")" >/dev/tty
    printf '  Admin:             %s\n' "$ADMIN_USER" >/dev/tty
    printf '  Database:          %s\n' "$([ "$DB_MODE" = local ] && echo "local MariaDB" || echo "$DB_USER@$DB_HOST:$DB_PORT/$DB_NAME")" >/dev/tty
    printf '  Privileged scans:  %s\n' "$PRIV_MODE" >/dev/tty
    printf '  Provisioning:      %s\n  Tailnet listener:  %s\n  Install dir:       %s\n\n' "$PROVISIONING" "$TAILNET" "$INSTALL_DIR" >/dev/tty
    ask_yn "Install now" y || die "aborted"
}

pick_php() {
    local installed=""
    if [ -n "$OPT_PHP" ]; then
        PHP_VERSION=$OPT_PHP
    elif [ -n "${S_PHP_VERSION:-}" ]; then
        PHP_VERSION=$S_PHP_VERSION
    else
        installed=$( (dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'php*-fpm' 2>/dev/null || true) \
            | awk '$1 == "ii" {print $2}' | sed -n 's/^php\([0-9][0-9]*\.[0-9][0-9]*\)-fpm$/\1/p' | sort -V | tail -n 1)
        PHP_VERSION=${installed:-$DISTRO_PHP}
    fi
    printf '%s' "$PHP_VERSION" | grep -Eq '^[0-9]+\.[0-9]+$' || die "invalid PHP version: $PHP_VERSION"
    version_ge "$PHP_VERSION" 8.1 || die "PHP $PHP_VERSION is too old; ROXIPAM needs 8.1 or newer"
    PHP_BIN="/usr/bin/php$PHP_VERSION"
    PHP_FPM_UNIT="php$PHP_VERSION-fpm"
    PHP_FPM_SOCK="/run/php/php$PHP_VERSION-fpm.sock"
}

confirm_upgrade() {
    local cur=""
    if [ -d "$INSTALL_DIR/.git" ]; then
        cur=$(git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" rev-parse --short HEAD 2>/dev/null || true)
    fi
    step "Existing install found at $INSTALL_DIR${cur:+ (commit $cur)}"
    if [ "$ADOPTED" = "1" ]; then
        info "It was not set up by this installer. Its .env, nginx site and systemd units are left as they are;"
        info "the installer only updates the code, dependencies and schema, then restarts the services."
    fi
    case "$RUN_SOURCE" in
        git) info "Code: git $REPO @ $REF" ;;
        local) info "Code: local checkout $LOCAL_DIR" ;;
        tarball) info "Code: $TARBALL_URL" ;;
        inplace) info "Code: already in place (running from the install dir; no download)" ;;
    esac
    if [ "$INTERACTIVE" = "1" ]; then
        ask_yn "Upgrade it now (the database is backed up first)" y || die "aborted"
    fi
}

# ---------------------------------------------------------------- packages

install_packages() {
    step "Installing system packages (PHP $PHP_VERSION)"
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1
    apt-get update -qq
    if ! apt-cache show "php$PHP_VERSION-fpm" >/dev/null 2>&1; then
        die "php$PHP_VERSION-fpm is not available from your apt sources (choose another --php-version)"
    fi
    local pkgs=(nginx "php$PHP_VERSION-fpm" "php$PHP_VERSION-cli" "php$PHP_VERSION-mysql" "php$PHP_VERSION-curl"
                "php$PHP_VERSION-mbstring" "php$PHP_VERSION-xml"
                nmap mtr-tiny iputils-ping git unzip curl ca-certificates rsync openssl libcap2-bin sudo certbot)
    if command -v mysqld >/dev/null 2>&1 || command -v mariadbd >/dev/null 2>&1; then
        info "MySQL/MariaDB server present"
    elif [ "$DB_MODE" = "local" ]; then
        pkgs+=(mariadb-server mariadb-client)
    fi
    if ! command -v mysqldump >/dev/null 2>&1 && ! command -v mariadb-dump >/dev/null 2>&1; then
        pkgs+=(mariadb-client)
    fi
    case "$REPO" in
        git@*|ssh://*) pkgs+=(openssh-client) ;;
    esac
    # --no-upgrade: never bump packages that are already installed (upgrades of
    # nginx, MariaDB or PHP stay the admin's call).
    apt-get install -y -q --no-upgrade --no-install-recommends "${pkgs[@]}" >"$TMPD/apt.log" 2>&1 || {
        tail -n 30 "$TMPD/apt.log" >&2
        die "apt-get install failed"
    }
    ok "packages present"

    local ext missing=()
    for ext in pdo_mysql mysqli sockets curl mbstring json pcntl posix sodium simplexml ctype; do
        "$PHP_BIN" -r "exit(extension_loaded('$ext') ? 0 : 1);" || missing+=("$ext")
    done
    [ "${#missing[@]}" -eq 0 ] || die "PHP $PHP_VERSION is missing extensions: ${missing[*]}"
    ok "PHP $("$PHP_BIN" -r 'echo PHP_VERSION;') with the required extensions"

    systemctl enable --now "$PHP_FPM_UNIT" >/dev/null 2>&1 || die "could not start $PHP_FPM_UNIT"
    systemctl enable --now nginx >/dev/null 2>&1 || die "could not start nginx"
    if [ "$DB_MODE" = "local" ]; then
        local db_unit=mariadb
        systemctl cat mariadb.service >/dev/null 2>&1 || db_unit=mysql
        systemctl enable --now "$db_unit" >/dev/null 2>&1 || die "could not start $db_unit"
    fi
    ensure_composer
}

ensure_composer() {
    if command -v composer >/dev/null 2>&1; then
        COMPOSER_BIN=$(command -v composer)
        return 0
    fi
    info "installing Composer"
    local expected actual
    expected=$(curl -fsSL https://composer.github.io/installer.sig)
    curl -fsSL https://getcomposer.org/installer -o "$TMPD/composer-setup.php"
    actual=$("$PHP_BIN" -r "echo hash_file('sha384', '$TMPD/composer-setup.php');")
    if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then die "Composer installer checksum mismatch"; fi
    "$PHP_BIN" "$TMPD/composer-setup.php" --quiet --install-dir=/usr/local/bin --filename=composer
    COMPOSER_BIN=/usr/local/bin/composer
    ok "Composer installed at $COMPOSER_BIN"
}

# ---------------------------------------------------------------- database

db_check() {
    local f
    f=$(mysql_defaults_file)
    mysql --defaults-extra-file="$f" -N -e 'SELECT 1' "$DB_NAME" >/dev/null 2>&1
}

db_provision_local() {
    step "Creating the database"
    local sql="$TMPD/create.sql"
    secret_file "$sql"
    {
        printf "CREATE DATABASE IF NOT EXISTS \`%s\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n" "$DB_NAME"
        local h
        for h in localhost 127.0.0.1; do
            printf "CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';\n" "$DB_USER" "$h" "$DB_PASS"
            printf "GRANT ALL PRIVILEGES ON \`%s\`.* TO '%s'@'%s';\n" "$DB_NAME" "$DB_USER" "$h"
        done
        echo "FLUSH PRIVILEGES;"
    } >"$sql"
    mysql --protocol=socket -uroot <"$sql" || die "could not create the database as MariaDB root (unix socket)"
    rm -f "$sql"
    if ! db_check; then
        die "the database user '$DB_USER' exists with a different password. Drop it (DROP USER '$DB_USER'@'localhost', '$DB_USER'@'127.0.0.1') or put its password in $INSTALL_DIR/.env, then re-run"
    fi
    DB_READY=1
    state_save
    ok "database $DB_NAME and user $DB_USER ready"
}

db_backup() {
    if [ "$OPT_NO_BACKUP" = "1" ]; then
        warn "database backup skipped (--no-backup)"
        return 0
    fi
    db_check || die "cannot connect to the database with the credentials in $INSTALL_DIR/.env"
    local f tables dump
    f=$(mysql_defaults_file)
    tables=$(mysql --defaults-extra-file="$f" -N -e 'SHOW TABLES' "$DB_NAME" | wc -l)
    if [ "$tables" = "0" ]; then
        info "database is empty; nothing to back up"
        return 0
    fi
    step "Backing up the database"
    dump=$(command -v mariadb-dump || command -v mysqldump)
    BACKUP_PATH="$OPT_BACKUP_DIR/ipam-backup-$(date -u +%Y%m%d-%H%M%S)"
    (umask 077 && mkdir -p "$BACKUP_PATH")
    (umask 077 && "$dump" --defaults-extra-file="$f" --single-transaction --quick --routines --triggers \
        --no-tablespaces "$DB_NAME" >"$BACKUP_PATH/db.sql") || die "database dump failed"
    if [ -d "$INSTALL_DIR/.git" ]; then
        git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" rev-parse HEAD >"$BACKUP_PATH/code-commit.txt" 2>/dev/null || true
    fi
    ok "$BACKUP_PATH/db.sql ($(du -h "$BACKUP_PATH/db.sql" | cut -f1), $tables tables)"
}

# ---------------------------------------------------------------- code

fetch_code() {
    step "Fetching the code ($RUN_SOURCE)"
    mkdir -p "$(dirname "$INSTALL_DIR")"
    case "$RUN_SOURCE" in
        git) fetch_git ;;
        local) sync_tree "$LOCAL_DIR" "$LOCAL_DIR" ;;
        tarball) fetch_tarball ;;
        inplace) info "no source to fetch from; using the code already in $INSTALL_DIR" ;;
    esac
    if [ ! -f "$INSTALL_DIR/composer.json" ] || [ ! -f "$INSTALL_DIR/bin/worker.php" ]; then
        die "$INSTALL_DIR does not look like a ROXIPAM tree after fetching"
    fi
}

git_auth_env() {
    GIT_TERMINAL_PROMPT=0
    export GIT_TERMINAL_PROMPT
    if [ -n "$OPT_GIT_TOKEN" ]; then
        local askpass="$OWND/askpass.sh"
        cat >"$askpass" <<'EOF'
#!/bin/sh
case "$1" in
    Username*) printf '%s\n' x-access-token ;;
    *) printf '%s\n' "$ROXIPAM_GIT_TOKEN" ;;
esac
EOF
        chmod 700 "$askpass"
        chown "$CODE_OWNER" "$askpass"
        export ROXIPAM_GIT_TOKEN="$OPT_GIT_TOKEN" GIT_ASKPASS="$askpass"
    fi
    if [ -n "$DEPLOY_KEY" ]; then
        export GIT_SSH_COMMAND="ssh -i $DEPLOY_KEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
    fi
}

fetch_git() {
    git_auth_env
    local target
    if [ -d "$INSTALL_DIR/.git" ]; then
        local dirty
        dirty=$(gitc -c core.fileMode=false status --porcelain --untracked-files=no)
        if [ -n "$dirty" ]; then
            printf '%s\n' "$dirty" | sed 's/^/        /' >&2
            die "$INSTALL_DIR has local changes to tracked files (above). Commit or stash them (git -C $INSTALL_DIR stash), then re-run"
        fi
        if [ "$(gitc remote get-url origin 2>/dev/null || true)" != "$REPO" ]; then
            gitc remote set-url origin "$REPO" 2>/dev/null || gitc remote add origin "$REPO"
            info "origin set to $REPO"
        fi
        gitc config core.fileMode false
        [ -n "$DEPLOY_KEY" ] && gitc config core.sshCommand "$GIT_SSH_COMMAND"
        gitc fetch --quiet --tags --prune origin '+refs/heads/*:refs/remotes/origin/*' \
            || die "git fetch from $REPO failed (for a private repo pass --git-token or --deploy-key)"
    else
        if [ -e "$INSTALL_DIR" ] && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]; then
            die "$INSTALL_DIR exists, is not empty and is not a git checkout. Use --source local/tarball, or another --install-dir"
        fi
        git clone --quiet --no-checkout "$REPO" "$INSTALL_DIR" \
            || die "git clone of $REPO failed (for a private repo pass --git-token or --deploy-key)"
        gitc config core.fileMode false
        [ -n "$DEPLOY_KEY" ] && gitc config core.sshCommand "$GIT_SSH_COMMAND"
    fi

    if gitc rev-parse --verify --quiet "refs/remotes/origin/$REF^{commit}" >/dev/null; then
        target="origin/$REF"
    elif target=$(gitc rev-parse --verify --quiet "$REF^{commit}"); then
        :
    else
        die "ref '$REF' not found in $REPO"
    fi

    local branch
    branch=$(gitc symbolic-ref --quiet --short HEAD 2>/dev/null || true)
    if [ "$target" = "origin/$REF" ] && [ -f "$INSTALL_DIR/composer.json" ] && [ "$branch" = "$REF" ]; then
        gitc merge --quiet --ff-only "$target" \
            || die "cannot fast-forward $REF in $INSTALL_DIR (local commits?). Resolve it by hand, then re-run"
    elif [ "$target" = "origin/$REF" ]; then
        gitc checkout --quiet -B "$REF" "$target"
        gitc branch --quiet --set-upstream-to="origin/$REF" "$REF" >/dev/null 2>&1 || true
    else
        gitc checkout --quiet --detach "$target"
    fi
    unset ROXIPAM_GIT_TOKEN GIT_ASKPASS
    ok "$(gitc log -1 --format='%h %s' | cut -c1-90)"
}

fetch_tarball() {
    local tgz="$TMPD/src.tar.gz" stage="$TMPD/src" top
    local curl_args=(-fsSL --retry 3 -o "$tgz")
    if [ -n "$OPT_GIT_TOKEN" ]; then
        secret_file "$TMPD/auth.hdr"
        printf 'Authorization: Bearer %s\n' "$OPT_GIT_TOKEN" >"$TMPD/auth.hdr"
        curl_args+=(-H "@$TMPD/auth.hdr")
    fi
    curl "${curl_args[@]}" "$TARBALL_URL" || die "download failed: $TARBALL_URL"
    rm -f "$TMPD/auth.hdr"
    mkdir -p "$stage"
    tar -xzf "$tgz" -C "$stage" || die "cannot extract $TARBALL_URL (expected a .tar.gz)"
    top="$stage"
    if [ ! -f "$stage/composer.json" ]; then
        top=$(find "$stage" -mindepth 2 -maxdepth 2 -name composer.json -printf '%h\n' | head -n 1)
        [ -n "$top" ] || die "the tarball does not contain a ROXIPAM tree"
    fi
    sync_tree "$top" "$TARBALL_URL"
}

# Copy a source tree into INSTALL_DIR. Files the previous copy installed and the
# new one no longer has are removed; anything else (.env, vendor/, storage/,
# uploads, data/) is never touched.
sync_tree() {
    local src=$1 label=$2 manifest="$STATE_DIR/files.manifest" new="$TMPD/files.manifest"
    if [ -d "$INSTALL_DIR/.git" ]; then
        die "$INSTALL_DIR is a git checkout; upgrade it with --source git (the default for it)"
    fi
    if [ ! -f "$manifest" ] && [ -e "$INSTALL_DIR" ] && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ] && [ "$FRESH" = "1" ]; then
        die "$INSTALL_DIR exists and is not empty; pick another --install-dir"
    fi
    local excludes=(--exclude=/.git --exclude=/.env --exclude=/vendor --exclude=/storage/cache/*
                    --exclude=/storage/logs/* --exclude=/public/uploads/branding/* --exclude=/data)
    (cd "$src" && find . -path ./.git -prune -o -path ./vendor -prune -o -path ./data -prune \
        -o -path ./storage/cache -prune -o -path ./storage/logs -prune -o -path ./public/uploads/branding -prune \
        -o -name .env -prune -o -type f -print) | sed 's#^\./##' | sort >"$new"
    mkdir -p "$INSTALL_DIR"
    as_owner rsync -rlpt --chmod=go-w "${excludes[@]}" "$src/" "$INSTALL_DIR/"
    if [ -f "$manifest" ]; then
        local f removed=0
        while IFS= read -r f; do
            [ -n "$f" ] || continue
            rm -f -- "${INSTALL_DIR:?}/$f" && removed=$((removed + 1))
        done < <(comm -23 "$manifest" "$new")
        [ "$removed" -gt 0 ] && info "removed $removed file(s) the new version no longer ships"
    fi
    if [ "$CODE_OWNER" = "root" ]; then
        (cd "$INSTALL_DIR" && xargs -r -d '\n' chown -h root:root <"$new")
    fi
    mkdir -p "$STATE_DIR"
    install -m 600 "$new" "$manifest"
    ok "copied $(wc -l <"$new") files from $label"
}

composer_install() {
    step "Installing PHP dependencies"
    local home="$OWND/composer-home"
    as_owner mkdir -p "$home"
    as_owner env COMPOSER_HOME="$home" COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_NO_INTERACTION=1 \
        "$PHP_BIN" "$COMPOSER_BIN" install --working-dir="$INSTALL_DIR" --no-dev --optimize-autoloader \
        --no-interaction --no-progress --no-plugins --no-scripts >"$TMPD/composer.log" 2>&1 || {
        tail -n 30 "$TMPD/composer.log" >&2
        die "composer install failed"
    }
    ok "vendor/ up to date"
}

fix_permissions() {
    local d
    for d in storage storage/cache storage/logs public/uploads public/uploads/branding; do
        mkdir -p "$INSTALL_DIR/$d"
    done
    chown -R "$APP_USER:$APP_GROUP" "$INSTALL_DIR/storage" "$INSTALL_DIR/public/uploads"
    chmod -R u+rwX,g+rwX,o-w "$INSTALL_DIR/storage" "$INSTALL_DIR/public/uploads"
    if [ -f "$INSTALL_DIR/bin/provision-domain.sh" ]; then
        chmod 755 "$INSTALL_DIR/bin/provision-domain.sh"
    fi
    if [ -f "$INSTALL_DIR/.env" ]; then
        local mode
        mode=$(stat -c %a "$INSTALL_DIR/.env")
        if [ $(( 8#$mode & 8#007 )) -ne 0 ]; then
            if [ "$(stat -c %U "$INSTALL_DIR/.env")" != "$APP_USER" ] && [ "$(stat -c %G "$INSTALL_DIR/.env")" != "$APP_GROUP" ]; then
                chgrp "$APP_GROUP" "$INSTALL_DIR/.env"
            fi
            chmod g+r,o-rwx "$INSTALL_DIR/.env"
            warn ".env was readable by every user on the box (mode $mode); it is now $(stat -c '%a %U:%G' "$INSTALL_DIR/.env")"
        fi
        if ! runuser -u "$APP_USER" -- test -r "$INSTALL_DIR/.env"; then
            die "$APP_USER cannot read $INSTALL_DIR/.env; make it readable by the $APP_GROUP group (chgrp $APP_GROUP .env; chmod 640 .env)"
        fi
    fi
}

# ---------------------------------------------------------------- .env

write_env() {
    step "Writing $INSTALL_DIR/.env"
    local example="$INSTALL_DIR/.env.example" out="$TMPD/env.new" ov="$TMPD/env.overrides"
    [ -f "$example" ] || die "missing $example"
    local scheme=http
    [ "$TLS" = "yes" ] && [ -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ] && scheme=https
    if [ "$DB_MODE" = "local" ]; then
        DB_PASS=$(rand_hex 24)
    fi
    local nmap_path mtr_path ping_path
    nmap_path=$(command -v nmap || echo /usr/bin/nmap)
    mtr_path=$(command -v mtr || echo /usr/bin/mtr)
    ping_path=$(command -v ping || echo /bin/ping)
    secret_file "$ov"
    {
        printf 'APP_ENV\tproduction\n'
        printf 'APP_DEBUG\tfalse\n'
        printf 'APP_URL\t%s://%s\n' "$scheme" "$DOMAIN"
        printf 'SESSION_SECRET\t%s\n' "$(dotenv_value "$(rand_hex 32)")"
        printf 'DB_HOST\t%s\n' "$(dotenv_value "$DB_HOST")"
        printf 'DB_PORT\t%s\n' "$(dotenv_value "$DB_PORT")"
        printf 'DB_DATABASE\t%s\n' "$(dotenv_value "$DB_NAME")"
        printf 'DB_USERNAME\t%s\n' "$(dotenv_value "$DB_USER")"
        printf 'DB_PASSWORD\t%s\n' "$(dotenv_value "$DB_PASS")"
        printf 'NMAP_PATH\t%s\n' "$(dotenv_value "$nmap_path")"
        printf 'MTR_PATH\t%s\n' "$(dotenv_value "$mtr_path")"
        printf 'PING_PATH\t%s\n' "$(dotenv_value "$ping_path")"
        printf 'NMAP_SUDO\t%s\n' "$(dotenv_value "$([ "$PRIV_MODE" = sudo ] && echo true || echo false)")"
        printf 'SUDO_PATH\t%s\n' "$(dotenv_value "$(command -v sudo || echo /usr/bin/sudo)")"
        printf 'DEPLOY_SECRET_KEY\t%s\n' "$(dotenv_value "$(openssl rand -base64 32)")"
        printf 'PHP_CLI_PATH\t%s\n' "$(dotenv_value "$PHP_BIN")"
        printf 'CORS_ORIGINS\t%s://%s\n' "$scheme" "$DOMAIN"
        printf 'PROVISION_ENABLED\t%s\n' "$(dotenv_value "$([ "$PROVISIONING" = yes ] && echo true || echo false)")"
        printf 'PROVISION_WEBROOT\t%s\n' "$(dotenv_value "$INSTALL_DIR/public")"
        printf 'PROVISION_FPM\tunix:%s\n' "$PHP_FPM_SOCK"
        printf 'PROVISION_LE_EMAIL\t%s\n' "$(dotenv_value "$TLS_EMAIL")"
        printf 'PROVISION_HELPER\t%s\n' "$(dotenv_value "$INSTALL_DIR/bin/provision-domain.sh")"
    } >"$ov"
    (umask 077 && awk -F'\t' '
        NR == FNR { k = $1; v[k] = substr($0, length(k) + 2); order[++n] = k; next }
        {
            line = $0
            if (match(line, /^[A-Za-z_][A-Za-z0-9_]*=/)) {
                k = substr(line, 1, RLENGTH - 1)
                if (k in v) { print k "=" v[k]; done[k] = 1; next }
            }
            print line
        }
        END {
            extra = 0
            for (i = 1; i <= n; i++) {
                k = order[i]
                if (!(k in done)) {
                    if (!extra) { print ""; print "# Added by install.sh"; extra = 1 }
                    print k "=" v[k]
                }
            }
        }' "$ov" "$example" >"$out")
    rm -f "$ov"
    install -m 640 -o root -g "$APP_GROUP" "$out" "$INSTALL_DIR/.env"
    rm -f "$out"
    managed_record "$INSTALL_DIR/.env" "$(sha_of "$INSTALL_DIR/.env")"
    HAVE_ENV=1
    # shellcheck disable=SC2034 # saved by state_save through ${!k}
    INSTALLED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    state_save
    if [ "$DB_MODE" = "local" ]; then
        ok "secrets generated (SESSION_SECRET, DEPLOY_SECRET_KEY, DB password); mode 640 root:$APP_GROUP"
    else
        ok "secrets generated (SESSION_SECRET, DEPLOY_SECRET_KEY), DB credentials as given; mode 640 root:$APP_GROUP"
    fi
    info "back up DEPLOY_SECRET_KEY separately from DB dumps: losing it makes stored deploy credentials unreadable"
}

check_env_keys() {
    local env="$INSTALL_DIR/.env" example="$INSTALL_DIR/.env.example" missing=() k
    [ -f "$example" ] || return 0
    while IFS= read -r k; do
        grep -Eq "^[[:space:]]*(export[[:space:]]+)?${k}=" "$env" || missing+=("$k")
    done < <(sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' "$example")
    if [ "${#missing[@]}" -gt 0 ]; then
        warn ".env is kept as is; these keys from .env.example are not in it (defaults apply): ${missing[*]}"
    fi
    local app_url
    app_url=$(env_get APP_URL "$env" || true)
    if [ -n "$DOMAIN" ] && [ -n "$app_url" ] && [ "$(printf '%s' "$app_url" | sed -E 's#^[a-z]+://##; s#[:/].*$##')" != "$DOMAIN" ]; then
        warn "the nginx site is for $DOMAIN but .env has APP_URL=$app_url; update APP_URL if the domain changed"
    fi
    if [ -z "$(env_get DEPLOY_SECRET_KEY "$env" || true)" ]; then
        info "DEPLOY_SECRET_KEY is empty in .env (remembered deploy credentials and UI-managed Virtualizor servers are off)."
        info "To turn them on: php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;' and set it in .env."
    fi
    if [ "$PROVISIONING" = "yes" ] && [ "$(env_get PROVISION_ENABLED "$env" || true)" != "true" ]; then
        warn "provisioning is enabled in sudoers but .env has PROVISION_ENABLED != true; set it in .env to show the panel controls"
    fi
    if [ "$PRIV_EXPLICIT" = "1" ]; then
        local want
        want=$([ "$PRIV_MODE" = sudo ] && echo true || echo false)
        if [ "$(env_get NMAP_SUDO "$env" || echo false)" != "$want" ]; then
            warn "privileged scans are '$PRIV_MODE' but .env has NMAP_SUDO=$(env_get NMAP_SUDO "$env" || echo false); set NMAP_SUDO=$want in .env"
        fi
    fi
}

# Only case the installer edits an existing .env: it wrote the file itself,
# nobody changed it since, and a certificate now exists for an http:// APP_URL.
maybe_upgrade_app_url() {
    local env="$INSTALL_DIR/.env" cur
    [ "$TLS" = "yes" ] && [ -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ] || return 0
    cur=$(env_get APP_URL "$env" || true)
    [ "$cur" = "http://$DOMAIN" ] || return 0
    if [ "$(managed_sha "$env")" = "$(sha_of "$env")" ]; then
        sed -i "s#^APP_URL=http://$DOMAIN\$#APP_URL=https://$DOMAIN#; s#^CORS_ORIGINS=http://$DOMAIN\$#CORS_ORIGINS=https://$DOMAIN#" "$env"
        managed_record "$env" "$(sha_of "$env")"
        ok "APP_URL switched to https://$DOMAIN now that the certificate exists"
    else
        warn "a certificate now exists for $DOMAIN but .env (edited by hand) still has APP_URL=http://$DOMAIN; change it to https://$DOMAIN"
    fi
}

# ---------------------------------------------------------------- schema + admin

migrate() {
    # The app migrates itself on first use too; running it here first shows the
    # output and stops the install on an error.
    if [ "${1:-}" = "--schema-only" ]; then
        step "Creating the database schema"
    else
        step "Migrating the database schema"
    fi
    as_app "$PHP_BIN" "$INSTALL_DIR/database/migrate.php" "$@" >"$TMPD/migrate.log" 2>&1 || {
        cat "$TMPD/migrate.log" >&2
        die "database/migrate.php failed"
    }
    sed 's/^/    /' "$TMPD/migrate.log"
}

ADMIN_PASSWORD_SHOWN=""
setup_admin() {
    step "Creating the admin account"
    local pw helper="$PUBD/admin.php" generated=0
    pw=$OPT_ADMIN_PASSWORD
    if [ -z "$pw" ]; then
        pw=$(rand_password)
        generated=1
    fi
    cat >"$helper" <<'PHP'
<?php
declare(strict_types=1);
require $argv[1] . '/bootstrap.php';
use App\Support\Database;
$user = $argv[2];
$pw = rtrim((string) stream_get_contents(STDIN), "\r\n");
if (strlen($pw) < 8) { fwrite(STDERR, "password too short\n"); exit(1); }
$hash = password_hash($pw, PASSWORD_BCRYPT);
$email = ($argv[3] ?? '') !== '' ? $argv[3] : null;
$hasEmail = (bool) Database::get("SELECT 1 AS ok FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users' AND COLUMN_NAME = 'email'");
$row = Database::get('SELECT id FROM users WHERE username = ?', [$user]);
if ($row) {
    Database::run("UPDATE users SET password_hash = ?, role = 'admin' WHERE id = ?", [$hash, $row['id']]);
} else {
    Database::run("INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')", [$user, $hash]);
}
if ($hasEmail && $email !== null) {
    Database::run('UPDATE users SET email = ? WHERE username = ?', [$email, $user]);
}
if ($user !== 'admin') {
    // A default admin/admin account left by an older release keeps its role but
    // gets a password nobody knows. Releases before auto-setup (an older --ref)
    // also seed admin/admin whenever no 'admin' row exists, so for those one
    // must exist up front.
    $lock = password_hash(bin2hex(random_bytes(32)), PASSWORD_BCRYPT);
    $seed = Database::get("SELECT id, password_hash FROM users WHERE username = 'admin'");
    if ($seed && password_verify('admin', $seed['password_hash'])) {
        Database::run('UPDATE users SET password_hash = ? WHERE id = ?', [$lock, $seed['id']]);
        echo "locked the default 'admin' account\n";
    } elseif (!$seed && !class_exists('App\\Support\\Setup')) {
        Database::run("INSERT INTO users (username, password_hash, role) VALUES ('admin', ?, 'viewer')", [$lock]);
        echo "locked the default 'admin' account\n";
    }
}
echo "ok\n";
PHP
    chmod 644 "$helper"
    printf '%s\n' "$pw" | as_app "$PHP_BIN" "$helper" "$INSTALL_DIR" "$ADMIN_USER" "$ADMIN_EMAIL" >"$TMPD/admin.log" 2>&1 || {
        cat "$TMPD/admin.log" >&2
        die "could not create the admin account"
    }
    rm -f "$helper"
    if grep -q "locked the default" "$TMPD/admin.log"; then
        info "the 'admin' account had the default password or was missing on an older release; it now has a random password nobody knows"
    fi
    ADMIN_READY=1
    state_save
    if [ "$generated" = "1" ]; then
        ADMIN_PASSWORD_SHOWN=$pw
        # Printed now as well as in the summary, so a later failure cannot lose it.
        printf '    %sadmin password for %s: %s%s  (not stored anywhere; repeated in the summary)\n' \
            "$C_BOLD" "$ADMIN_USER" "$pw" "$C_OFF"
    else
        ADMIN_PASSWORD_SHOWN="(the password you supplied)"
    fi
    ok "admin account '$ADMIN_USER' ready"
}

check_default_admin() {
    local out
    # shellcheck disable=SC2016 # PHP source, expanded by PHP rather than the shell
    out=$(as_app "$PHP_BIN" -r '
        require $argv[1] . "/bootstrap.php";
        $r = App\Support\Database::get("SELECT password_hash FROM users WHERE username = ?", ["admin"]);
        echo ($r && password_verify("admin", $r["password_hash"])) ? "default" : "ok";
    ' "$INSTALL_DIR" 2>/dev/null || true)
    if [ "$out" = "default" ]; then
        warn "the 'admin' account still has the default password 'admin'; change it in the panel now"
    fi
}

# ---------------------------------------------------------------- privileges

setup_privileges() {
    step "Privileged scans: $PRIV_MODE"
    local nmap_real sudoers=/etc/sudoers.d/ipam-nmap hook=/etc/apt/apt.conf.d/99roxipam-nmap-caps
    nmap_real=$(readlink -f "$(command -v nmap)")
    if [ "$PRIV_EXPLICIT" = "0" ]; then
        info "keeping the current mode; pass --privileged-scans to change it"
    fi
    case "$PRIV_MODE" in
        caps)
            setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$nmap_real"
            printf 'DPkg::Post-Invoke { "if [ -x %s ]; then setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip %s || true; fi"; };\n' \
                "$nmap_real" "$nmap_real" >"$TMPD/hook"
            install_managed "$hook" 644 "$TMPD/hook"
            ok "$(getcap "$nmap_real")"
            if [ "$PRIV_EXPLICIT" = "1" ] && [ -f "$sudoers" ] && [ -n "$(managed_sha "$sudoers")" ]; then
                rm -f "$sudoers"; managed_record "$sudoers" ""
                info "removed $sudoers (sudo mode is off)"
            fi
            ;;
        sudo)
            printf '# Written by the ROXIPAM installer: lets the worker run nmap (only) as root.\n%s ALL=(root) NOPASSWD: %s\n' \
                "$APP_USER" "$nmap_real" >"$TMPD/sudoers"
            visudo -cqf "$TMPD/sudoers" || die "generated sudoers rule failed visudo -c"
            install_managed "$sudoers" 440 "$TMPD/sudoers"
            if [ "$PRIV_EXPLICIT" = "1" ] && getcap "$nmap_real" | grep -q cap_net_raw; then
                setcap -r "$nmap_real" || true
                info "removed file capabilities from nmap (sudo mode; never enable both)"
            fi
            if [ "$PRIV_EXPLICIT" = "1" ] && [ -f "$hook" ] && [ -n "$(managed_sha "$hook")" ]; then
                rm -f "$hook"; managed_record "$hook" ""
            fi
            ;;
        off)
            if [ "$PRIV_EXPLICIT" = "1" ]; then
                if getcap "$nmap_real" | grep -q cap_net_raw; then setcap -r "$nmap_real" || true; fi
                local f
                for f in "$sudoers" "$hook"; do
                    if [ -f "$f" ] && [ -n "$(managed_sha "$f")" ]; then rm -f "$f"; managed_record "$f" ""; fi
                done
            fi
            info "preset scans work; SYN/OS-detection custom options will report 'not root'"
            ;;
    esac
}

setup_provisioning() {
    local dest=/etc/sudoers.d/ipam-provision helper="$INSTALL_DIR/bin/provision-domain.sh"
    if [ "$PROVISIONING" != "yes" ]; then
        if [ "${OPT_PROVISIONING:-}" = "no" ] && [ -f "$dest" ] && [ -n "$(managed_sha "$dest")" ]; then
            rm -f "$dest"; managed_record "$dest" ""
            ok "domain provisioning sudoers rule removed"
        fi
        return 0
    fi
    step "Domain auto-provisioning"
    # www-data may run the helper as root, so nobody but root may be able to change it.
    local p=$helper
    while [ "$p" != "/" ]; do
        if [ "$(stat -c %u "$p")" != "0" ] || [ -n "$(find "$p" -maxdepth 0 -perm /022 2>/dev/null)" ]; then
            if [ ! -L "$p" ]; then
                die "$p must be owned by root and not group/world-writable before www-data may run $helper as root"
            fi
        fi
        p=$(dirname "$p")
    done
    sed "s#/var/www/ipam/bin/provision-domain.sh#$helper#; s#^www-data #$APP_USER #" \
        "$INSTALL_DIR/deploy/ipam-provision.sudoers" >"$TMPD/provision.sudoers"
    visudo -cqf "$TMPD/provision.sudoers" || die "provisioning sudoers rule failed visudo -c"
    install_managed "$dest" 440 "$TMPD/provision.sudoers"
    mkdir -p "$ACME_ROOT"
    ok "www-data may run only $helper as root"
}

# ---------------------------------------------------------------- systemd

render_units() {
    step "systemd units"
    local after="network-online.target"
    if [ "$DB_MODE" = "local" ]; then after="$after mariadb.service"; fi
    local caps_worker="" caps_ping
    # The bounding set must cover every capability in nmap's file caps
    # (setcap ...net_bind_service+eip): the kernel refuses to exec a binary
    # whose permitted file caps the bounding set would strip, and every scan
    # then fails with "nmap exited with code 127". sudo mode must not set
    # AmbientCapabilities at all (it implies NoNewPrivileges, which breaks sudo).
    # off: no ambient raw-socket capabilities for the worker or anything it
    # runs; the bounding set still lets ping use its own file capability.
    case "$PRIV_MODE" in
        caps) caps_worker=$'AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN\nCapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE' ;;
        off) caps_worker=$'CapabilityBoundingSet=CAP_NET_RAW' ;;
    esac
    caps_ping=$'AmbientCapabilities=CAP_NET_RAW\nCapabilityBoundingSet=CAP_NET_RAW'
    cat >"$TMPD/worker.service" <<EOF
# Written by the ROXIPAM installer. Local edits are kept on re-runs.
[Unit]
Description=ROXIPAM scan worker
After=$after
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
Group=$APP_GROUP
WorkingDirectory=$INSTALL_DIR
ExecStart=$PHP_BIN $INSTALL_DIR/bin/worker.php
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=30
${caps_worker}

[Install]
WantedBy=multi-user.target
EOF
    cat >"$TMPD/ping.service" <<EOF
# Written by the ROXIPAM installer. Local edits are kept on re-runs.
[Unit]
Description=ROXIPAM ping monitor
After=$after
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
Group=$APP_GROUP
WorkingDirectory=$INSTALL_DIR
ExecStart=$PHP_BIN $INSTALL_DIR/bin/ping-monitor.php
Restart=always
RestartSec=5
${caps_ping}

[Install]
WantedBy=multi-user.target
EOF
    install_managed "/etc/systemd/system/$WORKER_UNIT.service" 644 "$TMPD/worker.service"
    install_managed "/etc/systemd/system/$PING_UNIT.service" 644 "$TMPD/ping.service"
    systemctl daemon-reload
}

stop_workers() {
    local u
    for u in "$WORKER_UNIT" "$PING_UNIT"; do
        if systemctl is-active --quiet "$u"; then
            STOPPED_UNITS+=("$u")
        fi
    done
    if [ "${#STOPPED_UNITS[@]}" -gt 0 ]; then
        step "Stopping ${STOPPED_UNITS[*]} for the upgrade"
        systemctl stop "${STOPPED_UNITS[@]}"
        ok "stopped (in-flight scans were given up to 30 s to finish)"
    fi
}

start_services() {
    step "Starting services (after the migration)"
    systemctl restart "$PHP_FPM_UNIT"
    ok "$PHP_FPM_UNIT restarted"
    local u
    for u in "$WORKER_UNIT" "$PING_UNIT"; do
        if [ "$FRESH" = "1" ] || [ "$MANAGED_UNIT_NEW" = "1" ]; then
            systemctl enable "$u" >/dev/null 2>&1
        fi
        if [ "$FRESH" = "1" ] || systemctl is-enabled --quiet "$u" 2>/dev/null || [[ " ${STOPPED_UNITS[*]} " == *" $u "* ]]; then
            systemctl restart "$u"
            ok "$u restarted"
        else
            info "$u is disabled; left alone"
        fi
    done
    STOPPED_UNITS=()
    systemctl reload nginx
}

# ---------------------------------------------------------------- nginx + TLS

nginx_php_location() {
    cat <<EOF
    location ~ \.php\$ {
        fastcgi_split_path_info ^(.+\.php)(/.+)\$;
        fastcgi_pass unix:$PHP_FPM_SOCK;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param PHP_VALUE "upload_max_filesize = 100M \n post_max_size=100M";
        fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;
        fastcgi_param HTTP_PROXY "";
        fastcgi_intercept_errors off;
        fastcgi_buffer_size 16k;
        fastcgi_buffers 4 16k;
        fastcgi_connect_timeout 300;
        fastcgi_send_timeout 300;
        fastcgi_read_timeout 300;
    }
EOF
}

nginx_app_body() {
    cat <<EOF
    root $INSTALL_DIR/public;
    index index.php;

    access_log /var/log/nginx/ipam.app-access.log;
    error_log  /var/log/nginx/ipam.app-error.log error;

    client_max_body_size 100m;
    client_body_timeout 120s;
    sendfile off;

    location ^~ /.well-known/acme-challenge/ {
        root $ACME_ROOT;
        default_type text/plain;
    }

    location /assets/ {
        alias $INSTALL_DIR/public/assets/;
        expires 7d;
        add_header Cache-Control "public";
        access_log off;
    }

    location / {
        try_files \$uri \$uri/ /index.php?\$query_string;
    }

$(nginx_php_location)

    location ~ /\.(?!well-known/) {
        deny all;
    }
EOF
}

render_site() {
    local out=$1 v6="" cert="/etc/letsencrypt/live/$DOMAIN"
    [ -f /proc/net/if_inet6 ] && v6=1
    {
        echo "# Written by the ROXIPAM installer. Local edits are kept on re-runs."
        if [ "$SITE_MODE" = "setup" ]; then
            # Until the real admin exists the app is not served at all: its
            # first-run page would let whoever reaches it first create the admin.
            cat <<EOF
server {
    listen 80;
${v6:+    listen [::]:80;
}    server_name $DOMAIN;

    location ^~ /.well-known/acme-challenge/ {
        root $ACME_ROOT;
        default_type text/plain;
    }

    location / {
        return 503;
    }
}
EOF
        elif [ "$TLS" = "yes" ] && [ -f "$cert/fullchain.pem" ]; then
            cat <<EOF
server {
    listen 80;
${v6:+    listen [::]:80;
}    server_name $DOMAIN;

    location ^~ /.well-known/acme-challenge/ {
        root $ACME_ROOT;
        default_type text/plain;
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}

server {
    listen 443 ssl http2;
${v6:+    listen [::]:443 ssl http2;
}    server_name $DOMAIN;

    ssl_certificate $cert/fullchain.pem;
    ssl_certificate_key $cert/privkey.pem;
    ssl_session_cache shared:SSL:10m;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;

$(nginx_app_body)
}
EOF
        else
            cat <<EOF
server {
    listen 80;
${v6:+    listen [::]:80;
}    server_name $DOMAIN;

$(nginx_app_body)
}
EOF
        fi
    } >"$out"
}

render_tailnet_site() {
    local out=$1 ip=$2
    cat >"$out" <<EOF
# Written by the ROXIPAM installer: agent API only, on this host's tailnet address.
server {
    listen $ip:80;
    server_name _;

    root $INSTALL_DIR/public;

    access_log /var/log/nginx/ipam.agent-tailnet-access.log;
    error_log  /var/log/nginx/ipam.agent-tailnet-error.log error;

    client_max_body_size 8m;

    location ^~ /api/agent/ {
        fastcgi_pass unix:$PHP_FPM_SOCK;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME \$document_root/index.php;
        fastcgi_param SCRIPT_NAME /index.php;
        fastcgi_param HTTP_PROXY "";
        fastcgi_read_timeout 300;
    }

    location / {
        return 404;
    }
}
EOF
}

nginx_enable() {
    local name=$1
    if [ -d /etc/nginx/sites-enabled ] && [ ! -e "/etc/nginx/sites-enabled/$name" ]; then
        ln -s "/etc/nginx/sites-available/$name" "/etc/nginx/sites-enabled/$name"
        MANAGED_CHANGED+=("/etc/nginx/sites-enabled/$name|")
    fi
}

nginx_test_or_rollback() {
    if ! nginx -t >"$TMPD/nginx-t.log" 2>&1; then
        cat "$TMPD/nginx-t.log" >&2
        rollback_managed
        if nginx -t >/dev/null 2>&1; then systemctl reload nginx || true; fi
        die "nginx -t failed with the new config; the installer's changes were rolled back"
    fi
    MANAGED_CHANGED=()
}

configure_nginx() {
    if [ "$SITE_MODE" = "setup" ]; then
        step "nginx (setup mode: only the ACME challenge is served until the admin exists)"
    else
        step "nginx"
    fi
    mkdir -p "$ACME_ROOT"
    if [ "$FRESH" = "1" ] && [ -L /etc/nginx/sites-enabled/default ] \
        && [ "$(readlink -f /etc/nginx/sites-enabled/default)" = "/etc/nginx/sites-available/default" ]; then
        rm -f /etc/nginx/sites-enabled/default
        info "disabled the stock nginx 'default' site (sites-available/default is untouched)"
    fi
    if [ -n "$DOMAIN" ]; then
        render_site "$TMPD/site.conf"
        if [ "$ADOPTED" = "1" ] && [ ! -e "/etc/nginx/sites-available/$NGINX_SITE" ]; then
            info "this install's nginx config is not at sites-available/$NGINX_SITE; leaving nginx as it is"
        else
            install_managed "/etc/nginx/sites-available/$NGINX_SITE" 644 "$TMPD/site.conf"
            nginx_enable "$NGINX_SITE"
        fi
    else
        warn "no domain known for this install; the nginx site was not rendered (pass --domain)"
    fi

    local tail_dest="/etc/nginx/sites-available/$NGINX_TAILNET_SITE"
    if [ "$TAILNET" = "yes" ]; then
        local ip=""
        if command -v tailscale >/dev/null 2>&1; then
            ip=$(tailscale ip -4 2>/dev/null | sed -n 1p || true)
        fi
        if valid_ipv4 "$ip"; then
            render_tailnet_site "$TMPD/tailnet.conf" "$ip"
            install_managed "$tail_dest" 644 "$TMPD/tailnet.conf"
            nginx_enable "$NGINX_TAILNET_SITE"
            printf '# Written by the ROXIPAM installer: bind the tailnet listener after tailscaled is up.\n[Unit]\nAfter=tailscaled.service\nWants=tailscaled.service\n' >"$TMPD/nginx-dropin"
            install_managed /etc/systemd/system/nginx.service.d/roxipam-tailnet.conf 644 "$TMPD/nginx-dropin"
            systemctl daemon-reload
            TAILNET_IP=$ip
        else
            warn "--with-tailnet-listener: no tailnet IPv4 from 'tailscale ip -4' (is tailscale up?); listener skipped, re-run once it is"
        fi
    elif [ "${OPT_TAILNET:-}" = "no" ] && [ -n "$(managed_sha "$tail_dest")" ]; then
        rm -f "/etc/nginx/sites-enabled/$NGINX_TAILNET_SITE"
        info "tailnet listener disabled (left in sites-available)"
    fi

    nginx_test_or_rollback
    systemctl reload nginx
    ok "nginx config OK"
}

obtain_certificate() {
    [ "$TLS" = "yes" ] || return 0
    [ -n "$DOMAIN" ] && valid_domain "$DOMAIN" || return 0
    if [ -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
        info "certificate for $DOMAIN already present (certbot's timer renews it)"
        return 0
    fi
    step "Let's Encrypt certificate for $DOMAIN"
    # nginx reloads asynchronously: wait until this vhost answers the HTTP-01
    # path locally before asking Let's Encrypt to fetch it.
    local probe served=""
    probe=$(rand_hex 16)
    mkdir -p "$ACME_ROOT/.well-known/acme-challenge"
    printf '%s\n' "$probe" >"$ACME_ROOT/.well-known/acme-challenge/$probe"
    for _ in $(seq 1 20); do
        served=$(curl -s --max-time 3 --resolve "$DOMAIN:80:127.0.0.1" "http://$DOMAIN/.well-known/acme-challenge/$probe" || true)
        [ "$served" = "$probe" ] && break
        sleep 0.5
    done
    rm -f "$ACME_ROOT/.well-known/acme-challenge/$probe"
    if [ "$served" != "$probe" ]; then
        warn "nginx does not serve $ACME_ROOT for http://$DOMAIN/.well-known/acme-challenge/ locally; skipping certbot. The site runs on HTTP; fix nginx and re-run the installer"
        return 0
    fi
    local email_args=(--register-unsafely-without-email)
    [ -n "$TLS_EMAIL" ] && email_args=(--email "$TLS_EMAIL")
    if certbot certonly --webroot -w "$ACME_ROOT" -d "$DOMAIN" --non-interactive --agree-tos \
        "${email_args[@]}" --keep-until-expiring --deploy-hook "systemctl reload nginx" >"$TMPD/certbot.log" 2>&1; then
        ok "certificate issued"
        render_site "$TMPD/site.conf"
        install_managed "/etc/nginx/sites-available/$NGINX_SITE" 644 "$TMPD/site.conf"
        nginx_test_or_rollback
        systemctl reload nginx
    else
        tail -n 15 "$TMPD/certbot.log" | sed 's/^/        /' >&2
        warn "certbot could not get a certificate for $DOMAIN (DNS must point here and port 80 be reachable). The site runs on HTTP; re-run the installer to retry"
    fi
}

# ---------------------------------------------------------------- verify + summary

health_check() {
    step "Health check"
    local code="" url resolve=()
    if [ -n "$DOMAIN" ] && [ "$TLS" = "yes" ] && [ -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
        url="https://$DOMAIN/login"
        resolve=(--resolve "$DOMAIN:443:127.0.0.1" -k)
    else
        url="http://${DOMAIN:-127.0.0.1}/login"
        resolve=(--resolve "${DOMAIN:-127.0.0.1}:80:127.0.0.1")
    fi
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "${resolve[@]}" "$url" || true)
        [ "$code" = "200" ] && break
        sleep 1
    done
    if [ "$code" = "200" ]; then ok "GET $url -> 200"; else warn "GET $url returned ${code:-no answer} (check /var/log/nginx/ipam.app-error.log)"; fi
    local u
    for u in "$WORKER_UNIT" "$PING_UNIT" "$PHP_FPM_UNIT" nginx; do
        if systemctl is-active --quiet "$u"; then ok "$u active"; else warn "$u is not active (journalctl -u $u)"; fi
    done
}

summary() {
    local scheme=http
    [ "$TLS" = "yes" ] && [ -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ] && scheme=https
    printf '\n%s==================== ROXIPAM is ready ====================%s\n' "$C_GREEN" "$C_OFF"
    printf '  URL:          %s://%s/\n' "$scheme" "${DOMAIN:-<this server>}"
    if [ -n "$ADMIN_PASSWORD_SHOWN" ]; then
        printf '  Admin user:   %s\n' "$ADMIN_USER"
        printf '  Password:     %s\n' "$ADMIN_PASSWORD_SHOWN"
        if [[ "$ADMIN_PASSWORD_SHOWN" != "(the password you supplied)" ]]; then
            printf '                %sshown only this once; it is not stored anywhere%s\n' "$C_YELLOW" "$C_OFF"
        fi
    fi
    printf '  Config:       %s/.env (secrets; mode 640, root:%s)\n' "$INSTALL_DIR" "$APP_GROUP"
    printf '  Installer:    %s (no secrets)\n' "$STATE_FILE"
    [ -n "$BACKUP_PATH" ] && printf '  DB backup:    %s/db.sql\n' "$BACKUP_PATH"
    [ -n "${TAILNET_IP:-}" ] && printf '  Agent API:    http://%s/api/agent/ (tailnet only)\n' "$TAILNET_IP"
    printf '  Services:     %s, %s, %s, nginx\n' "$WORKER_UNIT" "$PING_UNIT" "$PHP_FPM_UNIT"
    local runner="sudo bash $INSTALL_DIR/install.sh"
    [ -f "$INSTALL_DIR/install.sh" ] || runner="sudo bash install.sh"
    case "$SOURCE" in
        local)
            if [ -d "$LOCAL_DIR/.git" ]; then
                printf '  Update:       cd %s && git pull && sudo ./install.sh --yes\n' "$LOCAL_DIR"
            else
                printf '  Update:       refresh %s, then: sudo bash %s/install.sh --yes\n' "$LOCAL_DIR" "$LOCAL_DIR"
            fi ;;
        tarball) printf '  Update:       %s --yes --tarball-url <new release .tar.gz>\n' "$runner" ;;
        *) printf '  Update:       %s --yes   (same source and ref as this run)\n' "$runner" ;;
    esac
    printf '                re-running is the upgrade: it backs up the DB, migrates, then restarts\n'
    if [ "${#NOTICES[@]}" -gt 0 ]; then
        printf '\n  %sNotices:%s\n' "$C_YELLOW" "$C_OFF"
        local n
        for n in "${NOTICES[@]}"; do printf '   - %s\n' "$n"; done
    fi
    printf '\n'
}

# ---------------------------------------------------------------- main

main() {
    parse_args "$@"
    trap cleanup EXIT
    trap on_error ERR
    preflight
    resolve_settings

    # Code is fetched as the user that owns the existing tree (root for trees this
    # installer creates), so a hand-made checkout keeps its ownership.
    CODE_OWNER=root
    if [ "$FRESH" = "0" ] && [ -e "$INSTALL_DIR/composer.json" ]; then
        CODE_OWNER=$(stat -c %U "$INSTALL_DIR/composer.json")
        id -u "$CODE_OWNER" >/dev/null 2>&1 || CODE_OWNER=root
    fi
    OWND=$(mktemp -d /tmp/roxipam-owner.XXXXXX)
    chmod 700 "$OWND"
    chown "$CODE_OWNER" "$OWND"

    if [ "$FRESH" = "1" ]; then
        step "Installing ROXIPAM into $INSTALL_DIR"
        info "domain $DOMAIN, TLS $TLS, database $DB_MODE, privileged scans $PRIV_MODE, provisioning $PROVISIONING, tailnet listener $TAILNET"
    else
        confirm_upgrade
    fi

    install_packages

    if [ "$FRESH" = "0" ]; then
        if [ "$DB_MODE" = "local" ] && [ "$MANAGED" = "1" ] && [ "$DB_READY" != "1" ]; then
            db_provision_local
        fi
        db_backup
        stop_workers
    fi

    fetch_code
    composer_install

    MANAGED_UNIT_NEW=0
    SITE_MODE=app
    if [ "$FRESH" = "1" ] || { [ "$MANAGED" = "1" ] && [ "$ADMIN_READY" != "1" ]; }; then
        SITE_MODE=setup
    fi
    if [ "$FRESH" = "1" ] || [ "$MANAGED" = "1" ]; then
        # nginx first so certbot's HTTP-01 challenge can be answered and APP_URL
        # in .env matches the outcome.
        configure_nginx
        obtain_certificate
    fi

    if [ "$FRESH" = "1" ]; then
        write_env
        if [ "$DB_MODE" = "local" ]; then
            db_provision_local
        else
            db_check || die "cannot connect to $DB_USER@$DB_HOST:$DB_PORT/$DB_NAME (with --db external it must exist already). Fix the DB_* values in $INSTALL_DIR/.env, then re-run"
            DB_READY=1
        fi
    else
        check_env_keys
        maybe_upgrade_app_url
    fi
    fix_permissions

    if [ "$FRESH" = "1" ] || { [ "$MANAGED" = "1" ] && [ "$ADMIN_READY" != "1" ]; } || [ -n "$OPT_ADMIN_PASSWORD" ]; then
        # Migrations never create a user, so the admin made here is the only
        # one; nginx serves nothing but the ACME challenge until it exists.
        # Schema, admin, then the seeding run: releases before auto-setup seed
        # admin/admin when no admin row exists. An explicit password on a re-run
        # (re)sets that account: the way back in when it was lost.
        migrate --schema-only
        setup_admin
        migrate
    else
        migrate
        check_default_admin
    fi
    if [ "$SITE_MODE" = "setup" ]; then
        SITE_MODE=app
        configure_nginx
    fi

    setup_privileges
    setup_provisioning
    [ -e "/etc/systemd/system/$WORKER_UNIT.service" ] || MANAGED_UNIT_NEW=1
    render_units
    if [ "$FRESH" = "0" ] && [ "$MANAGED" != "1" ]; then
        configure_nginx
    fi
    start_services

    # shellcheck disable=SC2034 # saved by state_save through ${!k}
    UPDATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    state_save
    health_check
    summary
}

main "$@"
