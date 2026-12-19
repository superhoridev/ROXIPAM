#!/usr/bin/env bash
#
# ROXIPAM installer, upgrader, repair and uninstall tool.
#
#   sudo bash install.sh                      # interactive menus (whiptail, or plain prompts)
#   sudo bash install.sh --yes --domain ipam.example.com --admin-email you@example.com
#   sudo bash install.sh --yes                # re-run on an installed box = upgrade
#   curl -fsSL <raw url>/install.sh | sudo bash   # also interactive: answers come from /dev/tty
#
# Run `bash install.sh --help` for every option, and see docs/reference/installer.md.
# Supported: Ubuntu 22.04/24.04 and Debian 12 on x86_64 or aarch64, with systemd.
#
# This is deliberately one self-contained file: the curl one-liner fetches only
# this file, so nothing here may source a sibling script.

set -Eeuo pipefail
umask 022

readonly ROXIPAM_DEFAULT_REPO="https://github.com/superhoridev/ROXIPAM.git"
readonly ROXIPAM_DEFAULT_REF="main"
readonly ROXIPAM_DOCS_URL="https://github.com/superhoridev/ROXIPAM/tree/main/docs"
readonly STATE_DIR="/etc/roxipam"
readonly STATE_FILE="$STATE_DIR/install.conf"
readonly MANAGED_DB="$STATE_DIR/managed.sha256"
readonly PROPOSED_DIR="$STATE_DIR/proposed"
readonly LOG_DIR="/var/log"
readonly APP_USER="www-data"
readonly APP_GROUP="www-data"
readonly ACME_ROOT="/var/www/certbot"
readonly NGINX_SITE="ipam"
readonly NGINX_TAILNET_SITE="ipam-agent-tailnet"
readonly WORKER_UNIT="ipam-worker"
readonly PING_UNIT="ipam-ping-monitor"
readonly CONSOLE_UNIT="ipam-console-relay"

# Exit codes (documented in docs/reference/installer.md).
readonly EXIT_OK=0 EXIT_FAIL=1 EXIT_PREFLIGHT=2 EXIT_CANCELLED=3

# Answers: the non-secret settings saved in install.conf and accepted by --answers.
readonly ANSWER_KEYS=(INSTALL_DIR DOMAIN TLS TLS_EMAIL ADMIN_USER ADMIN_EMAIL ORG_NAME DB_MODE DB_HOST DB_PORT
                      DB_NAME DB_USER PRIV_MODE PROVISIONING TAILNET PHP_VERSION SOURCE REPO REF TARBALL_URL DEPLOY_KEY)
# Bookkeeping kept in install.conf next to the answers.
readonly STATUS_KEYS=(LOCAL_DIR ORIGIN DB_READY ADMIN_READY INSTALLED_AT UPDATED_AT UNINSTALLED_AT)

if [ -t 1 ]; then
    C_BOLD=$'\e[1m'; C_GREEN=$'\e[32m'; C_YELLOW=$'\e[33m'; C_RED=$'\e[31m'; C_DIM=$'\e[2m'; C_OFF=$'\e[0m'
else
    C_BOLD=''; C_GREEN=''; C_YELLOW=''; C_RED=''; C_DIM=''; C_OFF=''
fi
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
    *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) MARK_OK="✓"; MARK_FAIL="✗"; MARK_NOW="➜" ;;
    *) MARK_OK="+"; MARK_FAIL="x"; MARK_NOW=">" ;;
esac

NOTICES=()
TMPD=""
OWND=""
STOPPED_UNITS=()
BACKUP_PATH=""
CURRENT_STEP=""
FAIL_CMD=""
LOG_FILE=""
TEE_PIDS=()
UI="none"            # none (--yes / no terminal), plain (prompts), whiptail (menus)
UI_REPLY=""
INTERACTIVE=0
STEP_NO=0
STEP_TOTAL=0
PLAN_ONLY=0
PLAN=()
DONE_STEPS=()
GAUGE_ON=0
GAUGE_PID=""
RUNNING=0
ADMIN_PASSWORD_SHOWN=""
ADMIN_PASSWORD_GENERATED=0
RUN_TS=$(date -u +%Y%m%d-%H%M%S)

# step: a numbered top-level step of the run (see phase()).
step() {
    CURRENT_STEP="$*"
    STEP_NO=$((STEP_NO + 1))
    [ "$STEP_NO" -le "$STEP_TOTAL" ] || STEP_TOTAL=$STEP_NO
    printf '\n%s==> [%d/%d] %s%s\n' "$C_BOLD" "$STEP_NO" "$STEP_TOTAL" "$*" "$C_OFF"
    gauge_update
}
# section: an unnumbered heading outside the run (checks, plans).
section() { printf '\n%s==> %s%s\n' "$C_BOLD" "$*" "$C_OFF"; }
info() { printf '    %s\n' "$*"; }
ok()   { printf '    %s%s%s %s\n' "$C_GREEN" "$MARK_OK" "$C_OFF" "$*"; }
warn() { printf '    %s! %s%s\n' "$C_YELLOW" "$*" "$C_OFF" >&2; NOTICES+=("$*"); }
die()  { fatal "$*" "$FAIL_CMD" "$EXIT_FAIL"; }

# phase TITLE FUNCTION [ARGS...]: one numbered step of a run. The run functions
# are executed twice: first with PLAN_ONLY=1, which only records the titles
# (for the step count, the progress gauge and --dry-run), then for real.
# Anything with a side effect must therefore sit inside a phase (or quiet).
phase() {
    local title=$1
    shift
    if [ "$PLAN_ONLY" = "1" ]; then
        PLAN+=("$title")
        return 0
    fi
    step "$title"
    FAIL_CMD=""
    "$@"
    DONE_STEPS+=("$(printf '[%d/%d] %s' "$STEP_NO" "$STEP_TOTAL" "$title")")
}

# quiet FUNCTION [ARGS...]: a side effect without its own step (skipped while planning).
quiet() {
    [ "$PLAN_ONLY" = "1" ] || "$@"
}

usage() {
    cat <<'USAGE'
ROXIPAM installer: install, upgrade, repair or uninstall

Usage: sudo bash install.sh [options]
       curl -fsSL https://raw.githubusercontent.com/superhoridev/ROXIPAM/main/install.sh | sudo bash

On a terminal the installer runs a menu-driven wizard (whiptail; plain prompts
when whiptail is missing, the terminal is smaller than 70x20, or with --plain).
It first checks the server, then offers only the modes that fit: a fresh
install (Quick or Custom) on a new box; Upgrade, Repair or Uninstall on one
that already runs ROXIPAM. Every choice is shown on a summary screen before
anything changes. With --yes it never prompts: a new box gets a fresh install,
an installed one is upgraded in place (secrets, the database, .env and
hand-edited config files are kept).

Modes
  -y, --yes, --non-interactive   Never prompt; take defaults for anything not given.
  --plain                        Plain text prompts instead of whiptail menus.
  --upgrade | --repair | --uninstall | --mode MODE
                                 Pick the mode (install, upgrade, repair, uninstall)
                                 instead of the menu / the default (install on a new
                                 box, upgrade on an installed one).
  --purge                        With --uninstall: also drop the local database and
                                 delete the install dir and /etc/roxipam. Without it,
                                 uninstall keeps the data so a later run can restore it.
  --quick | --custom             Skip the Quick/Custom question of an interactive install.
  --force-config                 Upgrade/repair: replace installer-written config files
                                 that were edited by hand (the old copies are saved).
  --ignore-preflight             Continue past soft pre-flight failures (RAM, disk,
                                 ports 80/443 in use).

Answers and planning
  --answers FILE                 Use the answers saved by another run (a copy of
                                 /etc/roxipam/install.conf, or --save-answers output).
  --save-answers FILE            Ask/resolve everything, write the answers to FILE,
                                 print the plan and stop. Changes nothing.
  --dry-run                      Print the checks, the settings and the steps that
                                 would run, then stop. Changes nothing.

General
  --install-dir DIR              Install path (default /var/www/ipam).
  --php-version X.Y              PHP version. Default: the PHP serving an existing install
                                 (its nginx fastcgi_pass, else its running php-fpm), else the
                                 newest installed phpX.Y-fpm, else the distro's: 8.1 on 22.04,
                                 8.3 on 24.04, 8.2 on Debian 12. Upgrades never switch on their own.
  --no-backup                    Skip the database dump taken before an upgrade/uninstall.
  --backup-dir DIR               Parent of the per-run backup dir (default /root).
  -h, --help                     Show this help.

Site and admin (first install)
  --domain NAME                  Domain (or IP with --no-tls) the panel is served on. Required.
  --admin-user NAME              First admin username (default admin).
  --admin-email EMAIL            Used for Let's Encrypt and PROVISION_LE_EMAIL.
  --admin-password PASS          Admin password (min 8 chars). Prefer the
                                 ROXIPAM_ADMIN_PASSWORD env var; default: generated
                                 and shown once at the end.
  --org-name NAME                Name of the first organisation (default "Default").
  --tls | --no-tls               HTTPS via Let's Encrypt (default) or HTTP only.
  --tls-email EMAIL              Let's Encrypt account email (default: --admin-email).

Database (first install)
  --db local|external            local (default) installs MariaDB and creates the
                                 database and user with a random password.
                                 external uses an existing MySQL 8+/MariaDB 10.5+.
  --db-host HOST  --db-port N    For external (defaults 127.0.0.1, 3306).
  --db-name NAME  --db-user NAME Database and user (default roxy_ipam for both).
  --db-password PASS             For external; prefer ROXIPAM_DB_PASSWORD.

Optional parts
  --privileged-scans caps|off
                                 How the local worker gets raw-socket nmap
                                 (default caps: file capabilities on nmap).
                                 There is no sudo mode: a sudoers rule for nmap
                                 is root for the web user (NSE scripts).
  --with-provisioning            Enable one-click domain provisioning
                                 (sudoers rule for bin/provision-domain.sh). Off by default.
  --without-provisioning         Remove that sudoers rule if the installer added it.
  --with-tailnet-listener        Agent-only nginx listener on this host's Tailscale IPv4.
  --without-tailnet-listener     Disable that listener if the installer added it.

Source of the code
  --source git|local|tarball     Default: what the last run used; else git if the
                                 install dir is a git checkout; else local when this
                                 script runs from inside a checkout; else git.
  --repo URL                     Git URL (default https://github.com/superhoridev/ROXIPAM.git).
  --ref REF                      Branch, tag or commit (default main).
  --git-token TOKEN              Only needed for a private fork: an HTTPS token
                                 for it (or ROXIPAM_GIT_TOKEN). Used for this run
                                 only, never written to disk.
  --deploy-key PATH              Only needed for a git@ URL (a private fork): an
                                 SSH private key; remembered for upgrades.
  --tarball-url URL              Release tarball (.tar.gz). --git-token is sent as a
                                 bearer token if given.

Environment variables: ROXIPAM_DOMAIN, ROXIPAM_ADMIN_USER, ROXIPAM_ADMIN_EMAIL,
ROXIPAM_ADMIN_PASSWORD, ROXIPAM_ORG_NAME, ROXIPAM_DB_PASSWORD, ROXIPAM_GIT_TOKEN,
ROXIPAM_REPO, ROXIPAM_REF, ROXIPAM_INSTALL_DIR, ROXIPAM_PUBLIC_IP (skips the
public-IP lookup of the DNS check). Flags win over environment variables, which
win over --answers, which win over the answers saved by the last run.

Files: answers in /etc/roxipam/install.conf (0600, no secrets); a full log of
every run in /var/log/roxipam-install-<timestamp>.log (0600; the generated admin
password is never logged). Exit codes: 0 done, 1 failed, 2 pre-flight check
failed, 3 cancelled (nothing changed).
USAGE
}

cleanup() {
    gauge_stop
    local d
    for d in "$TMPD" "$OWND"; do
        if [ -n "$d" ] && [ -d "$d" ]; then
            rm -rf "$d"
        fi
    done
    if [ "${#TEE_PIDS[@]}" -gt 0 ]; then
        exec 1>&3 2>&4
        wait "${TEE_PIDS[@]}" 2>/dev/null || true
    fi
}

on_error() {
    local code=$1 cmd=$2
    fatal "a command failed unexpectedly (exit $code)" "$cmd" "$code"
}

# Plain-language advice for the step that failed.
fail_hint() {
    if [ "${DPKG_STOP:-0}" = "1" ]; then
        echo "Nothing was changed yet: the installer stopped before apt. Run the dpkg command above, then run the installer again."
        return 0
    fi
    case "$CURRENT_STEP" in
        *packages*) echo "apt could not install what ROXIPAM needs. Check that 'apt-get update' works on this server (network, DNS, a broken third-party apt source), then run the installer again." ;;
        *"Fetching the code"*) echo "The code could not be downloaded. Check the repository URL and branch/tag, and the network. For a private repository pass --git-token or --deploy-key." ;;
        *"PHP dependencies"*) echo "Composer could not install the PHP libraries; it needs to reach getcomposer.org, packagist.org and github.com. Run the installer again once they are reachable." ;;
        *database*|*schema*) echo "Check that the database server is running (systemctl status mariadb) and that the DB_* values in the app's .env are right, then run the installer again." ;;
        *nginx*) echo "Run 'nginx -t' to see what nginx dislikes. The installer rolled its own nginx changes back, so the previous config is still in place." ;;
        *"systemd"*|*services*) echo "See why with: journalctl -u $WORKER_UNIT -n 50. After fixing it, run the installer again and choose Repair." ;;
        *admin*) echo "See the log for the PHP error. Running the installer again resumes from here." ;;
        *) echo "Running the installer again is safe: it resumes where it stopped. If services were left half-configured, run it again and choose Repair." ;;
    esac
}

# fatal MESSAGE COMMAND EXIT_CODE: stop, explain, point at the log and exit.
fatal() {
    local msg=$1 cmd=${2:-} code=${3:-$EXIT_FAIL} notes=() n
    trap - ERR
    if [ "${#STOPPED_UNITS[@]}" -gt 0 ]; then
        systemctl start "${STOPPED_UNITS[@]}" >/dev/null 2>&1 || true
        notes+=("The services it had stopped were started again: ${STOPPED_UNITS[*]}")
        STOPPED_UNITS=()
    fi
    if [ -n "$BACKUP_PATH" ]; then
        notes+=("The database backup taken before this run is in $BACKUP_PATH")
    fi
    gauge_stop
    local report=""
    if [ "$RUNNING" = "1" ] && [ -n "$CURRENT_STEP" ]; then
        report+="$MARK_FAIL [$STEP_NO/$STEP_TOTAL] $CURRENT_STEP failed"$'\n\n'
    fi
    report+="$msg"$'\n'
    if [ -n "$cmd" ]; then report+=$'\n'"Command:  $cmd"$'\n'; fi
    if [ -n "$LOG_FILE" ]; then report+="Full log: $LOG_FILE"$'\n'; fi
    if [ "$RUNNING" = "1" ]; then
        report+=$'\n'"What now: $(fail_hint)"$'\n'
        for n in "${notes[@]}"; do report+="  - $n"$'\n'; done
    fi
    local pwline=""
    if [ "$ADMIN_PASSWORD_GENERATED" = "1" ] && [ -n "$ADMIN_PASSWORD_SHOWN" ]; then
        pwline="The admin account was already created. Its generated password (shown only now, never logged): $ADMIN_PASSWORD_SHOWN"
    fi
    # stderr is the log (whiptail) or the terminal plus the log (text): the
    # generated password goes only to the real terminal (fd 4), never the log.
    printf '\n%sERROR:%s %s' "$C_RED" "$C_OFF" "$report" >&2
    if [ "$UI" = "whiptail" ] && [ -n "$LOG_FILE" ]; then
        exec 1>&3 2>&4
        printf '\n%sERROR:%s %s' "$C_RED" "$C_OFF" "$report" >&2
    fi
    if [ -n "$pwline" ]; then printf '  - %s\n' "$pwline" >&4; fi
    if [ "$UI" = "whiptail" ]; then
        ui_msg "Something went wrong" "$report${pwline:+$'\n'$pwline}" || true
    fi
    exit "$code"
}

# ---------------------------------------------------------------- logging

# Everything the run prints goes to the terminal and to a 0600 log file. In
# whiptail mode the terminal belongs to the dialogs, so output goes only to the
# log. fd 3 / fd 4 keep the real stdout / stderr: secrets go there only.
log_start() {
    LOG_FILE="$LOG_DIR/roxipam-install-$RUN_TS.log"
    install -m 600 /dev/null "$LOG_FILE"
    if [ "$UI" = "whiptail" ]; then
        exec >>"$LOG_FILE" 2>&1
    else
        exec 1> >(tee >(sed -u $'s/\e\\[[0-9;]*m//g' >>"$LOG_FILE"))
        TEE_PIDS+=("$!")
        exec 2> >(tee >(sed -u $'s/\e\\[[0-9;]*m//g' >>"$LOG_FILE") >&4)
        TEE_PIDS+=("$!")
    fi
    printf 'ROXIPAM installer run %s, args:%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(printf ' %q' "${REDACTED_ARGS[@]}")" >>"$LOG_FILE"
}

# ---------------------------------------------------------------- user interface
#
# ui_* functions put their answer in UI_REPLY (never in a subshell, so secrets
# stay in this process). They return 1 when the person picks Cancel/Back.

ui_init() {
    UI=none
    [ "$INTERACTIVE" = "1" ] || return 0
    UI=plain
    UI_WHY=""
    if [ "$OPT_PLAIN" = "1" ]; then UI_WHY="--plain"; return 0; fi
    if ! command -v whiptail >/dev/null 2>&1; then UI_WHY="whiptail is not installed"; return 0; fi
    case "${TERM:-dumb}" in dumb|unknown) UI_WHY="TERM=${TERM:-unset}"; return 0 ;; esac
    local size rows cols
    size=$(stty size </dev/tty 2>/dev/null || true)
    rows=${size% *}
    cols=${size#* }
    if ! [[ "$rows" =~ ^[0-9]+$ && "$cols" =~ ^[0-9]+$ ]] || [ "$rows" -lt 20 ] || [ "$cols" -lt 70 ]; then
        UI_WHY="the terminal is smaller than 70x20"
        return 0
    fi
    TTY_ROWS=$rows
    WT_W=$(( cols - 4 < 78 ? cols - 4 : 78 ))
    UI=whiptail
}

wt() {
    local rc=0
    whiptail --backtitle "ROXIPAM installer" "$@" </dev/tty >/dev/tty 2>"$TMPD/wt.out" || rc=$?
    UI_REPLY=$(cat "$TMPD/wt.out")
    : >"$TMPD/wt.out"
    return "$rc"
}

# Height for a box showing TEXT plus EXTRA lines of chrome.
wt_h() {
    local n
    n=$(printf '%s\n' "$1" | fold -s -w $((WT_W - 4)) | wc -l)
    n=$((n + $2))
    [ "$n" -le $((TTY_ROWS - 2)) ] || n=$((TTY_ROWS - 2))
    echo "$n"
}

# shellcheck disable=SC2059 # callers pass the format string
tty_out() { printf "$@" >/dev/tty; }

ui_msg() {
    local title=$1 text=$2
    case "$UI" in
        whiptail)
            # A textbox reads a 0600 file: the text (which may hold the generated
            # password) never appears in the process list, and Enter closes it
            # even when it scrolls.
            local f="$TMPD/msg.txt" h
            (umask 077 && printf '%s\n' "$text" | fold -s -w $((WT_W - 5)) >"$f")
            h=$(( $(wc -l <"$f") + 7 ))
            [ "$h" -le $((TTY_ROWS - 2)) ] || h=$((TTY_ROWS - 2))
            wt --title "$title" --textbox "$f" "$h" "$WT_W" || true
            rm -f "$f" ;;
        plain)
            tty_out '\n%s== %s ==%s\n%s\n' "$C_BOLD" "$title" "$C_OFF" "$text"
            tty_out '[press Enter to continue] '
            IFS= read -r _ </dev/tty || true ;;
        *) printf '\n%s\n%s\n' "$title" "$text" ;;
    esac
}

# ui_yesno TITLE TEXT DEFAULT(y|n) [YES_LABEL NO_LABEL]
ui_yesno() {
    local title=$1 text=$2 def=$3 yes=${4:-Yes} no=${5:-No} reply hint
    if [ "$UI" = "whiptail" ]; then
        local extra=()
        [ "$def" = "n" ] && extra=(--defaultno)
        wt --title "$title" --yes-button "$yes" --no-button "$no" "${extra[@]}" --yesno "$text" "$(wt_h "$text" 7)" "$WT_W"
        return $?
    fi
    hint="y/N"
    [ "$def" = "y" ] && hint="Y/n"
    local q="$title?"
    [ "$yes" = "Yes" ] || q="$yes (y) or $no (n)?"
    tty_out '\n%s%s%s\n%s\n' "$C_BOLD" "$title" "$C_OFF" "$text"
    while true; do
        tty_out '%s [%s]: ' "$q" "$hint"
        IFS= read -r reply </dev/tty || reply=""
        reply=${reply:-$def}
        case "$reply" in
            [Yy]|[Yy][Ee][Ss]) return 0 ;;
            [Nn]|[Nn][Oo]) return 1 ;;
        esac
        tty_out 'Please answer y or n.\n'
    done
}

# ui_input TITLE TEXT DEFAULT [VALIDATOR]: VALIDATOR is a function that prints
# why a value is wrong and returns 1, or returns 0.
ui_input() {
    local title=$1 text=$2 def=$3 check=${4:-} val why
    while true; do
        if [ "$UI" = "whiptail" ]; then
            wt --title "$title" --inputbox "$text" "$(wt_h "$text" 9)" "$WT_W" "$def" || return 1
            val=$UI_REPLY
        else
            tty_out '\n%s%s%s\n' "$C_BOLD" "$title" "$C_OFF"
            tty_out '%s\n' "$text"
            if [ -n "$def" ]; then tty_out '[%s] (Enter keeps it, - clears it): ' "$def"; else tty_out '> '; fi
            IFS= read -r val </dev/tty || val=""
            if [ -z "$val" ]; then val=$def; elif [ "$val" = "-" ]; then val=""; fi
        fi
        val=$(printf '%s' "$val" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
        if [ -n "$check" ] && ! why=$("$check" "$val"); then
            if [ "$UI" = "whiptail" ]; then ui_msg "Please check that" "$why"; else tty_out '  %s\n' "$why"; fi
            def=$val
            continue
        fi
        UI_REPLY=$val
        return 0
    done
}

ui_password() {
    local title=$1 text=$2 val
    if [ "$UI" = "whiptail" ]; then
        wt --title "$title" --passwordbox "$text" "$(wt_h "$text" 9)" "$WT_W" || return 1
        return 0
    fi
    tty_out '\n%s%s%s\n%s\n> ' "$C_BOLD" "$title" "$C_OFF" "$text"
    IFS= read -rs val </dev/tty || val=""
    tty_out '\n'
    UI_REPLY=$val
}

# ui_menu TITLE TEXT DEFAULT_TAG TAG DESC [TAG DESC...]
ui_menu() {
    local title=$1 text=$2 def=$3 i n reply
    shift 3
    local tags=() descs=()
    while [ $# -gt 0 ]; do tags+=("$1"); descs+=("$2"); shift 2; done
    n=${#tags[@]}
    if [ "$UI" = "whiptail" ]; then
        local args=() list=$n h
        for ((i = 0; i < n; i++)); do args+=("${tags[$i]}" "${descs[$i]}"); done
        h=$(wt_h "$text" $((n + 8)))
        [ "$list" -le $((h - 7)) ] || list=$((h - 7))
        wt --title "$title" --ok-button "${UI_OK:-Select}" --cancel-button "${UI_CANCEL:-Back}" \
            --default-item "$def" --menu "$text" "$h" "$WT_W" "$list" "${args[@]}" || return 1
        return 0
    fi
    tty_out '\n%s%s%s\n%s\n' "$C_BOLD" "$title" "$C_OFF" "$text"
    local defn=1
    for ((i = 0; i < n; i++)); do
        [ "${tags[$i]}" = "$def" ] && defn=$((i + 1))
        tty_out '  %2d) %-16s %s\n' $((i + 1)) "${tags[$i]}" "${descs[$i]}"
    done
    while true; do
        tty_out 'Choice [%s] (b = back): ' "$defn"
        IFS= read -r reply </dev/tty || reply=""
        reply=${reply:-$defn}
        case "$reply" in [Bb]|[Bb]ack|[Qq]) return 1 ;; esac
        if [[ "$reply" =~ ^[0-9]+$ ]] && [ "$reply" -ge 1 ] && [ "$reply" -le "$n" ]; then
            UI_REPLY=${tags[$((reply - 1))]}
            return 0
        fi
        for ((i = 0; i < n; i++)); do
            if [ "${tags[$i]}" = "$reply" ]; then UI_REPLY=$reply; return 0; fi
        done
        tty_out 'Type a number from 1 to %s.\n' "$n"
    done
}

# ui_checklist TITLE TEXT TAG DESC on|off [...]: UI_REPLY = chosen tags, space separated.
ui_checklist() {
    local title=$1 text=$2 n=0
    shift 2
    if [ "$UI" = "whiptail" ]; then
        local args=("$@")
        n=$(( ${#args[@]} / 3 ))
        wt --title "$title" --separate-output --checklist "$text" "$(wt_h "$text" $((n + 8)))" "$WT_W" "$n" "${args[@]}" || return 1
        UI_REPLY=$(printf '%s' "$UI_REPLY" | tr '\n' ' ')
        return 0
    fi
    local out="" tag desc state
    tty_out '\n%s%s%s\n%s\n' "$C_BOLD" "$title" "$C_OFF" "$text"
    while [ $# -gt 0 ]; do
        tag=$1 desc=$2 state=$3
        shift 3
        if ui_yesno "  $tag" "  $desc" "$([ "$state" = on ] && echo y || echo n)"; then out+="$tag "; fi
    done
    UI_REPLY=$out
}

gauge_start() {
    [ "$UI" = "whiptail" ] || return 0
    mkfifo "$TMPD/gauge.fifo"
    whiptail --backtitle "ROXIPAM installer" --title "$1" --gauge "Starting...\n\n\n\n\n\n\n\n\n" 17 "$WT_W" 0 \
        <"$TMPD/gauge.fifo" >/dev/tty 2>/dev/null &
    GAUGE_PID=$!
    exec 5>"$TMPD/gauge.fifo"
    GAUGE_ON=1
}

gauge_update() {
    [ "$GAUGE_ON" = "1" ] || return 0
    local pct=$(( (STEP_NO - 1) * 100 / (STEP_TOTAL > 0 ? STEP_TOTAL : 1) )) text="" i start
    start=$(( ${#DONE_STEPS[@]} > 6 ? ${#DONE_STEPS[@]} - 6 : 0 ))
    for ((i = start; i < ${#DONE_STEPS[@]}; i++)); do text+="$MARK_OK ${DONE_STEPS[$i]}\n"; done
    text+="$MARK_NOW [$STEP_NO/$STEP_TOTAL] $CURRENT_STEP ...\n\nFull log: $LOG_FILE"
    printf 'XXX\n%d\n%s\nXXX\n' "$pct" "$text" >&5 2>/dev/null || true
}

gauge_stop() {
    [ "$GAUGE_ON" = "1" ] || return 0
    GAUGE_ON=0
    printf 'XXX\n100\nDone\nXXX\n' >&5 2>/dev/null || true
    exec 5>&-
    wait "$GAUGE_PID" 2>/dev/null || true
    clear >/dev/tty 2>/dev/null || true
}

# Leave the wizard without having changed anything.
cancelled() {
    if [ "$UI" = "plain" ]; then tty_out '\nCancelled. Nothing was changed.\n'; fi
    printf 'Cancelled by the user before any change.\n' >>"${LOG_FILE:-/dev/null}"
    [ "$UI" = "whiptail" ] && clear >/dev/tty 2>/dev/null
    printf 'Cancelled. Nothing was changed.\n' >&4
    exit "$EXIT_CANCELLED"
}

# ---------------------------------------------------------------- helpers

rand_hex() { openssl rand -hex "$1"; }

rand_password() {
    local pw=""
    while [ "${#pw}" -lt 20 ]; do
        pw+=$(openssl rand -base64 24 | tr -d '+/=\n')
    done
    printf '%s' "${pw:0:20}"
}

valid_domain() {
    ! valid_ipv4 "$1" || return 1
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
    if [ "$OPT_FORCE_CONFIG" = "1" ]; then
        local saved
        saved="$STATE_DIR/replaced/$RUN_TS/$(printf '%s' "${path#/}" | tr '/' '_')"
        install -D -m 600 "$path" "$saved"
        cp -p "$path" "$TMPD/rollback.$(printf '%s' "$path" | tr '/' '_')"
        install -m "$mode" -o "${owner%%:*}" -g "${owner##*:}" "$src" "$path"
        managed_record "$path" "$new"
        MANAGED_CHANGED+=("$path|$TMPD/rollback.$(printf '%s' "$path" | tr '/' '_')")
        warn "replaced $path, which had been edited by hand (--force-config); the edited copy is in $saved"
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


# ---------------------------------------------------------------- saved answers (install.conf)
#
# One line per setting: S_NAME=value, value shell-quoted the way `printf %q`
# writes it. Read back by a parser (never eval), so an answers file from
# somewhere else cannot run code. Passwords and tokens are never written here.

conf_decode() {
    local v=$1
    case "$v" in
        \$\'*) return 1 ;;
        \'*\')
            v=${v:1:${#v}-2}
            [[ "$v" != *"'"* ]] || return 1 ;;
        \"*\")
            v=${v:1:${#v}-2}
            v=$(printf '%s' "$v" | sed 's/\\\(.\)/\1/g') ;;
        *) v=$(printf '%s' "$v" | sed 's/\\\(.\)/\1/g') ;;
    esac
    printf '%s' "$v"
}

# conf_read FILE KEY... : set S_<KEY> for every allowed KEY found in FILE.
conf_read() {
    local file=$1 line key val k allowed
    shift
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%$'\r'}
        case "$line" in ''|'#'*|[[:space:]]'#'*) continue ;; esac
        if ! [[ "$line" =~ ^[[:space:]]*(S_)?([A-Z_]+)=(.*)$ ]]; then
            warn "$file: ignored a line that is not NAME=value: ${line:0:60}"
            continue
        fi
        key=${BASH_REMATCH[2]}
        val=${BASH_REMATCH[3]}
        allowed=0
        for k in "$@"; do [ "$k" = "$key" ] && allowed=1; done
        [ "$allowed" = "1" ] || continue
        if ! val=$(conf_decode "$val"); then
            warn "$file: could not read the value of $key; ignored"
            continue
        fi
        printf -v "S_$key" '%s' "$val"
    done <"$file"
}

state_save() {
    local tmp k
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
    tmp=$(mktemp "$STATE_DIR/.install.XXXXXX")
    {
        echo "# Written by the ROXIPAM installer. No secrets live here; they are in the app's .env."
        echo "# Upgrades and repairs reuse these answers. Copy this file and pass it to"
        echo "# install.sh --answers FILE to install another server the same way."
        for k in "${ANSWER_KEYS[@]}" "${STATUS_KEYS[@]}"; do
            printf 'S_%s=%q\n' "$k" "${!k-}"
        done
    } >"$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$STATE_FILE"
}

state_load() {
    [ -f "$STATE_FILE" ] || return 0
    [ "$(stat -c %u "$STATE_FILE")" = "0" ] || die "$STATE_FILE is not owned by root; refusing to read it"
    conf_read "$STATE_FILE" "${ANSWER_KEYS[@]}" "${STATUS_KEYS[@]}"
}

answers_load() {
    [ -n "$OPT_ANSWERS" ] || return 0
    [ -r "$OPT_ANSWERS" ] || die "cannot read the answers file $OPT_ANSWERS"
    # Only answers: the bookkeeping of the server the file came from is ignored.
    conf_read "$OPT_ANSWERS" "${ANSWER_KEYS[@]}"
    # A PHP version from another server (say 8.1 from Ubuntu 22.04) may not
    # exist here: keep it only when apt knows the package.
    if [ -n "${S_PHP_VERSION:-}" ] && [ -z "$(apt-cache policy "php$S_PHP_VERSION-fpm" 2>/dev/null | sed -n 's/^ *Candidate: *//p' | grep -v '(none)' || true)" ]; then
        NOTICES+=("$OPT_ANSWERS asks for PHP $S_PHP_VERSION, which apt does not offer here; using this system's default PHP instead")
        S_PHP_VERSION=""
    fi
}

answers_write() {
    local file=$1 k tmp
    tmp=$(mktemp "$TMPD/answers.XXXXXX")
    {
        echo "# ROXIPAM installer answers, saved $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(hostname)."
        echo "# Replay on another server: sudo bash install.sh --answers $(basename "$file") [--yes]"
        echo "# No passwords or tokens: pass them as ROXIPAM_ADMIN_PASSWORD / ROXIPAM_DB_PASSWORD /"
        echo "# ROXIPAM_GIT_TOKEN, or the installer generates or asks for them."
        for k in "${ANSWER_KEYS[@]}"; do
            printf 'S_%s=%q\n' "$k" "${!k-}"
        done
    } >"$tmp"
    install -m 600 "$tmp" "$file"
    rm -f "$tmp"
}

# ---------------------------------------------------------------- arguments

parse_args() {
    ASSUME_YES=0
    OPT_INSTALL_DIR=${ROXIPAM_INSTALL_DIR:-}
    OPT_DOMAIN=${ROXIPAM_DOMAIN:-}
    OPT_ADMIN_USER=${ROXIPAM_ADMIN_USER:-}
    OPT_ADMIN_EMAIL=${ROXIPAM_ADMIN_EMAIL:-}
    OPT_ADMIN_PASSWORD=${ROXIPAM_ADMIN_PASSWORD:-}
    OPT_ORG_NAME=${ROXIPAM_ORG_NAME:-}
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
    OPT_PLAIN=0
    OPT_MODE=""
    OPT_PURGE=0
    OPT_FLAVOR=""
    OPT_FORCE_CONFIG=0
    OPT_IGNORE_PREFLIGHT=0
    OPT_ANSWERS=""
    OPT_SAVE_ANSWERS=""
    OPT_DRY_RUN=0
    PUBLIC_IP_OVERRIDE=${ROXIPAM_PUBLIC_IP:-}
    REDACTED_ARGS=()
    local a hide=0
    for a in "$@"; do
        if [ "$hide" = "1" ]; then REDACTED_ARGS+=("***"); hide=0; continue; fi
        case "$a" in
            --admin-password=*|--db-password=*|--git-token=*) REDACTED_ARGS+=("${a%%=*}=***") ;;
            --admin-password|--db-password|--git-token) REDACTED_ARGS+=("$a"); hide=1 ;;
            *) REDACTED_ARGS+=("$a") ;;
        esac
    done

    while [ $# -gt 0 ]; do
        case "$1" in
            --*=*) set -- "${1%%=*}" "${1#*=}" "${@:2}" ;;
        esac
        case "$1" in
            -y|--yes|--non-interactive) ASSUME_YES=1; shift ;;
            -h|--help) usage; exit 0 ;;
            --plain) OPT_PLAIN=1; shift ;;
            --mode) need "$@"; OPT_MODE=$2; shift 2 ;;
            --upgrade) OPT_MODE=upgrade; shift ;;
            --repair) OPT_MODE=repair; shift ;;
            --uninstall) OPT_MODE=uninstall; shift ;;
            --purge) OPT_PURGE=1; shift ;;
            --quick) OPT_FLAVOR=quick; shift ;;
            --custom) OPT_FLAVOR=custom; shift ;;
            --force-config) OPT_FORCE_CONFIG=1; shift ;;
            --ignore-preflight) OPT_IGNORE_PREFLIGHT=1; shift ;;
            --answers) need "$@"; OPT_ANSWERS=$2; shift 2 ;;
            --save-answers) need "$@"; OPT_SAVE_ANSWERS=$2; shift 2 ;;
            --dry-run) OPT_DRY_RUN=1; shift ;;
            --install-dir) need "$@"; OPT_INSTALL_DIR=$2; shift 2 ;;
            --php-version) need "$@"; OPT_PHP=$2; shift 2 ;;
            --no-backup) OPT_NO_BACKUP=1; shift ;;
            --backup-dir) need "$@"; OPT_BACKUP_DIR=$2; shift 2 ;;
            --domain) need "$@"; OPT_DOMAIN=$2; shift 2 ;;
            --admin-user) need "$@"; OPT_ADMIN_USER=$2; shift 2 ;;
            --admin-email) need "$@"; OPT_ADMIN_EMAIL=$2; shift 2 ;;
            --admin-password) need "$@"; OPT_ADMIN_PASSWORD=$2; shift 2 ;;
            --org-name) need "$@"; OPT_ORG_NAME=$2; shift 2 ;;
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

    case "$OPT_PRIV" in
        ""|caps|off) ;;
        sudo) die "--privileged-scans sudo was removed: a sudoers rule for nmap lets the web user run any NSE script as root. Use caps (the default) or off" ;;
        *) die "--privileged-scans must be caps or off" ;;
    esac
    case "$OPT_DB" in ""|local|external) ;; *) die "--db must be local or external" ;; esac
    case "$OPT_SOURCE" in ""|git|local|tarball) ;; *) die "--source must be git, local or tarball" ;; esac
    case "$OPT_MODE" in ""|install|upgrade|repair|uninstall) ;; *) die "--mode must be install, upgrade, repair or uninstall" ;; esac
    if [ "$OPT_PURGE" = "1" ] && [ "$OPT_MODE" != "uninstall" ]; then die "--purge only goes with --uninstall"; fi
    if [ -n "$OPT_TARBALL" ] && [ -z "$OPT_SOURCE" ]; then OPT_SOURCE=tarball; fi
    if [ -n "$OPT_SAVE_ANSWERS" ]; then
        OPT_DRY_RUN=1
        case "$OPT_SAVE_ANSWERS" in /*) ;; *) OPT_SAVE_ANSWERS="$PWD/$OPT_SAVE_ANSWERS" ;; esac
    fi
    return 0
}

need() {
    if [ $# -lt 2 ] || [ -z "$2" ]; then die "$1 needs a value"; fi
}

# ---------------------------------------------------------------- setup of the run itself

prepare_run() {
    [ "$(id -u)" = "0" ] || die "run as root (sudo bash install.sh ...)"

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

    # TMPD (root, 700) holds everything secret. OWND (owned by the code owner)
    # holds git's askpass helper and Composer's home when the checkout is not root's.
    TMPD=$(mktemp -d /tmp/roxipam-install.XXXXXX)
    chmod 700 "$TMPD"
    ui_init
}

# ---------------------------------------------------------------- pre-flight checks

CHECKS=()
HARD_FAIL=0
SOFT_FAIL=0
check_add() {
    CHECKS+=("$1|$2|$3")
    case "$1" in
        FAIL) HARD_FAIL=$((HARD_FAIL + 1)) ;;
        FAIL*) SOFT_FAIL=$((SOFT_FAIL + 1)) ;;
    esac
}

system_facts() {
    local os_id="" os_ver="" os_name=""
    if [ -r /etc/os-release ]; then
        os_id=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')
        os_ver=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"')
        os_name=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"')
    fi
    OS_LABEL="${os_name:-${os_id:-unknown} $os_ver}"
    DISTRO_PHP=""
    case "$os_id:$os_ver" in
        ubuntu:22.04) DISTRO_PHP=8.1 ;;
        ubuntu:24.04) DISTRO_PHP=8.3 ;;
        debian:12) DISTRO_PHP=8.2 ;;
    esac
    ARCH=$(uname -m)
}

# Who listens on TCP port $1 (process names, comma separated; empty if nobody).
port_owner() {
    command -v ss >/dev/null 2>&1 || { echo "?"; return 0; }
    ss -Hltnp "sport = :$1" 2>/dev/null | grep -o 'users:(("[^"]*"' | sed 's/users:(("//; s/"$//' | sort -u | paste -sd, - || true
}

local_ips() {
    ip -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || hostname -I 2>/dev/null | tr ' ' '\n'
}

public_ip() {
    if [ -n "$PUBLIC_IP_OVERRIDE" ]; then printf '%s' "$PUBLIC_IP_OVERRIDE"; return 0; fi
    if [ -z "${PUBLIC_IP_CACHE+x}" ]; then
        PUBLIC_IP_CACHE=$( { curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true; echo; \
                             curl -6 -fsS --max-time 3 https://api64.ipify.org 2>/dev/null || true; } | grep -v '^$' | sort -u | paste -sd' ' - || true)
    fi
    printf '%s' "$PUBLIC_IP_CACHE"
}

# dns_check NAME: DNS_STATUS (PASS/WARN/SKIP) and DNS_DETAIL. Never fails the
# install: NAT'd servers (an Oracle/AWS 1:1 NAT, a home router forwarding
# 80/443) legitimately resolve to an address no interface carries.
dns_check() {
    local d=$1 ips="" ip locals pub
    DNS_STATUS=SKIP
    DNS_DETAIL="no domain yet"
    DNS_FOR=$d
    [ -n "$d" ] || return 0
    if [ "$d" = "localhost" ]; then DNS_DETAIL="localhost: reachable from this server only"; return 0; fi
    if valid_ipv4 "$d"; then
        ips=$d
    else
        ips=$(getent ahosts "$d" 2>/dev/null | awk '{print $1}' | sort -u | paste -sd' ' - || true)
    fi
    if [ -z "$ips" ]; then
        DNS_STATUS=WARN
        DNS_DETAIL="$d does not resolve yet. Add an A (and/or AAAA) record pointing at this server; until it resolves, Let's Encrypt cannot issue a certificate (the panel still works over HTTP)."
        return 0
    fi
    locals=$(local_ips)
    for ip in $ips; do
        if printf '%s\n' "$locals" | grep -qxF "$ip"; then
            DNS_STATUS=PASS
            DNS_DETAIL="$d -> $ip (this server)"
            return 0
        fi
    done
    pub=$(public_ip)
    for ip in $ips; do
        if [ -n "$pub" ] && tr ' ' '\n' <<<"$pub" | grep -qxF "$ip"; then
            DNS_STATUS=PASS
            DNS_DETAIL="$d -> $ip, this server's public address (behind NAT: the local interface address differs, which is fine)"
            return 0
        fi
    done
    DNS_STATUS=WARN
    DNS_DETAIL="$d -> $ips, but this server is ${pub:-(public address unknown)} / $(printf '%s' "$locals" | grep -v -e '^127\.' -e '^::1$' -e '^fe80' | paste -sd' ' -). Fine if a NAT or proxy forwards ports 80/443 here; otherwise fix the DNS record before asking for a certificate."
}

run_checks() {
    CHECKS=()
    HARD_FAIL=0
    SOFT_FAIL=0
    local soft="FAIL-soft"
    # Upgrades, repairs and uninstalls run on a box that already works: never block them on resources.
    [ "$FRESH" = "1" ] || soft="WARN"

    if [ -n "$DISTRO_PHP" ]; then
        check_add PASS "Operating system" "$OS_LABEL"
    else
        check_add FAIL "Operating system" "$OS_LABEL is not supported. Supported: Ubuntu 22.04, Ubuntu 24.04, Debian 12. Follow docs/operations/manual-install.md on other systems."
    fi
    case "$ARCH" in
        x86_64|aarch64) check_add PASS "CPU architecture" "$ARCH" ;;
        *) check_add FAIL "CPU architecture" "$ARCH is not supported (x86_64 or aarch64)" ;;
    esac
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        check_add PASS "systemd" "running"
    else
        check_add FAIL "systemd" "not running; the installer needs systemd to manage nginx, PHP-FPM, MariaDB and the workers"
    fi

    if [ -n "$DISTRO_PHP" ] || [ -n "$OPT_PHP" ]; then
        php_resolve
        check_add INFO "PHP" "$PHP_VERSION, $PHP_SOURCE_DETAIL"
        if [ -n "$PHP_NOTE" ]; then check_add WARN "PHP version" "$PHP_NOTE"; fi
        needed_packages
        dpkg_health
        if dpkg_needs_fix; then
            if [ "${#MISSING_PKGS[@]}" -gt 0 ]; then
                check_add "$soft" "dpkg/apt" "$(dpkg_fix_text) The installer stops before apt until then."
            else
                check_add WARN "dpkg/apt" "$(dpkg_fix_text) Every package ROXIPAM needs is already installed, so this run does not call apt."
            fi
        elif [ -n "$DPKG_LOCK" ]; then
            check_add WARN "dpkg lock" "held by $DPKG_LOCK (apt or unattended-upgrades is running); the installer waits up to 5 minutes for it before using apt"
        elif [ "${#MISSING_PKGS[@]}" -eq 0 ]; then
            check_add PASS "dpkg/apt" "healthy; every needed package is installed, apt not needed"
        else
            check_add PASS "dpkg/apt" "healthy; ${#MISSING_PKGS[@]} package(s) to install"
        fi
    fi

    local mem swap
    mem=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)
    swap=$(awk '/^SwapTotal:/ {print int($2 / 1024)}' /proc/meminfo)
    if [ "$((mem + swap))" -lt 512 ]; then
        check_add "$soft" "Memory" "${mem} MB RAM + ${swap} MB swap; at least 1 GB is recommended (MariaDB, PHP-FPM and nmap). Add swap or a bigger plan."
    elif [ "$mem" -lt 900 ]; then
        check_add WARN "Memory" "${mem} MB RAM + ${swap} MB swap; works, but 1 GB+ is recommended$([ "$swap" -gt 0 ] || echo "; consider adding swap")"
    else
        check_add PASS "Memory" "${mem} MB RAM, ${swap} MB swap"
    fi

    local p=$INSTALL_DIR free
    while [ ! -d "$p" ]; do p=$(dirname "$p"); done
    free=$(df -Pm "$p" | awk 'NR == 2 {print $4}')
    if [ "$free" -lt 1024 ]; then
        check_add "$soft" "Disk space" "${free} MB free on $(df -P "$p" | awk 'NR == 2 {print $6}'); at least 1 GB is needed (3 GB+ recommended)"
    elif [ "$free" -lt 3072 ]; then
        check_add WARN "Disk space" "${free} MB free; 3 GB+ is recommended for logs, backups and scan history"
    else
        check_add PASS "Disk space" "$((free / 1024)) GB free"
    fi

    local port owner
    for port in 80 443; do
        owner=$(port_owner "$port")
        if [ "$owner" = "?" ]; then
            check_add WARN "Port $port" "could not check ('ss' is missing)"
        elif [ -z "$owner" ]; then
            check_add PASS "Port $port" "free"
        elif [ "$owner" = "nginx" ]; then
            if [ -e "/etc/nginx/sites-available/$NGINX_SITE" ]; then
                check_add PASS "Port $port" "nginx (already serving ROXIPAM)"
            else
                check_add PASS "Port $port" "nginx (ROXIPAM adds its own site next to the existing ones)"
            fi
        elif [ "$port" = "80" ]; then
            check_add "$soft" "Port $port" "in use by $owner. ROXIPAM's nginx needs port 80: stop or reconfigure $owner first (e.g. systemctl disable --now $owner)"
        else
            check_add WARN "Port $port" "in use by $owner; HTTPS will not work until it is free"
        fi
    done

    if [ -n "$DOMAIN" ]; then
        dns_check "$DOMAIN"
        case "$DNS_STATUS" in
            PASS) check_add PASS "Domain DNS" "$DNS_DETAIL" ;;
            WARN) check_add WARN "Domain DNS" "$DNS_DETAIL" ;;
            *) check_add INFO "Domain DNS" "$DNS_DETAIL" ;;
        esac
    elif [ "$FRESH" = "1" ]; then
        check_add INFO "Domain DNS" "checked once you have entered the domain"
    fi

    check_add INFO "Existing install" "$DETECT_LABEL"
    if [ -n "$DETECT_SCHEMA_DB" ] && [ -n "$DETECT_SCHEMA_CODE" ] && [ "$DETECT_SCHEMA_DB" != "$DETECT_SCHEMA_CODE" ]; then
        check_add WARN "Database schema" "v$DETECT_SCHEMA_DB in the database, v$DETECT_SCHEMA_CODE expected by the code: run Upgrade to migrate"
    fi
}

checks_text() {
    local c st label detail mark
    for c in "${CHECKS[@]}"; do
        st=${c%%|*}
        c=${c#*|}
        label=${c%%|*}
        detail=${c#*|}
        case "$st" in
            PASS) mark="[ OK ]" ;;
            WARN) mark="[WARN]" ;;
            INFO) mark="[INFO]" ;;
            *) mark="[FAIL]" ;;
        esac
        printf '%s %-17s %s\n' "$mark" "$label" "$detail"
    done
}

show_checks() {
    local text
    text=$(checks_text)
    section "Pre-flight checks"
    printf '%s\n' "$text" | sed 's/^/    /'
    if [ "$HARD_FAIL" -gt 0 ]; then
        [ "$UI" = "none" ] || ui_msg "Pre-flight checks: cannot continue" "$text"$'\n\n'"Fix the [FAIL] items above, then run the installer again. Nothing was changed."
        fatal "pre-flight checks failed (see [FAIL] above); nothing was changed" "" "$EXIT_PREFLIGHT"
    fi
    if [ "$SOFT_FAIL" -gt 0 ]; then
        if [ "$OPT_IGNORE_PREFLIGHT" = "1" ]; then
            warn "continuing past failed pre-flight checks (--ignore-preflight)"
        elif [ "$UI" = "none" ]; then
            fatal "pre-flight checks failed (see [FAIL] above). Fix them, or pass --ignore-preflight to continue anyway. Nothing was changed." "" "$EXIT_PREFLIGHT"
        elif ui_yesno "Pre-flight checks" "$text"$'\n\n'"Some checks failed. The install will probably not work until they are fixed. Continue anyway?" n "Continue" "Quit"; then
            warn "continuing past failed pre-flight checks (confirmed on screen)"
        else
            fatal "stopped at the pre-flight checks; nothing was changed" "" "$EXIT_PREFLIGHT"
        fi
        return 0
    fi
    if [ "$UI" != "none" ]; then
        local summary="All checks passed."
        printf '%s\n' "$text" | grep -q '^\[WARN\]' && summary="Warnings are fine to continue with; read them first."
        ui_yesno "Pre-flight checks" "$text"$'\n\n'"$summary" y "Continue" "Quit" || cancelled
    fi
}

# ---------------------------------------------------------------- what is installed

detect_install() {
    DETECT_STATE=fresh
    DETECT_COMMIT=""
    DETECT_SCHEMA_DB=""
    DETECT_SCHEMA_CODE=""
    if [ "$HAVE_ENV" = "1" ]; then
        DETECT_STATE=installed
        [ -n "${S_UNINSTALLED_AT:-}" ] && DETECT_STATE=uninstalled
    elif [ -f "$STATE_FILE" ]; then
        DETECT_STATE=leftovers
    fi
    if [ -d "$INSTALL_DIR/.git" ]; then
        DETECT_COMMIT=$(git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" describe --tags --always 2>/dev/null || true)
        local br
        br=$(git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" symbolic-ref --quiet --short HEAD 2>/dev/null || true)
        [ -n "$br" ] && DETECT_COMMIT="$DETECT_COMMIT on $br"
    fi
    if [ -f "$INSTALL_DIR/src/Support/Migrator.php" ]; then
        DETECT_SCHEMA_CODE=$(sed -n 's/.*public const VERSION = \([0-9][0-9]*\);.*/\1/p' "$INSTALL_DIR/src/Support/Migrator.php" | head -n 1)
    fi
    if [ "$HAVE_ENV" = "1" ] && command -v mysql >/dev/null 2>&1; then
        local f
        f=$(mysql_defaults_file)
        DETECT_SCHEMA_DB=$(mysql --defaults-extra-file="$f" --connect-timeout=5 -N -e "SELECT value FROM schema_meta WHERE name = 'version'" "$DB_NAME" 2>/dev/null || true)
        rm -f "$f"
    fi
    case "$DETECT_STATE" in
        fresh) DETECT_LABEL="none at $INSTALL_DIR (fresh install)" ;;
        leftovers) DETECT_LABEL="an unfinished install at $INSTALL_DIR (no .env yet): Install resumes it" ;;
        *)
            DETECT_LABEL="$INSTALL_DIR"
            [ -n "$DETECT_COMMIT" ] && DETECT_LABEL+=", code $DETECT_COMMIT"
            [ -n "$DETECT_SCHEMA_DB" ] && DETECT_LABEL+=", schema v$DETECT_SCHEMA_DB"
            [ "$ORIGIN" = "adopted" ] && DETECT_LABEL+=" (set up by hand)"
            if [ "$DETECT_STATE" = "uninstalled" ]; then DETECT_LABEL+=" (uninstalled, data kept: Repair or Upgrade restores it)"; fi
            ;;
    esac
}

# ---------------------------------------------------------------- settings

# Gather what is known before any question: flags and environment, then
# --answers, then the answers saved by the last run, then the live .env of an
# existing install, then defaults. Prompts and validation come later.
load_settings() {
    state_load
    answers_load

    INSTALL_DIR=${OPT_INSTALL_DIR:-${S_INSTALL_DIR:-/var/www/ipam}}
    INSTALL_DIR=${INSTALL_DIR%/}
    case "$INSTALL_DIR" in
        /?*) ;;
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
    UNINSTALLED_AT=${S_UNINSTALLED_AT:-}

    MANAGED=0
    ADOPTED=0
    if [ "$ORIGIN" = "installed" ]; then MANAGED=1; else ADOPTED=1; fi

    DOMAIN=${OPT_DOMAIN:-${S_DOMAIN:-}}
    ADMIN_USER=${OPT_ADMIN_USER:-${S_ADMIN_USER:-admin}}
    ADMIN_EMAIL=${OPT_ADMIN_EMAIL:-${S_ADMIN_EMAIL:-}}
    ORG_NAME=${OPT_ORG_NAME:-${S_ORG_NAME:-}}
    TLS=${OPT_TLS:-${S_TLS:-}}
    TLS_EMAIL=${OPT_TLS_EMAIL:-${S_TLS_EMAIL:-}}
    DB_MODE=${OPT_DB:-${S_DB_MODE:-}}
    PRIV_MODE=${OPT_PRIV:-${S_PRIV_MODE:-}}
    PRIV_FROM_SUDO=0
    if [ "$PRIV_MODE" = "sudo" ]; then
        # An earlier run chose the removed sudo mode: move to file capabilities and remove the rule.
        PRIV_MODE=caps
        PRIV_FROM_SUDO=1
    fi
    PROVISIONING=${OPT_PROVISIONING:-${S_PROVISIONING:-no}}
    TAILNET=${OPT_TAILNET:-${S_TAILNET:-no}}
    REPO=${OPT_REPO:-${S_REPO:-}}
    REF=${OPT_REF:-${S_REF:-}}
    TARBALL_URL=${OPT_TARBALL:-${S_TARBALL_URL:-}}
    DEPLOY_KEY=${OPT_DEPLOY_KEY:-${S_DEPLOY_KEY:-}}
    SOURCE_CHOICE=${OPT_SOURCE:-${S_SOURCE:-}}
    PHP_CHOICE=$OPT_PHP
    PHP_CHOICE_SRC="--php-version"
    PHP_SAVED=${S_PHP_VERSION:-}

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
                PRIV_MODE=caps
                PRIV_FROM_SUDO=1
            elif [ -n "$nmap_bin" ] && command -v getcap >/dev/null 2>&1 && getcap "$(readlink -f "$nmap_bin")" 2>/dev/null | grep -q cap_net_raw; then
                PRIV_MODE=caps
            else
                PRIV_MODE=off
            fi
        fi
    else
        DB_MODE=${DB_MODE:-local}
        DB_HOST=${OPT_DB_HOST:-${S_DB_HOST:-127.0.0.1}}
        DB_PORT=${OPT_DB_PORT:-${S_DB_PORT:-3306}}
        DB_NAME=${OPT_DB_NAME:-${S_DB_NAME:-roxy_ipam}}
        DB_USER=${OPT_DB_USER:-${S_DB_USER:-roxy_ipam}}
        DB_PASS=""
        PRIV_MODE=${PRIV_MODE:-caps}
        TLS=${TLS:-yes}
    fi
    PRIV_EXPLICIT=0
    if [ -n "$OPT_PRIV" ] || [ "$FRESH" = "1" ] || [ "$PRIV_FROM_SUDO" = "1" ]; then PRIV_EXPLICIT=1; fi
    if [ "$PRIV_FROM_SUDO" = "1" ]; then
        warn "privileged scans were in the removed sudo mode (root-equivalent); switching to file capabilities (caps) and removing the nmap sudoers rule"
    fi
}

# Decide where the code comes from, validate everything, pick PHP. Safe to
# call more than once (the summary screen calls it after edits).
finalize_settings() {
    if [ "$FRESH" = "1" ] && [ "$DB_MODE" = "external" ]; then
        DB_PASS=$OPT_DB_PASSWORD
    fi

    LOCAL_DIR=${S_LOCAL_DIR:-}
    SOURCE=$SOURCE_CHOICE
    RUN_SOURCE=inplace
    # Repair and uninstall fetch no code: keep the saved source as it is and do
    # not insist on its credentials (a moved deploy key must not block them).
    if [ "$MODE" = "install" ] || [ "$MODE" = "upgrade" ]; then
        resolve_source
    fi

    # Validate.
    case "$PRIV_MODE" in caps|off) ;; *) die "privileged scans must be caps or off (got '$PRIV_MODE')" ;; esac
    case "$DB_MODE" in local|external) ;; *) die "the database must be local or external (got '$DB_MODE')" ;; esac
    case "$TLS" in yes|no) ;; *) die "TLS must be yes or no (got '$TLS')" ;; esac
    case "$PROVISIONING" in yes|no) ;; *) die "provisioning must be yes or no (got '$PROVISIONING')" ;; esac
    case "$TAILNET" in yes|no) ;; *) die "the tailnet listener must be yes or no (got '$TAILNET')" ;; esac
    if [ "$FRESH" = "1" ] && [ "$MODE" = "install" ]; then
        [ -n "$DOMAIN" ] || die "--domain is required for a first install (a hostname, or an IP address together with --no-tls)"
    fi
    if [ -n "$DOMAIN" ]; then
        DOMAIN=$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]')
        if ! valid_domain "$DOMAIN" && ! valid_ipv4 "$DOMAIN" && [ "$DOMAIN" != "localhost" ]; then
            die "invalid domain: $DOMAIN"
        fi
    fi
    if [ "$TLS" = "yes" ] && [ -z "$OPT_TLS" ] && [ "${S_TLS:-}" != "yes" ] && { valid_ipv4 "$DOMAIN" || [ "$DOMAIN" = "localhost" ]; }; then
        # HTTPS is only the default here: an IP address simply gets HTTP.
        TLS=no
        if [ "${TLS_IP_NOTED:-}" != "1" ]; then
            TLS_IP_NOTED=1
            NOTICES+=("$DOMAIN is an address, not a domain name, so the panel is served over HTTP (Let's Encrypt needs a name)")
        fi
    fi
    if [ "$TLS" = "yes" ] && [ "$FRESH" = "1" ] && [ "$MODE" = "install" ] && ! valid_domain "$DOMAIN"; then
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
    if [ "$FRESH" = "1" ] && [ "$MODE" = "install" ] && [ "$DB_MODE" = "external" ] && [ -z "$DB_PASS" ]; then
        die "--db external needs --db-password (or ROXIPAM_DB_PASSWORD)"
    fi

    pick_php
}

resolve_source() {
    # Pick the code source. SOURCE (and LOCAL_DIR) are remembered for later
    # runs; RUN_SOURCE is what this run does, "inplace" meaning "no new code".
    local here
    here=$(readlink -f "$INSTALL_DIR" 2>/dev/null || echo "$INSTALL_DIR")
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
            if [ "${LOCAL_WARNED:-}" != "1" ]; then
                LOCAL_WARNED=1
                warn "the checkout this install was copied from (${LOCAL_DIR:-unknown}) is gone; using the code already in $INSTALL_DIR"
            fi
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
    if [ -n "$DEPLOY_KEY" ] && [ ! -r "$DEPLOY_KEY" ]; then
        die "deploy key not readable: $DEPLOY_KEY"
    fi
}

# ---------------------------------------------------------------- PHP version
#
# On an existing install the PHP that serves the app wins; an upgrade or repair
# never switches versions unless asked (--php-version, or the summary screen).
# Order: --php-version / the menu, the saved answer (when it agrees with what
# serves the app), the nginx vhost's fastcgi_pass, the running php*-fpm whose
# pool serves the install, the highest installed phpX.Y-fpm, the distro default.

# X.Y of every phpX.Y-fpm dpkg has unpacked (configured or not) whose binary exists.
php_fpm_installed() {
    local st pkg v
    (dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'php*-fpm' 2>/dev/null || true) | while read -r st pkg; do
        case "$st" in [ih][iUtFW]*) ;; *) continue ;; esac
        v=$(printf '%s' "$pkg" | sed -n 's/^php\([0-9][0-9]*\.[0-9][0-9]*\)-fpm$/\1/p')
        if [ -n "$v" ] && [ -x "/usr/sbin/php-fpm$v" ]; then printf '%s\n' "$v"; fi
    done | sort -uV
}

# The PHP version behind a fastcgi_pass target (unix:/path or host:port).
php_of_listen() {
    local t=${1#unix:} v f
    v=$(printf '%s' "$t" | sed -n 's#^.*/php\([0-9][0-9]*\.[0-9][0-9]*\)-fpm\.sock$#\1#p')
    if [ -n "$v" ]; then printf '%s' "$v"; return 0; fi
    for f in /etc/php/*/fpm/pool.d/*.conf; do
        [ -f "$f" ] || continue
        if awk -F= -v t="$t" '$1 ~ /^[ \t]*listen[ \t]*$/ { v = $2; gsub(/^[ \t"]+|[ \t"]+$/, "", v); if (v == t) found = 1 } END { exit !found }' "$f"; then
            printf '%s' "$f" | sed -n 's#^/etc/php/\([0-9][0-9]*\.[0-9][0-9]*\)/fpm/.*#\1#p'
            return 0
        fi
    done
    return 0
}

# The fastcgi_pass targets of the nginx server blocks in FILE whose root is the
# install dir (or its public/), in order; other server blocks are ignored.
nginx_fastcgi_targets() {
    awk -v d="$INSTALL_DIR" '
        function flush(  i) { if (hit) for (i = 1; i <= n; i++) print pass[i]; n = 0; hit = 0 }
        {
            line = $0
            sub(/#.*/, "", line)
            if (depth == 0 && line ~ /^[ \t]*server[ \t]*(\{|$)/) inserver = 1
            if (inserver) {
                if (match(line, /(^|[ \t;{])root[ \t]+[^;]+;/)) {
                    r = substr(line, RSTART, RLENGTH); sub(/^.*root[ \t]+/, "", r); sub(/;$/, "", r)
                    gsub(/"/, "", r); sub(/\/$/, "", r)
                    if (r == d || r == d "/public") hit = 1
                }
                if (match(line, /fastcgi_pass[ \t]+[^;]+;/)) {
                    v = substr(line, RSTART, RLENGTH); sub(/^fastcgi_pass[ \t]+/, "", v); sub(/;$/, "", v)
                    pass[++n] = v
                }
            }
            t = line
            depth += gsub(/\{/, "{", t) - gsub(/\}/, "}", t)
            if (inserver && depth <= 0 && line ~ /\}/) { flush(); inserver = 0; depth = 0 }
        }' "$1"
}

# Enabled nginx config files, ROXIPAM's own sites first.
php_nginx_sites() {
    local f
    for f in "/etc/nginx/sites-enabled/$NGINX_SITE" "/etc/nginx/sites-enabled/$NGINX_TAILNET_SITE" \
             /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
        if [ -f "$f" ]; then printf '%s\n' "$f"; fi
    done | awk '!seen[$0]++'
}

# PHP_SERVING (X.Y), PHP_SERVING_SRC / _DETAIL and PHP_SERVING_SOCK: the PHP that
# serves an existing install, from its nginx vhost or else the running php-fpm.
php_serving() {
    PHP_SERVING="" PHP_SERVING_SRC="" PHP_SERVING_DETAIL="" PHP_SERVING_SOCK=""
    [ "$FRESH" = "0" ] || return 0
    local f pass v
    while IFS= read -r f; do
        while IFS= read -r pass; do
            v=$(php_of_listen "$pass")
            [ -n "$v" ] || continue
            PHP_SERVING=$v
            PHP_SERVING_SRC="nginx $f"
            PHP_SERVING_DETAIL="from the nginx site $f (fastcgi_pass $pass)"
            case "$pass" in unix:/*) PHP_SERVING_SOCK=${pass#unix:} ;; esac
            return 0
        done < <(nginx_fastcgi_targets "$f")
    done < <(php_nginx_sites)

    local units www="" wcount=0 pool
    units=$( (systemctl list-units --type=service --state=running --no-legend --plain 'php*-fpm.service' 2>/dev/null || true) \
        | awk '{print $1}' | sed -n 's/^php\([0-9][0-9]*\.[0-9][0-9]*\)-fpm\.service$/\1/p' | sort -V)
    for v in $units; do
        pool=$(grep -lsF "$INSTALL_DIR" /etc/php/"$v"/fpm/pool.d/*.conf | head -n 1 || true)
        if [ -n "$pool" ]; then
            PHP_SERVING=$v
            PHP_SERVING_SRC="running php$v-fpm"
            PHP_SERVING_DETAIL="from the running php$v-fpm, whose pool $pool serves $INSTALL_DIR"
            return 0
        fi
        if grep -Eqs "^[[:space:]]*user[[:space:]]*=[[:space:]]*${APP_USER}[[:space:]]*$" /etc/php/"$v"/fpm/pool.d/*.conf; then
            www=$v
            wcount=$((wcount + 1))
        fi
    done
    if [ -n "$www" ]; then
        PHP_SERVING=$www
        PHP_SERVING_SRC="running php$www-fpm"
        PHP_SERVING_DETAIL="from the running php$www-fpm (pool user $APP_USER$(if [ "$wcount" -gt 1 ]; then echo "; the newest of $wcount running"; fi))"
    fi
}

# PHP_VERSION, PHP_SOURCE (short) and PHP_SOURCE_DETAIL; PHP_NOTE when the
# result deserves a warning (a version switch, a stale saved answer). No side effects.
php_resolve() {
    local installed
    php_serving
    PHP_NOTE=""
    if [ -n "$PHP_CHOICE" ]; then
        PHP_VERSION=$PHP_CHOICE
        PHP_SOURCE=$PHP_CHOICE_SRC
        PHP_SOURCE_DETAIL="asked for ($PHP_CHOICE_SRC)"
    elif [ -n "$PHP_SAVED" ] && { [ -z "$PHP_SERVING" ] || [ "$PHP_SERVING" = "$PHP_SAVED" ]; }; then
        PHP_VERSION=$PHP_SAVED
        PHP_SOURCE="saved answer${PHP_SERVING:+, matches $PHP_SERVING_SRC}"
        PHP_SOURCE_DETAIL="from the saved answers${PHP_SERVING:+; matches the PHP serving the app}"
    elif [ -n "$PHP_SERVING" ]; then
        PHP_VERSION=$PHP_SERVING
        PHP_SOURCE=$PHP_SERVING_SRC
        PHP_SOURCE_DETAIL=$PHP_SERVING_DETAIL
        if [ -n "$PHP_SAVED" ]; then
            PHP_NOTE="the saved answers say PHP $PHP_SAVED, but the app is served by PHP $PHP_SERVING: keeping $PHP_SERVING (pass --php-version to switch)"
        fi
    else
        installed=$(php_fpm_installed | tail -n 1)
        if [ -n "$installed" ]; then
            PHP_VERSION=$installed
            PHP_SOURCE="installed php$installed-fpm"
            PHP_SOURCE_DETAIL="the newest installed php-fpm package (php$installed-fpm)"
        else
            PHP_VERSION=$DISTRO_PHP
            PHP_SOURCE="$OS_LABEL default"
            PHP_SOURCE_DETAIL="the $OS_LABEL default"
            if [ "$FRESH" = "0" ]; then
                PHP_SOURCE_DETAIL+="; nothing on this server shows which PHP serves the app"
            fi
        fi
    fi
    if [ "$FRESH" = "0" ] && [ -n "$PHP_SERVING" ] && [ "$PHP_VERSION" != "$PHP_SERVING" ]; then
        PHP_NOTE="switches the app from PHP $PHP_SERVING ($PHP_SERVING_SRC) to PHP $PHP_VERSION"
    fi
}

# The PHP line of the summary screens and the dry-run plan.
php_row() {
    php_resolve
    printf '%s (source: %s)%s' "$PHP_VERSION" "$PHP_SOURCE" "${PHP_NOTE:+; NOTE: $PHP_NOTE}"
}

pick_php() {
    php_resolve
    printf '%s' "$PHP_VERSION" | grep -Eq '^[0-9]+\.[0-9]+$' || die "invalid PHP version: $PHP_VERSION"
    version_ge "$PHP_VERSION" 8.1 || die "PHP $PHP_VERSION is too old; ROXIPAM needs 8.1 or newer"
    PHP_BIN="/usr/bin/php$PHP_VERSION"
    PHP_FPM_UNIT="php$PHP_VERSION-fpm"
    PHP_FPM_SOCK="/run/php/php$PHP_VERSION-fpm.sock"
    if [ -n "$PHP_SERVING_SOCK" ] && [ "$PHP_SERVING" = "$PHP_VERSION" ]; then
        PHP_FPM_SOCK=$PHP_SERVING_SOCK
    fi
}

# ---------------------------------------------------------------- packages and dpkg health

# NEED_PKGS: what ROXIPAM needs from apt; MISSING_PKGS: those not installed and
# configured (a package dpkg left unpacked or half-configured counts as missing).
needed_packages() {
    NEED_PKGS=(nginx "php$PHP_VERSION-fpm" "php$PHP_VERSION-cli" "php$PHP_VERSION-mysql" "php$PHP_VERSION-curl"
               "php$PHP_VERSION-mbstring" "php$PHP_VERSION-xml"
               nmap mtr-tiny iputils-ping git unzip curl ca-certificates rsync openssl libcap2-bin sudo certbot)
    if command -v mysqld >/dev/null 2>&1 || command -v mariadbd >/dev/null 2>&1; then
        :
    elif [ "$DB_MODE" = "local" ]; then
        NEED_PKGS+=(mariadb-server mariadb-client)
    fi
    if ! command -v mysqldump >/dev/null 2>&1 && ! command -v mariadb-dump >/dev/null 2>&1; then
        NEED_PKGS+=(mariadb-client)
    fi
    case "$REPO" in
        git@*|ssh://*) NEED_PKGS+=(openssh-client) ;;
    esac
    local ok_list p
    ok_list=" $( (dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' "${NEED_PKGS[@]}" 2>/dev/null || true) \
        | awk '$1 == "ii" || $1 == "hi" {print $2}' | paste -sd' ' -) "
    MISSING_PKGS=()
    for p in "${NEED_PKGS[@]}"; do
        [[ "$ok_list" == *" $p "* ]] && continue
        case "$p" in nginx|certbot) command -v "$p" >/dev/null 2>&1 && continue ;; esac
        [[ " ${MISSING_PKGS[*]} " == *" $p "* ]] || MISSING_PKGS+=("$p")
    done
}

# DPKG_BROKEN ("package (state)"), DPKG_BROKEN_FPM, DPKG_INTERRUPTED and
# DPKG_LOCK (who holds the dpkg lock, empty if nobody). Read-only.
dpkg_health() {
    DPKG_BROKEN=() DPKG_BROKEN_FPM=() DPKG_INTERRUPTED=0 DPKG_LOCK=""
    command -v dpkg-query >/dev/null 2>&1 || return 0
    local st pkg why f pid out
    if ! out=$(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 2>&1); then
        DPKG_BROKEN+=("its package database ($(printf '%s' "$out" | grep -m 1 'error' | sed 's/^dpkg-query: //'))")
        DPKG_INTERRUPTED=1
        out=""
    fi
    while read -r st pkg; do
        case "${st:1:1}" in
            U) why="unpacked, not configured" ;;
            F) why="half-configured" ;;
            H) why="half-installed" ;;
            W) why="awaiting triggers" ;;
            t) why="triggers pending" ;;
            *) why="needs reinstalling" ;;
        esac
        DPKG_BROKEN+=("$pkg ($why)")
        case "$pkg" in php*-fpm) DPKG_BROKEN_FPM+=("$pkg") ;; esac
    done < <(printf '%s\n' "$out" | awk 'substr($1, 2, 1) ~ /[UFHWt]/ || substr($1, 3, 1) == "R" {print $1, $2}')
    if [ -n "$(ls -A /var/lib/dpkg/updates 2>/dev/null)" ]; then DPKG_INTERRUPTED=1; fi
    if command -v lslocks >/dev/null 2>&1; then
        for f in /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock; do
            pid=$( (lslocks -n -r -o PID,PATH 2>/dev/null || true) | awk -v f="$f" '$2 == f {print $1; exit}')
            if [ -n "$pid" ]; then
                DPKG_LOCK="$(ps -o comm= -p "$pid" 2>/dev/null || echo process) (PID $pid)"
                break
            fi
        done
    fi
}

dpkg_needs_fix() { [ "${#DPKG_BROKEN[@]}" -gt 0 ] || [ "$DPKG_INTERRUPTED" = "1" ]; }

# Plain-language explanation and the fix, for the pre-flight line and the stop before apt.
dpkg_fix_text() {
    local list="" n=${#DPKG_BROKEN[@]}
    if [ "$n" -gt 0 ]; then
        list=$(printf '%s, ' "${DPKG_BROKEN[@]:0:6}")
        list=${list%, }
        [ "$n" -le 6 ] || list+=" and $((n - 6)) more"
    fi
    local fpm
    fpm=$(printf '%s, ' "${DPKG_BROKEN_FPM[@]}")
    fpm=${fpm%, }
    printf 'An earlier apt or dpkg run was interrupted%s. apt cannot install anything until that is finished. Fix: sudo DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confold (it completes the setup of those packages and keeps your config files%s), then run the installer again.' \
        "${list:+; not finished: $list}" \
        "${fpm:+; it also restarts $fpm, so the sites they serve pause for a moment}"
}

# The title of the packages step: what apt will do, or why it will not run.
packages_title() {
    needed_packages
    dpkg_health
    if [ "${#MISSING_PKGS[@]}" -eq 0 ]; then
        printf 'System packages (PHP %s): all present, apt not needed' "$PHP_VERSION"
    elif dpkg_needs_fix; then
        printf 'Installing system packages (PHP %s): stops here until dpkg is repaired (see the dpkg/apt check)' "$PHP_VERSION"
    elif [ "${#MISSING_PKGS[@]}" -le 4 ]; then
        printf 'Installing system packages (PHP %s): %s' "$PHP_VERSION" "${MISSING_PKGS[*]}"
    else
        printf 'Installing system packages (PHP %s): %d to install' "$PHP_VERSION" "${#MISSING_PKGS[@]}"
    fi
}

# ---------------------------------------------------------------- choosing the mode

choose_mode() {
    local can_uninstall=0
    if [ "$MANAGED" = "1" ] && { [ "$FRESH" = "0" ] || [ -f "$STATE_FILE" ]; }; then can_uninstall=1; fi
    MODE=$OPT_MODE
    if [ -n "$MODE" ]; then
        case "$MODE" in
            install)
                [ "$FRESH" = "1" ] || die "ROXIPAM is already installed in $INSTALL_DIR; use --upgrade or --repair (or --install-dir for a second copy)" ;;
            upgrade|repair)
                [ "$FRESH" = "0" ] || die "there is no ROXIPAM install in $INSTALL_DIR to $MODE (no .env). Run without --$MODE to install" ;;
            uninstall)
                if [ "$can_uninstall" = "0" ]; then
                    if [ "$ADOPTED" = "1" ]; then
                        die "this install was not set up by the installer, so it cannot tell what to remove safely. See docs/operations/upgrading-with-installer.md for removing it by hand"
                    fi
                    die "there is nothing to uninstall in $INSTALL_DIR"
                fi
                if [ "$UI" = "none" ] && [ "$ASSUME_YES" != "1" ] && [ "$OPT_DRY_RUN" != "1" ]; then
                    die "uninstalling without a terminal needs --yes"
                fi ;;
        esac
    elif [ "$UI" = "none" ]; then
        if [ "$FRESH" = "1" ]; then MODE=install; else MODE=upgrade; fi
    else
        local items=()
        if [ "$FRESH" = "1" ]; then
            local resume=""
            [ "$DETECT_STATE" = leftovers ] && resume=" (resumes the unfinished install)"
            items+=(Install "Install ROXIPAM on this server$resume")
            [ "$can_uninstall" = "1" ] && items+=(Uninstall "Remove what the unfinished install left behind")
        else
            items+=(Upgrade "Back up the database, fetch the new code, migrate, restart")
            items+=(Repair "Re-apply nginx, systemd, permissions and scan privileges; data untouched")
            [ "$can_uninstall" = "1" ] && items+=(Uninstall "Remove ROXIPAM (keep the data, or remove everything)")
        fi
        local def=${items[0]}
        UI_OK=Select UI_CANCEL=Quit
        ui_menu "What would you like to do?" "Found: $DETECT_LABEL" "$def" "${items[@]}" || cancelled
        UI_OK="" UI_CANCEL=""
        MODE=$(printf '%s' "$UI_REPLY" | tr '[:upper:]' '[:lower:]')
    fi
}

# ---------------------------------------------------------------- questions (install wizard)

v_domain() {
    local d
    d=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
    if [ -z "$d" ]; then echo "The domain cannot be empty."; return 1; fi
    if valid_domain "$d" || valid_ipv4 "$d" || [ "$d" = "localhost" ]; then return 0; fi
    echo "'$1' is not a hostname (like ipam.example.com) or an IPv4 address."
    return 1
}
v_email() {
    [ -z "$1" ] && return 0
    printf '%s' "$1" | grep -Eq '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' && return 0
    echo "'$1' does not look like an email address (leave it empty to skip)."
    return 1
}
v_user() {
    printf '%s' "$1" | grep -Eq '^[A-Za-z0-9_.@-]{1,64}$' && return 0
    echo "Use 1-64 letters, digits or _ . @ -"
    return 1
}
v_org() {
    if [ -n "$1" ] && [ "${#1}" -le 191 ]; then return 0; fi
    echo "Use 1-191 characters."
    return 1
}
v_ident() {
    valid_ident "$1" && return 0
    echo "Use 1-32 letters, digits or underscores."
    return 1
}
v_host() {
    printf '%s' "$1" | grep -Eq '^[A-Za-z0-9.:_-]+$' && return 0
    echo "Enter a hostname or IP address."
    return 1
}
v_port() {
    if [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; then return 0; fi
    echo "A port is a number from 1 to 65535."
    return 1
}
v_abs_path() {
    case "$1" in /?*) [[ "$1" != *" "* ]] && return 0 ;; esac
    echo "Use an absolute path without spaces, like /var/www/ipam."
    return 1
}
v_php() {
    if printf '%s' "$1" | grep -Eq '^[0-9]+\.[0-9]+$' && version_ge "$1" 8.1; then return 0; fi
    [ -z "$1" ] && return 0
    echo "Use a version like 8.3 (8.1 or newer), or leave it empty for the default."
    return 1
}
v_required() {
    [ -n "$1" ] && return 0
    echo "This cannot be empty."
    return 1
}

ask_domain() {
    local def=${DOMAIN:-$(hostname -f 2>/dev/null || hostname)}
    ui_input "Domain" "The address you will open the panel on.

A hostname like ipam.example.com is best: point its DNS A (and AAAA) record at this server and the installer can get a free HTTPS certificate. The server's IP address also works, over plain HTTP." "$def" v_domain || return 1
    DOMAIN=$(printf '%s' "$UI_REPLY" | tr '[:upper:]' '[:lower:]')
    dns_check "$DOMAIN"
    if ! valid_domain "$DOMAIN"; then TLS=no; fi
}

ask_tls() {
    if ! valid_domain "$DOMAIN"; then
        ui_msg "HTTPS" "Let's Encrypt only issues certificates for domain names, so $DOMAIN is served over plain HTTP. Use a domain name to get HTTPS."
        TLS=no
        return 0
    fi
    [ "${DNS_FOR:-}" = "$DOMAIN" ] || dns_check "$DOMAIN"
    if ui_yesno "HTTPS" "Get a free HTTPS certificate from Let's Encrypt for $DOMAIN?

DNS check: $DNS_DETAIL

Port 80 must be reachable from the internet. If it fails, the install still finishes on HTTP and you can re-run the installer later to retry." \
        "$([ "$DNS_STATUS" = PASS ] && echo y || echo n)" "HTTPS" "HTTP only"; then
        TLS=yes
        ui_input "Let's Encrypt email" "Let's Encrypt sends certificate expiry notices here. Leave empty to use the admin email${ADMIN_EMAIL:+ ($ADMIN_EMAIL)}." "$TLS_EMAIL" v_email || return 1
        TLS_EMAIL=$UI_REPLY
    else
        TLS=no
    fi
}

# Quick install: HTTPS whenever the domain is a name that resolves here.
auto_tls() {
    if [ -n "$OPT_TLS" ]; then TLS=$OPT_TLS; return 0; fi
    if valid_domain "$DOMAIN" && [ "$DNS_STATUS" = "PASS" ]; then
        TLS=yes
    else
        TLS=no
    fi
}

ask_admin_user() {
    ui_input "Admin username" "The first administrator account. It can manage everything, including other organisations (super-admin)." "$ADMIN_USER" v_user || return 1
    ADMIN_USER=$UI_REPLY
}

ask_admin_email() {
    ui_input "Admin email" "Optional. Used for the admin account and for Let's Encrypt expiry notices." "$ADMIN_EMAIL" v_email || return 1
    ADMIN_EMAIL=$UI_REPLY
}

ask_admin_password() {
    local p1 p2
    while true; do
        ui_password "Admin password" "Choose the admin password (8+ characters), or leave it empty and the installer generates a strong one and shows it once at the end." || return 1
        p1=$UI_REPLY
        if [ -z "$p1" ]; then OPT_ADMIN_PASSWORD=""; return 0; fi
        case "$p1" in *$'\n'*|*$'\r'*) ui_msg "Admin password" "Line breaks are not allowed."; continue ;; esac
        if [ "${#p1}" -lt 8 ]; then ui_msg "Admin password" "At least 8 characters, please."; continue; fi
        ui_password "Admin password" "Type the same password again." || return 1
        p2=$UI_REPLY
        if [ "$p1" = "$p2" ]; then OPT_ADMIN_PASSWORD=$p1; return 0; fi
        ui_msg "Admin password" "The two passwords do not match. Try again."
    done
}

ask_org() {
    ui_input "Organisation name" "ROXIPAM can host several organisations (tenants). This names the first one, which the admin belongs to. You can rename it later in the panel." "${ORG_NAME:-Default}" v_org || return 1
    ORG_NAME=$UI_REPLY
}

ask_db() {
    ui_menu "Database" "Where should ROXIPAM keep its data?" "$DB_MODE" \
        local "Install MariaDB on this server (recommended)" \
        external "Use an existing MySQL 8+ / MariaDB 10.5+ server" || return 1
    DB_MODE=$UI_REPLY
    if [ "$DB_MODE" = "local" ]; then
        DB_HOST=127.0.0.1
        DB_PORT=3306
        OPT_DB_PASSWORD=""
        return 0
    fi
    [ "$DB_HOST" != "127.0.0.1" ] || DB_HOST=""
    ui_input "Database host" "Hostname or IP of the database server." "$DB_HOST" v_host || return 1
    DB_HOST=$UI_REPLY
    ui_input "Database port" "Usually 3306." "$DB_PORT" v_port || return 1
    DB_PORT=$UI_REPLY
    ui_input "Database name" "The database must already exist and be empty (ROXIPAM creates its tables)." "$DB_NAME" v_ident || return 1
    DB_NAME=$UI_REPLY
    ui_input "Database user" "A user with all privileges on that database." "$DB_USER" v_ident || return 1
    DB_USER=$UI_REPLY
    while true; do
        ui_password "Database password" "Password of $DB_USER. It is written only to the app's .env (mode 640)." || return 1
        if [ -n "$UI_REPLY" ]; then OPT_DB_PASSWORD=$UI_REPLY; return 0; fi
        ui_msg "Database password" "The password cannot be empty."
    done
}

ask_priv() {
    ui_menu "Privileged scans" "SYN scans and OS detection need raw sockets. How should the local scan worker get them?" "$PRIV_MODE" \
        caps "File capabilities on nmap (recommended)" \
        off "No raw sockets: preset scans only" || return 1
    PRIV_MODE=$UI_REPLY
    PRIV_EXPLICIT=1
}

ask_extras() {
    local items=(provisioning "One-click domain provisioning (root helper via sudo)" "$([ "$PROVISIONING" = yes ] && echo on || echo off)")
    if command -v tailscale >/dev/null 2>&1; then
        items+=(tailnet "Agent-only listener on this server's Tailscale IP" "$([ "$TAILNET" = yes ] && echo on || echo off)")
    fi
    local note="Space toggles, Enter confirms. You can change these later by running the installer again."
    command -v tailscale >/dev/null 2>&1 || note+=$'\n\n'"(The Tailscale agent listener is offered once Tailscale is installed on this server.)"
    ui_checklist "Optional parts" "$note" "${items[@]}" || return 1
    # The OPT_ values mark an explicit choice: turning a part off removes what it installed.
    PROVISIONING=no
    case " $UI_REPLY " in *" provisioning "*) PROVISIONING=yes ;; esac
    OPT_PROVISIONING=$PROVISIONING
    if command -v tailscale >/dev/null 2>&1; then
        TAILNET=no
        case " $UI_REPLY " in *" tailnet "*) TAILNET=yes ;; esac
        OPT_TAILNET=$TAILNET
    fi
}

ask_install_dir() {
    ui_input "Install directory" "Where the application code lives. nginx serves its public/ folder." "$INSTALL_DIR" v_abs_path || return 1
    INSTALL_DIR=${UI_REPLY%/}
}

ask_php() {
    local auto
    auto=$(PHP_CHOICE='' php_resolve; printf '%s, %s' "$PHP_VERSION" "$PHP_SOURCE_DETAIL")
    ui_input "PHP version" "Leave empty for automatic ($auto). Another version must be available from your apt sources (e.g. the ondrej/php PPA)." "$PHP_CHOICE" v_php || return 1
    PHP_CHOICE=$UI_REPLY
    PHP_CHOICE_SRC="your choice"
}

ask_source() {
    local items=(git "Git repository (default; upgrades pull from it)" tarball "A release tarball (.tar.gz URL)")
    [ -n "$SCRIPT_DIR" ] && items+=(local "This checkout: $SCRIPT_DIR")
    ui_menu "Code source" "Where should the installer get ROXIPAM from?" "${SOURCE_CHOICE:-git}" "${items[@]}" || return 1
    SOURCE_CHOICE=$UI_REPLY
    case "$SOURCE_CHOICE" in
        git)
            ui_input "Git repository" "HTTPS or git@ URL." "${REPO:-$ROXIPAM_DEFAULT_REPO}" v_required || return 1
            REPO=$UI_REPLY
            ui_input "Branch, tag or commit" "What to install. Upgrades follow a branch." "${REF:-$ROXIPAM_DEFAULT_REF}" v_required || return 1
            REF=$UI_REPLY
            case "$REPO" in
                https://*)
                    ui_password "Access token" "Only for a private repository: an HTTPS token used for this run only (never saved). Leave empty for a public repository." || return 1
                    OPT_GIT_TOKEN=$UI_REPLY ;;
            esac ;;
        tarball)
            ui_input "Tarball URL" "URL of a .tar.gz with the ROXIPAM tree." "$TARBALL_URL" v_required || return 1
            TARBALL_URL=$UI_REPLY ;;
    esac
}

source_label() {
    case "${SOURCE_CHOICE:-${SOURCE:-}}" in
        tarball) printf 'tarball %s' "$TARBALL_URL" ;;
        local) printf 'this checkout (%s)' "${SCRIPT_DIR:-$LOCAL_DIR}" ;;
        git|"")
            if [ -z "${SOURCE_CHOICE:-}" ] && [ -n "$SCRIPT_DIR" ] && [ "$FRESH" = "1" ]; then
                printf 'this checkout (%s)' "$SCRIPT_DIR"
            else
                printf 'git %s @ %s' "${REPO:-$ROXIPAM_DEFAULT_REPO}" "${REF:-$ROXIPAM_DEFAULT_REF}"
            fi ;;
    esac
}

tls_label() {
    if [ "$TLS" = "yes" ]; then
        printf "HTTPS via Let's Encrypt"
        [ "${DNS_FOR:-}" = "$DOMAIN" ] && [ "$DNS_STATUS" != "PASS" ] && printf ' (DNS not confirmed)'
    else
        printf 'HTTP only'
    fi
    return 0
}

confirm_quit() {
    ui_yesno "Quit" "Quit the installer? Nothing has been changed." n "Quit" "Back" && cancelled
    return 0
}

# ask_or_quit ASK_FUNCTION: Cancel/Back on a question offers to quit, else asks again.
ask_or_quit() {
    until "$1"; do confirm_quit; done
}

wizard_install() {
    local flavor=$OPT_FLAVOR
    while [ -z "$flavor" ]; do
        ui_menu "Install type" "Quick asks only for the domain, an email and the admin account, and uses sensible defaults for the rest (you still see everything before it starts). Custom asks about every option." quick \
            quick "Quick install (recommended)" \
            custom "Custom install: database, scans, extras, source" || { confirm_quit; continue; }
        flavor=$UI_REPLY
    done
    FLAVOR=$flavor
    ask_or_quit ask_domain
    if [ "$flavor" = "custom" ]; then
        ask_or_quit ask_tls
    else
        auto_tls
        if valid_domain "$DOMAIN" && [ "$TLS" = "no" ] && [ -z "$OPT_TLS" ]; then
            ui_msg "HTTPS is off for now" "DNS check: $DNS_DETAIL

The panel will use plain HTTP. If you know ports 80/443 reach this server (for example through NAT), turn HTTPS on in the summary screen."
        fi
    fi
    ask_or_quit ask_admin_email
    ask_or_quit ask_admin_user
    if [ -z "$OPT_ADMIN_PASSWORD" ]; then ask_or_quit ask_admin_password; fi
    if [ "$flavor" = "custom" ]; then
        ask_or_quit ask_org
        ask_or_quit ask_db
        ask_or_quit ask_priv
        ask_or_quit ask_extras
        ask_or_quit edit_install_dir
        ask_or_quit ask_php
        ask_or_quit ask_source
    fi
}

# ---------------------------------------------------------------- summary screens (review before anything runs)

# review TITLE INTRO GO_LABEL: KEYS/LABELS/VALUES arrays are filled by the
# caller's summary_rows function; picking a row runs edit_<key>.
review() {
    local title=$1 intro=$2 go=$3 rows_fn=$4 i n reply
    while true; do
        KEYS=() LABELS=() VALUES=()
        "$rows_fn"
        n=${#KEYS[@]}
        if [ "$UI" = "whiptail" ]; then
            local items=("$go" "Start now (nothing has been changed yet)")
            for ((i = 0; i < n; i++)); do items+=("${LABELS[$i]}" "${VALUES[$i]}"); done
            UI_OK=Select UI_CANCEL=Quit
            if ! ui_menu "$title" "$intro"$'\n'"Pick a line to change it." "$go" "${items[@]}"; then
                UI_OK="" UI_CANCEL=""
                ui_yesno "Quit" "Quit without changing anything?" n "Quit" "Back" && cancelled
                continue
            fi
            UI_OK="" UI_CANCEL=""
            [ "$UI_REPLY" = "$go" ] && return 0
            for ((i = 0; i < n; i++)); do
                if [ "${LABELS[$i]}" = "$UI_REPLY" ]; then "edit_${KEYS[$i]}" || true; fi
            done
        else
            tty_out '\n%s%s%s\n%s\n\n' "$C_BOLD" "$title" "$C_OFF" "$intro"
            for ((i = 0; i < n; i++)); do
                tty_out '  %2d) %-20s %s\n' $((i + 1)) "${LABELS[$i]}" "${VALUES[$i]}"
            done
            tty_out '\nPress Enter to %s, type a number to change that line, or q to quit: ' "$(printf '%s' "$go" | tr '[:upper:]' '[:lower:]')"
            IFS= read -r reply </dev/tty || reply=""
            case "$reply" in
                "") return 0 ;;
                [Qq]|[Qq]uit) cancelled ;;
            esac
            if [[ "$reply" =~ ^[0-9]+$ ]] && [ "$reply" -ge 1 ] && [ "$reply" -le "$n" ]; then
                "edit_${KEYS[$((reply - 1))]}" || true
            else
                tty_out 'Type a number from 1 to %s.\n' "$n"
            fi
        fi
    done
}

row() { KEYS+=("$1"); LABELS+=("$2"); VALUES+=("$3"); }

install_rows() {
    row domain "Domain" "$DOMAIN"
    row tls "HTTPS" "$(tls_label)"
    row admin_user "Admin username" "$ADMIN_USER"
    row admin_email "Admin email" "${ADMIN_EMAIL:-(none)}"
    row admin_password "Admin password" "$([ -n "$OPT_ADMIN_PASSWORD" ] && echo "set by you" || echo "generated, shown once at the end")"
    row org "Organisation" "${ORG_NAME:-Default}"
    if [ "$DB_MODE" = "local" ]; then
        row db "Database" "MariaDB on this server (random password)"
    else
        row db "Database" "$DB_USER@$DB_HOST:$DB_PORT/$DB_NAME"
    fi
    row priv "Privileged scans" "$PRIV_MODE"
    row extras "Optional parts" "provisioning: $PROVISIONING, tailnet listener: $TAILNET"
    row install_dir "Install directory" "$INSTALL_DIR"
    row php "PHP" "$(php_row)"
    row source "Code source" "$(source_label)"
}

edit_domain() { ask_domain && { [ "${FLAVOR:-quick}" = "custom" ] || auto_tls; }; }
edit_tls() { ask_tls; }
edit_admin_user() { ask_admin_user; }
edit_admin_email() { ask_admin_email; }
edit_admin_password() { ask_admin_password; }
edit_org() { ask_org; }
edit_db() { ask_db; }
edit_priv() { ask_priv; }
edit_extras() { ask_extras; }
edit_install_dir() {
    local before=$INSTALL_DIR
    ask_install_dir || return 1
    if [ -f "$INSTALL_DIR/.env" ]; then
        ui_msg "Install directory" "$INSTALL_DIR already holds a ROXIPAM install. Run the installer with --install-dir $INSTALL_DIR to upgrade or repair it."
        INSTALL_DIR=$before
    fi
}
edit_php() {
    if [ "$FRESH" = "0" ]; then
        php_resolve
        ui_yesno "Switch PHP?" "ROXIPAM runs on PHP ${PHP_SERVING:-$PHP_VERSION} (${PHP_SERVING_DETAIL:-$PHP_SOURCE_DETAIL}). An upgrade or repair keeps it.

Switching installs the new PHP if needed, points the systemd units (and the nginx site, when the installer manages it) at it, and restarts the services. A site set up by hand keeps its nginx config: change its fastcgi_pass yourself. The old PHP keeps running for anything else that uses it.

Only switch on purpose." n "Switch" "Keep" || return 0
    fi
    ask_php
}
edit_source() { ask_source; }

upgrade_rows() {
    row from "Installed" "${DETECT_COMMIT:-unknown version}${DETECT_SCHEMA_DB:+, schema v$DETECT_SCHEMA_DB}"
    row target "Upgrade to" "$(case "$RUN_SOURCE" in git) printf 'git %s @ %s' "$REPO" "$REF" ;; local) printf 'checkout %s' "$LOCAL_DIR" ;; tarball) printf '%s' "$TARBALL_URL" ;; *) printf 'the code already in place (no download)' ;; esac)"
    row backup "Database backup" "$([ "$OPT_NO_BACKUP" = 1 ] && echo "off (not recommended)" || echo "yes, to $OPT_BACKUP_DIR/ipam-backup-<time>/")"
    row php "PHP" "$(php_row)"
    row force "Edited config files" "$([ "$OPT_FORCE_CONFIG" = 1 ] && echo "replace (old copies saved)" || echo "keep (a proposed copy is saved)")"
    [ "$ADOPTED" = "1" ] && row adopted "Note" "set up by hand: only code, deps and schema change"
    return 0
}
edit_from() { ui_msg "Installed" "$DETECT_LABEL"; }
edit_adopted() {
    ui_msg "Set up by hand" "This install was not created by the installer. Its .env, nginx site and systemd units are left as they are; the upgrade only updates the code, dependencies and schema, then restarts the services."
}
edit_backup() {
    if ui_yesno "Database backup" "Dump the database to $OPT_BACKUP_DIR/ipam-backup-<time>/ before changing anything? Strongly recommended: it is the way back if something goes wrong." y "Back up" "Skip"; then
        OPT_NO_BACKUP=0
        ui_input "Backup location" "Parent directory of the per-run backup folder." "$OPT_BACKUP_DIR" v_abs_path && OPT_BACKUP_DIR=$UI_REPLY
    else
        OPT_NO_BACKUP=1
    fi
    return 0
}
edit_force() {
    if ui_yesno "Edited config files" "When an installer-written file (nginx site, systemd unit, sudoers rule) was edited by hand, should the installer replace it with its own version? The edited copy is saved under $STATE_DIR/replaced/ first.

No keeps your edits and saves the installer's version under $PROPOSED_DIR/ for you to compare." n "Replace" "Keep"; then
        OPT_FORCE_CONFIG=1
    else
        OPT_FORCE_CONFIG=0
    fi
}

repair_rows() {
    row priv "Privileged scans" "$PRIV_MODE"
    row extras "Optional parts" "provisioning: $PROVISIONING, tailnet listener: $TAILNET"
    row php "PHP" "$(php_row)"
    row force "Edited config files" "$([ "$OPT_FORCE_CONFIG" = 1 ] && echo "replace (old copies saved)" || echo "keep (a proposed copy is saved)")"
    [ "$ADOPTED" = "1" ] && row adopted "Note" "set up by hand: its nginx site and units are only checked"
    return 0
}

uninstall_rows() {
    row what "Remove" "$([ "$OPT_PURGE" = 1 ] && echo "EVERYTHING: services, config, code, database, certificate" || echo "services and config; keep code, .env and database")"
    row backup "Final backup" "$([ "$OPT_NO_BACKUP" = 1 ] && echo "none" || echo "database + .env to $OPT_BACKUP_DIR/ipam-backup-<time>/")"
    return 0
}
edit_what() {
    ui_menu "Uninstall" "How much should go?" "$([ "$OPT_PURGE" = 1 ] && echo remove-all || echo keep-data)" \
        keep-data "Remove services, nginx site, sudoers and caps; keep code, .env and database" \
        remove-all "Remove everything, including the database and $INSTALL_DIR" || return 1
    if [ "$UI_REPLY" = "remove-all" ]; then OPT_PURGE=1; else OPT_PURGE=0; fi
}

# The upgrade summary's "Upgrade to" line: pick another branch/tag.
edit_target() {
    if [ "$RUN_SOURCE" = "git" ]; then
        ui_input "Upgrade to" "Branch, tag or commit of $REPO." "$REF" v_required || return 1
        REF=$UI_REPLY
    elif [ "$RUN_SOURCE" = "tarball" ]; then
        ui_input "Upgrade to" "URL of the new release tarball (.tar.gz)." "$TARBALL_URL" v_required || return 1
        TARBALL_URL=$UI_REPLY
    else
        ui_msg "Upgrade to" "This install takes its code from $(source_label). Update that first, then run the installer from it."
    fi
}

wizard_mode() {
    case "$MODE" in
        install)
            wizard_install
            review "Review your choices" "Nothing has been changed yet." "Install" install_rows ;;
        upgrade)
            finalize_settings
            review "Upgrade ROXIPAM" "Found: $DETECT_LABEL"$'\n'"The upgrade backs up the database, stops the workers, updates the code, runs the migrations and restarts everything." "Upgrade" upgrade_rows ;;
        repair)
            review "Repair ROXIPAM" "Re-applies the nginx site, systemd units, file permissions and scan privileges, reinstalls PHP dependencies and restarts the services. Code, .env and data are not touched." "Repair" repair_rows ;;
        uninstall)
            until edit_what; do confirm_quit; done
            review "Uninstall ROXIPAM" "Packages (nginx, PHP, MariaDB, nmap) stay installed; earlier backups in $OPT_BACKUP_DIR are kept." "Uninstall" uninstall_rows
            confirm_uninstall ;;
    esac
}

confirm_uninstall() {
    local word=${DOMAIN:-remove}
    if [ "$OPT_PURGE" = "1" ]; then
        ui_input "Confirm: remove everything" "This deletes the database $DB_NAME$([ "$DB_MODE" = external ] && echo " (no: it is external and is left alone)"), $INSTALL_DIR and $STATE_DIR. It cannot be undone$([ "$OPT_NO_BACKUP" = 1 ] && echo ", and no backup is taken").

Type $word to confirm." "" || cancelled
        [ "$UI_REPLY" = "$word" ] || { ui_msg "Uninstall" "That did not match '$word'. Nothing was changed."; cancelled; }
    else
        ui_yesno "Confirm uninstall" "Stop ROXIPAM and remove its services and web config? The code, .env and database stay, so Repair or Upgrade can bring it back." n "Uninstall" "Cancel" || cancelled
    fi
}

# ---------------------------------------------------------------- packages

install_packages() {
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1
    needed_packages
    if [ "${#MISSING_PKGS[@]}" -eq 0 ]; then
        ok "all needed packages are installed; apt not needed"
    else
        info "to install: ${MISSING_PKGS[*]}"
        dpkg_health
        if dpkg_needs_fix; then
            DPKG_STOP=1
            die "$(dpkg_fix_text)"
        fi
        local apt_opts=(-o DPkg::Lock::Timeout=300)
        [ -z "$DPKG_LOCK" ] || info "waiting up to 5 minutes for $DPKG_LOCK to release the dpkg lock"
        apt-get "${apt_opts[@]}" update -qq
        if ! apt-cache show "php$PHP_VERSION-fpm" >/dev/null 2>&1; then
            die "php$PHP_VERSION-fpm is not available from your apt sources (choose another --php-version)"
        fi
        # --no-upgrade: never bump packages that are already installed (upgrades of
        # nginx, MariaDB or PHP stay the admin's call).
        apt-get "${apt_opts[@]}" install -y -q --no-upgrade --no-install-recommends "${MISSING_PKGS[@]}" >"$TMPD/apt.log" 2>&1 || {
            tail -n 30 "$TMPD/apt.log" >&2
            die "apt-get install failed"
        }
        ok "packages present"
    fi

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
                    --exclude=/storage/logs/* --exclude=/storage/branding/* --exclude=/storage/branding-quarantine
                    --exclude=/public/uploads/branding/* --exclude=/data)
    (cd "$src" && find . -path ./.git -prune -o -path ./vendor -prune -o -path ./data -prune \
        -o -path ./storage/cache -prune -o -path ./storage/logs -prune -o -path ./storage/branding -prune \
        -o -path ./storage/branding-quarantine -prune -o -path ./public/uploads/branding -prune \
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
    for d in storage storage/cache storage/logs storage/branding public/uploads public/uploads/branding; do
        mkdir -p "$INSTALL_DIR/$d"
    done
    chown -R "$APP_USER:$APP_GROUP" "$INSTALL_DIR/storage" "$INSTALL_DIR/public/uploads"
    chmod -R u+rwX,g+rwX,o-w "$INSTALL_DIR/storage" "$INSTALL_DIR/public/uploads"
    if [ -f "$INSTALL_DIR/bin/provision-domain.sh" ]; then
        chmod 755 "$INSTALL_DIR/bin/provision-domain.sh"
    fi
    if [ -f "$INSTALL_DIR/.env" ]; then
        secure_env "$INSTALL_DIR/.env"
    fi
}

# ---------------------------------------------------------------- .env

# .env holds the secrets: it must end up 640 root:www-data (or tighter), on
# fresh installs, upgrades and repairs alike. Bits are only ever removed, never
# added beyond what PHP-FPM and the workers need to read it (g+r for www-data).
# The contents are never touched.
secure_env() {
    local env=$1 before after owner group
    before=$(stat -c '%a %U:%G' "$env")
    owner=$(stat -c %U "$env")
    group=$(stat -c %G "$env")
    if [ "$owner" = "$APP_USER" ]; then
        # The web server owns it (some hand-made installs): it reads it as the owner.
        chmod g-wx,o-rwx "$env"
    else
        # root (or a deploy user, kept as owner): the web server reads it through its
        # group, which is set before the other read paths are removed.
        [ "$group" = "$APP_GROUP" ] || chgrp "$APP_GROUP" "$env"
        chmod u-x,g-wx,o-rwx,g+r "$env"
    fi
    after=$(stat -c '%a %U:%G' "$env")
    if [ "$before" != "$after" ]; then
        warn ".env was $before; it is now $after (secrets readable by root and the web server only)"
    else
        ok ".env is $after"
    fi
    if ! runuser -u "$APP_USER" -- test -r "$env"; then
        die "$APP_USER cannot read $env; make it readable by the $APP_GROUP group (chgrp $APP_GROUP .env; chmod 640 .env)"
    fi
}

write_env() {
    local example="$INSTALL_DIR/.env.example" out="$TMPD/env.new" ov="$TMPD/env.overrides"
    [ -f "$example" ] || die "missing $example"
    # Only ever for a first install: never replace the secrets of an existing one.
    [ ! -e "$INSTALL_DIR/.env" ] || die "$INSTALL_DIR/.env already exists; refusing to overwrite it (run the installer again to upgrade or repair that install)"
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
        printf 'SUDO_PATH\t%s\n' "$(dotenv_value "$(command -v sudo || echo /usr/bin/sudo)")"
        printf 'DEPLOY_SECRET_KEY\t%s\n' "$(dotenv_value "$(openssl rand -base64 32)")"
        printf 'APP_KEY\t%s\n' "$(dotenv_value "$(openssl rand -base64 32)")"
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
        ok "secrets generated (SESSION_SECRET, DEPLOY_SECRET_KEY, APP_KEY, DB password); mode 640 root:$APP_GROUP"
    else
        ok "secrets generated (SESSION_SECRET, DEPLOY_SECRET_KEY, APP_KEY), DB credentials as given; mode 640 root:$APP_GROUP"
    fi
    info "back up .env with the DB dumps: DEPLOY_SECRET_KEY opens stored deploy and Virtualizor credentials, APP_KEY the users' TOTP secrets"
}

# APP_KEY encrypts TOTP secrets. An upgrade from a release without it adds one to the existing
# .env (the one key the installer adds by itself: without it nobody can turn on TOTP). The line
# goes on a new line even when the file does not end with a newline. A key already set is never
# touched, whatever its value: replacing it would lock out every TOTP user.
ensure_app_key() {
    local env="$INSTALL_DIR/.env" managed key
    [ -f "$env" ] || return 0
    if grep -Eq '^[[:space:]]*(export[[:space:]]+)?APP_KEY=' "$env"; then
        [ -n "$(env_get APP_KEY "$env" || true)" ] && return 0
    fi
    managed=0
    [ "$(managed_sha "$env")" = "$(sha_of "$env")" ] && managed=1
    key=$(openssl rand -base64 32)
    if grep -Eq '^[[:space:]]*(export[[:space:]]+)?APP_KEY=[[:space:]]*(""|'"''"')?[[:space:]]*$' "$env"; then
        sed -i -E "s#^[[:space:]]*(export[[:space:]]+)?APP_KEY=.*\$#APP_KEY=$key#" "$env"
    else
        if [ -s "$env" ] && [ -n "$(tail -c 1 "$env")" ]; then
            printf '\n' >>"$env"
        fi
        printf '# Encrypts TOTP secrets at rest. Back it up with the database; never change it.\nAPP_KEY=%s\n' "$key" >>"$env"
    fi
    [ "$managed" = "1" ] && managed_record "$env" "$(sha_of "$env")"
    ok "added APP_KEY to .env (it encrypts TOTP secrets: back .env up with the database)"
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
        info "DEPLOY_SECRET_KEY is empty in .env (remembered deploy credentials are off and Virtualizor servers cannot be added)."
        info "To turn them on: php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;' and set it in .env."
    fi
    if [ "$PROVISIONING" = "no" ] && [ "${OPT_PROVISIONING:-}" = "no" ] && [ "$(env_get PROVISION_ENABLED "$env" || true)" = "true" ]; then
        warn "provisioning is off (its sudoers rule is removed) but .env has PROVISION_ENABLED=true; set it to false in .env to hide the panel controls"
    fi
    if [ "$PROVISIONING" = "yes" ] && [ "$(env_get PROVISION_ENABLED "$env" || true)" != "true" ]; then
        warn "provisioning is enabled in sudoers but .env has PROVISION_ENABLED != true; set it in .env to show the panel controls"
    fi
    if [ "$(env_get NMAP_SUDO "$env" || echo false)" = "true" ]; then
        warn ".env has NMAP_SUDO=true, which is ignored now (nmap never runs through sudo); remove the line from .env"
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

# shellcheck disable=SC2120 # phase passes --schema-only
migrate() {
    # The app migrates itself on first use too; running it here first shows the
    # output and stops the install on an error.
    as_app "$PHP_BIN" "$INSTALL_DIR/database/migrate.php" "$@" >"$TMPD/migrate.log" 2>&1 || {
        cat "$TMPD/migrate.log" >&2
        die "database/migrate.php failed"
    }
    sed 's/^/    /' "$TMPD/migrate.log"
}

setup_admin() {
    local pw generated=0
    pw=$OPT_ADMIN_PASSWORD
    if [ -z "$pw" ]; then
        pw=$(rand_password)
        generated=1
    fi
    [ -f "$INSTALL_DIR/bin/create-admin.php" ] \
        || die "this release has no bin/create-admin.php; install it with the install.sh from the same release"
    # The first admin goes through Setup::createFirstAdmin(), which also creates the
    # default tenant; an existing account gets the new password and the admin role.
    local org_args=()
    if [ -n "$ORG_NAME" ] && grep -q -- '--org=' "$INSTALL_DIR/bin/create-admin.php"; then
        org_args=("--org=$ORG_NAME")
    fi
    FAIL_CMD="php bin/create-admin.php $ADMIN_USER ${ADMIN_EMAIL:-''} ${org_args[*]}"
    printf '%s\n' "$pw" | as_app "$PHP_BIN" "$INSTALL_DIR/bin/create-admin.php" "$ADMIN_USER" "$ADMIN_EMAIL" "${org_args[@]}" >"$TMPD/admin.log" 2>&1 || {
        cat "$TMPD/admin.log" >&2
        die "could not create the admin account"
    }
    if grep -q "locked the default" "$TMPD/admin.log"; then
        info "the 'admin' account had the default password 'admin'; it now has a random password nobody knows"
    fi
    ADMIN_READY=1
    state_save
    if [ "$generated" = "1" ]; then
        ADMIN_PASSWORD_SHOWN=$pw
        ADMIN_PASSWORD_GENERATED=1
        # Shown now as well as at the end, so a later failure cannot lose it
        # (fd 3 is the terminal and never the log; the whiptail run shows it at the end,
        # or on the failure screen).
        if [ "$UI" != "whiptail" ]; then
            printf '    %sadmin password for %s: %s%s  (not stored anywhere; repeated in the summary)\n' \
                "$C_BOLD" "$ADMIN_USER" "$pw" "$C_OFF" >&3
        fi
        info "admin password generated (shown on screen, never written to the log)"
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
    local nmap_real sudoers=/etc/sudoers.d/ipam-nmap hook=/etc/apt/apt.conf.d/99roxipam-nmap-caps
    nmap_real=$(readlink -f "$(command -v nmap)")
    if [ "$PRIV_EXPLICIT" = "0" ]; then
        info "keeping the current mode; pass --privileged-scans to change it"
    fi
    # The removed sudo mode's rule (user ALL=(root) NOPASSWD: nmap) is root for the web user: nmap
    # runs any NSE script it is given. It goes on every run, whatever the mode.
    if [ -f "$sudoers" ]; then
        if [ -n "$(managed_sha "$sudoers")" ]; then
            rm -f "$sudoers"; managed_record "$sudoers" ""
            ok "removed $sudoers (the nmap sudoers rule is root-equivalent; nmap uses file capabilities)"
        else
            warn "$sudoers exists but was not written by this installer; it lets its user run nmap as root, which is root for that user (NSE scripts). Remove it: sudo rm $sudoers"
        fi
    fi
    case "$PRIV_MODE" in
        caps)
            setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$nmap_real"
            printf 'DPkg::Post-Invoke { "if [ -x %s ]; then setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip %s || true; fi"; };\n' \
                "$nmap_real" "$nmap_real" >"$TMPD/hook"
            install_managed "$hook" 644 "$TMPD/hook"
            ok "$(getcap "$nmap_real")"
            ;;
        off)
            if [ "$PRIV_EXPLICIT" = "1" ]; then
                if getcap "$nmap_real" | grep -q cap_net_raw; then setcap -r "$nmap_real" || true; fi
                if [ -f "$hook" ] && [ -n "$(managed_sha "$hook")" ]; then rm -f "$hook"; managed_record "$hook" ""; fi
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
    local after="network-online.target"
    if [ "$DB_MODE" = "local" ]; then after="$after mariadb.service"; fi
    local caps_worker="" caps_ping
    # The bounding set must cover every capability in nmap's file caps
    # (setcap ...net_bind_service+eip): the kernel refuses to exec a binary
    # whose permitted file caps the bounding set would strip, and every scan
    # then fails with "nmap exited with code 127".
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
    cat >"$TMPD/console.service" <<EOF
# Written by the ROXIPAM installer. Local edits are kept on re-runs.
[Unit]
Description=ROXIPAM console relay (Proxmox VM consoles over the panel's own origin)
After=$after
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
Group=$APP_GROUP
WorkingDirectory=$INSTALL_DIR
ExecStart=$PHP_BIN $INSTALL_DIR/bin/console-relay.php
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=10
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
EOF
    install_managed "/etc/systemd/system/$WORKER_UNIT.service" 644 "$TMPD/worker.service"
    install_managed "/etc/systemd/system/$PING_UNIT.service" 644 "$TMPD/ping.service"
    install_managed "/etc/systemd/system/$CONSOLE_UNIT.service" 644 "$TMPD/console.service"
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
        systemctl stop "${STOPPED_UNITS[@]}"
        ok "stopped ${STOPPED_UNITS[*]} (in-flight scans were given up to 30 s to finish)"
    else
        info "no workers were running"
    fi
}

start_services() {
    systemctl restart "$PHP_FPM_UNIT"
    ok "$PHP_FPM_UNIT restarted"
    local u
    for u in "$WORKER_UNIT" "$PING_UNIT" "$CONSOLE_UNIT"; do
        if [ "$FRESH" = "1" ] || [ "$MANAGED_UNIT_NEW" = "1" ] || [ "$MODE" = "repair" ] \
            || { [ "$u" = "$CONSOLE_UNIT" ] && [ "$CONSOLE_UNIT_NEW" = "1" ]; }; then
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

# The console relay's location (deploy/nginx-console-relay.conf, the same text a hand-made site
# includes): /console-relay/ goes to bin/console-relay.php on its loopback port, upgraded to a
# websocket. Without it the panel falls back to opening the guest's page in Proxmox.
nginx_console_location() {
    local f="$INSTALL_DIR/deploy/nginx-console-relay.conf"
    [ -f "$f" ] || return 0
    grep -v '^#' "$f" | sed 's/^/    /'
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

    # Branding uploads live outside the web root now; nothing here is ever served as a file.
    location ^~ /uploads/ {
        return 404;
    }

    location / {
        try_files \$uri \$uri/ /index.php?\$query_string;
    }

$(nginx_console_location)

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
    for u in "$WORKER_UNIT" "$PING_UNIT" "$CONSOLE_UNIT" "$PHP_FPM_UNIT" nginx; do
        if systemctl is-active --quiet "$u"; then ok "$u active"; else warn "$u is not active (journalctl -u $u)"; fi
    done
}

# ---------------------------------------------------------------- the runs

finalize_state() {
    # shellcheck disable=SC2034 # saved by state_save through ${!k}
    UPDATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    UNINSTALLED_AT=""
    state_save
}

db_check_external() {
    db_check || die "cannot connect to $DB_USER@$DB_HOST:$DB_PORT/$DB_NAME (with --db external it must exist already). Fix the DB_* values in $INSTALL_DIR/.env, then re-run"
    DB_READY=1
    ok "connected to $DB_USER@$DB_HOST:$DB_PORT/$DB_NAME"
}

check_env_and_url() {
    if [ "$MODE" = "upgrade" ]; then
        ensure_app_key
    fi
    check_env_keys
    maybe_upgrade_app_url
    ok "$INSTALL_DIR/.env checked (its existing values are never changed)"
}

migrate_and_check() {
    # shellcheck disable=SC2119 # no arguments: the full migration
    migrate
    check_default_admin
}

needs_certificate() {
    [ "$TLS" = "yes" ] && [ -n "$DOMAIN" ] && valid_domain "$DOMAIN" && [ ! -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]
}

upgrade_banner() {
    section "Existing install found at $INSTALL_DIR${DETECT_COMMIT:+ ($DETECT_COMMIT)}"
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
    info "PHP: $PHP_VERSION, $PHP_SOURCE_DETAIL"
    if [ -n "$PHP_NOTE" ]; then info "PHP: NOTE: $PHP_NOTE"; fi
}

# Fresh install, or upgrade of an existing one (the historical behaviour of a re-run).
run_install() {
    MANAGED_UNIT_NEW=0
    phase "$(packages_title)" install_packages

    if [ "$FRESH" = "0" ]; then
        if [ "$DB_MODE" = "local" ] && [ "$MANAGED" = "1" ] && [ "$DB_READY" != "1" ]; then
            phase "Creating the database" db_provision_local
        fi
        phase "Backing up the database" db_backup
        phase "Stopping the workers" stop_workers
    fi

    phase "Fetching the code ($RUN_SOURCE)" fetch_code
    phase "Installing PHP dependencies" composer_install

    SITE_MODE=app
    if [ "$FRESH" = "1" ] || { [ "$MANAGED" = "1" ] && [ "$ADMIN_READY" != "1" ]; }; then
        SITE_MODE=setup
    fi
    if [ "$FRESH" = "1" ] || [ "$MANAGED" = "1" ]; then
        # nginx first so certbot's HTTP-01 challenge can be answered and APP_URL
        # in .env matches the outcome.
        if [ "$SITE_MODE" = "setup" ]; then
            phase "nginx (setup mode: only the ACME challenge is served until the admin exists)" configure_nginx
        else
            phase "nginx" configure_nginx
        fi
        if needs_certificate; then
            phase "Let's Encrypt certificate for $DOMAIN" obtain_certificate
        fi
    fi

    if [ "$FRESH" = "1" ]; then
        phase "Writing $INSTALL_DIR/.env" write_env
        if [ "$DB_MODE" = "local" ]; then
            phase "Creating the database" db_provision_local
        else
            phase "Checking the database connection" db_check_external
        fi
    else
        phase "Checking .env" check_env_and_url
    fi
    phase "Setting file permissions" fix_permissions

    if [ "$FRESH" = "1" ] || { [ "$MANAGED" = "1" ] && [ "$ADMIN_READY" != "1" ]; } || [ -n "$OPT_ADMIN_PASSWORD" ]; then
        # Migrations never create a user, so the admin made here is the only
        # one; nginx serves nothing but the ACME challenge until it exists.
        # Schema, admin, then the seeding run: releases before auto-setup seed
        # admin/admin when no admin row exists. An explicit password on a re-run
        # (re)sets that account: the way back in when it was lost.
        phase "Creating the database schema" migrate --schema-only
        phase "Creating the admin account" setup_admin
        phase "Migrating the database schema" migrate
    else
        phase "Migrating the database schema" migrate_and_check
    fi
    if [ "$SITE_MODE" = "setup" ]; then
        SITE_MODE=app
        phase "nginx (serving the app)" configure_nginx
    fi

    phase "Privileged scans: $PRIV_MODE" setup_privileges
    if [ "$PROVISIONING" = "yes" ]; then
        phase "Domain auto-provisioning" setup_provisioning
    else
        quiet setup_provisioning
    fi
    [ -e "/etc/systemd/system/$WORKER_UNIT.service" ] || MANAGED_UNIT_NEW=1
    CONSOLE_UNIT_NEW=0
    [ -e "/etc/systemd/system/$CONSOLE_UNIT.service" ] || CONSOLE_UNIT_NEW=1
    phase "systemd units" render_units
    if [ "$FRESH" = "0" ] && [ "$MANAGED" != "1" ]; then
        phase "nginx" configure_nginx
    fi
    phase "Starting services" start_services
    quiet finalize_state
    phase "Health check" health_check
}

# Re-apply what the installer manages; never touches the code, .env or data.
run_repair() {
    MANAGED_UNIT_NEW=0
    SITE_MODE=app
    PRIV_EXPLICIT=1
    phase "$(packages_title)" install_packages
    phase "Reinstalling PHP dependencies" composer_install
    phase "Checking .env" check_env_and_url
    phase "Setting file permissions" fix_permissions
    phase "Privileged scans: $PRIV_MODE" setup_privileges
    if [ "$PROVISIONING" = "yes" ]; then
        phase "Domain auto-provisioning" setup_provisioning
    else
        quiet setup_provisioning
    fi
    [ -e "/etc/systemd/system/$WORKER_UNIT.service" ] || MANAGED_UNIT_NEW=1
    CONSOLE_UNIT_NEW=0
    [ -e "/etc/systemd/system/$CONSOLE_UNIT.service" ] || CONSOLE_UNIT_NEW=1
    phase "systemd units" render_units
    phase "nginx" configure_nginx
    if [ "$MANAGED" = "1" ] && needs_certificate; then
        phase "Let's Encrypt certificate for $DOMAIN" obtain_certificate
    fi
    phase "Starting services" start_services
    quiet finalize_state
    phase "Health check" health_check
}

run_uninstall() {
    phase "Backing up the database and .env" uninstall_backup
    phase "Stopping and removing the services" uninstall_services
    phase "Removing the nginx sites" uninstall_nginx
    phase "Removing sudoers rules and nmap capabilities" uninstall_privileges
    if [ "$OPT_PURGE" = "1" ]; then
        phase "Dropping the database" uninstall_database
        phase "Deleting $INSTALL_DIR, the certificate and $STATE_DIR" uninstall_files
    else
        phase "Recording the uninstall" uninstall_mark
    fi
}

run_mode() {
    STEP_NO=0
    case "$MODE" in
        install|upgrade) run_install ;;
        repair) run_repair ;;
        uninstall) run_uninstall ;;
    esac
}

# ---------------------------------------------------------------- uninstall

# Remove PATH if the installer wrote it (it is in the managed list).
remove_managed() {
    local path=$1
    if [ -e "$path" ] || [ -L "$path" ]; then
        if [ -n "$(managed_sha "$path")" ] || [ "$MANAGED" = "1" ]; then
            rm -f "$path"
            ok "removed $path"
        else
            warn "kept $path: the installer did not write it"
            return 0
        fi
    fi
    managed_record "$path" ""
}

uninstall_backup() {
    if [ "$OPT_NO_BACKUP" = "1" ]; then
        warn "no backup taken (--no-backup)"
        return 0
    fi
    if [ "$HAVE_ENV" != "1" ]; then
        info "no .env, so no database to back up"
        return 0
    fi
    if db_check; then
        db_backup
    elif [ "$OPT_PURGE" = "1" ] && [ "$DB_MODE" = "local" ]; then
        die "cannot connect to the database with the credentials in $INSTALL_DIR/.env, so no final dump can be taken; nothing was removed. Fix the DB_* values in .env, or pass --no-backup to drop it without a dump"
    else
        warn "could not connect to the database; no dump taken"
    fi
    if [ -z "$BACKUP_PATH" ]; then
        BACKUP_PATH="$OPT_BACKUP_DIR/ipam-backup-$(date -u +%Y%m%d-%H%M%S)"
        (umask 077 && mkdir -p "$BACKUP_PATH")
    fi
    install -m 600 "$INSTALL_DIR/.env" "$BACKUP_PATH/env"
    ok "$BACKUP_PATH/env (copy of .env, with its secrets)"
}

uninstall_services() {
    local u
    for u in "$WORKER_UNIT" "$PING_UNIT" "$CONSOLE_UNIT"; do
        if systemctl cat "$u.service" >/dev/null 2>&1; then
            systemctl disable --now "$u" >/dev/null 2>&1 || true
            ok "stopped and disabled $u"
        fi
        remove_managed "/etc/systemd/system/$u.service"
    done
    remove_managed /etc/systemd/system/nginx.service.d/roxipam-tailnet.conf
    rmdir /etc/systemd/system/nginx.service.d 2>/dev/null || true
    systemctl daemon-reload
    systemctl reset-failed "$WORKER_UNIT" "$PING_UNIT" "$CONSOLE_UNIT" >/dev/null 2>&1 || true
}

uninstall_nginx() {
    local name
    for name in "$NGINX_SITE" "$NGINX_TAILNET_SITE"; do
        if [ -L "/etc/nginx/sites-enabled/$name" ]; then
            rm -f "/etc/nginx/sites-enabled/$name"
        fi
        remove_managed "/etc/nginx/sites-available/$name"
    done
    if [ -d /etc/nginx/sites-enabled ] && [ -z "$(ls -A /etc/nginx/sites-enabled 2>/dev/null)" ] && [ -f /etc/nginx/sites-available/default ]; then
        ln -s /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default
        info "re-enabled the stock nginx 'default' site (no other site was left)"
    fi
    if command -v nginx >/dev/null 2>&1; then
        if nginx -t >/dev/null 2>&1; then
            systemctl reload nginx >/dev/null 2>&1 || true
            ok "nginx reloaded"
        else
            warn "nginx -t fails after removing the ROXIPAM sites; check the remaining config"
        fi
    fi
}

uninstall_privileges() {
    remove_managed /etc/sudoers.d/ipam-nmap
    remove_managed /etc/sudoers.d/ipam-provision
    remove_managed /etc/apt/apt.conf.d/99roxipam-nmap-caps
    local nmap_real
    if command -v nmap >/dev/null 2>&1 && command -v getcap >/dev/null 2>&1; then
        nmap_real=$(readlink -f "$(command -v nmap)")
        if getcap "$nmap_real" 2>/dev/null | grep -q cap_net_raw; then
            setcap -r "$nmap_real" || true
            ok "removed the file capabilities from $nmap_real"
        fi
    fi
}

uninstall_database() {
    if [ "$DB_MODE" != "local" ]; then
        info "the database is external ($DB_USER@$DB_HOST:$DB_PORT/$DB_NAME) and was left as it is; drop it there if you want"
        return 0
    fi
    if ! command -v mysql >/dev/null 2>&1; then
        warn "no mysql client; database $DB_NAME not dropped"
        return 0
    fi
    FAIL_CMD="mysql --protocol=socket -uroot -e 'DROP DATABASE $DB_NAME; DROP USER $DB_USER'"
    mysql --protocol=socket -uroot -e "DROP DATABASE IF EXISTS \`$DB_NAME\`; DROP USER IF EXISTS '$DB_USER'@'localhost'; DROP USER IF EXISTS '$DB_USER'@'127.0.0.1'; FLUSH PRIVILEGES;" \
        || die "could not drop the database as MariaDB root (unix socket)"
    ok "dropped database $DB_NAME and user $DB_USER (MariaDB itself stays installed)"
}

uninstall_files() {
    if [ -n "$DOMAIN" ] && [ -d "/etc/letsencrypt/live/$DOMAIN" ] && command -v certbot >/dev/null 2>&1; then
        if certbot delete --cert-name "$DOMAIN" --non-interactive >/dev/null 2>&1; then
            ok "deleted the Let's Encrypt certificate for $DOMAIN"
        else
            warn "certbot could not delete the certificate for $DOMAIN (certbot delete --cert-name $DOMAIN)"
        fi
    fi
    if [ -d "$INSTALL_DIR" ]; then
        if [ "${#INSTALL_DIR}" -lt 5 ] || { [ ! -f "$INSTALL_DIR/composer.json" ] && [ -n "$(ls -A "$INSTALL_DIR")" ]; }; then
            warn "kept $INSTALL_DIR: it does not look like a ROXIPAM tree"
        else
            rm -rf --one-file-system -- "$INSTALL_DIR"
            ok "deleted $INSTALL_DIR"
        fi
    fi
    rm -f /var/log/nginx/ipam.app-access.log* /var/log/nginx/ipam.app-error.log* \
        /var/log/nginx/ipam.agent-tailnet-access.log* /var/log/nginx/ipam.agent-tailnet-error.log*
    rm -rf --one-file-system -- "$STATE_DIR"
    ok "deleted $STATE_DIR"
}

uninstall_mark() {
    # shellcheck disable=SC2034 # saved by state_save through ${!k}
    UNINSTALLED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    state_save
    ok "kept $INSTALL_DIR (code, .env, uploads) and the database; run the installer and choose Repair to bring it back"
}

# ---------------------------------------------------------------- plan and finish screens

settings_text() {
    local k
    KEYS=() LABELS=() VALUES=()
    case "$MODE" in
        install) install_rows ;;
        upgrade) upgrade_rows ;;
        repair) repair_rows ;;
        uninstall) uninstall_rows ;;
    esac
    for k in "${!KEYS[@]}"; do
        printf '  %-20s %s\n' "${LABELS[$k]}" "${VALUES[$k]}"
    done
}

print_plan() {
    local i text
    text="Mode: $MODE"
    if [ "$MODE" = uninstall ] && [ "$OPT_PURGE" = 1 ]; then text+=" (remove everything)"; fi
    text+=$'\n\n'
    text+="Settings:"$'\n'"$(settings_text)"$'\n\n'"Steps that would run:"$'\n'
    for i in "${!PLAN[@]}"; do
        text+="$(printf '  %2d. %s' $((i + 1)) "${PLAN[$i]}")"$'\n'
    done
    if [ -n "$OPT_SAVE_ANSWERS" ]; then
        text+=$'\n'"Answers saved to $OPT_SAVE_ANSWERS (no passwords or tokens)."$'\n'
    fi
    text+=$'\n'"Dry run: nothing was changed."
    if [ "$UI" = "whiptail" ]; then ui_msg "Plan" "$text"; fi
    section "Plan"
    printf '%s\n' "$text" | sed 's/^/    /' >&3
}

site_url() {
    local scheme=http
    [ "$TLS" = "yes" ] && [ -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ] && scheme=https
    printf '%s://%s/' "$scheme" "${DOMAIN:-<this server>}"
}

# finish_text 1|0: the closing screen, with or without the generated password.
finish_text() {
    local with_pw=$1 runner n i
    runner="sudo bash $INSTALL_DIR/install.sh"
    [ -f "$INSTALL_DIR/install.sh" ] || runner="sudo bash install.sh"
    case "$MODE" in
        install)
            printf 'ROXIPAM is installed and running.\n\n'
            printf '  URL:          %s\n' "$(site_url)"
            [ -n "${TAILNET_IP:-}" ] && printf '  Agent API:    http://%s/api/agent/ (tailnet only)\n' "$TAILNET_IP"
            if [ -n "$ADMIN_PASSWORD_SHOWN" ]; then
                printf '  Admin user:   %s\n' "$ADMIN_USER"
                if [ "$ADMIN_PASSWORD_GENERATED" = "1" ]; then
                    if [ "$with_pw" = "1" ]; then
                        printf '  Password:     %s\n' "$ADMIN_PASSWORD_SHOWN"
                        printf '                (shown only now and stored nowhere: copy it)\n'
                    else
                        printf '  Password:     (generated; shown on screen only, never logged)\n'
                    fi
                else
                    printf '  Password:     %s\n' "$ADMIN_PASSWORD_SHOWN"
                fi
            fi
            printf '\nNext steps\n'
            printf '  1. Log in at %s as %s.\n' "$(site_url)" "$ADMIN_USER"
            printf '  2. Add your first subnet (Subnets > Add Subnet) and scan it.\n'
            printf '  3. Optional: add scanner nodes on other servers (Scanners > Add Node).\n'
            printf '  4. Protect the admin account: turn on a passkey or two-factor sign-in.\n'
            printf '\nDocs: Help (/help) in the panel, and %s\n' "$ROXIPAM_DOCS_URL"
            ;;
        upgrade)
            printf 'ROXIPAM was upgraded.\n\n'
            printf '  URL:          %s\n' "$(site_url)"
            printf '  Before:       %s\n' "${DETECT_COMMIT:-unknown}${DETECT_SCHEMA_DB:+, schema v$DETECT_SCHEMA_DB}"
            printf '  Now:          %s\n' "$(after_version)"
            [ -n "$BACKUP_PATH" ] && printf '  DB backup:    %s/db.sql\n' "$BACKUP_PATH"
            [ -n "$ADMIN_PASSWORD_SHOWN" ] && [ "$with_pw" = "1" ] && printf '  Admin %s password: %s\n' "$ADMIN_USER" "$ADMIN_PASSWORD_SHOWN"
            ;;
        repair)
            printf 'Repair finished: nginx, systemd units, permissions and scan privileges were re-applied.\n\n'
            printf '  URL:          %s\n' "$(site_url)"
            ;;
        uninstall)
            if [ "$OPT_PURGE" = "1" ]; then
                printf 'ROXIPAM was removed: services, nginx sites, sudoers rules, %s, %s%s.\n\n' "$INSTALL_DIR" "$STATE_DIR" "$([ "$DB_MODE" = local ] && echo " and database $DB_NAME")"
            else
                printf 'ROXIPAM was uninstalled; the data was kept.\n\n'
                printf '  Kept:         %s (code, .env, uploads) and database %s\n' "$INSTALL_DIR" "$DB_NAME"
                printf '  Bring back:   %s  (choose Repair)\n' "$runner"
            fi
            [ -n "$BACKUP_PATH" ] && printf '  Backup:       %s\n' "$BACKUP_PATH"
            printf '  Left alone:   nginx, PHP, MariaDB, nmap and certbot stay installed\n'
            printf '                (apt purge them if nothing else on this server uses them)\n'
            ;;
    esac
    if [ "$MODE" != "uninstall" ]; then
        printf '\n  Config:       %s/.env (secrets; mode 640, root:%s)\n' "$INSTALL_DIR" "$APP_GROUP"
        printf '  Answers:      %s (no secrets; reused by upgrades)\n' "$STATE_FILE"
        printf '  Services:     %s, %s, %s, %s, nginx\n' "$WORKER_UNIT" "$PING_UNIT" "$CONSOLE_UNIT" "$PHP_FPM_UNIT"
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
    fi
    printf '  Log:          %s\n' "$LOG_FILE"
    n=${#NOTICES[@]}
    if [ "$n" -gt 0 ]; then
        printf '\nNotices:\n'
        for ((i = 0; i < n; i++)); do printf '  - %s\n' "${NOTICES[$i]}"; done
    fi
}

after_version() {
    local v="" s=""
    if [ -d "$INSTALL_DIR/.git" ]; then
        v=$(git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" describe --tags --always 2>/dev/null || true)
    fi
    if [ -f "$INSTALL_DIR/src/Support/Migrator.php" ]; then
        s=$(sed -n 's/.*public const VERSION = \([0-9][0-9]*\);.*/\1/p' "$INSTALL_DIR/src/Support/Migrator.php" | head -n 1)
    fi
    printf '%s%s' "${v:-new code}" "${s:+, schema v$s}"
}

# Stop copying output into the log and wait until the copies are written, so
# nothing printed afterwards can overtake them.
flush_logs() {
    exec 1>&3 2>&4
    if [ "${#TEE_PIDS[@]}" -gt 0 ]; then
        wait "${TEE_PIDS[@]}" 2>/dev/null || true
        TEE_PIDS=()
    fi
}

finish() {
    local title steps="" s
    for s in "${DONE_STEPS[@]}"; do steps+="$MARK_OK $s"$'\n'; done
    case "$MODE" in
        install) title="ROXIPAM is ready" ;;
        upgrade) title="Upgrade complete" ;;
        repair) title="Repair complete" ;;
        uninstall) title="Uninstall complete" ;;
    esac
    # The log gets the redacted text; the terminal gets the real one (fd 3 is
    # the terminal and never the log).
    flush_logs
    printf '\n==================== %s ====================\n%s\n%s\n' "$title" "$steps" "$(finish_text 0)" >>"$LOG_FILE"
    if [ "$UI" = "whiptail" ]; then
        ui_msg "$title" "$(finish_text 1)"
    fi
    printf '\n%s==================== %s ====================%s\n' "$C_GREEN" "$title" "$C_OFF" >&3
    finish_text 1 >&3
    printf '\n' >&3
}

# ---------------------------------------------------------------- main

main() {
    exec 3>&1 4>&2
    parse_args "$@"
    trap cleanup EXIT
    trap 'on_error $? "$BASH_COMMAND"' ERR
    prepare_run
    [ "$OPT_DRY_RUN" = "1" ] || log_start
    if [ "$UI" = "plain" ] && [ -n "$UI_WHY" ]; then
        info "plain prompts: $UI_WHY"
    fi
    system_facts
    load_settings
    detect_install
    run_checks
    show_checks
    choose_mode
    if [ "$UI" != "none" ]; then
        wizard_mode
    fi
    finalize_settings
    TLS_EMAIL=${TLS_EMAIL:-$ADMIN_EMAIL}
    if [ "$MODE" = "upgrade" ] && [ "$UI" = "none" ]; then
        upgrade_banner
    fi

    # Code is fetched as the user that owns the existing tree (root for trees this
    # installer creates), so a hand-made checkout keeps its ownership.
    CODE_OWNER=root
    if [ "$FRESH" = "0" ] && [ -e "$INSTALL_DIR/composer.json" ]; then
        CODE_OWNER=$(stat -c %U "$INSTALL_DIR/composer.json")
        id -u "$CODE_OWNER" >/dev/null 2>&1 || CODE_OWNER=root
    fi

    PLAN=()
    PLAN_ONLY=1
    run_mode
    PLAN_ONLY=0
    STEP_TOTAL=${#PLAN[@]}

    if [ "$OPT_DRY_RUN" = "1" ]; then
        if [ -n "$OPT_SAVE_ANSWERS" ]; then answers_write "$OPT_SAVE_ANSWERS"; fi
        print_plan
        exit "$EXIT_OK"
    fi

    OWND=$(mktemp -d /tmp/roxipam-owner.XXXXXX)
    chmod 700 "$OWND"
    chown "$CODE_OWNER" "$OWND"

    if [ "$MODE" = "install" ]; then
        section "Installing ROXIPAM into $INSTALL_DIR"
        info "domain $DOMAIN, TLS $TLS, database $DB_MODE, privileged scans $PRIV_MODE, provisioning $PROVISIONING, tailnet listener $TAILNET"
    fi
    RUNNING=1
    case "$MODE" in
        install) gauge_start "Installing ROXIPAM" ;;
        upgrade) gauge_start "Upgrading ROXIPAM" ;;
        repair) gauge_start "Repairing ROXIPAM" ;;
        uninstall) gauge_start "Uninstalling ROXIPAM" ;;
    esac
    run_mode
    gauge_stop
    RUNNING=0
    finish
}

main "$@"
