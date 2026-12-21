<?php

namespace App\Deploy;

/**
 * The bash script a deploy runs on the node as root. It is idempotent: packages are installed only
 * when missing, each deploy unpacks a new release next to the old ones and flips the `current`
 * symlink atomically, and the env file keeps any extra settings an admin added by hand.
 * Root never runs or installs anything from the agent-owned /opt/roxipam-agent tree: the bundle is
 * checked and self-tested (as roxipam-agent) in a root-owned staging dir, the unit is installed from
 * there, and the release is copied in and activated as roxipam-agent.
 * Progress lines start with "##STEP <percent> <text>", failures with "##FAIL <code> <text>".
 */
final class RemoteScript
{
    public const NMAP_COPY_DIR = '/usr/local/lib/roxipam-agent';

    public static function build(string $serverUrl, string $token, string $version, bool $privileged = false, int $pollSeconds = 10): string
    {
        $vars = sprintf(
            "AGENT_URL=%s\nAGENT_TOKEN=%s\nAGENT_VERSION=%s\nPOLL_SECONDS=%d\nPRIVILEGED=%d\nCAPDIR=%s\n",
            escapeshellarg(rtrim($serverUrl, '/')),
            escapeshellarg($token),
            escapeshellarg(preg_replace('/[^0-9A-Za-z.\-+]/', '', $version)),
            max(2, $pollSeconds),
            $privileged ? 1 : 0,
            escapeshellarg(self::NMAP_COPY_DIR)
        );
        return "#!/bin/bash\nroxipam_deploy() {\n" . $vars . self::BODY . "}\nroxipam_deploy </dev/null\n";
    }

    private const BODY = <<<'BASH'
set -euo pipefail
umask 022
export DEBIAN_FRONTEND=noninteractive LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
BASE=/opt/roxipam-agent
step() { printf '##STEP %s %s\n' "$1" "$2"; }
fail() { printf '##FAIL %s %s\n' "$1" "$2"; exit 1; }
TMP=$(mktemp -d)
STAGE=$(mktemp -d)
trap 'rm -rf "$TMP" "$STAGE"' EXIT

step 5 "Checking the system"
[ "$(id -u)" = 0 ] || fail not_root "the deploy script is not running as root"
if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
  fail no_systemd "systemd is not running on this node; the agent runs as a systemd service"
fi
echo "Host: $(hostname) / $( (. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown OS}") || uname -sr) / $(uname -m)"

REQUIRED_EXT="simplexml phar json filter pcre spl"
WANTED_EXT="mbstring curl sockets posix pcntl"
php_missing() {
  php -r 'foreach (array_slice($argv, 1) as $e) { if (!extension_loaded($e)) { $m[] = $e; } } echo implode(" ", $m ?? []);' -- "$@" 2>/dev/null
}
have_runtime() {
  command -v php >/dev/null 2>&1 && command -v nmap >/dev/null 2>&1 && [ -z "$(php_missing $REQUIRED_EXT)" ]
}
have_everything() {
  have_runtime && [ -z "$(php_missing $WANTED_EXT)" ]
}
pkg_failed() {
  tail -n 25 "$TMP/pkg.log"
  if have_runtime; then
    echo "Note: $1; PHP and nmap already have everything the agent needs, so the deploy goes on"
    return 0
  fi
  fail packages_failed "$1 (see the output above)"
}
pkg_install() {
  if [ "$PM" = apt-get ]; then
    apt-get install -y -q -o Dpkg::Use-Pty=0 --no-install-recommends "$@" >>"$TMP/pkg.log" 2>&1
  else
    "$PM" -y install "$@" >>"$TMP/pkg.log" 2>&1
  fi
}

step 15 "Installing PHP (cli, xml, mbstring, curl) and nmap"
: >"$TMP/pkg.log"
if have_everything; then
  echo "Already installed: PHP $(php -r 'echo PHP_VERSION;') with $REQUIRED_EXT $WANTED_EXT, $(nmap --version | head -n 1)"
else
  LACKS=$(command -v php >/dev/null 2>&1 && php_missing $REQUIRED_EXT $WANTED_EXT || true)
  [ -z "$LACKS" ] || echo "PHP $(php -r 'echo PHP_VERSION;') has no $LACKS"
  if command -v apt-get >/dev/null 2>&1; then
    PM=apt-get
    if ! apt-get update -q >>"$TMP/pkg.log" 2>&1; then
      pkg_failed "apt-get update failed"
      PM=""
    fi
    P=php
    if command -v php >/dev/null 2>&1; then
      PV=$(php -r 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;')
      if apt-cache show "php$PV-cli" >/dev/null 2>&1; then P="php$PV"; fi
    fi
    NEED="$P-cli $P-xml nmap iputils-ping ca-certificates"
    WANT="$P-mbstring $P-curl"
  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    PM=$(command -v dnf || command -v yum)
    NEED="php-cli php-xml php-process nmap iputils ca-certificates"
    WANT="php-mbstring php-curl"
  elif command -v apk >/dev/null 2>&1; then
    fail unsupported_os "Alpine uses OpenRC, not systemd; install the agent by hand (README, Installing an agent)"
  else
    fail unsupported_os "no apt-get, dnf or yum on this node"
  fi
  if [ -n "$PM" ]; then
    echo "$(basename "$PM") install $NEED $WANT"
    if ! pkg_install $NEED $WANT; then
      echo "Could not install $NEED $WANT together; trying without $WANT"
      pkg_install $NEED || pkg_failed "$(basename "$PM") could not install the packages"
    fi
  fi
  grep -E '^Setting up (php[0-9.]*-[a-z]+|nmap) |^\s*(Installing|Upgrading)\s*:\s*(php|nmap)' "$TMP/pkg.log" | sed 's/^ *//' || true
fi
have_runtime || fail packages_missing "php-cli with $REQUIRED_EXT and nmap are still missing after the install (missing: $(php_missing $REQUIRED_EXT))"
NOTWANT=$(php_missing $WANTED_EXT || true)
[ -z "$NOTWANT" ] || echo "Note: PHP on this node has no $NOTWANT; the agent works without them (sockets: UDP probes, curl: RIPE Atlas)"
php -r 'exit(PHP_VERSION_ID >= 80000 ? 0 : 1);' || fail php_too_old "the agent needs PHP 8.0 or newer, found $(php -r 'echo PHP_VERSION;')"

step 35 "Creating the roxipam-agent service user"
if ! id roxipam-agent >/dev/null 2>&1; then
  useradd --system --home-dir "$BASE" --no-create-home --shell "$(command -v nologin || echo /usr/sbin/nologin)" roxipam-agent
  echo "Created user roxipam-agent"
fi
as_agent() {
  if command -v runuser >/dev/null 2>&1; then runuser -u roxipam-agent -- "$@"; else setpriv --reuid=roxipam-agent --regid=roxipam-agent --init-groups -- "$@"; fi
}
if [ -L "$BASE" ]; then
  fail unsafe_layout "$BASE is a symlink; remove it and deploy again"
elif [ ! -d "$BASE" ]; then
  install -d -m 750 -o roxipam-agent -g roxipam-agent "$BASE"
elif [ "$(stat -c %U "$BASE")" != roxipam-agent ]; then
  chown -R roxipam-agent:roxipam-agent "$BASE"
  chmod 750 "$BASE"
  echo "Handed the root-owned install in $BASE to roxipam-agent"
fi

step 45 "Downloading the agent from $AGENT_URL"
(umask 077; printf '%s' "$AGENT_TOKEN" > "$TMP/token")
if ! php -r '
  $ctx = stream_context_create(["http" => ["timeout" => 60, "ignore_errors" => true,
    "header" => "Authorization: Bearer " . trim(file_get_contents($argv[2])) . "\r\nUser-Agent: roxipam-deploy\r\n"]]);
  $body = @file_get_contents($argv[1] . "/api/agent/bundle", false, $ctx);
  $status = 0;
  foreach (($http_response_header ?? []) as $h) { if (preg_match("#^HTTP/\S+\s+(\d{3})#", $h, $m)) { $status = (int) $m[1]; } }
  if ($body === false || $status === 0) { fwrite(STDERR, (error_get_last()["message"] ?? "connection failed") . "\n"); exit(1); }
  if ($status !== 200) { fwrite(STDERR, "HTTP " . $status . ": " . substr(strip_tags((string) $body), 0, 200) . "\n"); exit(1); }
  file_put_contents($argv[3], $body);
' "$AGENT_URL" "$TMP/token" "$TMP/agent.tar.gz" 2>"$TMP/dl.err"; then
  fail bundle_download "the node could not download the agent from $AGENT_URL ($(tr -d '\r' < "$TMP/dl.err" | tail -n 1)). The node must be able to reach its Server URL."
fi

chmod 755 "$STAGE"
tar --no-same-owner --no-same-permissions -xzf "$TMP/agent.tar.gz" -C "$STAGE"
while IFS= read -r f; do
  php -l "$f" >/dev/null 2>&1 || fail bundle_invalid "$f does not parse on PHP $(php -r 'echo PHP_VERSION;')"
done < <(find "$STAGE" -name '*.php')
SELFTEST=$(cd / && as_agent php "$STAGE/bin/agent.php" --self-test 2>&1) || fail bundle_invalid "agent self-test failed: $SELFTEST"
echo "$SELFTEST"
[ -f "$STAGE/deploy/roxipam-agent.service" ] || fail bundle_invalid "the bundle has no deploy/roxipam-agent.service"
install -m 644 -o root -g root "$STAGE/deploy/roxipam-agent.service" "$TMP/roxipam-agent.service"

step 60 "Activating release $AGENT_VERSION"
REL_NAME="$AGENT_VERSION-$(date +%Y%m%d%H%M%S)"
REL="$BASE/releases/$REL_NAME"
(
  cd / && as_agent /bin/sh -s -- "$BASE" "$REL_NAME" "$STAGE" <<'AGENT'
set -eu
BASE=$1; REL="$1/releases/$2"; STAGE=$3
mkdir -p "$BASE/releases"
rm -rf "$REL"
cp -R "$STAGE" "$REL"
ln -sfn "$REL" "$BASE/current.new"
mv -Tf "$BASE/current.new" "$BASE/current"
for d in bin src deploy; do
  if [ -d "$BASE/$d" ] && [ ! -L "$BASE/$d" ]; then rm -rf "${BASE:?}/$d"; echo "Removed old flat install dir $BASE/$d"; fi
done
rm -f "$BASE/state.json"
find "$BASE/releases" -mindepth 1 -maxdepth 1 -type d ! -name "$2" -printf '%T@ %p\n' | sort -rn | tail -n +3 | cut -d' ' -f2- | xargs -r rm -rf
AGENT
) || fail activate_failed "could not activate the release in $BASE as roxipam-agent"
echo "Activated $REL"

ENVF=/etc/roxipam-agent.env
NMAP_COPY="$CAPDIR/nmap"
CAPS=cap_net_raw,cap_net_admin,cap_net_bind_service+eip
nmap_probe() { "$@" --privileged -sS -p 1 -n -Pn --max-retries 0 --host-timeout 10s 127.0.0.1 >"$TMP/probe.log" 2>&1; }
if [ "$PRIVILEGED" = 1 ]; then
  step 65 "Privileged scans: giving roxipam-agent its own raw-socket nmap"
  if ! command -v setcap >/dev/null 2>&1 || ! command -v getcap >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then PKG=libcap2-bin; apt-get install -y -q -o Dpkg::Use-Pty=0 --no-install-recommends libcap2-bin >"$TMP/pkg.log" 2>&1 || true
    else PKG=libcap; "$(command -v dnf || command -v yum)" -y install libcap >"$TMP/pkg.log" 2>&1 || true; fi
    command -v setcap >/dev/null 2>&1 || { tail -n 15 "$TMP/pkg.log"; fail packages_failed "could not install $PKG (setcap)"; }
    echo "Installed $PKG (setcap/getcap)"
  fi
  SRC=""
  if [ -f "$ENVF" ]; then
    SRC=$(sed -n 's/^NMAP_PATH=//p' "$ENVF" | tail -n 1 | tr -d "\"'")
    [ "$SRC" = "$NMAP_COPY" ] && SRC=""
  fi
  [ -n "$SRC" ] || SRC=$(command -v nmap)
  SRC=$(readlink -f "$SRC")
  [ -x "$SRC" ] || fail privileged_failed "nmap binary $SRC not found"
  install -d -m 755 -o root -g root "$CAPDIR"
  if [ -f "$NMAP_COPY" ] && cmp -s "$SRC" "$NMAP_COPY" && [ "$(stat -c '%U:%G %a' "$NMAP_COPY")" = "root:roxipam-agent 750" ] \
     && getcap "$NMAP_COPY" | grep -q 'cap_net_bind_service,cap_net_admin,cap_net_raw=eip'; then
    echo "$NMAP_COPY is up to date ($(getcap "$NMAP_COPY" | sed 's/^[^ ]* //'))"
  else
    install -m 750 -o root -g roxipam-agent "$SRC" "$NMAP_COPY.new"
    setcap "$CAPS" "$NMAP_COPY.new" || fail privileged_failed "setcap failed on $NMAP_COPY.new (filesystem without extended attributes?)"
    mv -f "$NMAP_COPY.new" "$NMAP_COPY"
    echo "Installed $NMAP_COPY from $SRC: root:roxipam-agent 0750, $(getcap "$NMAP_COPY" | sed 's/^[^ ]* //')"
  fi
  if ! (cd / && as_agent "$NMAP_COPY" --version >/dev/null 2>&1 && nmap_probe as_agent "$NMAP_COPY"); then
    tail -n 5 "$TMP/probe.log"
    fail privileged_failed "roxipam-agent still cannot open raw sockets with $NMAP_COPY (is /usr/local mounted nosuid, or is CAP_NET_RAW missing from this system's capability bounding set?)"
  fi
  echo "Checked: roxipam-agent can run a SYN probe with $NMAP_COPY"
  if (cd / && runuser -u nobody -- "$NMAP_COPY" --version >/dev/null 2>&1); then
    fail privileged_failed "$NMAP_COPY can be run by other users; refusing to leave it in place"
  fi
  echo "Checked: other users cannot run it (tried as nobody)"
  SYSCAPS=$(getcap "$SRC" 2>/dev/null | sed 's/^[^ ]* //')
  if [ -n "$SYSCAPS" ]; then echo "Note: $SRC itself has capabilities ($SYSCAPS); ROXIPAM did not set them"; else echo "$SRC has no capabilities (unchanged)"; fi
elif [ -e "$CAPDIR" ]; then
  step 65 "Privileged scans: off, removing roxipam-agent's raw-socket nmap"
  rm -rf "${CAPDIR:?}"
  echo "Removed $CAPDIR; the agent uses $(command -v nmap) without raw sockets again"
fi

step 70 "Writing /etc/roxipam-agent.env"
{ if [ -f "$ENVF" ]; then grep -vE '^(AGENT_URL|AGENT_TOKEN)=' "$ENVF" | grep -vxF "NMAP_PATH=$NMAP_COPY" || true; fi; } > "$TMP/env"
if grep -qE '^NMAP_SUDO=' "$TMP/env"; then
  grep -vE '^NMAP_SUDO=' "$TMP/env" > "$TMP/env.2" || true; mv "$TMP/env.2" "$TMP/env"
  echo "Removed NMAP_SUDO from $ENVF: the agent never runs nmap through sudo (privileged scans use $NMAP_COPY)"
fi
RULES=$(grep -lsE 'roxipam-agent.*nmap' /etc/sudoers /etc/sudoers.d/* 2>/dev/null | tr '\n' ' ' || true)
[ -z "$RULES" ] || echo "Note: a sudoers rule letting roxipam-agent run nmap as root is still in $RULES; it is unused and root-equivalent (NSE scripts run as root), so remove it"
if [ "$PRIVILEGED" = 1 ]; then
  if grep -qE '^NMAP_PATH=' "$TMP/env"; then
    echo "Replaced $(grep -E '^NMAP_PATH=' "$TMP/env" | tail -n 1) in $ENVF (the copy was made from it)"
    grep -vE '^NMAP_PATH=' "$TMP/env" > "$TMP/env.2" || true; mv "$TMP/env.2" "$TMP/env"
  fi
  echo "NMAP_PATH=$NMAP_COPY" >> "$TMP/env"
fi
grep -q '^AGENT_POLL_SECONDS=' "$TMP/env" || echo "AGENT_POLL_SECONDS=$POLL_SECONDS" >> "$TMP/env"
printf 'AGENT_URL=%s\nAGENT_TOKEN=%s\n' "$AGENT_URL" "$AGENT_TOKEN" >> "$TMP/env"
install -m 600 -o root -g root "$TMP/env" "$ENVF"

step 80 "Installing and starting roxipam-agent.service"
install -m 644 -o root -g root "$TMP/roxipam-agent.service" /etc/systemd/system/roxipam-agent.service
systemctl daemon-reload
systemctl enable roxipam-agent 2>&1 | grep -v '^$' || true
systemctl restart roxipam-agent
sleep 3
if ! systemctl is-active --quiet roxipam-agent; then
  journalctl -u roxipam-agent -n 30 --no-pager 2>/dev/null || true
  fail service_failed "roxipam-agent.service did not stay running"
fi
journalctl -u roxipam-agent -n 5 --no-pager -o cat 2>/dev/null || true
if [ "$PRIVILEGED" = 1 ] && [ "$(systemctl show -p NoNewPrivileges --value roxipam-agent 2>/dev/null)" = yes ]; then
  fail privileged_failed "roxipam-agent.service runs with NoNewPrivileges (set by a drop-in or a sandboxing option), which disables file capabilities; remove it and deploy again"
fi
step 90 "Agent running; waiting for its first heartbeat"

BASH;
}
