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
    public static function build(string $serverUrl, string $token, string $version, int $pollSeconds = 10): string
    {
        $vars = sprintf(
            "AGENT_URL=%s\nAGENT_TOKEN=%s\nAGENT_VERSION=%s\nPOLL_SECONDS=%d\n",
            escapeshellarg(rtrim($serverUrl, '/')),
            escapeshellarg($token),
            escapeshellarg(preg_replace('/[^0-9A-Za-z.\-+]/', '', $version)),
            max(2, $pollSeconds)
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

have_runtime() {
  command -v php >/dev/null 2>&1 && command -v nmap >/dev/null 2>&1 \
    && php -r 'exit(function_exists("simplexml_load_string") && class_exists("PharData") ? 0 : 1);' >/dev/null 2>&1
}

step 15 "Installing php-cli, php-xml and nmap"
if have_runtime; then
  echo "Already installed: PHP $(php -r 'echo PHP_VERSION;'), $(nmap --version | head -n 1)"
elif command -v apt-get >/dev/null 2>&1; then
  echo "apt-get install php-cli php-xml nmap iputils-ping ca-certificates"
  if ! { apt-get update -q && apt-get install -y -q -o Dpkg::Use-Pty=0 --no-install-recommends php-cli php-xml nmap iputils-ping ca-certificates; } >"$TMP/pkg.log" 2>&1; then
    tail -n 25 "$TMP/pkg.log"
    fail packages_failed "apt-get could not install the packages (see the output above)"
  fi
  grep -E '^Setting up (php[0-9.]*-(cli|xml)|nmap) ' "$TMP/pkg.log" || true
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PM=$(command -v dnf || command -v yum)
  echo "$(basename "$PM") install php-cli php-xml php-process nmap iputils"
  if ! "$PM" -y install php-cli php-xml php-process nmap iputils ca-certificates >"$TMP/pkg.log" 2>&1; then
    tail -n 25 "$TMP/pkg.log"
    fail packages_failed "$(basename "$PM") could not install the packages (see the output above)"
  fi
  grep -E '^\s*(Installing|Upgrading)\s*:\s*(php|nmap)' "$TMP/pkg.log" | sed 's/^ *//' || true
elif command -v apk >/dev/null 2>&1; then
  fail unsupported_os "Alpine uses OpenRC, not systemd; install the agent by hand (README, Installing an agent)"
else
  fail unsupported_os "no apt-get, dnf or yum on this node"
fi
have_runtime || fail packages_missing "php-cli with SimpleXML/Phar and nmap are still missing after the install"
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

step 70 "Writing /etc/roxipam-agent.env"
ENVF=/etc/roxipam-agent.env
{ if [ -f "$ENVF" ]; then grep -vE '^(AGENT_URL|AGENT_TOKEN)=' "$ENVF" || true; fi; } > "$TMP/env"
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
step 90 "Agent running; waiting for its first heartbeat"

BASH;
}
