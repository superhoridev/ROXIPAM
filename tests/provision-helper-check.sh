#!/usr/bin/env bash
# Runs inside a throwaway container as root (scripts/check-server-security.sh starts it): installs
# bin/provision-domain.sh and deploy/ipam-provision.sudoers from the checkout mounted at /src the way
# an install does, with real nginx and sudo and a stub certbot, then attacks the helper as www-data
# through sudo: the ROX-103 file-disclosure and cron-RCE calls, nginx directive injection through
# every value, option games, the sudoers rule's reach, certbot option injection through the email,
# fixed /tmp paths, renew/remove of domains it did not provision, and the working paths (HTTP, then
# certificate and HTTPS, partial, renew, remove, rollback on a failing nginx test).
set -uo pipefail

SRC=${SRC:-/src}
APP=/var/www/ipam
H=$APP/bin/provision-domain.sh
AV=/etc/nginx/sites-available
EN=/etc/nginx/sites-enabled
FPM=unix:/run/php/php8.3-fpm.sock
pass=0
fail=0
ok() { if [ "$1" = 0 ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "  FAIL $2"; fi; }
check() { local d=$1; shift; "$@" >/dev/null 2>&1; ok $? "$d"; }
refute() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok 1 "$d"; else ok 0 "$d"; fi; }
step() { echo "== $*"; }
as_www() { sudo -u www-data -- sudo -n "$@"; }
OUT=/root/out.txt
run() { as_www "$@" >"$OUT" 2>&1; }

step "Install the helper root-owned, the sudoers rule as shipped, nginx, stub certbot and systemctl"
install -d -o root -g root -m 0755 $APP $APP/bin $APP/public
install -o root -g root -m 0755 "$SRC/bin/provision-domain.sh" $H
echo '<?php' >$APP/public/index.php
install -o root -g root -m 0440 "$SRC/deploy/ipam-provision.sudoers" /etc/sudoers.d/ipam-provision
check "the shipped sudoers file passes visudo -c" visudo -cq
cat >/usr/local/sbin/systemctl <<'EOF'
#!/bin/sh
stat -c '%a %U %F' /tmp/roxipam-provision.* >>/root/workdirs.log 2>/dev/null
[ "$1 $2" = "reload nginx" ] && exec nginx -s reload
exit 0
EOF
cat >/usr/local/bin/certbot <<'EOF'
#!/bin/sh
stat -c '%a %U %F' /tmp/roxipam-provision.* >>/root/workdirs.log 2>/dev/null
for a in "$@"; do printf '%s\n' "$a"; done >>/root/certbot.log
echo "--END--" >>/root/certbot.log
[ "$1" = certonly ] || exit 0
[ -e /root/certbot-fail ] && { echo "Challenge failed for domain (stub)" >&2; exit 1; }
d=""; prev=""
for a in "$@"; do [ "$prev" = "-d" ] && d=$a; prev=$a; done
mkdir -p "/etc/letsencrypt/live/$d"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$d" \
    -keyout "/etc/letsencrypt/live/$d/privkey.pem" -out "/etc/letsencrypt/live/$d/fullchain.pem" >/dev/null 2>&1
EOF
chmod 0755 /usr/local/sbin/systemctl /usr/local/bin/certbot
rm -f $EN/default
nginx
echo 'ROOT-SECRET-7f3a9c line one;' >/root/roxipam-secret.txt
chmod 600 /root/roxipam-secret.txt
for v in nginx-test certbot; do echo ORIGINAL >/root/victim-$v; chmod 600 /root/victim-$v; done
sudo -u www-data sh -c "cat >/tmp/ipam-pwn.conf" <<'EOF'
log_format pwnescape '$http_x_payload';
server {
    listen 8089;
    access_log /etc/cron.d/roxipam-audit pwnescape;
    location / { return 200 'ok'; }
}
EOF
# nginx -s reload is asynchronous: ask until the answer is the expected one (or give up).
code_for() {
    local want=$1 got="" _
    shift
    for _ in $(seq 1 25); do
        got=$(curl -sk -o /dev/null -w '%{http_code}' "$@")
        [ "$got" = "$want" ] && break
        sleep 0.2
    done
    echo "$got"
}
# shellcheck disable=SC2317
no_site() { [ ! -e "$AV/ipam-$1.conf" ] && [ ! -e "$EN/ipam-$1.conf" ]; }

step "ROX-103 finding 1: the verified exploit calls"
run $H add audit.example.com /root/roxipam-secret.txt '' /tmp/does-not-exist
st=$?
refute "a root-only file named as the staged config is refused (exit $st)" test "$st" = 0
refute "the refusal does not disclose the file" grep -q ROOT-SECRET $OUT
check "nothing was installed for audit.example.com" no_site audit.example.com
run $H add cron.example.com /tmp/ipam-pwn.conf '' /tmp/ipam-pwn.conf
st=$?
refute "a web-user-staged config is refused (exit $st)" test "$st" = 0
check "nothing was installed for cron.example.com" no_site cron.example.com
refute "the staged server on :8089 never came up" curl -s -m 2 -H 'X-Payload: * * * * * root touch /tmp/rce' http://127.0.0.1:8089/
check "no /etc/cron.d/roxipam-audit was written" test ! -e /etc/cron.d/roxipam-audit

step "Every value is validated: nginx directive injection, paths, sockets, addresses, emails, domains"
good=(--root "$APP/public" --fpm "$FPM")
ln -s $APP/public /tmp/pub-link 2>/dev/null
sudo -u www-data mkdir -p /tmp/wwwroot && sudo -u www-data sh -c 'echo "<?php" >/tmp/wwwroot/index.php'
bad=(
    "--root|$APP/public; access_log /etc/cron.d/x pwnescape"
    "--root|/root"
    "--root|$APP/public/../public"
    "--root|var/www/ipam/public"
    "--root|/tmp/pub-link"
    "--root|$APP/public/"
    "--root|$APP/public
access_log /etc/cron.d/x"
    "--fpm|unix:/run/php/php8.3-fpm.sock; access_log /etc/cron.d/x pwnescape"
    "--fpm|unix:/tmp/evil.sock"
    "--fpm|unix:/run/../tmp/evil.sock"
    "--fpm|127.0.0.1:99999"
    "--fpm|10.0.0.1:9000"
    "--listen4|127.0.0.1:8089; access_log /etc/cron.d/x pwnescape"
    "--listen4|999.1.1.1"
    "--listen6|::1]:8089 ssl; access_log /etc/cron.d/x"
    "--listen6|fe80::1%eth0"
    "--email|-m"
    "--email|--server=https://evil.example.net/directory"
    "--email|a@example.com --server https://evil.example.net/directory"
    "--email|\$(id)@example.com"
    "--email|a@example.com;id"
    "--email|a@example.com
b@example.com"
)
for entry in "${bad[@]}"; do
    opt=${entry%%|*}
    val=${entry#*|}
    if [ "$opt" = --root ]; then args=(--fpm "$FPM" --root "$val"); elif [ "$opt" = --fpm ]; then args=(--root "$APP/public" --fpm "$val"); else args=("${good[@]}" "$opt" "$val"); fi
    run $H add inj.example.com "${args[@]}"
    st=$?
    refute "$opt $(printf '%q' "$val") is refused" test "$st" = 0
    check "  ... and nothing was installed" no_site inj.example.com
done
run $H add inj.example.com --root /tmp/wwwroot --fpm "$FPM"
refute "a web root the web user owns is refused" test $? = 0
check "  ... and nothing was installed" no_site inj.example.com
for d in 'EVIL.example.com' 'a..example.com' '-evil.example.com' 'evil-.example.com' '../etc' 'example' "evil.example.com
x" "$(printf 'a%.0s' {1..64}).example.com" "$(printf 'abcdefghi.%.0s' {1..26})com"; do
    run $H add "$d" "${good[@]}"
    st=$?
    refute "domain $(printf '%q' "$d") is refused" test "$st" = 0
done
check "no ipam-* site appeared for any refused domain" sh -c "! ls $AV | grep -qiE 'evil|etc|^ipam-example|ipam-a\\.\\.'"
opt_case() {
    run $H add opt.example.com "$@"
    local st=$?
    refute "option list '$*' is refused" test "$st" = 0
}
opt_case --staged /tmp/ipam-pwn.conf
opt_case --root "$APP/public" --root "$APP/public" --fpm "$FPM"
opt_case --root
opt_case --root "$APP/public" --fpm "$FPM" extra
opt_case --root "$APP/public" --fpm "$FPM" "--root --fpm" x
opt_case /tmp/ipam-pwn.conf "" /tmp/ipam-pwn.conf
run $H add opt.example.com --fpm "$FPM"
refute "add without --root is refused" test $? = 0
run $H remove opt.example.com --root $APP/public
refute "remove takes no options" test $? = 0
run $H renew opt.example.com --root $APP/public
refute "renew takes only --email" test $? = 0
check "no opt.example.com site" no_site opt.example.com

# From here on the old helper's fixed log names are planted as symlinks to root-only files.
sudo -u www-data ln -s /root/victim-nginx-test /tmp/ipam-nginx-test.log
sudo -u www-data ln -s /root/victim-certbot /tmp/ipam-certbot.log

step "The sudoers rule allows the helper's three actions and nothing else"
check "www-data may run 'add ...'" sudo -u www-data sudo -n -l $H add x.example.com
check "www-data may run 'remove ...'" sudo -u www-data sudo -n -l $H remove x.example.com
check "www-data may run 'renew ...'" sudo -u www-data sudo -n -l $H renew x.example.com
refute "www-data may not run the helper without an action" sudo -u www-data sudo -n -l $H
refute "www-data may not run the helper with another action" sudo -u www-data sudo -n -l $H status x.example.com
refute "www-data may not run a shell" sudo -u www-data sudo -n -l /bin/sh
refute "www-data may not run nginx" sudo -u www-data sudo -n -l /usr/sbin/nginx
refute "www-data may not run nmap" sudo -u www-data sudo -n -l /usr/bin/nmap

step "Provision: HTTP first, certificate, then HTTPS (email passed as one argument)"
: >/root/certbot.log
run $H add good.example.com "${good[@]}" --email admin@example.com --listen4 127.0.0.1
st=$?
check "add good.example.com succeeds (exit $st: $(tr '\n' ' ' <$OUT | cut -c1-200))" test "$st" = 0
check "it reports HTTPS active" grep -q 'PROVISIONED: good.example.com (certificate issued, HTTPS active)' $OUT
check "the site file is root-owned 0644" sh -c "[ \"\$(stat -c '%U %a' $AV/ipam-good.example.com.conf)\" = 'root 644' ]"
check "the site is enabled" test -L $EN/ipam-good.example.com.conf
check "the site is generated by the helper" grep -q '^# Written by ROXIPAM bin/provision-domain.sh for good.example.com' $AV/ipam-good.example.com.conf
check "it serves good.example.com from the app root" grep -q "root $APP/public;" $AV/ipam-good.example.com.conf
check "it listens on the given address" grep -q 'listen 127.0.0.1:443 ssl http2;' $AV/ipam-good.example.com.conf
check "it uses the issued certificate" grep -q 'ssl_certificate     /etc/letsencrypt/live/good.example.com/fullchain.pem;' $AV/ipam-good.example.com.conf
check "it never serves /uploads/" grep -q 'location ^~ /uploads/ { return 404; }' $AV/ipam-good.example.com.conf
check "nginx -t passes with it" nginx -t
check "certbot got --email and the address as two arguments" sh -c "grep -qx -- '--email' /root/certbot.log && grep -qx 'admin@example.com' /root/certbot.log && grep -qx -- '--no-eff-email' /root/certbot.log"
check "certbot got -d good.example.com" grep -qx good.example.com /root/certbot.log
code=$(code_for 301 -H 'Host: good.example.com' http://127.0.0.1/x)
check "plain HTTP redirects to HTTPS (got $code)" test "$code" = 301
code=$(code_for 404 --resolve good.example.com:443:127.0.0.1 https://good.example.com/uploads/branding/t1_logo.svg)
check "HTTPS answers 404 for /uploads/ (got $code)" test "$code" = 404
run $H add good.example.com "${good[@]}" --email admin@example.com --listen4 127.0.0.1
check "provisioning again with the certificate present keeps HTTPS" grep -q 'PROVISIONED: good.example.com (HTTPS active, certificate present)' $OUT

step "Partial: certificate refused, HTTP stays up; no email means no email argument"
touch /root/certbot-fail
: >/root/certbot.log
run $H add part.example.com "${good[@]}"
st=$?
check "add part.example.com exits 0 (partial)" test "$st" = 0
check "it reports PARTIAL" grep -q 'PARTIAL: part.example.com (nginx configured, certificate NOT issued' $OUT
check "certbot's error is shown" grep -q 'Challenge failed' $OUT
check "certbot registered without an email" grep -qx -- '--register-unsafely-without-email' /root/certbot.log
refute "no --email argument" grep -qx -- '--email' /root/certbot.log
refute "the HTTP-only site has no ssl listener" grep -q 'ssl' $AV/ipam-part.example.com.conf
mkdir -p /var/www/certbot/.well-known/acme-challenge && echo token >/var/www/certbot/.well-known/acme-challenge/t
code=$(code_for 200 -H 'Host: part.example.com' http://127.0.0.1/.well-known/acme-challenge/t)
check "the ACME challenge is served over HTTP (got $code)" test "$code" = 200
rm -f /root/certbot-fail

step "Renew and remove act only on domains the helper provisioned"
mkdir -p /etc/letsencrypt/live/main.example.com && echo cert >/etc/letsencrypt/live/main.example.com/fullchain.pem
: >/root/certbot.log
run $H renew main.example.com --email admin@example.com
refute "renew of a domain it did not provision is refused" test $? = 0
check "certbot was not run for it" test ! -s /root/certbot.log
run $H remove main.example.com
refute "remove of a domain it did not provision is refused" test $? = 0
check "that domain's certificate is untouched" test -f /etc/letsencrypt/live/main.example.com/fullchain.pem
run $H renew good.example.com --email admin@example.com
check "renew good.example.com succeeds" grep -q 'RENEWED: good.example.com' $OUT
check "renew forces renewal with the email as its own argument" sh -c "grep -qx -- '--force-renewal' /root/certbot.log && grep -qx 'admin@example.com' /root/certbot.log"
run $H remove good.example.com
check "remove good.example.com succeeds" grep -q 'REMOVED: good.example.com' $OUT
check "its site and link are gone" no_site good.example.com
check "its certificate is gone" test ! -e /etc/letsencrypt/live/good.example.com
check "nginx still passes its test" nginx -t

step "Rollback: a failing nginx test leaves nothing behind"
echo 'this is not nginx config' >/etc/nginx/conf.d/broken.conf
run $H add roll.example.com "${good[@]}"
refute "add fails while nginx -t fails" test $? = 0
check "it says it rolled back" grep -q 'rolled back' $OUT
check "nothing was left for roll.example.com" no_site roll.example.com
rm -f /etc/nginx/conf.d/broken.conf

step "Finding 7: no fixed /tmp paths; a private 0700 work directory per run, removed afterwards"
refute "the helper names no fixed /tmp file" grep -q '/tmp/ipam-' $H
check "the planted /tmp/ipam-nginx-test.log symlink target is untouched" grep -qx ORIGINAL /root/victim-nginx-test
check "the planted /tmp/ipam-certbot.log symlink target is untouched" grep -qx ORIGINAL /root/victim-certbot
check "work directories were seen during runs" test -s /root/workdirs.log
check "every work directory was root-owned 0700" sh -c "! grep -v '^700 root directory$' /root/workdirs.log"
check "no work directory is left behind" sh -c "! ls -d /tmp/roxipam-provision.* 2>/dev/null"

echo
if [ "$fail" -eq 0 ]; then
    echo "PASS: provisioning helper, $pass checks"
    exit 0
fi
echo "FAIL: $fail of $((pass + fail)) checks failed"
exit 1
