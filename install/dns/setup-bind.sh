#!/usr/bin/env bash
# hpanel: BIND as an authoritative-only DNS server for the domains that do
# not use Cloudflare, called by install/install.sh (root).
#
# No recursion, no zone transfers, no dynamic updates, version hidden,
# response rate limiting on. The zones come from the panel through
# `hpanel dns-apply` (root, after named-checkzone) into a directory only
# root writes: /etc/bind/hpanel (Debian/Ubuntu) or /var/named/hpanel (RHEL).
# Port 53 is opened in the firewall by the panel only while zones exist,
# and named runs only then (it is started with the first zone).
#
# Env: FAMILY (debian|rhel)
set -euo pipefail
: "${FAMILY:?}"

OPTIONS='  recursion no;
  allow-recursion { none; };
  allow-query { any; };
  allow-transfer { none; };
  allow-update { none; };
  notify no;
  version none;
  hostname none;
  server-id none;
  minimal-responses yes;
  listen-on { any; };
  listen-on-v6 { any; };
  rate-limit { responses-per-second 20; window 5; };'

if [[ $FAMILY == debian ]]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q bind9 bind9-utils
  ZDIR=/etc/bind/hpanel; GROUP=bind
  [[ -f /etc/bind/named.conf.options.orig ]] || cp -p /etc/bind/named.conf.options /etc/bind/named.conf.options.orig 2>/dev/null || true
  cat >/etc/bind/named.conf.options <<CONF
// Managed by hpanel (install/dns/setup-bind.sh); original in named.conf.options.orig.
options {
  directory "/var/cache/bind";
  dnssec-validation no;
$OPTIONS
};
CONF
  INC=/etc/bind/named.conf.local
  grep -q 'hpanel/zones.conf' "$INC" 2>/dev/null || echo "include \"$ZDIR/zones.conf\";" >>"$INC"
else
  dnf install -y -q bind bind-utils
  ZDIR=/var/named/hpanel; GROUP=named
  [[ -f /etc/named.conf.orig ]] || cp -p /etc/named.conf /etc/named.conf.orig
  cat >/etc/named.conf <<CONF
// Managed by hpanel (install/dns/setup-bind.sh); original in /etc/named.conf.orig.
options {
  directory "/var/named";
  dump-file "/var/named/data/cache_dump.db";
  statistics-file "/var/named/data/named_stats.txt";
  pid-file "/run/named/named.pid";
  session-keyfile "/run/named/session.key";
  dnssec-validation no;
$OPTIONS
};
logging { channel default_debug { file "data/named.run"; severity dynamic; }; };
include "$ZDIR/zones.conf";
CONF
  chown root:named /etc/named.conf; chmod 0640 /etc/named.conf
fi

install -d -o root -g "$GROUP" -m 0750 "$ZDIR"
[[ -f $ZDIR/zones.conf ]] || install -o root -g "$GROUP" -m 0640 /dev/null "$ZDIR/zones.conf"
command -v restorecon >/dev/null && restorecon -R "$ZDIR" || true
named-checkconf

# Run only while there are zones to serve (the panel starts it with the first).
if grep -q '^zone ' "$ZDIR/zones.conf"; then
  systemctl enable named
  systemctl restart named
else
  systemctl disable --now named 2>/dev/null || true
fi
