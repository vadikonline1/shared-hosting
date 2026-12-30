#!/bin/bash
# Container stand-in for install/install.sh + systemd. Runs as root only to
# set things up and to perform the fixed OLS reload, exactly like the
# hpanel-ols-reload.path unit does on a real server. The panel itself runs
# as the unprivileged hpanel user.
set -euo pipefail

HOST="${HPANEL_HOSTNAME:-panel.localhost}"
ADMIN_PASS="${HPANEL_ADMIN_PASSWORD:-admin-dev-123}"
LSWS=/usr/local/lsws
DATA=/var/lib/hpanel
# Outside $LSWS/conf on purpose: OLS re-owns that tree to lsadm:<server group>
# on every start, which would make keys readable by PHP.
OLS_CONF=$DATA/ols
SSL=$DATA/ssl

# Default OLS config on first start (the image keeps a pristine copy).
[ -n "$(ls -A $LSWS/conf/ 2>/dev/null)" ] || cp -R $LSWS/.conf/* $LSWS/conf/
[ -n "$(ls -A $LSWS/admin/conf/ 2>/dev/null)" ] || cp -R $LSWS/admin/.conf/* $LSWS/admin/conf/

# Fixed IDs: the volumes keep files across image rebuilds, and system IDs
# shift whenever the image gains a package that creates its own user.
getent group hpsites >/dev/null || groupadd --system -g 2001 hpsites
id hpsites >/dev/null 2>&1 || useradd --system -u 2001 -g hpsites -d /home/hpsites -M -s /usr/sbin/nologin hpsites
getent group hpanel >/dev/null || groupadd --system -g 2000 hpanel
id hpanel >/dev/null 2>&1 || useradd --system -u 2000 -g hpanel -G hpsites -d $DATA -M -s /bin/sh hpanel
getent group hpmail >/dev/null || groupadd --system -g 2002 hpmail
getent group vmail >/dev/null || groupadd --system -g 2003 vmail
id vmail >/dev/null 2>&1 || useradd --system -u 2003 -g vmail -d /var/vmail -M -s /usr/sbin/nologin vmail
# Webmail (optional): HPANEL_WEBMAIL_ROOT points at a SnappyMail tree
# (<root>/snappymail), e.g. one made by install/webmail/setup-webmail.sh.
WM_ROOT="${HPANEL_WEBMAIL_ROOT:-}"
if [ -n "$WM_ROOT" ]; then
  getent group hpwebmail >/dev/null || groupadd --system -g 2004 hpwebmail
  id hpwebmail >/dev/null 2>&1 || useradd --system -u 2004 -g hpwebmail -d /var/lib/hpwebmail -M -s /usr/sbin/nologin hpwebmail
  install -d -o hpwebmail -g hpwebmail -m 0700 /var/lib/hpwebmail /var/lib/hpwebmail/temp
fi
WORKER_USER="$(awk '/^workerUser/{print $2}' $LSWS/conf/httpd_config.conf)"
[ -n "$WORKER_USER" ] && id "$WORKER_USER" >/dev/null 2>&1 && usermod -aG hpsites "$WORKER_USER"

install -d -o root -g hpanel -m 0750 /etc/hpanel
install -d -o hpanel -g hpanel -m 0700 $DATA $DATA/run
install -d -o hpanel -g hpanel -m 0755 /srv/hpanel-php
install -d -o root -g root -m 0755 /var/cache/hpanel-pages
install -d -o hpanel -g hpsites -m 2750 /home/hpsites /srv/hpanel /srv/hpanel/acme /srv/hpanel/acme/.well-known /srv/hpanel/acme/.well-known/acme-challenge /srv/hpanel/cron
install -d -o hpanel -g hpanel -m 0700 /var/backups/hpanel
install -d -o hpanel -g hpanel -m 0700 $OLS_CONF $OLS_CONF/vhosts $SSL
install -d -o "${WORKER_USER:-hpsites}" -g hpanel -m 2750 /var/log/hpanel-web
touch $DATA/run/ols-reload && chown hpanel:hpanel $DATA/run/ols-reload

if [ ! -f $SSL/default.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=$HOST" -keyout $SSL/default.key -out $SSL/default.crt 2>/dev/null
  chown hpanel:hpanel $SSL/default.key $SSL/default.crt; chmod 0600 $SSL/default.key
fi
[ -f $OLS_CONF/main.conf ] || { echo "# rendered by hpanel" > $OLS_CONF/main.conf; chown hpanel:hpanel $OLS_CONF/main.conf; }
OLD_GROUP="$(awk '$1=="group"{print $2}' $LSWS/conf/httpd_config.conf)"
/opt/hpanel/bin/hpanel ols-prepare $LSWS/conf/httpd_config.conf hpsites $OLS_CONF/main.conf
# OLS's own dirs (cgid socket dir, admin tmp/logs) were made for the old group.
if [ -n "$OLD_GROUP" ] && [ "$OLD_GROUP" != hpsites ]; then
  find $LSWS -xdev -group "$OLD_GROUP" -exec chgrp -h hpsites {} + 2>/dev/null || true
fi

PHP_BIN="$(ls -d $LSWS/lsphp*/bin/lsphp | sort -V | tail -1)"
PHP_NUM="$(basename "$(dirname "$(dirname "$PHP_BIN")")")"; PHP_NUM="${PHP_NUM#lsphp}"
cat > /etc/hpanel/config.json <<JSON
{
  "listen": "127.0.0.1:8090",
  "hostname": "$HOST",
  "data_dir": "$DATA",
  "sites_root": "$( [ "${HPANEL_SITE_USERS:-}" = 1 ] && echo /home || echo /home/hpsites )",
  "site_users": $( [ "${HPANEL_SITE_USERS:-}" = 1 ] && echo true || echo false ),
  "sites_group": "hpsites",
  "python": { "enabled": $( [ "${HPANEL_SITE_USERS:-}" = 1 ] && echo true || echo false ) },
  "rust": { "enabled": $( [ "${HPANEL_SITE_USERS:-}" = 1 ] && [ -x /opt/hpanel/rust/current/bin/cargo ] && echo true || echo false ) },
  "ols": {
    "conf_dir": "$OLS_CONF",
    "reload_trigger": "$DATA/run/ols-reload",
    "challenge_dir": "/srv/hpanel/acme/.well-known/acme-challenge",
    "page_cache_dir": "/var/cache/hpanel-pages",
    "ssl_dir": "$SSL",
    "default_cert": "$SSL/default.crt",
    "default_key": "$SSL/default.key"
  },
  "php": { "version": "${PHP_NUM:0:1}.${PHP_NUM:1}", "binary": "$PHP_BIN", "ini_dir": "/srv/hpanel-php" },
  "mariadb": { "dsn": "hpanel:${HPANEL_DB_PASSWORD:-hpanel-dev}@tcp(${HPANEL_DB_HOST:-mariadb}:3306)/", "user_host": "%" },
  "acme": { "home": "$DATA/acme", "email": "dev@localhost" },
  "smtp": { "addr": "127.0.0.1:25", "from": "hpanel@$HOST", "to": "admin@$HOST" },
  "apps": {
    "docker_socket": "$( [ -S /var/run/docker.sock ] && echo /var/run/docker.sock )",
    "network_mode": "${HPANEL_APPS_NETWORK:-}",
    "host_sites_root": "${HPANEL_HOST_SITES_ROOT:-}"
  },
  "sftp": { "listen": ":2222" },
  "cron": { "jobs_file": "/srv/hpanel/cron/jobs.json", "path_extra": "$(dirname "$PHP_BIN")" },
  "mail": { "dir": "/var/lib/hpanel-mail", "vmail_dir": "/var/vmail", "reload_trigger": "$DATA/run/mail-reload" },
  "webmail": { "root": "$WM_ROOT", "data": "/var/lib/hpwebmail", "user": "hpwebmail" },
  "shield": { "web_log": "/var/log/hpanel-web/access.log", "exim_log": "/var/log/exim4/mainlog" }
}
JSON
chown root:hpanel /etc/hpanel/config.json && chmod 0640 /etc/hpanel/config.json

# Dev only: the host's Docker daemon stands in for rootless Docker.
if [ -S /var/run/docker.sock ]; then
  SOCK_GID="$(stat -c %g /var/run/docker.sock)"
  getent group "$SOCK_GID" >/dev/null || groupadd -g "$SOCK_GID" dockerhost
  usermod -aG "$(getent group "$SOCK_GID" | cut -d: -f1)" hpanel
fi

# Mail: the same setup script as install.sh, then the daemons without systemd.
HOSTNAME_PANEL="$HOST" ADMIN_EMAIL="${HPANEL_ADMIN_EMAIL:-admin@example.com}" PANEL_USER=hpanel FAMILY=debian \
  TLS_CERT=$SSL/default.crt TLS_KEY=$SSL/default.key bash /opt/hpanel/install/mail/setup-mail.sh
touch $DATA/run/mail-reload && chown hpanel:hpanel $DATA/run/mail-reload
setfacl -R -m u:hpanel:rX -m d:u:hpanel:rX /var/log/exim4 || true
# Attack protection on the container's own network (needs NET_ADMIN and nft):
# HPANEL_SHIELD=1. Stand-in for hpanel-shield.service.
if [ "${HPANEL_SHIELD:-}" = 1 ]; then
  echo '{"backend":"nftables","public_tcp":[80,443,25,465,587,993,995],"public_udp":[443],"ssh_port":22,"sftp_port":2222}' > /etc/hpanel/firewall.json
  chown root:hpanel /etc/hpanel/firewall.json && chmod 0640 /etc/hpanel/firewall.json
  install -d -o root -g hpanel -m 0750 /var/lib/hpanel-state
  ( while :; do /opt/hpanel/bin/hpanel shield-daemon; sleep 3; done ) &
fi
/opt/hpanel/bin/hpanel mail-names || true
dovecot
exim -bd -q30m &   # parent is PID 1, so Exim stays in the foreground

if [ ! -f $DATA/panel.db ]; then
  printf '%s\n' "$ADMIN_PASS" | runuser -u hpanel -- /opt/hpanel/bin/hpanel admin admin
fi

$LSWS/bin/lswsctrl start

# Stand-in for hpanel-ols-reload.path: watch the trigger, run the fixed restart.
(
  last="$(stat -c %Y.%s $DATA/run/ols-reload)"
  while sleep 1; do
    now="$(stat -c %Y.%s $DATA/run/ols-reload 2>/dev/null || true)"
    if [ "$now" != "$last" ]; then
      last="$now"; echo "[hpanel-dev] reload OLS"; $LSWS/bin/lswsctrl restart >/dev/null
    fi
  done
) &

# Stand-in for hpanel-mail-reload.path.
(
  last="$(stat -c %Y.%s $DATA/run/mail-reload)"
  while sleep 2; do
    now="$(stat -c %Y.%s $DATA/run/mail-reload 2>/dev/null || true)"
    if [ "$now" != "$last" ]; then
      last="$now"; echo "[hpanel-dev] reload mail"; /opt/hpanel/bin/hpanel mail-names || true; doveadm reload || true
      kill -HUP "$(cat /run/exim4/exim.pid 2>/dev/null || pgrep -o exim)" 2>/dev/null || true
    fi
  done
) &

install -d -o hpanel -g hpanel -m 0700 $DATA/run/siteusers
install -d -o root -g hpanel -m 0750 /var/lib/hpanel-state
if [ "${HPANEL_SITE_USERS:-}" = 1 ]; then
  # Stand-in for hpanel-siteusers.path (root) and the root cron daemon,
  # which runs each job as its site's user.
  ( while sleep 0.5; do
      [ -n "$(ls -A $DATA/run/siteusers 2>/dev/null)" ] && /opt/hpanel/bin/hpanel siteusers-apply
    done ) &
  /opt/hpanel/bin/hpanel cron-daemon -jobs /srv/hpanel/cron/jobs.json -root /home &
  # Stand-in for hpanel-python.service (Python and Rust sites).
  install -d -o root -g hpanel -m 2750 /var/log/hpanel-python
  chgrp hpanel /var/lib/hpanel-state && chmod g+s /var/lib/hpanel-state
  ( while :; do /opt/hpanel/bin/hpanel python-daemon; sleep 3; done ) &
  # Stand-in for hpanel-term.service (needs CAP_SYS_ADMIN: compose cap_add).
  /opt/hpanel/bin/hpanel term-daemon -socket /run/hpanel-term/term.sock &
else
  # Stand-in for hpanel-cron.service: site cron jobs run as hpsites.
  runuser -u hpsites -- /opt/hpanel/bin/hpanel cron-daemon -jobs /srv/hpanel/cron/jobs.json &
fi

echo "[hpanel-dev] panel: https://$HOST (admin / $ADMIN_PASS), SFTP: port 2222, IMAPS 993, SMTP 25/587"
cd $DATA
exec runuser -u hpanel -- /opt/hpanel/bin/hpanel serve
