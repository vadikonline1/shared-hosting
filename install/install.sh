#!/usr/bin/env bash
# hpanel installer. This is the ONLY part of hpanel that runs as root.
#
# It installs OpenLiteSpeed, the newest lsphp available, MariaDB, Exim (local
# SMTP) and acme.sh, creates the unprivileged users, and starts the panel as
# the "hpanel" user. After it finishes, nothing of hpanel runs as root except
# the fixed OLS reload unit (see docs/ARCHITECTURE.md).
#
# Usage (Ubuntu 22.04/24.04, Debian 12/13, fresh server):
#   sudo ./install/install.sh --hostname panel.example.com --email you@example.com
set -euo pipefail

HOSTNAME_PANEL=""
EMAIL=""
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hostname) HOSTNAME_PANEL="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    *) echo "Argument necunoscut: $1" >&2; exit 2 ;;
  esac
done

die() { echo "EROARE: $*" >&2; exit 1; }
log() { echo -e "\n==> $*"; }

[[ $EUID -eq 0 ]] || die "instalarea trebuie rulată ca root (o singură dată)"
[[ -n "$HOSTNAME_PANEL" && -n "$EMAIL" ]] || die "folosire: $0 --hostname panel.example.com --email you@example.com"
[[ "$HOSTNAME_PANEL" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || die "hostname invalid"
. /etc/os-release
[[ "$ID" == "ubuntu" || "$ID" == "debian" ]] || die "suportat doar pe Ubuntu/Debian (găsit: $ID)"

PANEL_USER=hpanel
SITES_USER=hpsites
DATA_DIR=/var/lib/hpanel
SITES_ROOT=/home/hpsites
SRV_DIR=/srv/hpanel
LSWS=/usr/local/lsws
OLS_CONF="$LSWS/conf/hpanel"
ETC=/etc/hpanel
BIN_DIR=/opt/hpanel/bin

export DEBIAN_FRONTEND=noninteractive

log "Pachete de bază"
apt-get update -q
apt-get install -y -q curl wget ca-certificates openssl git socat cron ufw \
  mariadb-server exim4-daemon-light

log "OpenLiteSpeed (repo oficial LiteSpeed)"
if [[ ! -x "$LSWS/bin/lswsctrl" ]]; then
  wget -qO - https://repo.litespeed.sh | bash
  apt-get install -y -q openlitespeed
fi

log "PHP: ultima versiune lsphp disponibilă"
PHP_PKG="$(apt-cache search --names-only '^lsphp[0-9]+$' | awk '{print $1}' | sort -V | tail -1)"
[[ -n "$PHP_PKG" ]] || die "nu am găsit pachete lsphp în repo"
PHP_NUM="${PHP_PKG#lsphp}"                       # 85
PHP_VERSION="${PHP_NUM:0:1}.${PHP_NUM:1}"        # 8.5
EXTRA=()
for ext in common mysql curl intl imagick opcache redis; do
  apt-cache show "$PHP_PKG-$ext" >/dev/null 2>&1 && EXTRA+=("$PHP_PKG-$ext")
done
apt-get install -y -q "$PHP_PKG" "${EXTRA[@]}"
PHP_BIN="$LSWS/$PHP_PKG/bin/lsphp"
[[ -x "$PHP_BIN" ]] || die "lipsește $PHP_BIN"
echo "PHP implicit: $PHP_VERSION ($PHP_BIN)"

log "Utilizatori fără privilegii"
getent group "$SITES_USER" >/dev/null || groupadd --system "$SITES_USER"
id "$SITES_USER" >/dev/null 2>&1 || useradd --system --gid "$SITES_USER" --home-dir "$SITES_ROOT" --no-create-home --shell /usr/sbin/nologin "$SITES_USER"
getent group "$PANEL_USER" >/dev/null || groupadd --system "$PANEL_USER"
id "$PANEL_USER" >/dev/null 2>&1 || useradd --system --gid "$PANEL_USER" --groups "$SITES_USER" --home-dir "$DATA_DIR" --no-create-home --shell /bin/sh "$PANEL_USER"
usermod -aG "$SITES_USER" "$PANEL_USER"
# hpanel must never be able to escalate: no sudo membership, no sudoers entry.
for g in sudo wheel adm; do gpasswd -d "$PANEL_USER" "$g" >/dev/null 2>&1 || true; done

log "Directoare"
install -d -o root -g "$PANEL_USER" -m 0750 "$ETC"
install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0700 "$DATA_DIR" "$DATA_DIR/run"
install -d -o "$PANEL_USER" -g "$SITES_USER" -m 2750 "$SITES_ROOT"
install -d -o "$PANEL_USER" -g "$SITES_USER" -m 2750 "$SRV_DIR" "$SRV_DIR/acme" "$SRV_DIR/acme/.well-known" "$SRV_DIR/acme/.well-known/acme-challenge"
install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0750 "$OLS_CONF" "$OLS_CONF/vhosts"
install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0700 "$OLS_CONF/ssl"
install -d -o root -g root -m 0755 "$BIN_DIR"
touch "$DATA_DIR/run/ols-reload"; chown "$PANEL_USER:$PANEL_USER" "$DATA_DIR/run/ols-reload"

log "Certificat self-signed temporar pentru :443"
if [[ ! -f "$OLS_CONF/default.crt" ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=$HOSTNAME_PANEL" -keyout "$OLS_CONF/default.key" -out "$OLS_CONF/default.crt" 2>/dev/null
  chown root:root "$OLS_CONF/default.key" "$OLS_CONF/default.crt"
  chmod 0600 "$OLS_CONF/default.key"
fi

log "OpenLiteSpeed: utilizator $SITES_USER și include pentru configurația panelului"
HTTPD="$LSWS/conf/httpd_config.conf"
cp -n "$HTTPD" "$HTTPD.hpanel-orig"
sed -i -E "s/^(user\s+).*/\1$SITES_USER/; s/^(group\s+).*/\1$SITES_USER/" "$HTTPD"
grep -q "^include $OLS_CONF/main.conf" "$HTTPD" || echo "include $OLS_CONF/main.conf" >> "$HTTPD"
# Placeholder so OLS starts before the panel renders the real file.
[[ -f "$OLS_CONF/main.conf" ]] || { echo "# rendered by hpanel" > "$OLS_CONF/main.conf"; chown "$PANEL_USER:$PANEL_USER" "$OLS_CONF/main.conf"; }

log "MariaDB: cont dedicat panelului (superuser doar în MariaDB, nu în sistem)"
DB_PASS_FILE="$ETC/.mariadb"
if [[ ! -f "$DB_PASS_FILE" ]]; then
  DB_PASS="$(openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | head -c 32)"
  echo "$DB_PASS" > "$DB_PASS_FILE"; chmod 0600 "$DB_PASS_FILE"
else
  DB_PASS="$(cat "$DB_PASS_FILE")"
fi
systemctl enable --now mariadb
mariadb -e "CREATE USER IF NOT EXISTS 'hpanel'@'localhost' IDENTIFIED BY '$DB_PASS';
ALTER USER 'hpanel'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON *.* TO 'hpanel'@'localhost' WITH GRANT OPTION;
DELETE FROM mysql.global_priv WHERE User='';
DROP DATABASE IF EXISTS test;
FLUSH PRIVILEGES;"

log "Exim: SMTP local (doar 127.0.0.1 / ::1)"
cat > /etc/exim4/update-exim4.conf.conf <<EXIM
dc_eximconfig_configtype='internet'
dc_other_hostnames='$HOSTNAME_PANEL'
dc_local_interfaces='127.0.0.1 ; ::1'
dc_readhost=''
dc_relay_domains=''
dc_minimaldns='false'
dc_relay_nets=''
dc_smarthost=''
CFILEMODE='644'
dc_use_split_config='false'
dc_hide_mailname=''
dc_mailname_in_oh='true'
dc_localdelivery='mail_spool'
EXIM
echo "$HOSTNAME_PANEL" > /etc/mailname
update-exim4.conf
systemctl enable --now exim4
systemctl restart exim4

log "acme.sh (instalat și rulat ca $PANEL_USER)"
ACME_HOME="$DATA_DIR/acme"
if [[ ! -x "$ACME_HOME/acme.sh" ]]; then
  TMP="$(mktemp -d)"; chmod 0755 "$TMP"
  git clone --depth 1 https://github.com/acmesh-official/acme.sh.git "$TMP/acme.sh"
  chown -R "$PANEL_USER:$PANEL_USER" "$TMP"
  (cd "$TMP/acme.sh" && runuser -u "$PANEL_USER" -- env HOME="$DATA_DIR" ./acme.sh --install \
      --home "$ACME_HOME" --config-home "$ACME_HOME/data" --accountemail "$EMAIL")
  rm -rf "$TMP"
fi
runuser -u "$PANEL_USER" -- env HOME="$DATA_DIR" "$ACME_HOME/acme.sh" --home "$ACME_HOME" --config-home "$ACME_HOME/data" --set-default-ca --server letsencrypt
runuser -u "$PANEL_USER" -- env HOME="$DATA_DIR" "$ACME_HOME/acme.sh" --home "$ACME_HOME" --config-home "$ACME_HOME/data" --register-account -m "$EMAIL" || true

log "Binarul hpanel"
if [[ -x "$REPO_DIR/bin/hpanel" ]]; then
  install -o root -g root -m 0755 "$REPO_DIR/bin/hpanel" "$BIN_DIR/hpanel"
else
  GO_VER="$(awk '/^go /{print $2}' "$REPO_DIR/go.mod")"
  ARCH="$(dpkg --print-architecture)"
  GOROOT_TMP="$(mktemp -d)"
  curl -fsSL "https://go.dev/dl/go${GO_VER}.linux-${ARCH}.tar.gz" | tar -xz -C "$GOROOT_TMP"
  (cd "$REPO_DIR" && CGO_ENABLED=0 HOME="$GOROOT_TMP" GOPATH="$GOROOT_TMP/gopath" "$GOROOT_TMP/go/bin/go" build -trimpath -o "$BIN_DIR/hpanel" ./cmd/hpanel)
  rm -rf "$GOROOT_TMP"
  chown root:root "$BIN_DIR/hpanel"; chmod 0755 "$BIN_DIR/hpanel"
fi

log "Configurație"
cat > "$ETC/config.json" <<JSON
{
  "listen": "127.0.0.1:8090",
  "hostname": "$HOSTNAME_PANEL",
  "data_dir": "$DATA_DIR",
  "sites_root": "$SITES_ROOT",
  "sites_group": "$SITES_USER",
  "ols": {
    "conf_dir": "$OLS_CONF",
    "reload_trigger": "$DATA_DIR/run/ols-reload",
    "challenge_dir": "$SRV_DIR/acme/.well-known/acme-challenge",
    "ssl_dir": "$OLS_CONF/ssl",
    "default_cert": "$OLS_CONF/default.crt",
    "default_key": "$OLS_CONF/default.key"
  },
  "php": { "version": "$PHP_VERSION", "binary": "$PHP_BIN" },
  "mariadb": { "dsn": "hpanel:$DB_PASS@unix(/run/mysqld/mysqld.sock)/" },
  "acme": { "home": "$ACME_HOME", "email": "$EMAIL" },
  "smtp": { "addr": "127.0.0.1:25", "from": "hpanel@$HOSTNAME_PANEL", "to": "$EMAIL" }
}
JSON
chown root:"$PANEL_USER" "$ETC/config.json"; chmod 0640 "$ETC/config.json"

log "Unități systemd"
install -m 0644 "$REPO_DIR"/install/systemd/hpanel.service "$REPO_DIR"/install/systemd/hpanel-ols-reload.path \
  "$REPO_DIR"/install/systemd/hpanel-ols-reload.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now hpanel-ols-reload.path

log "Cont de administrator"
ADMIN_PASS=""
if [[ ! -f "$DATA_DIR/panel.db" ]]; then
  ADMIN_PASS="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 20)"
  printf '%s\n' "$ADMIN_PASS" | runuser -u "$PANEL_USER" -- "$BIN_DIR/hpanel" -config "$ETC/config.json" admin admin
fi

log "Firewall"
ufw allow 22/tcp >/dev/null; ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null

log "Pornire"
rm -rf /tmp/lshttpd   # recreated by OLS for the new worker user
systemctl enable --now lsws
systemctl enable --now hpanel
sleep 2
systemctl --no-pager --lines=0 status hpanel || die "hpanel nu a pornit: journalctl -u hpanel"

cat <<DONE

============================================================
 hpanel instalat.

 Panel:      https://$HOSTNAME_PANEL   (certificat self-signed până
             apeși "Emite SSL pentru panel" în dashboard)
 Utilizator: admin
 Parolă:     ${ADMIN_PASS:-<neschimbată>}
 PHP:        $PHP_VERSION (implicit pentru site-uri noi)

 De aici încolo nimic din hpanel nu rulează ca root.
 Resetare parolă:  echo 'parolanoua123' | sudo -u hpanel $BIN_DIR/hpanel admin admin
============================================================
DONE
