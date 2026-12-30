#!/usr/bin/env bash
# hpanel: Roundcube webmail, called by install/install.sh (root, once per
# install or update). Roundcube's PHP runs as its own user (WEBMAIL_USER)
# through a server-level OLS extprocessor written by the panel, so site PHP
# (hpsites) cannot read its config (des_key) or its database.
#
#   code   WEBMAIL_ROOT/roundcubemail-<ver>  root, read-only for everyone
#          WEBMAIL_ROOT/roundcube -> roundcubemail-<ver>
#   config .../config/config.inc.php        root:WEBMAIL_USER 0640
#   data   WEBMAIL_DATA/{temp,logs}         WEBMAIL_USER 0700
#   db     MariaDB database and user "hpwebmail" (site databases always
#          have an underscore, so no site can take the name)
#
# IMAP and SMTP go to Dovecot (993) and Exim (465) on 127.0.0.1 with the
# mailbox's own address and password.
#
# Env: PHP_BIN WEBMAIL_ROOT WEBMAIL_DATA WEBMAIL_USER KEY_FILE DB_PASS_FILE DB_SOCK
#      [WEBMAIL_VERSION] (default: latest Roundcube release on GitHub)
#      [WEBMAIL_TARBALL] local roundcubemail-<ver>-complete.tar.gz (offline)
set -euo pipefail

: "${PHP_BIN:?}" "${WEBMAIL_ROOT:?}" "${WEBMAIL_DATA:?}" "${WEBMAIL_USER:?}" "${KEY_FILE:?}" "${DB_PASS_FILE:?}" "${DB_SOCK:?}"
DB_NAME=hpwebmail
PHP_CLI="$(dirname "$PHP_BIN")/php"
[[ -x "$PHP_CLI" ]] || { echo "lipsește $PHP_CLI" >&2; exit 1; }

# Read once into a variable: with pipefail, "php -m | grep -q" fails now and
# then, when grep stops at the match while php is still writing.
missing=()
modules="$("$PHP_CLI" -m 2>/dev/null || true)"
for m in pdo_mysql mbstring intl dom openssl session filter; do
  grep -qix "$m" <<<"$modules" || missing+=("$m")
done
if (( ${#missing[@]} )); then
  echo "PHP-ului ($PHP_CLI) îi lipsesc extensiile: ${missing[*]}" >&2
  exit 1
fi

# --------------------------------------------------------------- version
VER="${WEBMAIL_VERSION:-}"
if [[ -n "${WEBMAIL_TARBALL:-}" && -z "$VER" ]]; then
  VER="$(basename "$WEBMAIL_TARBALL" | sed -nE 's/^roundcubemail-(.+)-complete\.tar\.gz$/\1/p')"
fi
if [[ -z "$VER" ]]; then
  VER="$(curl -fsSL --max-time 30 https://api.github.com/repos/roundcube/roundcubemail/releases/latest \
    | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"([^"]+)"$/\1/')" || true
fi
if [[ -z "$VER" ]]; then
  # Offline or rate-limited: keep what is installed.
  if [[ -L "$WEBMAIL_ROOT/roundcube" ]]; then
    VER="$(basename "$(readlink "$WEBMAIL_ROOT/roundcube")")"; VER="${VER#roundcubemail-}"
    echo "nu am aflat ultima versiune Roundcube, rămâne $VER"
  else
    echo "nu am aflat ultima versiune Roundcube (api.github.com)" >&2; exit 1
  fi
fi
[[ "$VER" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?(-[a-z0-9]+)?$ ]] || { echo "versiune Roundcube neașteptată: $VER" >&2; exit 1; }

# ------------------------------------------------------------------- user
NOLOGIN="$(command -v nologin || echo /sbin/nologin)"
getent group "$WEBMAIL_USER" >/dev/null || groupadd --system "$WEBMAIL_USER"
id "$WEBMAIL_USER" >/dev/null 2>&1 || useradd --system --gid "$WEBMAIL_USER" --home-dir "$WEBMAIL_DATA" \
  --no-create-home --shell "$NOLOGIN" "$WEBMAIL_USER"
install -d -o "$WEBMAIL_USER" -g "$WEBMAIL_USER" -m 0700 "$WEBMAIL_DATA" "$WEBMAIL_DATA/temp" "$WEBMAIL_DATA/logs"
install -d -o root -g root -m 0755 "$WEBMAIL_ROOT"

# ------------------------------------------------------------------- code
DEST="$WEBMAIL_ROOT/roundcubemail-$VER"
if [[ ! -f "$DEST/public_html/index.php" ]]; then
  echo "descarc Roundcube $VER"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  if [[ -n "${WEBMAIL_TARBALL:-}" ]]; then
    cp "$WEBMAIL_TARBALL" "$TMP/rc.tar.gz"
  else
    curl -fsSL --max-time 300 -o "$TMP/rc.tar.gz" \
      "https://github.com/roundcube/roundcubemail/releases/download/$VER/roundcubemail-$VER-complete.tar.gz"
  fi
  mkdir "$TMP/x"
  tar -xzf "$TMP/rc.tar.gz" -C "$TMP/x" --no-same-owner --no-same-permissions
  [[ -f "$TMP/x/roundcubemail-$VER/public_html/index.php" ]] || { echo "arhiva Roundcube nu are forma așteptată" >&2; exit 1; }
  rm -rf "$DEST"
  mv "$TMP/x/roundcubemail-$VER" "$DEST"
fi
# The web installer is never needed: the config is written here.
rm -rf "$DEST/installer" "$DEST/public_html/installer"
chown -R root:root "$DEST"
chmod -R u+rwX,go+rX,go-w "$DEST"
# Roundcube's own temp/ and logs/ are not used (see temp_dir/log_dir).

# ----------------------------------------------------------------- config
if [[ ! -s "$KEY_FILE" ]]; then
  ( umask 077; openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 24 > "$KEY_FILE" )
fi
chown root:root "$KEY_FILE"; chmod 0600 "$KEY_FILE"
DES_KEY="$(cat "$KEY_FILE")"
[[ ${#DES_KEY} -eq 24 ]] || { echo "cheie webmail invalidă în $KEY_FILE" >&2; exit 1; }

# MariaDB: database and user, local socket only. Password kept for re-runs.
if [[ ! -s "$DB_PASS_FILE" ]]; then
  ( umask 077; openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | head -c 32 > "$DB_PASS_FILE" )
fi
chown root:root "$DB_PASS_FILE"; chmod 0600 "$DB_PASS_FILE"
DB_PASS="$(cat "$DB_PASS_FILE")"
[[ "$DB_PASS" =~ ^[A-Za-z0-9]{32}$ ]] || { echo "parolă DB webmail invalidă în $DB_PASS_FILE" >&2; exit 1; }
mariadb -e "CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
  CREATE USER IF NOT EXISTS '$DB_NAME'@'localhost' IDENTIFIED BY '$DB_PASS';
  ALTER USER '$DB_NAME'@'localhost' IDENTIFIED BY '$DB_PASS';
  GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_NAME'@'localhost';
  FLUSH PRIVILEGES;"

CONF="$DEST/config/config.inc.php"
( umask 027; cat > "$CONF.tmp" <<PHP
<?php
// Written by hpanel (install/webmail/setup-webmail.sh). Changes are overwritten on update.
\$config = [];
\$config['db_dsnw'] = 'mysql://$DB_NAME:$DB_PASS@unix($DB_SOCK)/$DB_NAME';
\$config['imap_host'] = 'ssl://127.0.0.1:993';
\$config['smtp_host'] = 'ssl://127.0.0.1:465';
\$config['smtp_user'] = '%u';
\$config['smtp_pass'] = '%p';
// Loopback: the certificate is for the public mail hostname.
\$config['imap_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true]];
\$config['smtp_conn_options'] = \$config['imap_conn_options'];
\$config['login_username_filter'] = 'email';
\$config['des_key'] = '$DES_KEY';
\$config['product_name'] = 'Webmail';
\$config['support_url'] = '';
\$config['skin'] = 'elastic';
\$config['plugins'] = ['archive', 'zipdownload'];
\$config['temp_dir'] = '$WEBMAIL_DATA/temp/';
\$config['log_dir'] = '$WEBMAIL_DATA/logs/';
\$config['enable_installer'] = false;
\$config['use_https'] = true;
\$config['ip_check'] = true;
\$config['session_lifetime'] = 30;
\$config['max_message_size'] = '25M';
\$config['mime_types'] = '/etc/mime.types';
PHP
)
chown root:"$WEBMAIL_USER" "$CONF.tmp"; chmod 0640 "$CONF.tmp"
mv -f "$CONF.tmp" "$CONF"

ln -sfn "roundcubemail-$VER" "$WEBMAIL_ROOT/roundcube.new"
mv -Tf "$WEBMAIL_ROOT/roundcube.new" "$WEBMAIL_ROOT/roundcube"

# --------------------------------------------------------------- database
RC="$WEBMAIL_ROOT/roundcube"
if [[ "$(mariadb -N -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB_NAME' AND table_name='system'")" == 0 ]]; then
  runuser -u "$WEBMAIL_USER" -- "$PHP_CLI" "$RC/bin/initdb.sh" --dir="$RC/SQL"
else
  runuser -u "$WEBMAIL_USER" -- "$PHP_CLI" "$RC/bin/updatedb.sh" --package=roundcube --dir="$RC/SQL"
fi

# Old versions, once the new one is in place.
for d in "$WEBMAIL_ROOT"/roundcubemail-*; do
  [[ -d "$d" && "$d" != "$DEST" ]] && rm -rf "$d"
done

if command -v getenforce >/dev/null && [[ "$(getenforce)" != Disabled ]]; then
  restorecon -R "$WEBMAIL_ROOT" "$WEBMAIL_DATA" 2>/dev/null || true
fi
echo "Roundcube $VER instalat"
