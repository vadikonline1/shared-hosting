#!/usr/bin/env bash
# hpanel: SnappyMail webmail, called by install/install.sh (root, once per
# install or update). Its PHP runs as its own user (WEBMAIL_USER) through a
# server-level OLS extprocessor written by the panel, so site PHP cannot read
# its configuration or its database.
#
#   code   WEBMAIL_ROOT/snappymail-<ver>    root, read-only for everyone
#          WEBMAIL_ROOT/snappymail -> snappymail-<ver>
#   data   WEBMAIL_DATA/data                root:WEBMAIL_USER 1770
#            _data_/_default_/{configs,domains,plugins}  root, read-only
#            _data_/_default_/{storage,cache}            WEBMAIL_USER
#          WEBMAIL_DATA/temp                WEBMAIL_USER 0700 (WEBMAIL_DATA itself is root's)
#   db     MariaDB database and user "hpwebmail": the address books (site
#          databases always have an underscore, so no site can take the name)
#
# Settings are only written here: SnappyMail's admin page, its updater, its
# plugins and server-side GnuPG are off, and PHP cannot change its own
# configuration. IMAP and SMTP go to Dovecot (993) and Exim (465) on 127.0.0.1
# with the mailbox's own address and password.
#
# Servers installed before SnappyMail had Roundcube: contacts and signatures
# are copied once (migrate-roundcube.php), then its code is removed.
#
# Env: PHP_BIN WEBMAIL_ROOT WEBMAIL_DATA WEBMAIL_USER KEY_FILE DB_PASS_FILE DB_SOCK
#      [WEBMAIL_VERSION] (default: latest SnappyMail release)
#      [WEBMAIL_TARBALL] local snappymail-<ver>.tar.gz, with its .asc beside it
set -euo pipefail

: "${PHP_BIN:?}" "${WEBMAIL_ROOT:?}" "${WEBMAIL_DATA:?}" "${WEBMAIL_USER:?}" "${KEY_FILE:?}" "${DB_PASS_FILE:?}" "${DB_SOCK:?}"
DB_NAME=hpwebmail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PHP_CLI="$(dirname "$PHP_BIN")/php"
[[ -x "$PHP_CLI" ]] || { echo "lipsește $PHP_CLI" >&2; exit 1; }

# Read once into a variable: with pipefail, "php -m | grep -q" fails now and
# then, when grep stops at the match while php is still writing.
missing=()
modules="$("$PHP_CLI" -m 2>/dev/null || true)"
for m in pdo_mysql mbstring intl dom openssl zlib fileinfo ctype; do
  grep -qix "$m" <<<"$modules" || missing+=("$m")
done
if (( ${#missing[@]} )); then
  echo "PHP-ului ($PHP_CLI) îi lipsesc extensiile: ${missing[*]}" >&2
  exit 1
fi

# --------------------------------------------------------------- version
INSTALLED=""
[[ -L "$WEBMAIL_ROOT/snappymail" ]] && INSTALLED="$(basename "$(readlink "$WEBMAIL_ROOT/snappymail")")" && INSTALLED="${INSTALLED#snappymail-}"
VER="${WEBMAIL_VERSION:-}"
if [[ -n "${WEBMAIL_TARBALL:-}" && -z "$VER" ]]; then
  VER="$(basename "$WEBMAIL_TARBALL" | sed -nE 's/^snappymail-(.+)\.tar\.gz$/\1/p')"
fi
if [[ -z "$VER" ]]; then
  VER="$(curl -fsSL --max-time 30 https://api.github.com/repos/the-djmaze/snappymail/releases/latest 2>/dev/null \
    | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"v?([^"]+)"$/\1/')" || true
  # GitHub limits anonymous requests per address: then the project's own site.
  [[ -n "$VER" ]] || VER="$(curl -fsSL --max-time 30 https://snappymail.eu/repository/v2/core.json 2>/dev/null \
    | grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"([^"]+)"$/\1/')" || true
  # An old release is signed too: never go back to one by itself.
  if [[ -n "$INSTALLED" && -n "$VER" && "$(printf '%s\n' "$INSTALLED" "$VER" | sort -V | tail -n 1)" != "$VER" ]]; then
    VER="$INSTALLED"
  fi
fi
if [[ -z "$VER" ]]; then
  [[ -n "$INSTALLED" ]] || { echo "nu am aflat ultima versiune SnappyMail (api.github.com, snappymail.eu)" >&2; exit 1; }
  VER="$INSTALLED"
  echo "nu am aflat ultima versiune SnappyMail, rămâne $VER"
fi
[[ "$VER" =~ ^[0-9]+(\.[0-9]+){2,3}$ ]] || { echo "versiune SnappyMail neașteptată: $VER" >&2; exit 1; }

# ------------------------------------------------------------------- user
NOLOGIN="$(command -v nologin || echo /sbin/nologin)"
getent group "$WEBMAIL_USER" >/dev/null || groupadd --system "$WEBMAIL_USER"
id "$WEBMAIL_USER" >/dev/null 2>&1 || useradd --system --gid "$WEBMAIL_USER" --home-dir "$WEBMAIL_DATA" \
  --no-create-home --shell "$NOLOGIN" "$WEBMAIL_USER"
install -d -o root -g "$WEBMAIL_USER" -m 0750 "$WEBMAIL_DATA"
install -d -o "$WEBMAIL_USER" -g "$WEBMAIL_USER" -m 0700 "$WEBMAIL_DATA/temp"
install -d -o root -g root -m 0755 "$WEBMAIL_ROOT"

# ------------------------------------------------------------------- code
DEST="$WEBMAIL_ROOT/snappymail-$VER"
if [[ ! -f "$DEST/snappymail/v/$VER/include.php" ]]; then
  echo "descarc SnappyMail $VER"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  if [[ -n "${WEBMAIL_TARBALL:-}" ]]; then
    cp "$WEBMAIL_TARBALL" "$TMP/sm.tar.gz"; cp "$WEBMAIL_TARBALL.asc" "$TMP/sm.asc"
  else
    URL="https://github.com/the-djmaze/snappymail/releases/download/v$VER/snappymail-$VER.tar.gz"
    curl -fsSL --max-time 300 -o "$TMP/sm.tar.gz" "$URL"
    curl -fsSL --max-time 60 -o "$TMP/sm.asc" "$URL.asc"
  fi
  # Signed by the project's release key (fingerprint 1016 E470 7914 5542 F8BA
  # 1335 4820 8BA1 3290 F3EB, kept in this repository). gpgv wants it binary.
  sed -n '/^$/,/^=/p' "$HERE/snappymail-releases.asc" | grep -v '^=' | base64 -d > "$TMP/key.gpg"
  if ! gpgv --keyring "$TMP/key.gpg" "$TMP/sm.asc" "$TMP/sm.tar.gz" 2>"$TMP/gpgv.log"; then
    cat "$TMP/gpgv.log" >&2
    echo "semnătura SnappyMail $VER nu e bună: nu o instalez" >&2; exit 1
  fi
  mkdir "$TMP/x"
  tar -xzf "$TMP/sm.tar.gz" -C "$TMP/x" --no-same-owner --no-same-permissions
  [[ -f "$TMP/x/index.php" && -f "$TMP/x/snappymail/v/$VER/include.php" ]] || { echo "arhiva SnappyMail nu are forma așteptată" >&2; exit 1; }
  rm -rf "$DEST"
  mv "$TMP/x" "$DEST"
fi
rm -rf "$DEST/data"   # the data directory is outside the web root
install -m 0644 "$HERE/include.php" "$DEST/include.php"
sed -i "s#@WEBMAIL_DATA@#$WEBMAIL_DATA#" "$DEST/include.php"
install -m 0644 "$HERE/open.php" "$DEST/hpanel-open.php"
chown -R root:root "$DEST"
chmod -R u+rwX,go+rX,go-w "$DEST"

# ----------------------------------------------------------------- config
if [[ ! -s "$KEY_FILE" ]]; then
  ( umask 077; openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 24 > "$KEY_FILE" )
fi
chown root:root "$KEY_FILE"; chmod 0600 "$KEY_FILE"
KEY="$(cat "$KEY_FILE")"
[[ "$KEY" =~ ^[A-Za-z0-9]{24}$ ]] || { echo "cheie webmail invalidă în $KEY_FILE" >&2; exit 1; }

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

# SnappyMail wants to create files in data/, so its user may, but with the
# sticky bit it cannot replace what belongs to root.
D="$WEBMAIL_DATA/data"; P="$D/_data_/_default_"
install -d -o root -g "$WEBMAIL_USER" -m 1770 "$D"
install -d -o root -g "$WEBMAIL_USER" -m 0750 "$D/_data_" "$P" "$P/configs" "$P/domains" "$P/plugins"
install -d -o "$WEBMAIL_USER" -g "$WEBMAIL_USER" -m 0700 "$P/storage" "$P/cache"

put() { # path; content on stdin
  ( umask 027; cat > "$1.tmp" )
  chown root:"$WEBMAIL_USER" "$1.tmp"; chmod 0640 "$1.tmp"; mv -f "$1.tmp" "$1"
}
put "$D/SALT.php" <<<"<?php //$KEY"
put "$P/domains/disabled" </dev/null   # keeps SnappyMail from adding Gmail and others

put "$P/configs/application.ini" <<INI
; Written by hpanel (install/webmail/setup-webmail.sh). Changes are overwritten on update.
[webmail]
title = "Webmail"
loading_description = "Webmail"
language = "ro"
attachment_size_limit = 25
[contacts]
enable = On
allow_sync = Off
type = "mysql"
pdo_dsn = "unix_socket=$DB_SOCK;dbname=$DB_NAME"
pdo_user = "$DB_NAME"
pdo_password = "$DB_PASS"
[security]
gnupg = Off
allow_admin_panel = Off
encrypt_cipher = "aes-256-cbc"
cookie_samesite = "Strict"
[admin_panel]
allow_update = Off
[login]
determine_user_language = On
; Guessing is stopped by the attack protection; a long wait would only keep
; the few PHP processes busy.
fault_delay = 1
[plugins]
enable = Off
[logs]
enable = Off
auth_logging = Off
[labs]
; The server does not fetch addresses chosen by whoever wrote the message: the
; browser loads the images, after the reader agrees.
use_local_proxy_for_external_images = Off
INI

# On top of it, for a mailbox opened from the panel (open.php): the temporary
# password can neither open nor seal the passwords of the additional accounts.
put "$P/configs/hpanel-open.ini" <<INI
[webmail]
allow_additional_accounts = Off
INI

# This server adds no Authentication-Results header, so one in a message comes
# from its sender. Naming an id nobody knows keeps SnappyMail from showing a
# forged "DKIM passed".
AUTHSERV="hpanel-$(printf 'authserv%s' "$KEY" | sha256sum | head -c 32)"

# Loopback: the certificate is for the public mail hostname. One entry for
# every address: only mailboxes of this server can sign in.
conn() { # port, extra keys
  cat <<JSON
{ "host": "127.0.0.1", "port": $1, "type": 1, "timeout": 60, "shortLogin": false, "lowerLogin": true,
    "sasl": ["PLAIN", "LOGIN"],
    "ssl": { "verify_peer": false, "verify_peer_name": false, "allow_self_signed": true,
      "SNI_enabled": true, "disable_compression": true, "security_level": 1 }$2 }
JSON
}
put "$P/domains/default.json" <<JSON
{
  "IMAP": $(conn 993 ', "authserv_ids": ["'"$AUTHSERV"'"], "disabled_capabilities": ["METADATA", "OBJECTID", "PREVIEW", "STATUS=SIZE"], "use_expunge_all_on_delete": false, "fast_simple_search": true, "force_select": false, "message_all_headers": false, "message_list_limit": 10000, "search_filter": ""'),
  "SMTP": $(conn 465 ', "useAuth": true, "setSender": false, "usePhpMail": false'),
  "Sieve": $(conn 4190 ', "enabled": false'),
  "whiteList": ""
}
JSON

# ------------------------------------------------------------------ switch
OLD_MARK="$(cat "$D/INSTALLED" 2>/dev/null || true)"
printf '%s' "$VER" | put "$D/INSTALLED"
# The cache holds compiled pages and message lists; a new version or new
# settings must not meet the old ones.
find "$P/cache" -mindepth 1 -delete
# The new version has to produce its page with this PHP before it goes live.
PAGE="$(cd / && runuser -u "$WEBMAIL_USER" -- env HTTP_HOST=localhost SERVER_NAME=localhost "$PHP_CLI" "$DEST/index.php" 2>&1 || true)"
if ! grep -q 'id="rl-app"' <<<"$PAGE"; then
  echo "SnappyMail $VER nu pornește cu PHP-ul serverului:" >&2
  head -c 600 <<<"$PAGE" >&2; echo >&2
  [[ -n "$OLD_MARK" ]] && printf '%s' "$OLD_MARK" | put "$D/INSTALLED"
  exit 1
fi

# Contacts and signatures of the Roundcube that was here before, once.
# Its tables stay as they are, for a return to the previous panel version.
if [[ ! -e "$KEY_FILE.migrated" && "$(mariadb -N -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB_NAME' AND table_name='contactgroupmembers'")" == 1 ]]; then
  if ( cd / && runuser -u "$WEBMAIL_USER" -- env SNAPPYMAIL="$DEST" "$PHP_CLI" -d display_errors=stderr < "$HERE/migrate-roundcube.php" ); then
    ( umask 077; : > "$KEY_FILE.migrated" )
  else
    echo "ATENȚIE: nu toate contactele din Roundcube au putut fi copiate; încerc din nou la următoarea actualizare" >&2
  fi
fi

ln -sfn "snappymail-$VER" "$WEBMAIL_ROOT/snappymail.new"
mv -Tf "$WEBMAIL_ROOT/snappymail.new" "$WEBMAIL_ROOT/snappymail"

# Roundcube's code is still served until the panel writes the new vhosts, so
# it goes at the next run.
if [[ -n "$INSTALLED" ]]; then
  rm -rf "$WEBMAIL_ROOT/roundcube" "$WEBMAIL_ROOT"/roundcubemail-* "$WEBMAIL_DATA/logs"
fi
# Old versions, once the new one is in place.
for d in "$WEBMAIL_ROOT"/snappymail-*; do
  [[ -d "$d" && "$d" != "$DEST" ]] && rm -rf "$d"
done

if command -v getenforce >/dev/null && [[ "$(getenforce)" != Disabled ]]; then
  restorecon -R "$WEBMAIL_ROOT" "$WEBMAIL_DATA" 2>/dev/null || true
fi
echo "SnappyMail $VER instalat"
