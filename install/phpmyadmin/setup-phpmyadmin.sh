#!/usr/bin/env bash
# hpanel: phpMyAdmin, called by install/install.sh (root, once per install or
# update). Its PHP runs as its own user (PMA_USER) and it is served only on a
# loopback address, for the panel's proxy (/dbadmin/<id>/), which sends the
# account of one database with every request. There is no login page.
#
#   code     PMA_ROOT/phpMyAdmin-<ver>   root, read-only for everyone
#            PMA_ROOT/phpmyadmin -> phpMyAdmin-<ver>
#   config   .../config.inc.php          root:PMA_USER 0640
#   data     PMA_DATA/{sessions,tmp}     PMA_USER 0700
#   secret   SECRET_FILE                 root 0600, also in the panel's config
#
# Env: PHP_BIN PMA_ROOT PMA_DATA PMA_USER SECRET_FILE, and DB_SOCK or DB_HOST
#      [PMA_VERSION] (default: latest from phpmyadmin.net)
set -euo pipefail

: "${PHP_BIN:?}" "${PMA_ROOT:?}" "${PMA_DATA:?}" "${PMA_USER:?}" "${SECRET_FILE:?}"
DB_SOCK="${DB_SOCK:-}"; DB_HOST="${DB_HOST:-localhost}"
PHP_CLI="$(dirname "$PHP_BIN")/php"
[[ -x "$PHP_CLI" ]] || { echo "lipsește $PHP_CLI" >&2; exit 1; }

missing=()
for m in mysqli mbstring session json hash ctype iconv SimpleXML; do
  "$PHP_CLI" -m 2>/dev/null | grep -ix "$m" >/dev/null || missing+=("$m")
done
if (( ${#missing[@]} )); then
  echo "PHP-ului ($PHP_CLI) îi lipsesc extensiile: ${missing[*]}" >&2
  exit 1
fi

VER="${PMA_VERSION:-}"
if [[ -z "$VER" ]]; then
  VER="$(curl -fsSL --max-time 30 https://www.phpmyadmin.net/home_page/version.json \
    | grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"([^"]+)"$/\1/')" || true
fi
if [[ -z "$VER" ]]; then
  # Offline: keep what is installed.
  [[ -L "$PMA_ROOT/phpmyadmin" ]] || { echo "nu am aflat ultima versiune phpMyAdmin (phpmyadmin.net)" >&2; exit 1; }
  VER="$(basename "$(readlink "$PMA_ROOT/phpmyadmin")")"; VER="${VER#phpMyAdmin-}"
  echo "nu am aflat ultima versiune phpMyAdmin, rămâne $VER"
fi
[[ "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || { echo "versiune phpMyAdmin neașteptată: $VER" >&2; exit 1; }

NOLOGIN="$(command -v nologin || echo /sbin/nologin)"
getent group "$PMA_USER" >/dev/null || groupadd --system "$PMA_USER"
id "$PMA_USER" >/dev/null 2>&1 || useradd --system --gid "$PMA_USER" --home-dir "$PMA_DATA" \
  --no-create-home --shell "$NOLOGIN" "$PMA_USER"
install -d -o "$PMA_USER" -g "$PMA_USER" -m 0700 "$PMA_DATA" "$PMA_DATA/sessions" "$PMA_DATA/tmp"
install -d -o root -g root -m 0755 "$PMA_ROOT"

DEST="$PMA_ROOT/phpMyAdmin-$VER"
if [[ ! -f "$DEST/index.php" ]]; then
  echo "descarc phpMyAdmin $VER"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  F="phpMyAdmin-$VER-all-languages.tar.gz"
  URL="https://files.phpmyadmin.net/phpMyAdmin/$VER/$F"
  curl -fsSL --max-time 300 -o "$TMP/$F" "$URL"
  curl -fsSL --max-time 30 -o "$TMP/sum" "$URL.sha256"
  [[ "$(awk '{print $1}' "$TMP/sum")" == "$(sha256sum "$TMP/$F" | awk '{print $1}')" ]] \
    || { echo "suma de control phpMyAdmin nu se potrivește" >&2; exit 1; }
  mkdir "$TMP/x"
  tar -xzf "$TMP/$F" -C "$TMP/x" --no-same-owner --no-same-permissions
  SRC="$TMP/x/phpMyAdmin-$VER-all-languages"
  [[ -f "$SRC/index.php" ]] || { echo "arhiva phpMyAdmin nu are forma așteptată" >&2; exit 1; }
  rm -rf "$DEST"
  mv "$SRC" "$DEST"
fi
rm -rf "$DEST/setup" "$DEST/examples" "$DEST/doc" "$DEST/sql"
chown -R root:root "$DEST"
chmod -R u+rwX,go+rX,go-w "$DEST"

if [[ ! -s "$SECRET_FILE" ]]; then
  ( umask 077; openssl rand -hex 32 > "$SECRET_FILE" )
fi
chown root:root "$SECRET_FILE"; chmod 0600 "$SECRET_FILE"
SECRET="$(cat "$SECRET_FILE")"
[[ "$SECRET" =~ ^[0-9a-f]{64}$ ]] || { echo "secret phpMyAdmin invalid în $SECRET_FILE" >&2; exit 1; }

CONF="$DEST/config.inc.php"
( umask 027; cat > "$CONF.tmp" <<PHP
<?php
// Written by hpanel (install/phpmyadmin/setup-phpmyadmin.sh). Changes are overwritten on update.
// The panel's proxy proves itself with the secret and names the database.
// phpMyAdmin can load this file more than once in a request.
\$hp = static function (string \$h): string { return (string) (\$_SERVER['HTTP_X_HPANEL_' . \$h] ?? ''); };
if (PHP_SAPI !== 'cli' && (!hash_equals('$SECRET', \$hp('SECRET')) || \$hp('DB') === '' || \$hp('USER') === '' || \$hp('PASS') === '')) {
    http_response_code(403);
    exit('forbidden');
}
\$cfg['blowfish_secret'] = hex2bin('$SECRET');
\$cfg['PmaAbsoluteUri'] = \$hp('BASE');
\$cfg['TempDir'] = '$PMA_DATA/tmp';
\$cfg['Servers'][1] = [
    'auth_type' => 'config',
    'host' => '$DB_HOST',
    'socket' => '$DB_SOCK',
    'user' => \$hp('USER'),
    'password' => \$hp('PASS'),
    'only_db' => str_replace('_', '\\\\_', \$hp('DB')),
    'verbose' => \$hp('DB'),
    'AllowNoPassword' => false,
];
\$cfg['AllowArbitraryServer'] = false;
\$cfg['AllowUserDropDatabase'] = false;
\$cfg['ShowChgPassword'] = false;
\$cfg['ShowCreateDb'] = false;
\$cfg['ShowPhpInfo'] = false;
\$cfg['VersionCheck'] = false;
\$cfg['SendErrorReports'] = 'never';
\$cfg['PmaNoRelation_DisableWarning'] = true;
\$cfg['LoginCookieValidityDisableWarning'] = true;
\$cfg['UploadDir'] = '';
\$cfg['SaveDir'] = '';
\$cfg['ExecTimeLimit'] = 600;
\$cfg['DefaultLang'] = 'ro';
PHP
)
chown root:"$PMA_USER" "$CONF.tmp"; chmod 0640 "$CONF.tmp"
mv -f "$CONF.tmp" "$CONF"
"$PHP_CLI" -l "$CONF" >/dev/null
# Sends large imports in parts: Cloudflare refuses requests over 100 MB. The
# panel serves the script (internal/web/parts.go).
echo '<script src="hpanel-upload.js" defer></script>' > "$DEST/config.footer.inc.php"
chmod 0644 "$DEST/config.footer.inc.php"

ln -sfn "phpMyAdmin-$VER" "$PMA_ROOT/phpmyadmin.new"
mv -Tf "$PMA_ROOT/phpmyadmin.new" "$PMA_ROOT/phpmyadmin"
for d in "$PMA_ROOT"/phpMyAdmin-*; do
  if [[ -d "$d" && "$d" != "$DEST" ]]; then rm -rf "$d"; fi
done
if command -v getenforce >/dev/null && [[ "$(getenforce)" != Disabled ]]; then
  restorecon -R "$PMA_ROOT" "$PMA_DATA" 2>/dev/null || true
fi
echo "phpMyAdmin $VER instalat"
