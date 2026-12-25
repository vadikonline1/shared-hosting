#!/usr/bin/env bash
# hpanel: pgAdmin 4, called by install/install.sh (root, once per install or
# update), after PostgreSQL. It runs as its own user (PGA_USER), without
# network, behind a socket only the panel can open. systemd starts it at the
# first request and it stops by itself after 20 minutes without use, so it
# takes no memory the rest of the time.
#
#   code   PGA_ROOT/pgadmin-<ver>   Python virtual environment, root, read-only
#          PGA_ROOT/current -> pgadmin-<ver>
#   data   PGA_DATA                 PGA_USER 0700
#
# Env: FAMILY REPO_DIR PGA_ROOT PGA_DATA PGA_USER  [PGA_VERSION] (default: latest from PyPI)
set -euo pipefail
: "${FAMILY:?}" "${REPO_DIR:?}" "${PGA_ROOT:?}" "${PGA_DATA:?}" "${PGA_USER:?}"

if [[ $FAMILY == debian ]]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3 python3-venv
else
  dnf install -y -q python3
  # Rocky/Alma 9 come with 3.9, which newer packages are leaving behind.
  if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    dnf install -y -q python3.12 || true
  fi
fi
PY="$(command -v python3.12 || command -v python3)"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' && PY="$(command -v python3)"

VER="${PGA_VERSION:-}"
[[ -n "$VER" ]] || VER="$(curl -fsSL --max-time 30 https://pypi.org/pypi/pgadmin4/json \
  | "$PY" -I -c 'import json,sys; print(json.load(sys.stdin)["info"]["version"])')" || true
if [[ -z "$VER" ]]; then
  [[ -L "$PGA_ROOT/current" ]] || { echo "nu am aflat ultima versiune pgAdmin (pypi.org)" >&2; exit 1; }
  VER="$(basename "$(readlink "$PGA_ROOT/current")")"; VER="${VER#pgadmin-}"
  echo "nu am aflat ultima versiune pgAdmin, rămâne $VER"
fi
[[ "$VER" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || { echo "versiune pgAdmin neașteptată: $VER" >&2; exit 1; }

NOLOGIN="$(command -v nologin || echo /sbin/nologin)"
getent group "$PGA_USER" >/dev/null || groupadd --system "$PGA_USER"
id "$PGA_USER" >/dev/null 2>&1 || useradd --system --gid "$PGA_USER" --home-dir "$PGA_DATA" \
  --no-create-home --shell "$NOLOGIN" "$PGA_USER"
install -d -o "$PGA_USER" -g "$PGA_USER" -m 0700 "$PGA_DATA"
install -d -o root -g root -m 0755 "$PGA_ROOT"

DEST="$PGA_ROOT/pgadmin-$VER"
if [[ ! -f "$DEST/.complete" ]]; then
  FREE_MB="$(df -Pm "$PGA_ROOT" | awk 'NR==2{print $4}')"
  (( FREE_MB >= 2000 )) || { echo "pgAdmin are nevoie de ~2 GB liberi la instalare, sunt $FREE_MB MB" >&2; exit 1; }
  echo "instalez pgAdmin $VER (Python $("$PY" -V | awk '{print $2}'))"
  rm -rf "$DEST"
  # As pgAdmin's own user: some packages have a setup script that pip runs,
  # and nothing downloaded should run as root. Root takes the files over below.
  install -d -o "$PGA_USER" -g "$PGA_USER" -m 0755 "$DEST"
  as_pga() { ( cd "$PGA_DATA" && runuser -u "$PGA_USER" -- env HOME="$PGA_DATA" "$@" ); }
  as_pga "$PY" -m venv "$DEST"
  PIP=("$DEST/bin/python" -m pip install -q --no-cache-dir --disable-pip-version-check)
  as_pga "${PIP[@]}" --upgrade pip
  as_pga "${PIP[@]}" --prefer-binary "pgadmin4==$VER" gunicorn
  chown -R root:root "$DEST"
  touch "$DEST/.complete"
fi
SITE="$(echo "$DEST"/lib/python3.*/site-packages)"
[[ -f "$SITE/pgadmin4/pgAdmin4.py" ]] || { echo "pachetul pgadmin4 nu are forma așteptată" >&2; exit 1; }
install -o root -g root -m 0644 "$REPO_DIR/install/pgadmin/config_local.py" "$SITE/pgadmin4/config_local.py"
install -o root -g root -m 0644 "$REPO_DIR/install/pgadmin/hpanel_pgadmin.py" "$SITE/hpanel_pgadmin.py"
chown -R root:root "$DEST"
chmod -R u+rwX,go+rX,go-w "$DEST"

# PostgreSQL's socket directory: pgAdmin has no network. On an update the panel
# may have stopped PostgreSQL (no site uses it); it will do so again.
systemctl start postgresql
for _ in $(seq 1 30); do
  runuser -u postgres -- psql -X -tAc 'SELECT 1' >/dev/null 2>&1 && break
  sleep 1
done
PG_DIR="$(runuser -u postgres -- psql -X -tAc 'SHOW unix_socket_directories' | cut -d, -f1 | tr -d ' ')"
PG_PORT="$(runuser -u postgres -- psql -X -tAc 'SHOW port')"
[[ "$PG_DIR" == /* && "$PG_PORT" =~ ^[0-9]+$ ]] || { echo "nu am aflat socketul PostgreSQL" >&2; exit 1; }
# pg_dump and psql of the server's own version (on Debian /usr/bin has wrappers).
PG_MAJOR="$(runuser -u postgres -- psql -X -tAc 'SHOW server_version_num')"; PG_MAJOR=$((PG_MAJOR / 10000))
PG_BIN=/usr/bin
for d in "/usr/lib/postgresql/$PG_MAJOR/bin" "/usr/pgsql-$PG_MAJOR/bin"; do
  if [[ -x "$d/pg_dump" ]]; then PG_BIN="$d"; fi
done
cat > "$PGA_ROOT/env" <<ENV
HPANEL_PGADMIN_ROOT=$SITE/pgadmin4
HPANEL_PGADMIN_DATA=$PGA_DATA
HPANEL_PG_HOST=$PG_DIR
HPANEL_PG_PORT=$PG_PORT
HPANEL_PG_BIN=$PG_BIN
ENV
chmod 0644 "$PGA_ROOT/env"

# Creates or migrates pgAdmin's own database (SQLite). The account it asks
# for cannot log in: only the panel logs people in.
systemctl stop hpanel-pgadmin.service 2>/dev/null || true
( set -a; . "$PGA_ROOT/env"; set +a; cd "$PGA_DATA"
  HPANEL_PGADMIN_SETUP=1 HOME="$PGA_DATA" PGADMIN_SETUP_EMAIL=setup@hpanel.local PGADMIN_SETUP_PASSWORD="$(openssl rand -hex 24)" \
    runuser -u "$PGA_USER" -- "$DEST/bin/python" -W ignore -c 'import hpanel_pgadmin' >/dev/null )

ln -sfn "pgadmin-$VER" "$PGA_ROOT/current.new"
mv -Tf "$PGA_ROOT/current.new" "$PGA_ROOT/current"
for d in "$PGA_ROOT"/pgadmin-*; do
  if [[ -d "$d" && "$d" != "$DEST" ]]; then rm -rf "$d"; fi
done
if command -v getenforce >/dev/null && [[ "$(getenforce)" != Disabled ]]; then
  restorecon -R "$PGA_ROOT" "$PGA_DATA" 2>/dev/null || true
fi
echo "pgAdmin $VER instalat"
