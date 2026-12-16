#!/usr/bin/env bash
# hpanel: PostgreSQL for site databases, called by install/install.sh (root).
#
# PostgreSQL listens only on localhost. The panel connects over TCP as the
# role "hpanel" (LOGIN CREATEDB CREATEROLE, not a superuser): it creates one
# role and one database per site database, with the database owned by that
# role and closed to everyone else. Passwords are checked with SCRAM.
#
# Env: FAMILY (debian|rhel), PASS_FILE (where the hpanel role's password is kept)
set -euo pipefail
: "${FAMILY:?}" "${PASS_FILE:?}"

if [[ $FAMILY == debian ]]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q postgresql postgresql-client
else
  dnf install -y -q postgresql-server postgresql
  if [[ ! -f /var/lib/pgsql/data/PG_VERSION ]]; then
    postgresql-setup --initdb
  fi
fi
systemctl enable --now postgresql

psql_root() { runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 "$@"; }

# Wait for the server (the Debian cluster may still be starting).
for _ in $(seq 1 30); do
  psql_root -tAc 'SELECT 1' >/dev/null 2>&1 && break
  sleep 1
done

HBA="$(psql_root -tAc 'SHOW hba_file')"
[[ -f $HBA ]] || { echo "lipsește pg_hba.conf ($HBA)" >&2; exit 1; }
[[ -f $HBA.orig ]] || cp -p "$HBA" "$HBA.orig"
cat >"$HBA" <<'HBA'
# Managed by hpanel (install/postgres/setup-postgres.sh); original in pg_hba.conf.orig.
# TYPE  DATABASE  USER      ADDRESS        METHOD
local   all       postgres                 peer
local   all       all                      scram-sha-256
host    all       all       127.0.0.1/32   scram-sha-256
host    all       all       ::1/128        scram-sha-256
HBA
chown postgres:postgres "$HBA"; chmod 0640 "$HBA"

psql_root -c "ALTER SYSTEM SET listen_addresses = 'localhost'" \
          -c "ALTER SYSTEM SET password_encryption = 'scram-sha-256'"

if [[ ! -s $PASS_FILE ]]; then
  ( umask 077; openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | head -c 32 >"$PASS_FILE" )
fi
chmod 0600 "$PASS_FILE"
PASS="$(cat "$PASS_FILE")"

# The password goes through a psql variable, so it is quoted by psql itself.
psql_root -v pass="$PASS" <<'SQL'
SELECT format('CREATE ROLE hpanel LOGIN CREATEDB CREATEROLE PASSWORD %L', :'pass')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hpanel') \gexec
SELECT format('ALTER ROLE hpanel LOGIN CREATEDB CREATEROLE NOSUPERUSER PASSWORD %L', :'pass') \gexec
-- Site roles reach only their own database.
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE postgres TO hpanel;
SQL

# listen_addresses needs a restart, not a reload.
systemctl restart postgresql
for _ in $(seq 1 30); do
  psql_root -tAc 'SELECT 1' >/dev/null 2>&1 && exit 0
  sleep 1
done
echo "PostgreSQL nu a pornit" >&2
exit 1
