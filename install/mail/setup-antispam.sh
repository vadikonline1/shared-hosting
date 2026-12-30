#!/usr/bin/env bash
# hpanel: antispam for incoming mail (rspamd + Redis/Valkey). Run as root by
# install/install.sh before setup-mail.sh. rspamd runs as its own user
# (_rspamd), listens on 127.0.0.1 only and is asked by Exim at DATA time;
# the panel has no access to it.
#
# Required environment: FAMILY (debian|rhel)
# Prints "ok" on the last line when rspamd is running.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${FAMILY:?}"

pkg_install() {
  if [[ $FAMILY == debian ]]; then DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "$@"
  else dnf install -y -q "$@"; fi
}

# Official stable repository (recommended by the rspamd project); the
# distribution's own package is the fallback.
if ! command -v rspamd >/dev/null; then
  if [[ $FAMILY == debian ]]; then
    . /etc/os-release
    install -d -m 0755 /etc/apt/keyrings
    if curl -fsSL --max-time 30 https://rspamd.com/apt-stable/gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/rspamd.gpg 2>/dev/null; then
      echo "deb [signed-by=/etc/apt/keyrings/rspamd.gpg] http://rspamd.com/apt-stable/ ${VERSION_CODENAME} main" > /etc/apt/sources.list.d/rspamd.list
      apt-get update -q || { rm -f /etc/apt/sources.list.d/rspamd.list; apt-get update -q; }
    fi
    pkg_install rspamd
    pkg_install redis-server || pkg_install valkey-server
  else
    . /etc/os-release
    EL="${PLATFORM_ID#platform:el}"
    curl -fsSL --max-time 30 -o /etc/yum.repos.d/rspamd.repo "https://rspamd.com/rpm-stable/centos-${EL}/rspamd.repo" \
      || rm -f /etc/yum.repos.d/rspamd.repo
    pkg_install rspamd
    pkg_install valkey 2>/dev/null || pkg_install redis
  fi
fi

# Redis/Valkey on loopback only (bayes, greylisting, rate data).
REDIS_SVC=""
for s in valkey valkey-server redis-server redis; do
  systemctl cat "$s.service" >/dev/null 2>&1 && { REDIS_SVC=$s; break; }
done
[[ -n "$REDIS_SVC" ]] && systemctl enable --now "$REDIS_SVC"

install -d -m 0755 /etc/rspamd/local.d
for f in "$HERE"/rspamd/*; do
  install -m 0644 "$f" /etc/rspamd/local.d/
done
# Web UI / controller: loopback only, random password (not used by the panel).
if [[ ! -f /etc/rspamd/local.d/worker-controller.inc ]]; then
  PW="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24)"
  HASH="$(rspamadm pw -p "$PW")"
  printf 'bind_socket = "127.0.0.1:11334";\npassword = "%s";\n' "$HASH" > /etc/rspamd/local.d/worker-controller.inc
  chmod 0640 /etc/rspamd/local.d/worker-controller.inc
  chgrp _rspamd /etc/rspamd/local.d/worker-controller.inc 2>/dev/null || chgrp rspamd /etc/rspamd/local.d/worker-controller.inc 2>/dev/null || true
fi
rspamadm configtest >/dev/null
systemctl enable rspamd
# The panel of an older version may stop the unused service at this moment.
systemctl restart rspamd || { sleep 3; systemctl restart rspamd; }
for _ in $(seq 1 20); do
  curl -sf --max-time 2 http://127.0.0.1:11334/ping >/dev/null 2>&1 && { echo ok; exit 0; }
  sleep 1
done
echo "rspamd nu răspunde" >&2
exit 1
