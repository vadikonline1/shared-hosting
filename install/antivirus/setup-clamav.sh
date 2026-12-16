#!/usr/bin/env bash
# hpanel: ClamAV for uploaded files, called by install/install.sh (root).
#
# clamd listens only on 127.0.0.1:3310; the panel streams each upload to it
# (INSTREAM), so clamd never needs access to site files. To keep the server
# responsive it runs with the lowest CPU and I/O priority and a CPU weight
# far below the web server. freshclam updates the signatures.
#
# Env: FAMILY (debian|rhel)
set -euo pipefail
: "${FAMILY:?}"

if [[ $FAMILY == debian ]]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q clamav clamav-daemon clamav-freshclam
  CONF=/etc/clamav/clamd.conf
  SVC=clamav-daemon
  FRESH_SVC=clamav-freshclam
else
  dnf install -y -q clamav clamd clamav-update
  CONF=/etc/clamd.d/scan.conf
  SVC=clamd@scan
  FRESH_SVC=clamav-freshclam
  sed -i 's/^Example/#Example/' /etc/freshclam.conf "$CONF" 2>/dev/null || true
fi
[[ -f $CONF ]] || { echo "lipsește $CONF" >&2; exit 1; }

# One setting per key: drop ours (and the defaults we replace), append.
set_conf() { # key value
  sed -i -E "/^#?[[:space:]]*$1([[:space:]]|$)/d" "$CONF"
  echo "$1 $2" >>"$CONF"
}
set_conf TCPSocket 3310
set_conf TCPAddr 127.0.0.1
set_conf StreamMaxLength 520M      # the panel accepts uploads up to 512 MiB
set_conf MaxFileSize 520M
set_conf MaxScanSize 1024M
set_conf MaxThreads 2
set_conf ConcurrentDatabaseReload no   # no second copy of the signatures in RAM
set_conf ScanArchive yes

# Low priority: never compete with the sites.
for unit in "$SVC" "$FRESH_SVC"; do
  d="/etc/systemd/system/${unit}.service.d"
  [[ $unit == clamd@scan ]] && d="/etc/systemd/system/clamd@.service.d"
  install -d "$d"
  cat >"$d/hpanel.conf" <<'UNIT'
[Service]
Nice=19
IOSchedulingClass=idle
CPUWeight=10
UNIT
done
systemctl daemon-reload

# clamd refuses to start without signatures: fetch them once now.
systemctl stop "$FRESH_SVC" 2>/dev/null || true
if ! ls /var/lib/clamav/*.c[lv]d >/dev/null 2>&1; then
  echo "descarc semnăturile antivirus (poate dura câteva minute)"
  freshclam --quiet || freshclam || true
fi
ls /var/lib/clamav/*.c[lv]d >/dev/null 2>&1 || { echo "semnăturile ClamAV nu au putut fi descărcate" >&2; exit 1; }

systemctl enable --now "$FRESH_SVC" 2>/dev/null || true
systemctl enable "$SVC"
systemctl restart "$SVC"
for _ in $(seq 1 60); do
  if (exec 3<>/dev/tcp/127.0.0.1/3310) 2>/dev/null; then
    echo "ClamAV pornit pe 127.0.0.1:3310"
    exit 0
  fi
  sleep 2
done
echo "clamd nu răspunde pe 127.0.0.1:3310 (journalctl -u $SVC)" >&2
exit 1
