#!/usr/bin/env bash
# hpanel: ClamAV for uploaded files, called by install/install.sh (root).
#
# clamd listens only on 127.0.0.1:3310; the panel streams each upload to it
# (INSTREAM), so clamd never needs access to site files. To keep the server
# responsive it runs with the lowest CPU and I/O priority and a CPU weight
# far below the web server. freshclam updates the signatures.
#
# clamav.net limits how often one address may download, so a new server can be
# left without signatures for some hours. Then this exits with 3 and
# hpanel-clamav-late.path finishes the job when freshclam has brought them.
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

# clamd refuses to start without signatures (on Debian it needs both files):
# fetch them once now.
have_db() { compgen -G '/var/lib/clamav/main.c[lv]d' >/dev/null && compgen -G '/var/lib/clamav/daily.c[lv]d' >/dev/null; }
systemctl stop "$FRESH_SVC" 2>/dev/null || true
if ! have_db; then
  echo "descarc semnăturile antivirus (poate dura câteva minute)"
  freshclam --quiet || freshclam || true
fi

systemctl enable --now "$FRESH_SVC" 2>/dev/null || true
systemctl enable "$SVC"
LATE=/etc/systemd/system/hpanel-clamav-late
if ! have_db; then
  sed "s/@SVC@/$SVC/" "$(dirname "$0")/clamav-late.sh" | install -D -m 0755 /dev/stdin /opt/hpanel/lib/clamav-late.sh
  cat >"$LATE.path" <<'UNIT'
[Unit]
Description=hpanel: wait for the first ClamAV signatures

[Path]
PathExistsGlob=/var/lib/clamav/main.c[lv]d

[Install]
WantedBy=multi-user.target
UNIT
  cat >"$LATE.service" <<'UNIT'
[Unit]
Description=hpanel: start ClamAV now that it has signatures

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=20min
ExecStart=/opt/hpanel/lib/clamav-late.sh
UNIT
  systemctl daemon-reload
  systemctl enable "$(basename "$LATE").path"
  # install.sh starts it at the end, once it has written the configuration.
  systemctl stop "$(basename "$LATE").path" "$(basename "$LATE").service"
  exit 3
fi
if [[ -e $LATE.path ]]; then
  systemctl disable --now "$(basename "$LATE").path" 2>/dev/null || true
  rm -f "$LATE.path" "$LATE.service"
  systemctl daemon-reload
fi

# An open port is not enough: on Debian systemd itself listens on it and
# clamd may still refuse its signatures.
pong() { timeout 60 bash -c 'exec 3<>/dev/tcp/127.0.0.1/3310; printf "nPING\n" >&3; read -r l <&3; [[ $l == PONG* ]]' 2>/dev/null; }
systemctl reset-failed "$SVC" 2>/dev/null || true
systemctl restart "$SVC"
for ((SECONDS = 0; SECONDS < 240; )); do
  if pong; then
    echo "ClamAV pornit pe 127.0.0.1:3310"
    exit 0
  fi
  sleep 2
done
echo "clamd nu răspunde pe 127.0.0.1:3310 (journalctl -u $SVC)" >&2
exit 1
