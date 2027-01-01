#!/usr/bin/env bash
# hpanel: the first ClamAV signatures arrived after the installation. Starts
# clamd and tells the panel to scan uploads. Installed by setup-clamav.sh and
# run once, as root, by hpanel-clamav-late.path.
set -euo pipefail
SVC=@SVC@
CONFIG=/etc/hpanel/config.json

for _ in $(seq 1 60); do
  compgen -G '/var/lib/clamav/daily.c[lv]d' >/dev/null && break
  sleep 10
done
# An open port is not enough: on Debian systemd itself listens on it.
pong() { timeout 170 bash -c 'exec 3<>/dev/tcp/127.0.0.1/3310; printf "nPING\n" >&3; read -r l <&3; [[ $l == PONG* ]]' 2>/dev/null; }
# freshclam may still be writing the other files: try a few times.
ok=0
for _ in 1 2 3 4 5; do
  systemctl reset-failed "$SVC" 2>/dev/null || true
  systemctl restart "$SVC" || true
  for _ in $(seq 1 30); do
    if pong; then ok=1; break 2; fi
    systemctl is-active -q "$SVC" || break
    sleep 2
  done
  sleep 20
done
[[ $ok == 1 ]] || { echo "clamd nu răspunde pe 127.0.0.1:3310" >&2; exit 1; }

# The installer writes this line; while it is empty the panel scans nothing.
if grep -q '"clamd": ""' "$CONFIG"; then
  sed -i 's/"clamd": ""/"clamd": "127.0.0.1:3310"/' "$CONFIG"
  systemctl try-restart hpanel.service
fi
systemctl disable hpanel-clamav-late.path
echo "ClamAV pornit: încărcările sunt scanate"
