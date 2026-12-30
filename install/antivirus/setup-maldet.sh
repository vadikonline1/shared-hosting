#!/usr/bin/env bash
# hpanel: Linux Malware Detect (LMD, maldet) next to ClamAV, called by
# install/install.sh (root).
#
# LMD has signatures for the malware of shared hosting (PHP shells, mailers,
# defacements) that ClamAV lacks. The two are combined both ways:
#  - LMD copies its signatures into ClamAV's database (rfxn.*), so the
#    panel's clamd scans of uploads, SFTP files and quarantined sites find
#    LMD's malware too (clamd reloads them by itself);
#  - LMD scans the sites with ClamAV's engine (clamdscan) and its own.
# Scans run from hpanel-malware-scan.timer (files changed in the last day
# every hour, all files weekly), at the lowest CPU and I/O priority; hits
# are moved to LMD's quarantine and shown in the panel (Antivirus).
#
# Env: FAMILY (debian|rhel), PANEL_USER (hpanel)
set -euo pipefail
: "${FAMILY:?}"
INS=/usr/local/maldetect
URLS=(
  "https://www.rfxn.com/downloads/maldetect-current.tar.gz"
  # Same project on GitHub, pinned release (LMD updates itself afterwards).
  "https://github.com/rfxn/linux-malware-detect/archive/refs/tags/2.0.1.tar.gz"
)

if [[ ! -x $INS/maldet ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  ok=0
  for u in "${URLS[@]}"; do
    if curl -fsSL --max-time 300 -o "$tmp/lmd.tgz" "$u" && tar -xzf "$tmp/lmd.tgz" -C "$tmp"; then ok=1; break; fi
    echo "LMD: nu pot descărca $u" >&2
  done
  [[ $ok == 1 ]] || { echo "Linux Malware Detect nu a putut fi descărcat" >&2; exit 1; }
  src="$(dirname "$(find "$tmp" -maxdepth 2 -name install.sh -path '*/*' | head -1)")"
  [[ -f $src/install.sh ]] || { echo "arhiva LMD nu conține install.sh" >&2; exit 1; }
  (cd "$src" && bash ./install.sh >/dev/null)
fi
[[ -x $INS/maldet ]] || { echo "maldet lipsește după instalare" >&2; exit 1; }

# One setting per key in conf.maldet (key="value").
set_conf() { # key value
  if grep -qE "^$1=" "$INS/conf.maldet"; then
    sed -i -E "s|^$1=.*|$1=\"$2\"|" "$INS/conf.maldet"
  else
    echo "$1=\"$2\"" >>"$INS/conf.maldet"
  fi
}
set_conf email_alert 0             # the panel notifies (e-mail + Telegram)
set_conf slack_alert 0
set_conf telegram_alert 0
set_conf autoupdate_signatures 1
set_conf autoupdate_version 1
set_conf autoupdate_version_hashed 1
set_conf cron_daily_scan 0         # hpanel-malware-scan.timer scans instead
set_conf scan_clamscan auto        # ClamAV's engine when installed
set_conf scan_ignore_root 1        # sites' files belong to their users
set_conf scan_cpunice 19
set_conf scan_ionice 7
set_conf scan_max_filesize 2048k
set_conf quarantine_hits 1         # move malware out of the site...
set_conf quarantine_clean 0        # ...without trying to "clean" it
set_conf quarantine_suspend_user 0 # the panel decides what to stop
set_conf default_monitor_mode ""   # no inotify daemon: little RAM and CPU
# Its own service is that daemon: enabled, it only fails at every boot.
systemctl disable --now maldet.service 2>/dev/null || true
systemctl reset-failed maldet.service 2>/dev/null || true

# Signatures now (also linked into ClamAV's database when present).
"$INS/maldet" -u >/dev/null 2>&1 || echo "LMD: semnăturile se descarcă la următoarea actualizare (la 6 ore)" >&2

# What the panel reads (root writes it): reports, status, results.
install -d -o root -g "${PANEL_USER:-hpanel}" -m 0750 /var/lib/hpanel-state/malware /var/lib/hpanel-state/malware/reports
echo "Linux Malware Detect $(cat "$INS/VERSION" 2>/dev/null || echo ?) instalat"
