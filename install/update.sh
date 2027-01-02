#!/usr/bin/env bash
# hpanel auto-update. Run as root by hpanel-update.service (timer, or the
# panel's "Verifică acum" button and webhook through hpanel-update.path).
#
# It uses only the root-owned clone in /opt/hpanel/src (the panel user cannot
# write to it): fetch main, and when main moved, re-run the installer with the
# arguments saved at install time. If the installer fails or the panel does
# not answer afterwards, it goes back to the previous commit and re-runs the
# installer again.
set -uo pipefail

SRC=/opt/hpanel/src
ARGS_FILE=/etc/hpanel/install.args
STATUS=/var/lib/hpanel-state/update-status   # root-owned dir, read by the panel
LOG=/var/log/hpanel-update.log
# Only the main branch, on purpose without an option to change it. The full
# name keeps a tag called "main" from being taken instead.
REF=refs/heads/main

install -d -o root -g hpanel -m 0750 /var/lib/hpanel-state 2>/dev/null || install -d -m 0750 /var/lib/hpanel-state
exec 9>/run/hpanel-update.lock
if [[ -n "${HPANEL_UPDATE_TTY:-}" ]]; then
  flock -n 9 || { echo "Aștept să se termine actualizarea care rulează acum..."; flock -w 3600 9 || exit 1; }
else
  flock -n 9 || { echo "o actualizare rulează deja"; exit 0; }
fi
if [[ -n "${HPANEL_UPDATE_TTY:-}" ]]; then
  exec > >(tee -a "$LOG") 2>&1   # run by hand, through install.sh
else
  exec >>"$LOG" 2>&1
fi
echo "=== $(date -Is) verificare actualizări"

status() { # result, commit, message
  local tmp="$STATUS.tmp"
  printf 'result=%s\ncommit=%s\nnumber=%s\nchecked=%s\nmessage=%s\n' "$1" "$2" "$(number "$2")" "$(date -Is)" "$3" >"$tmp"
  chown root:hpanel "$tmp" 2>/dev/null; chmod 0640 "$tmp"
  mv -f "$tmp" "$STATUS"
}

# number counts the commits up to one, as GitHub shows on the repository's page
# ("" in a clone without the whole history).
number() {
  [[ "$(git rev-parse --is-shallow-repository 2>/dev/null)" == false ]] && git rev-list --count "$1" 2>/dev/null
  return 0
}
ver() { local n; n="$(number "$1")"; printf '%s' "${n:-${1:0:12}}"; }

# what_changed names the installed commit. The subject of a merge commit has
# the name of the merged branch, which reads as if the update came from that
# branch, so the title of the pull request (its body) is used instead.
what_changed() {
  local LC_ALL=C.UTF-8 s b
  s="$(git log -1 --format=%s)"
  if [[ "$s" =~ ^Merge\ pull\ request\ (#[0-9]+) ]]; then
    s="PR ${BASH_REMATCH[1]}"
    b="$(git log -1 --format=%b | grep -m1 .)"
    [[ -n "$b" ]] && s="$b"
  fi
  printf '%s' "${s:0:120}"
}

[[ -d $SRC/.git && -f $ARGS_FILE ]] || { echo "lipsește $SRC sau $ARGS_FILE"; exit 1; }
cd "$SRC" || exit 1
OLD="$(git rev-parse HEAD)"
if ! git fetch -q origin "$REF"; then
  status failed "${OLD:0:12}" "git fetch a eșuat"
  exit 1
fi
NEW="$(git rev-parse FETCH_HEAD)"
if [[ "$OLD" == "$NEW" ]]; then
  echo "la zi (${OLD:0:12})"
  status ok "${OLD:0:12}" "la zi"
  exit 0
fi

declare -a ARGS
# shellcheck disable=SC1090
. "$ARGS_FILE"   # sets ARGS=(...)

healthy() {
  systemctl is-active -q hpanel || return 1
  for _ in $(seq 1 15); do
    curl -skf -o /dev/null --max-time 5 https://127.0.0.1/login && return 0
    sleep 2
  done
  return 1
}

run_install() {
  git reset -q --hard "$1" && bash "$SRC/install/install.sh" "${ARGS[@]}" --no-pull && healthy
}

# again starts over when main moved during this update: systemd doesn't see a
# check asked for while this runs, and the panel is down for a part of it.
again() {
  [[ -z "${HPANEL_UPDATE_TTY:-}" && "${HPANEL_UPDATE_ROUND:-1}" -lt 3 ]] || return 0
  git fetch -q origin "$REF" && [[ "$(git rev-parse FETCH_HEAD)" != "$NEW" ]] || return 0
  echo "main s-a schimbat între timp, verific din nou"
  HPANEL_UPDATE_ROUND=$(( ${HPANEL_UPDATE_ROUND:-1} + 1 )) exec bash "$SRC/install/update.sh"
}

echo "actualizare ${OLD:0:12} -> ${NEW:0:12}"
if run_install "$NEW"; then
  echo "actualizat la ${NEW:0:12}"
  status ok "${NEW:0:12}" "actualizat din main, de la versiunea $(ver "$OLD"): $(what_changed)"
  again
  exit 0
fi

echo "actualizarea la ${NEW:0:12} a eșuat, revin la ${OLD:0:12}"
if run_install "$OLD"; then
  status rolled_back "${OLD:0:12}" "actualizarea la versiunea $(ver "$NEW") a eșuat; am revenit (vezi $LOG)"
else
  status failed "${OLD:0:12}" "actualizarea și revenirea au eșuat (vezi $LOG)"
fi
again
exit 1
