#!/usr/bin/env bash
# hpanel: keep out the old PHP that the openlitespeed package depends on
# (lsphp83 at the time of writing), called by install/install.sh (root).
#
# The panel gives every site its own PHP, so OLS never uses that one. An empty
# local package, hpanel-ols-php, "provides" the names OLS asks for, which keeps
# apt and dnf satisfied, future OLS updates included.
#
#   ols-php.sh prepare   before openlitespeed is installed: the empty package
#   ols-php.sh clean     removes the old PHP, unless a site uses it
#
# Never touched: the panel's PHP (PHP_PKG), the versions in PHP_EXTRA and, by
# clean, the ones sites chose (PHP_USED).
set -euo pipefail
: "${FAMILY:?}" "${PHP_PKG:?}" "${LSWS:?}"
PHP_EXTRA="${PHP_EXTRA:-}"
NAME=hpanel-ols-php
STATE=/var/lib/hpanel-state/ols-php   # the names the package provides now

wanted=("$PHP_PKG")
IFS=, read -ra extra <<<"$PHP_EXTRA"
for v in "${extra[@]}"; do wanted+=("lsphp${v//./}"); done
while read -r v; do [[ -n "$v" ]] && wanted+=("lsphp${v//./}"); done <<<"${PHP_USED:-}"

is_wanted() { # lsphp83-common -> lsphp83
  local w
  for w in "${wanted[@]}"; do [[ "${1%%-*}" == "$w" ]] && return 0; done
  return 1
}

ols_php_deps() {
  if [[ $FAMILY == debian ]]; then
    apt-cache show --no-all-versions openlitespeed | sed -nE 's/^(Pre-Depends|Depends|Recommends): //p' | tr ',|' '\n\n'
  else
    { dnf -q repoquery --latest-limit 1 --requires openlitespeed; dnf -q repoquery --latest-limit 1 --recommends openlitespeed
      rpm -q --requires --recommends openlitespeed || true; } 2>/dev/null
  fi | awk '{print $1}' | { grep -E '^lsphp[0-9]+(-[a-z0-9-]+)?$' || true; } | sort -u
}

prepare() {
  local deps=() d
  while read -r d; do [[ -z "$d" ]] || is_wanted "$d" || deps+=("$d"); done < <(ols_php_deps)
  if [[ $FAMILY == debian ]]; then
    # OLS's own admin console (closed by the firewall) runs its PHP through
    # this link, which the package points at the version it depends on.
    local link="$LSWS/admin/fcgi-bin/admin_php"
    install -d "$(dirname "$link")"
    dpkg-divert --quiet --local --rename --divert "$link.ols" --add "$link"
    ln -sfn "../../$PHP_PKG/bin/lsphp" "$link"
  fi
  [[ ${#deps[@]} -gt 0 ]] || return 0
  local list; list="$(IFS=,; echo "${deps[*]}")"
  if [[ -f $STATE && "$(cat "$STATE")" == "$list" ]]; then
    if [[ $FAMILY == debian ]]; then dpkg -s "$NAME" >/dev/null 2>&1 && return 0
    else rpm -q "$NAME" >/dev/null 2>&1 && return 0; fi
  fi
  local tmp ver; tmp="$(mktemp -d)"; ver="$(date +%Y%m%d%H%M%S)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT
  if [[ $FAMILY == debian ]]; then
    mkdir -p "$tmp/p/DEBIAN"; chmod 0755 "$tmp" "$tmp/p" "$tmp/p/DEBIAN"
    cat >"$tmp/p/DEBIAN/control" <<CTL
Package: $NAME
Version: $ver
Architecture: all
Maintainer: hpanel <root@localhost>
Provides: ${list//,/, }
Description: stands in for the PHP version OpenLiteSpeed depends on
 Empty package made by the hpanel installer. The sites use $PHP_PKG.
CTL
    dpkg-deb --root-owner-group -b "$tmp/p" "$tmp/$NAME.deb" >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$tmp/$NAME.deb" >/dev/null
  else
    local had=1
    command -v rpmbuild >/dev/null || { had=0; dnf install -y -q rpm-build; }
    { echo "Name: $NAME"; echo "Version: $ver"; echo "Release: 1"; echo "BuildArch: noarch"
      echo "Summary: Stands in for the PHP version OpenLiteSpeed depends on"; echo "License: MIT"
      for d in "${deps[@]}"; do echo "Provides: $d"; done
      printf '%%description\nEmpty package made by the hpanel installer.\n%%files\n'; } >"$tmp/$NAME.spec"
    rpmbuild --quiet -bb --define "_topdir $tmp/b" --define "_rpmdir $tmp" "$tmp/$NAME.spec"
    rpm -U "$tmp"/noarch/$NAME-*.rpm
    [[ $had == 1 ]] || dnf remove -y -q rpm-build || true
  fi
  install -d -m 0750 "$(dirname "$STATE")"
  echo "$list" >"$STATE"
  echo "OpenLiteSpeed folosește $PHP_PKG; nu instalez $(printf '%s\n' "${deps[@]%%-*}" | sort -u | paste -sd' ')"
}

clean() {
  [[ -f $STATE ]] || return 0
  local v pk all
  if [[ $FAMILY == debian ]]; then all="$(dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\n' 'lsphp*' 2>/dev/null | awk '$1!="un"{print $2}' || true)"
  else all="$(rpm -qa --qf '%{NAME}\n' 'lsphp*')"; fi
  # Only the versions OLS brought in, never one an admin installed otherwise.
  for v in $(tr ',' '\n' <"$STATE" | sed 's/-.*//' | sort -u); do
    is_wanted "$v" && { echo "$v rămâne: e cerut de un site sau de --php-extra"; continue; }
    mapfile -t pk < <(grep -E "^$v(-.*)?\$" <<<"$all" || true)
    [[ ${#pk[@]} -gt 0 ]] || continue
    echo "Scot $v: nu îl folosește niciun site"
    # dpkg and rpm refuse when something still needs them; they never remove more.
    if [[ $FAMILY == debian ]]; then dpkg --purge "${pk[@]}"; else rpm -e "${pk[@]}"; fi
  done
}

case "${1:-}" in
  prepare) prepare ;;
  clean) clean ;;
  *) echo "folosire: $0 prepare|clean" >&2; exit 2 ;;
esac
