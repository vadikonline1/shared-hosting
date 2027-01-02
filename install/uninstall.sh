#!/usr/bin/env bash
# hpanel: complete removal from the server. Everything the installer brought
# in and everything the panel hosts: sites, databases, mailboxes, containers,
# services, users, firewall rules, configuration. It cannot be undone.
#
#   sudo ./install/uninstall.sh          (or /opt/hpanel/bin/hpanel-uninstall)
#        [--keep-backups]   keep /var/backups/hpanel, with the passwords
#        [--no-otp]         without the code by e-mail, for a server that can't
#                           send mail; the panel's address must be typed instead
#
# It asks for a code sent to the administrator's e-mail (internal/uninstall).
# The panel starts it the same way, from Setări -> Ștergere.
#
# Stays: the system, SSH, general tools (git, curl, Python, gcc...), and the
# programs that were here before the panel (/etc/hpanel/preinstalled, written
# by the installer), which only lose the panel's data.
#
# --run is internal: the removal itself, in hpanel-uninstall.service, so that
# it goes on when the SSH session or the panel is gone.
set -uo pipefail
umask 022

LOG=/var/log/hpanel-uninstall.log
ETC=/etc/hpanel
BIN=/opt/hpanel/bin/hpanel
PRE=$ETC/preinstalled
LSWS=/usr/local/lsws
PROBLEMS=0
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 LC_ALL=C.UTF-8

die() { echo "EROARE: $*" >&2; exit 1; }
log() { echo; echo "==> $*"; }
warn() { echo "ATENȚIE: $*"; PROBLEMS=$((PROBLEMS + 1)); }

had() { [[ -f $PRE ]] && grep -qxF "$1" "$PRE"; }          # "pkg redis-server", "port 80/tcp"...
had_pkg() { [[ -f $PRE ]] && grep -qE "^pkg ($1)\$" "$PRE"; }   # regular expression
# Only paths written in this file, never through a link, never another disk.
wipe() {
  local p
  for p in "$@"; do
    [[ -e $p || -L $p ]] || continue
    rm -rf --one-file-system -- "$p" || warn "nu am putut șterge $p"
  done
}
installed() { # patterns -> installed packages that were not here before the panel
  if [[ $FAMILY == debian ]]; then
    dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\n' "$@" 2>/dev/null | awk '$1 != "un" {print $2}'
  else
    rpm -qa --qf '%{NAME}\n' "$@"
  fi | sort -u | while read -r p; do had "pkg $p" || echo "$p"; done
}
# Never take the way into the server, or the system, along with a package.
CRITICAL='^(openssh.*|sudo|systemd|init|linux-image.*|kernel|kernel-core|grub.*|network-manager|NetworkManager|netplan.*|ifupdown|cloud-init|dnf|apt|bash)$'
remove_pkgs() { # name, patterns...
  local name="$1" out pk; shift
  mapfile -t pk < <(installed "$@")
  [[ ${#pk[@]} -gt 0 ]] || return 0
  echo "$name: ${pk[*]}"
  if [[ $FAMILY == debian ]]; then
    out="$(apt-get -s purge "${pk[@]}" 2>&1 | awk '$1 == "Remv" || $1 == "Purg" {print $2}')"
  else
    out="$(dnf remove --assumeno "${pk[@]}" 2>/dev/null | awk '/^ [^ ]/ {print $1}')"
  fi
  if grep -E "$CRITICAL" <<<"$out"; then
    warn "$name rămâne instalat: odată cu el s-ar șterge pachetele de mai sus"
    return 1
  fi
  if [[ $FAMILY == debian ]]; then
    apt-get purge -y -q --no-install-recommends "${pk[@]}" || { warn "$name nu a putut fi dezinstalat"; return 1; }
  else
    dnf remove -y -q "${pk[@]}" || { warn "$name nu a putut fi dezinstalat"; return 1; }
  fi
}
unneeded() { apt-get -s autoremove 2>/dev/null | awk '$1 == "Remv" {print $2}' | sort -u; }
restore() { local f; for f in "$@"; do [[ -f $f ]] && mv -f "$f" "${f%.*}"; done; return 0; }   # x.orig -> x
drop_user() {
  local u="$1"
  had "user $u" && return 0
  if id "$u" >/dev/null 2>&1; then
    crontab -r -u "$u" 2>/dev/null
    pkill -KILL -u "$u" 2>/dev/null && sleep 0.2
    userdel "$u" 2>/dev/null || userdel -f "$u" || warn "utilizatorul $u nu a putut fi șters"
  fi
  getent group "$u" >/dev/null && { groupdel "$u" || warn "grupul $u nu a putut fi șters"; }
  return 0
}

ask() {
  local host email code typed
  [[ -t 0 ]] || die "rulează din terminal (sau din panel → Setări → Ștergere)"
  host="$(sed -n 's/^ *"hostname": *"\([^"]*\)".*/\1/p' "$ETC/config.json" 2>/dev/null)"
  cat <<TXT

 ȘTERGERE COMPLETĂ a panelului ${host:-hpanel} de pe acest server.

 Se șterg definitiv: site-urile, bazele de date, căsuțele de e-mail, certificatele,
 conturile și programele instalate de panel. $( [[ $KEEP == 1 ]] && echo "Backupurile locale rămân în /var/backups/hpanel." || echo "Se șterg și backupurile locale (--keep-backups le păstrează)." )
 Accesul SSH rămâne, dar nu mai e limitat la IP-urile permise în panel.

TXT
  if [[ $OTP == 1 ]]; then
    [[ -x $BIN && -f $ETC/config.json ]] || die "panelul nu mai e întreg, codul nu poate fi trimis; folosește --no-otp"
    email="$("$BIN" uninstall-code "$( [[ $KEEP == 1 ]] && echo keep-backups )")" || die "codul nu a putut fi trimis. Dacă serverul nu poate trimite e-mail: --no-otp"
    echo " Codul a fost trimis pe $email și e valabil 10 minute."
    while :; do
      read -rp " Cod (gol = renunț): " code
      [[ -n $code ]] || die "renunțat, nu s-a șters nimic"
      "$BIN" uninstall-check <<<"$code" && break
    done
  else
    host="${host:-hpanel}"
    read -rp " Scrie $host ca să confirmi: " typed
    [[ $typed == "$host" ]] || die "nu se potrivește, nu s-a șters nimic"
  fi
  local args=(--run) pid
  [[ $KEEP == 1 ]] && args+=(--keep-backups)
  # The copy is what runs: the clone or /opt/hpanel may go away.
  install -m 0700 "${BASH_SOURCE[0]}" /run/hpanel-uninstall.sh
  : >>"$LOG"
  systemd-run --quiet --collect --no-block --unit=hpanel-uninstall --description="Remove hpanel" /bin/bash /run/hpanel-uninstall.sh "${args[@]}" \
    || die "ștergerea nu a putut porni"
  echo " A pornit și continuă chiar dacă se închide SSH. Log: $LOG"
  tail -n 0 -f "$LOG" & pid=$!
  sleep 2
  while systemctl is-active -q hpanel-uninstall || [[ "$(systemctl show -P ActiveState hpanel-uninstall)" == activating ]]; do sleep 1; done
  sleep 1; kill "$pid" 2>/dev/null
}

backup_passwords() { # keeps restic repositories usable
  local d=/var/backups/hpanel kind where pw name n=0
  install -d -m 0700 "$d"
  ( umask 077
    echo "Parolele depozitelor restic ale panelului șters la $(date -Is)."
    while IFS=$'\t' read -r kind where pw name; do
      [[ $kind == backup ]] || continue
      if [[ $where == /* && $where != "$d"* && $where =~ ^/(var/lib/hpanel|srv/hpanel|home/) && -d $where ]]; then
        n=$((n + 1)); mv "$where" "$d/mutat-$n" && where="$d/mutat-$n"
      fi
      printf '\nDestinație: %s\nLoc: %s\nParolă: %s\n' "$name" "$where" "$pw"
    done <<<"$LIST" ) >"$d/PAROLE.txt"
  chmod 0600 "$d/PAROLE.txt"
  chown -hR root:root "$d"
}

remove_all() {
  exec >>"$LOG" 2>&1
  chmod 0600 "$LOG"
  echo "=== $(date -Is) ștergerea completă a panelului (keep-backups=$KEEP)"
  sleep 4   # the panel still has to answer the browser
  if command -v apt-get >/dev/null; then FAMILY=debian; else FAMILY=rhel; fi
  if [[ $FAMILY == debian ]]; then
    echo 'DPkg::Lock::Timeout "900";' >/run/hpanel-apt.conf
    export APT_CONFIG=/run/hpanel-apt.conf
  fi
  [[ -f $PRE ]] || echo "Fără $PRE (panel instalat înainte să existe): toate serverele de web, baze de date, e-mail și DNS se consideră ale panelului."

  log "Oprire: actualizările, apoi panelul"
  systemctl disable --now hpanel-update.timer hpanel-update.path hpanel-os-update.timer hpanel-os-update.path 2>/dev/null
  exec 9>/run/hpanel-update.lock
  flock -n 9 || { echo "aștept să se termine actualizarea care rulează"; flock -w 3600 9 || warn "actualizarea nu s-a terminat într-o oră, continui"; }
  LIST="$("$BIN" uninstall-list)" || warn "lista bazelor de date și a porturilor nu a putut fi citită"
  [[ $KEEP == 1 ]] && backup_passwords
  local u units
  # Requests and daemons first: nothing may start again behind us.
  mapfile -t units < <(systemctl list-units --all --plain --no-legend 'hpanel*' 'hpapps*' | awk '{print $1}'
    ls /etc/systemd/system | grep -E '^(hpanel|hpapps).*\.(service|path|timer|socket)$' | grep -v '@\.')
  for u in $(printf '%s\n' "${units[@]}" | grep -v '^hpanel-uninstall\.' | sort -u); do
    systemctl disable --now "$u" 2>/dev/null || systemctl stop "$u" 2>/dev/null
  done
  systemctl disable --now lsws lshttpd 2>/dev/null
  pkill -x litespeed 2>/dev/null; pkill -x openlitespeed 2>/dev/null

  log "Firewall"
  nft delete table inet hpanel 2>/dev/null
  nft delete table inet hpanel_shield 2>/dev/null
  if systemctl is-active -q firewalld; then
    local kind a b
    while IFS=$'\t' read -r kind a b; do
      [[ $kind == port ]] && ! had "port $a" && firewall-cmd -q --permanent --remove-port="$a"
    done <<<"$LIST"
    firewall-cmd -q --reload
  fi

  log "Site-uri și utilizatorii lor"
  local name home gecos
  while IFS=: read -r name _ _ _ gecos home _; do
    [[ $name == hp_* && $gecos == "hpanel "* ]] || continue
    drop_user "$name"
    # Exactly what siteusers creates: /home/<domain>.
    if [[ $home == "/home/${gecos#hpanel }" && $home =~ ^/home/[a-z0-9][a-z0-9.-]*$ && ! -L $home ]]; then
      wipe "$home"
    else
      warn "directorul $home al lui $name nu are forma așteptată și rămâne"
    fi
  done < <(getent passwd)
  wipe /home/hpsites

  log "Baze de date"
  local db user before=""
  [[ $FAMILY == debian ]] && before="$(unneeded)"
  if had_pkg '(mariadb|mysql).*server.*'; then
    echo "MariaDB era pe server înaintea panelului: se șterg doar bazele panelului"
    systemctl start mariadb
    while IFS=$'\t' read -r kind db user; do
      [[ $kind == mariadb && $db =~ ^[A-Za-z0-9_]+$ && $user =~ ^[A-Za-z0-9_]+$ ]] || continue
      mariadb -e "DROP DATABASE IF EXISTS \`$db\`; DROP USER IF EXISTS '$user'@'localhost'" || warn "baza $db nu a putut fi ștearsă"
    done <<<"$LIST"
    mariadb -e "DROP DATABASE IF EXISTS hpwebmail; DROP USER IF EXISTS 'hpwebmail'@'localhost'; DROP USER IF EXISTS 'hpanel'@'localhost'" || warn "contul panelului din MariaDB a rămas"
  else
    systemctl disable --now mariadb 2>/dev/null
    rm -f /etc/my.cnf.d/hpanel.cnf
    remove_pkgs MariaDB 'mariadb-*' mariadb 'mysql-common' 'galera*' && { wipe /var/lib/mysql /var/lib/mysql-files /var/lib/mysql-keyring /var/log/mysql /var/log/mariadb
    had "pkg mysql-common" || wipe /etc/mysql
    drop_user mysql; drop_user _galera; }
  fi
  if had_pkg 'postgresql.*'; then
    echo "PostgreSQL era pe server înaintea panelului: se șterg doar bazele panelului"
    systemctl start postgresql
    local hba
    while IFS=$'\t' read -r kind db user; do
      [[ $kind == postgres && $db =~ ^[A-Za-z0-9_]+$ && $user =~ ^[A-Za-z0-9_]+$ ]] || continue
      runuser -u postgres -- psql -X -q -c "DROP DATABASE IF EXISTS \"$db\" WITH (FORCE)" -c "DROP ROLE IF EXISTS \"$user\"" || warn "baza $db nu a putut fi ștearsă"
    done <<<"$LIST"
    runuser -u postgres -- psql -X -q -c 'DROP OWNED BY hpanel' -c 'DROP ROLE IF EXISTS hpanel' || warn "rolul panelului din PostgreSQL a rămas"
    hba="$(runuser -u postgres -- psql -X -tAc 'SHOW hba_file')"
    restore "$hba.orig"; systemctl reload postgresql
  else
    systemctl disable --now postgresql 2>/dev/null
    remove_pkgs PostgreSQL 'postgresql*' && { wipe /var/lib/postgresql /var/lib/pgsql /etc/postgresql /etc/postgresql-common /var/log/postgresql
    drop_user postgres; }
  fi

  log "Programele instalate de panel"
  if had_pkg openlitespeed; then
    [[ -f $LSWS/conf/httpd_config.conf.hpanel-orig ]] && mv -f "$LSWS/conf/httpd_config.conf.hpanel-orig" "$LSWS/conf/httpd_config.conf"
    remove_pkgs "filtrul web și pachetul ajutător PHP" ols-modsecurity hpanel-ols-php
    rm -f "$LSWS/modules/hpanel_body.so"
    systemctl enable --now lsws 2>/dev/null
  elif remove_pkgs "OpenLiteSpeed și PHP" openlitespeed ols-modsecurity 'lsphp*' hpanel-ols-php; then
    pkill -KILL -x litespeed 2>/dev/null
    if [[ $FAMILY == debian ]]; then dpkg-divert --quiet --local --no-rename --remove "$LSWS/admin/fcgi-bin/admin_php"; fi
    wipe "$LSWS" /tmp/lshttpd /etc/apt/sources.list.d/lst_debian_repo.list /etc/apt/trusted.gpg.d/lst_debian_repo.gpg /etc/apt/trusted.gpg.d/lst_repo.gpg \
      /etc/yum.repos.d/litespeed.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-litespeed
    drop_user lswrkr; drop_user lsadm
    # Repositories that LiteSpeed's script added. Without the list from before
    # the panel they may be the administrator's.
    [[ -f $PRE ]] && remove_pkgs "repo-urile Remi și EPEL" remi-release epel-release
  fi
  if had_pkg 'exim4-base|exim'; then
    if [[ $FAMILY == debian ]]; then
      if [[ -f /etc/exim4/exim4.conf.hpanel-orig ]]; then mv -f /etc/exim4/exim4.conf.hpanel-orig /etc/exim4/exim4.conf; else wipe /etc/exim4/exim4.conf; fi
      systemctl restart exim4
    else
      [[ -f /etc/exim/exim.conf.hpanel-orig ]] && mv -f /etc/exim/exim.conf.hpanel-orig /etc/exim/exim.conf
      systemctl restart exim
    fi
  else
    systemctl disable --now exim4 exim 2>/dev/null
    remove_pkgs Exim 'exim4*' exim && { wipe /etc/exim4 /etc/exim /var/spool/exim4 /var/spool/exim /var/log/exim4 /var/log/exim /var/lib/exim4; drop_user Debian-exim; drop_user exim; }
    if [[ $FAMILY == rhel ]]; then
      alternatives --auto mta 2>/dev/null
      had "service postfix" && systemctl enable --now postfix
    fi
  fi
  if had_pkg 'dovecot-core|dovecot'; then
    [[ -f /etc/dovecot/dovecot.conf.hpanel-orig ]] && mv -f /etc/dovecot/dovecot.conf.hpanel-orig /etc/dovecot/dovecot.conf
    systemctl restart dovecot
  else
    systemctl disable --now dovecot.socket dovecot 2>/dev/null
    remove_pkgs Dovecot 'dovecot*' && { wipe /etc/dovecot /etc/pki/dovecot /var/lib/dovecot; drop_user dovecot; drop_user dovenull; }
  fi
  had_pkg rspamd || { systemctl disable --now rspamd 2>/dev/null; remove_pkgs rspamd rspamd && { wipe /etc/rspamd /var/lib/rspamd /var/log/rspamd \
    /etc/apt/sources.list.d/rspamd.list /etc/apt/keyrings/rspamd.gpg /etc/yum.repos.d/rspamd.repo; drop_user _rspamd; }; }
  had_pkg '(redis|valkey)(-server)?' || { systemctl disable --now redis-server redis valkey valkey-server 2>/dev/null
    remove_pkgs Redis redis-server redis-tools redis valkey valkey-server valkey-tools && { wipe /var/lib/redis /var/lib/valkey /etc/redis /etc/valkey /var/log/redis /var/log/valkey
      drop_user redis; drop_user valkey; }; }
  if had_pkg 'docker-ce|docker\.io|docker|moby-engine'; then
    had "service docker" && systemctl enable --now docker.socket docker.service
  else
    # The rules and the bridge that the daemon leaves behind when it stops.
    for u in iptables ip6tables; do
      if command -v $u-save >/dev/null && [[ "$($u-save 2>/dev/null)" == *DOCKER* ]]; then $u-save | grep -vE 'DOCKER|docker0' | $u-restore; fi
    done
    ip link delete docker0 2>/dev/null
    remove_pkgs Docker docker-ce docker-ce-cli docker-ce-rootless-extras containerd.io docker-compose-plugin docker-buildx-plugin docker-model-plugin \
      && drop_user docker && wipe /var/lib/docker /var/lib/containerd /etc/docker /etc/apt/sources.list.d/docker.list /etc/apt/keyrings/docker.asc /etc/yum.repos.d/docker-ce.repo
  fi
  if [[ -f /etc/apparmor.d/usr.bin.rootlesskit ]] && ! had_pkg docker-ce-rootless-extras; then
    apparmor_parser -R /etc/apparmor.d/usr.bin.rootlesskit 2>/dev/null; wipe /etc/apparmor.d/usr.bin.rootlesskit
  fi
  if had_pkg 'clamav-daemon|clamd'; then
    rm -f /etc/systemd/system/clam*.service.d/hpanel.conf
  else
    systemctl disable --now clamav-daemon.socket clamav-daemon clamd@scan clamav-freshclam 2>/dev/null
    remove_pkgs ClamAV 'clamav*' clamd && { wipe /var/lib/clamav /etc/clamav /etc/clamd.d /etc/freshclam.conf /var/log/clamav /etc/systemd/system/clam*.service.d
      for u in clamav clamscan clamupdate virusgroup; do drop_user "$u"; done; }
  fi
  if [[ -d /usr/local/maldetect ]] && ! had "path /usr/local/maldetect"; then
    echo "Linux Malware Detect"
    systemctl disable --now maldet 2>/dev/null
    wipe /usr/local/maldetect /usr/local/maldetect.* /usr/local/sbin/maldet /usr/local/sbin/lmd /etc/cron.daily/maldet /etc/cron.d/maldet_pub /etc/cron.d/maldet-sigup /etc/cron.weekly/maldet-watchdog \
      /usr/lib/systemd/system/maldet.service /etc/systemd/system/maldet.service /etc/sysconfig/maldet /etc/default/maldet /etc/logrotate.d/maldet /var/log/maldet \
      /usr/share/man/man1/maldet.1 /usr/share/man/man1/maldet.1.gz /usr/local/share/man/man1/maldet.1.gz /etc/bash_completion.d/maldet
    rm -f /var/lib/clamav/rfxn.* /var/lib/clamav/lmd.*
  fi
  if had_pkg 'bind9|bind'; then
    restore /etc/named.conf.orig /etc/bind/named.conf.options.orig
    [[ -f /etc/bind/named.conf.local ]] && sed -i '\#hpanel/zones.conf#d' /etc/bind/named.conf.local
    wipe /etc/bind/hpanel /var/named/hpanel
    had "service named" && systemctl enable --now named && systemctl restart named
  else
    systemctl disable --now named 2>/dev/null
    remove_pkgs BIND bind9 bind9-utils bind && { wipe /etc/bind /var/cache/bind /var/named /etc/named.conf /etc/named.conf.orig /etc/named.conf.rpmsave
      drop_user named; drop_user bind; }
  fi
  had_pkg restic || remove_pkgs restic restic
  had_pkg rclone || remove_pkgs rclone rclone
  if [[ $FAMILY == debian ]]; then
    # Only the libraries that nothing needs since a moment ago; common tools and
    # what was here before stay, with what they need: marked as wanted meanwhile.
    local u lone others keep=()
    while read -r u; do
      if [[ $u =~ ^(locales|apparmor|logrotate|lsof|rsync|iptables|cron|sysstat|less|nano|vim.*)$ || $u =~ $CRITICAL ]] || had "pkg $u" || grep -qxF "$u" <<<"$before"; then keep+=("$u"); fi
    done < <(unneeded)
    [[ ${#keep[@]} -gt 0 ]] && apt-mark manual "${keep[@]}" >/dev/null
    mapfile -t lone < <(unneeded)
    if [[ ${#lone[@]} -gt 0 ]]; then
      echo "biblioteci rămase fără folos: ${#lone[@]}"
      if ! others="$(apt-get -s remove "${lone[@]}" | awk '$1 == "Purg" || $1 == "Remv" {print $2}' | sort -u | comm -13 <(printf '%s\n' "${lone[@]}" | sort -u) -)" || [[ -n "$others" ]]; then
        warn "bibliotecile rămân: de ele depind alte programe"
      else
        apt-get remove -y -q "${lone[@]}" >/dev/null || warn "unele biblioteci au rămas"
      fi
    fi
    [[ ${#keep[@]} -gt 0 ]] && apt-mark auto "${keep[@]}" >/dev/null
    wipe /etc/apt/apt.conf.d/99hpanel-os-update
    apt-get update -q >/dev/null 2>&1
  fi

  log "Panelul: fișiere, servicii, utilizatori"
  [[ -f $PRE ]] && had "sebool httpd_can_network_connect off" && setsebool -P httpd_can_network_connect 0
  if command -v semanage >/dev/null; then
    semanage fcontext -d '/var/lib/hpanel-mail(/.*)?' 2>/dev/null
    semanage fcontext -d '/var/lib/hpanel-mail/tls(/.*)?' 2>/dev/null
    semanage fcontext -d '/var/vmail(/.*)?' 2>/dev/null
  fi
  loginctl disable-linger hpapps 2>/dev/null
  systemctl stop "user@$(id -u hpapps 2>/dev/null).service" 2>/dev/null
  for u in hpwebmail hppma hppgadmin hppython hprust hpapps vmail hpanel hpmail hpsites; do drop_user "$u"; done
  sed -i '/^hpapps:/d' /etc/subuid /etc/subgid 2>/dev/null
  wipe /opt/hpanel "$ETC" /var/lib/hpanel /var/lib/hpanel-state /var/lib/hpanel-mail /var/lib/hpapps /var/lib/hpwebmail /var/lib/hppma \
    /var/lib/hppgadmin /srv/hpanel /srv/hpanel-php /var/cache/hpanel /var/cache/hpanel-pages /var/log/hpanel-web /var/log/hpanel-python /var/log/hpanel-update.log /var/log/hpanel-os-update.log \
    /var/log/hpanel-os-update.log.1 /etc/modules-load.d/hpanel-docker.conf /run/hpanel-pgadmin /run/hpanel-term /run/hpapps
  had "path /var/vmail" || wipe /var/vmail
  [[ $KEEP == 1 ]] || wipe /var/backups/hpanel
  find /etc/systemd/system -depth \( -name 'hpanel*' -o -name 'hpapps*' \) -exec rm -rf {} +
  find /etc/systemd/system -maxdepth 1 -type d \( -name 'user@*.service.d' -o -name 'user-*.slice.d' \) -empty -delete
  rm -f /var/lib/systemd/timers/stamp-hpanel-*.timer
  find /run/systemd/transient -name 'hpanel-*' ! -name 'hpanel-uninstall*' -delete 2>/dev/null
  systemctl daemon-reload
  systemctl reset-failed 'hpanel*' 'hpapps*' 2>/dev/null

  log "Verificare"
  local left=()
  for u in /opt/hpanel /etc/hpanel /var/lib/hpanel* /var/lib/hpapps /srv/hpanel /srv/hpanel-php /var/cache/hpanel-pages /home/hpsites /etc/systemd/system/hpanel*; do [[ -e $u ]] && left+=("$u"); done
  mapfile -t -O "${#left[@]}" left < <(getent passwd | awk -F: '$1 ~ /^(hpanel|hpsites|hpapps|hpwebmail|hppma|hppgadmin|hppython|hprust|hp_.*)$/ {print "utilizatorul " $1}')
  [[ "$(nft list tables 2>/dev/null)" == *hpanel* ]] && left+=("tabel nftables hpanel")
  if [[ ${#left[@]} -gt 0 ]]; then printf 'a rămas: %s\n' "${left[@]}"; warn "ștergerea nu e completă"; fi
  [[ $KEEP == 1 ]] && echo "Backupurile locale și parolele lor: /var/backups/hpanel (PAROLE.txt)"
  rm -f /run/hpanel-apt.conf /run/hpanel-update.lock /run/hpanel-uninstall.sh
  if [[ $PROBLEMS == 0 ]]; then echo "=== $(date -Is) GATA: panelul a fost șters complet."
  else echo "=== $(date -Is) GATA, cu $PROBLEMS avertismente (vezi mai sus)."; fi
}

main() {
  local run=0
  KEEP=0; OTP=1
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --keep-backups) KEEP=1 ;;
      --no-otp) OTP=0 ;;
      --run) run=1 ;;
      -h|--help) sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 0 ;;
      *) echo "Argument necunoscut: $1" >&2; exit 2 ;;
    esac
    shift
  done
  [[ $EUID -eq 0 ]] || die "rulează ca root: sudo $0"
  [[ -d $ETC || -d /opt/hpanel || -d /var/lib/hpanel ]] || die "panelul nu e instalat pe acest server"
  if [[ $run == 1 ]]; then remove_all; else ask; fi
}
# Read whole before it runs: it deletes the directory it is in.
main "$@"; exit
