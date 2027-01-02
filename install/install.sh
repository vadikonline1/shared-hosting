#!/usr/bin/env bash
# hpanel installer. This is the ONLY part of hpanel that runs as root.
#
# Supported: Ubuntu 22.04/24.04, Debian 12/13, Rocky/Alma/RHEL 9 and 10.
#
# It installs OpenLiteSpeed, the newest lsphp available, MariaDB, Exim and
# Dovecot (mail), acme.sh, rootless Docker for apps, an nftables firewall, creates the
# unprivileged users and starts the panel as "hpanel". Afterwards nothing of
# hpanel runs as root except fixed systemd units (see docs/ARCHITECTURE.md).
#
#   sudo ./install/install.sh
#
# On a new server it opens a one-time page on port 8080 (address, e-mail and
# admin password), then closes the port and installs. On a server that already
# has the panel it only updates. Options, saved for later runs:
#
#        [--hostname panel.example.com --email you@example.com]  (no page: the
#                                 admin password is generated and printed)
#        [--setup-port 8080]     (port of the one-time page)
#        [--ssh-port 22] [--sftp-port 2222] [--open-ports 8080] [--no-docker] [--no-mail]
#        [--firewall auto|nftables|firewalld|none] [--no-auto-update] [--update-repo URL]
#        [--php-upgrade]         (move to the newest PHP; without it an installed
#                                 server keeps its version and gets its patches)
#        [--php-extra 8.5]       (other PHP versions, selectable per site) [--no-antispam]
#        [--no-webmail]          (SnappyMail at webmail.<hostname>, needs the mail server)
#        [--no-pull]             (do not fetch the latest main before installing)
#        [--no-antivirus]        (ClamAV for uploads, skipped anyway below 2 GB RAM,
#                                 and Linux Malware Detect for the sites)
#        [--no-postgres]         (PostgreSQL databases for sites, besides MariaDB)
#        [--no-phpmyadmin] [--no-pgadmin]  (database tools, opened from the panel)
#        [--python 3.14,3.13]    (Python versions for sites, the newest is the default;
#                                 without it: the two newest) [--no-python]
#        [--no-rust]             (no Rust sites: no compiler on the server)
#        [--no-dns]              (BIND: local DNS for domains without Cloudflare)
#        [--shared-sites-user]   (all sites run as hpanel's shared "hpsites" user, in
#                                 /home/hpsites; default: one Linux user per site,
#                                 hp_<slug>, with the site in /home/<domain>)
#        [--with-X]              (undoes a --no-X saved by an earlier run)
#
# Auto-update (default on): a root-owned clone in /opt/hpanel/src is checked
# hourly; when main moves, this installer is re-run with the same arguments
# (install/update.sh, rollback to the previous commit on failure).
#
# --no-mail keeps Exim as a local-only SMTP (notifications, PHP mail()) and
# installs no mailboxes server.
set -euo pipefail
umask 022

HOSTNAME_PANEL=""
EMAIL=""
SSH_PORT=""
SFTP_PORT=2222
OPEN_PORTS=""
WITH_DOCKER=1
WITH_MAIL=1
FIREWALL=auto
AUTO_UPDATE=1
UPDATE_REPO=""
PHP_EXTRA=""
WITH_ANTISPAM=1
WITH_WEBMAIL=1
WITH_AV=1
WITH_PG=1
WITH_DNS=1
WITH_PMA=1
WITH_PGADMIN=1
WITH_PYTHON=1
PY_VERSIONS=""
WITH_RUST=1
SITE_USERS=1
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SELF_PULL=1
PHP_UPGRADE=0
SETUP_PORT=8080
ORIG_ARGS=("$@")

die() { echo "EROARE: $*" >&2; exit 1; }
log() { echo -e "\n==> $*"; }
warn() { echo "ATENȚIE: $*" >&2; }

[[ $EUID -eq 0 ]] || die "instalarea trebuie rulată ca root: sudo $0"

# Installed: the panel has its configuration and its admin account. The
# options of the last run stay, the ones given now win.
INSTALLED=0
[[ -f /etc/hpanel/config.json && -f /etc/hpanel/install.args && -f /var/lib/hpanel/panel.db ]] && INSTALLED=1
if [[ -f /etc/hpanel/install.args ]]; then
  declare -a ARGS=()
  # shellcheck disable=SC1091
  . /etc/hpanel/install.args   # root 0600, written below: ARGS=(...)
  set -- "${ARGS[@]}" "$@"
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hostname) HOSTNAME_PANEL="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --ssh-port) SSH_PORT="$2"; shift 2 ;;
    --sftp-port) SFTP_PORT="$2"; shift 2 ;;
    --open-ports) OPEN_PORTS="$2"; shift 2 ;;
    --no-docker) WITH_DOCKER=0; shift ;;
    --no-mail) WITH_MAIL=0; shift ;;
    --firewall) FIREWALL="$2"; shift 2 ;;
    --no-auto-update) AUTO_UPDATE=0; shift ;;
    --update-repo) UPDATE_REPO="$2"; shift 2 ;;
    --php-extra) PHP_EXTRA="$2"; shift 2 ;;
    --no-antispam) WITH_ANTISPAM=0; shift ;;
    --no-webmail) WITH_WEBMAIL=0; shift ;;
    --no-pull) SELF_PULL=0; shift ;;
    --no-antivirus) WITH_AV=0; shift ;;
    --no-postgres) WITH_PG=0; shift ;;
    --no-dns) WITH_DNS=0; shift ;;
    --no-phpmyadmin) WITH_PMA=0; shift ;;
    --no-pgadmin) WITH_PGADMIN=0; shift ;;
    --python) PY_VERSIONS="$2"; shift 2 ;;
    --no-python) WITH_PYTHON=0; shift ;;
    --no-rust) WITH_RUST=0; shift ;;
    --shared-sites-user) SITE_USERS=0; shift ;;
    --php-upgrade) PHP_UPGRADE=1; shift ;;
    --setup-port) SETUP_PORT="$2"; shift 2 ;;
    --with-docker) WITH_DOCKER=1; shift ;;
    --with-mail) WITH_MAIL=1; shift ;;
    --with-auto-update) AUTO_UPDATE=1; shift ;;
    --with-antispam) WITH_ANTISPAM=1; shift ;;
    --with-webmail) WITH_WEBMAIL=1; shift ;;
    --with-antivirus) WITH_AV=1; shift ;;
    --with-postgres) WITH_PG=1; shift ;;
    --with-dns) WITH_DNS=1; shift ;;
    --with-phpmyadmin) WITH_PMA=1; shift ;;
    --with-pgadmin) WITH_PGADMIN=1; shift ;;
    --with-python) WITH_PYTHON=1; shift ;;
    --with-rust) WITH_RUST=1; shift ;;
    *) echo "Argument necunoscut: $1" >&2; exit 2 ;;
  esac
done

# Run by hand from a clone on main: get the latest main first and restart
# with it, so a manual install never installs an old version. The auto-update
# (install/update.sh, from /opt/hpanel/src) picks the commit itself and
# passes --no-pull.
if [[ $SELF_PULL == 1 && -z "${HPANEL_PULLED:-}" ]] && git -C "$REPO_DIR" rev-parse --git-dir >/dev/null 2>&1; then
  G=(git -c safe.directory="$REPO_DIR" -C "$REPO_DIR")
  if [[ "$("${G[@]}" rev-parse --abbrev-ref HEAD 2>/dev/null)" == main ]]; then
    BEFORE="$("${G[@]}" rev-parse HEAD)"
    if "${G[@]}" pull -q --ff-only origin refs/heads/main 2>/dev/null; then
      AFTER="$("${G[@]}" rev-parse HEAD)"
      if [[ "$BEFORE" != "$AFTER" ]]; then
        echo "==> Actualizat la ultima versiune din main (${AFTER:0:12}), repornesc installerul"
        HPANEL_PULLED=1 exec bash "$REPO_DIR/install/install.sh" "${ORIG_ARGS[@]}"
      fi
      echo "==> Cod la zi cu main (${AFTER:0:12})"
    else
      echo "ATENȚIE: nu am putut aduce ultima versiune din main (modificări locale sau fără rețea); instalez versiunea locală ${BEFORE:0:12}" >&2
    fi
  fi
fi

check_identity() {
  [[ "$HOSTNAME_PANEL" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || die "hostname invalid: $HOSTNAME_PANEL"
  [[ "$EMAIL" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$ ]] || die "e-mail invalid: $EMAIL"
}
[[ -z "$OPEN_PORTS" || "$OPEN_PORTS" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "--open-ports: listă de porturi separate prin virgulă"
[[ -z "$PHP_EXTRA" || "$PHP_EXTRA" =~ ^[0-9]\.[0-9]+(,[0-9]\.[0-9]+)*$ ]] || die "--php-extra: versiuni separate prin virgulă, ex. 8.3,8.4"
[[ -z "$PY_VERSIONS" || "$PY_VERSIONS" =~ ^3\.[0-9]+(,3\.[0-9]+)*$ ]] || die "--python: versiuni separate prin virgulă, ex. 3.14,3.13"
[[ "$SFTP_PORT" =~ ^[0-9]+$ && "$SFTP_PORT" -ge 1024 ]] || die "--sftp-port: un port >= 1024 (panelul nu are voie să deschidă porturi privilegiate)"
[[ "$SETUP_PORT" =~ ^[0-9]+$ && "$SETUP_PORT" -ge 1 && "$SETUP_PORT" -le 65535 ]] || die "--setup-port: un port între 1 și 65535"

# Already installed and run without options: only update, through the same
# script as the hourly check (it goes back to the previous version when the
# new one fails), then the patches of PHP and of the system. The full
# installer below runs only when that is not possible or the panel is down.
panel_answers() {
  systemctl is-active -q hpanel && curl -skf --noproxy '*' -o /dev/null --max-time 10 https://127.0.0.1/login
}
if [[ $INSTALLED == 1 && ${#ORIG_ARGS[@]} == 0 && -d /opt/hpanel/src/.git ]]; then
  echo "==> Panelul e deja instalat: fac doar actualizarea (log: /var/log/hpanel-update.log)"
  UPDATED=0
  HPANEL_UPDATE_TTY=1 bash "$REPO_DIR/install/update.sh" && UPDATED=1
  if panel_answers; then
    if [[ -f /etc/systemd/system/hpanel-os-update.service ]]; then
      echo "==> Patch-uri pentru PHP, OpenLiteSpeed și sistem (log: /var/log/hpanel-os-update.log)"
      runuser -u hpanel -- sh -c 'echo "install $(date -u +%Y-%m-%dT%H:%M:%S.%NZ)" > /var/lib/hpanel/run/os-update-request'
      # An update of systemd or dbus cuts this connection; the service goes on.
      systemctl start hpanel-os-update.service 2>/dev/null || true
      while [[ "$(systemctl show -P ActiveState hpanel-os-update.service 2>/dev/null || echo activating)" == activating ]]; do sleep 3; done
      [[ "$(systemctl show -P Result hpanel-os-update.service)" == success ]] \
        || die "actualizarea sistemului a avut probleme: vezi /var/log/hpanel-os-update.log"
    fi
    [[ $UPDATED == 1 ]] || die "actualizarea panelului a eșuat, dar panelul merge: vezi /var/log/hpanel-update.log"
    echo "==> Gata: totul e la zi."
    exit 0
  fi
  warn "panelul nu răspunde: rulez din nou toată instalarea, cu aceleași setări (datele rămân)"
fi

. /etc/os-release
case "$ID" in
  ubuntu|debian) FAMILY=debian ;;
  rocky|almalinux|rhel|centos) FAMILY=rhel ;;
  *) case " ${ID_LIKE:-} " in
       *" rhel "*|*" fedora "*) FAMILY=rhel ;;
       *" debian "*) FAMILY=debian ;;
       *) die "distribuție nesuportată: $ID" ;;
     esac ;;
esac
echo "Sistem: $PRETTY_NAME ($FAMILY)"

PANEL_USER=hpanel
SITES_USER=hpsites
APPS_USER=hpapps
DATA_DIR=/var/lib/hpanel
APPS_HOME=/var/lib/hpapps
SITES_ROOT=/home/hpsites
SRV_DIR=/srv/hpanel
PAGE_CACHE_DIR=/var/cache/hpanel-pages   # pages kept by OLS for each PHP site: root's, OLS makes a directory per site
PHP_INI_DIR=/srv/hpanel-php   # extensions and php.ini of each site: written by the panel, read by the site users
LSWS=/usr/local/lsws
# The panel's OLS config and certificates live outside $LSWS/conf: OLS
# re-owns that tree to lsadm:<server group> on every start, which would make
# private keys readable by PHP.
OLS_CONF="$DATA_DIR/ols"
SSL_DIR="$DATA_DIR/ssl"
ETC=/etc/hpanel
BIN_DIR=/opt/hpanel/bin
SRC_DIR=/opt/hpanel/src
WEBMAIL_ROOT=/opt/hpanel/webmail
WEBMAIL_DATA=/var/lib/hpwebmail
WEBMAIL_USER=hpwebmail
PMA_ROOT=/opt/hpanel/phpmyadmin
PMA_DATA=/var/lib/hppma
PMA_USER=hppma
# Below 1024: only root (OLS at start) can open it, never a site.
PMA_LISTEN=127.0.0.1:887
PGA_ROOT=/opt/hpanel/pgadmin
PGA_DATA=/var/lib/hppgadmin
PGA_USER=hppgadmin
PY_ROOT=/opt/hpanel/python
PY_USER=hppython
RUST_ROOT=/opt/hpanel/rust
RUST_USER=hprust
MAIL_DIR=/var/lib/hpanel-mail
VMAIL_DIR=/var/vmail

# One at a time with the hourly update and the nightly system updates. Run by
# update.sh, the installer already has the lock, as file descriptor 9.
if [[ "$(readlink "/proc/$$/fd/9" 2>/dev/null)" != /run/hpanel-update.lock ]]; then
  exec 9>/run/hpanel-update.lock
  flock -n 9 || { echo "Aștept să se termine actualizarea care rulează acum..."; flock -w 3600 9 || die "o altă actualizare rulează de peste o oră"; }
fi

# ---------------------------------------------------------------- packages
# needrestart would restart services (this update among them) after each apt run.
export NEEDRESTART_SUSPEND=1
# New servers often run their own apt at first boot: wait for it.
if [[ $FAMILY == debian ]]; then
  echo 'DPkg::Lock::Timeout "900";' > /run/hpanel-apt.conf
  export APT_CONFIG=/run/hpanel-apt.conf
fi
pkg_install() {
  if [[ $FAMILY == debian ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@"
  else
    dnf install -y -q "$@"
  fi
}
pkg_available() {
  if [[ $FAMILY == debian ]]; then
    apt-cache show "$1" >/dev/null 2>&1
  else
    dnf -q list --available "$1" >/dev/null 2>&1 || dnf -q list --installed "$1" >/dev/null 2>&1
  fi
}

# What is on the server before the panel: install/uninstall.sh leaves it here.
if [[ ! -e "$ETC/config.json" && ! -e "$ETC/preinstalled" ]]; then
  install -d -m 0700 "$ETC"
  {
    if [[ $FAMILY == debian ]]; then dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\n' | awk '$1 == "ii" {print "pkg " $2}'
    else rpm -qa --qf 'pkg %{NAME}\n'; fi
    for s in postfix docker named; do systemctl is-enabled -q "$s" 2>/dev/null && echo "service $s"; done
    if systemctl is-active -q firewalld; then firewall-cmd --permanent --list-ports | tr ' ' '\n' | sed '/./!d; s/^/port /'; fi
    getsebool httpd_can_network_connect 2>/dev/null | awk '{print "sebool " $1 " " $3}' || true
    { getent passwd; getent group; } | sed 's/^\([^:]*\):.*/user \1/'
    for s in /usr/local/maldetect /var/vmail; do [[ -d $s ]] && echo "path $s"; done
    true
  } | sort -u > "$ETC/preinstalled.new"
  mv "$ETC/preinstalled.new" "$ETC/preinstalled"
fi

log "Pachete de bază"
if [[ $FAMILY == debian ]]; then
  apt-get update -q
  pkg_install curl wget ca-certificates openssl git socat cron nftables acl mariadb-server \
    tar uidmap dbus-user-session restic rclone unzip
  CRON_SVC=cron
else
  pkg_install dnf-plugins-core epel-release
  dnf config-manager --set-enabled crb 2>/dev/null || true
  # Rocky 9 images come with curl-minimal, which conflicts with curl.
  command -v curl >/dev/null || pkg_install curl
  pkg_install wget ca-certificates openssl git socat cronie nftables acl mariadb-server tar \
    shadow-utils policycoreutils-python-utils restic rclone unzip
  CRON_SVC=crond
fi
systemctl enable --now "$CRON_SVC"

# ---------------------------------------------------------- panel's binary
BUILT=0
build_panel() {
  [[ $BUILT == 0 ]] || return 0
  BUILT=1
  log "Binarul hpanel"
  install -d -o root -g root -m 0755 "$BIN_DIR"
  # A binary built before the last change of the code would install an old panel
  # with the new configuration, without saying so.
  if [[ -x "$REPO_DIR/bin/hpanel" ]] && [[ -n "$(find "$REPO_DIR/cmd" "$REPO_DIR/internal" "$REPO_DIR/go.mod" -type f -newer "$REPO_DIR/bin/hpanel" -print -quit)" ]]; then
    warn "bin/hpanel e mai vechi decât codul: compilez din nou"
    rm -f "$REPO_DIR/bin/hpanel"
  fi
  if [[ -x "$REPO_DIR/bin/hpanel" ]]; then
    install -o root -g root -m 0755 "$REPO_DIR/bin/hpanel" "$BIN_DIR/hpanel"
  else
    GO_VER="$(awk '/^go /{print $2}' "$REPO_DIR/go.mod")"
    case "$(uname -m)" in x86_64) GOARCH=amd64 ;; aarch64|arm64) GOARCH=arm64 ;; *) die "arhitectură nesuportată: $(uname -m)" ;; esac
    GOROOT_TMP="$(mktemp -d)"
    curl -fsSL "https://go.dev/dl/go${GO_VER}.linux-${GOARCH}.tar.gz" | tar -xz -C "$GOROOT_TMP"
    (cd "$REPO_DIR" && CGO_ENABLED=0 HOME="$GOROOT_TMP" GOPATH="$GOROOT_TMP/gopath" GOCACHE="$GOROOT_TMP/cache" \
       "$GOROOT_TMP/go/bin/go" build -trimpath -o "$BIN_DIR/hpanel" ./cmd/hpanel)
    rm -rf "$GOROOT_TMP"
    chown root:root "$BIN_DIR/hpanel"; chmod 0755 "$BIN_DIR/hpanel"
  fi
}

# ------------------------------------------------- address, e-mail, password
# The answers of the page wait in a root-only file (the password as a bcrypt
# hash) until the admin account exists, so a second try does not ask again.
ANSWERS="$ETC/setup.answers"
ADMIN_HASH=""
read_answers() {
  [[ -f "$ANSWERS" ]] || return 0
  [[ -n "$HOSTNAME_PANEL" ]] || HOSTNAME_PANEL="$(sed -n 's/^hostname=//p' "$ANSWERS")"
  [[ -n "$EMAIL" ]] || EMAIL="$(sed -n 's/^email=//p' "$ANSWERS")"
  ADMIN_HASH="$(sed -n 's/^password_hash=//p' "$ANSWERS")"
}
SETUP_FW=""
close_setup_port() {
  case "$SETUP_FW" in
    firewalld) firewall-cmd -q --remove-port="$SETUP_PORT/tcp" || true ;;
    ufw) ufw delete allow "$SETUP_PORT/tcp" >/dev/null || true ;;
  esac
  SETUP_FW=""
}
open_setup_port() {
  if systemctl is-active --quiet firewalld; then
    # Runtime only: a restart of firewalld closes it too.
    firewall-cmd -q --query-port="$SETUP_PORT/tcp" || { firewall-cmd -q --add-port="$SETUP_PORT/tcp"; SETUP_FW=firewalld; }
  elif command -v ufw >/dev/null && grep -q '^Status: active' <<<"$(LC_ALL=C ufw status 2>/dev/null)" \
      && ! grep -qE "^$SETUP_PORT(/tcp)? +ALLOW" <<<"$(LC_ALL=C ufw status)"; then
    ufw allow "$SETUP_PORT/tcp" >/dev/null; SETUP_FW=ufw
  fi
}
server_ips() {
  local ip
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1)"
  # Behind NAT (most clouds) the public address is not on the server.
  if [[ -z "$ip" || "$ip" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]; then
    local pub
    pub="$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)"
    [[ "$pub" =~ ^[0-9.]+$ ]] && ip="${ip:+$ip,}$pub"
  fi
  [[ -n "$ip" ]] || ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  echo "$ip"
}
read_answers
if [[ -z "$HOSTNAME_PANEL" || -z "$EMAIL" ]]; then
  build_panel
  log "Configurare din browser (portul $SETUP_PORT)"
  install -d -m 0700 "$ETC"
  trap close_setup_port EXIT
  open_setup_port
  "$BIN_DIR/hpanel" setup -listen ":$SETUP_PORT" -ips "$(server_ips)" -out "$ANSWERS" \
    -hostname "$HOSTNAME_PANEL" -email "$EMAIL" || die "configurarea din browser nu s-a făcut; rulează din nou $0"
  close_setup_port
  trap - EXIT
  HOSTNAME_PANEL=""; EMAIL=""   # the form's values win over the suggestions
  read_answers
  echo "Portul $SETUP_PORT e închis. Panel: $HOSTNAME_PANEL, e-mail: $EMAIL"
fi
check_identity

log "Repo oficial LiteSpeed"
[[ -x "$LSWS/bin/lswsctrl" ]] || wget -qO - https://repo.litespeed.sh | bash

# The newest PHP on a new server. Afterwards the version stays (its patches
# come here and every night, hpanel-os-update.service); another version comes
# only with --php-upgrade, or when the repository no longer has this one.
log "PHP"
if [[ $FAMILY == debian ]]; then
  repo_php() { apt-cache madison $(apt-cache pkgnames lsphp | grep -E '^lsphp[0-9]+$') 2>/dev/null | awk '{print $1}' | sort -Vu; }
  EXTS=(common mysql curl intl imagick opcache redis)
else
  repo_php() { dnf -q repoquery --qf '%{name}\n' 'lsphp[0-9][0-9]' 'lsphp[0-9][0-9][0-9]' 2>/dev/null | grep -E '^lsphp[0-9]+$' | sort -Vu; }
  EXTS=(common mysqlnd process intl opcache pecl-redis pecl-imagick xml mbstring gd)
fi
# Every other extension the repository has for a PHP version: sites turn them
# on from the panel (site -> PHP), and the panel leaves the rare ones off. One
# that cannot be installed is skipped and does not stop the installer.
php_extensions() { # lsphp85
  local all=() want=() p
  if [[ $FAMILY == debian ]]; then mapfile -t all < <(apt-cache pkgnames "$1-" | sort)
  else mapfile -t all < <(dnf -q repoquery --qf '%{name}\n' "$1-*" 2>/dev/null | sort -u); fi
  for p in "${all[@]}"; do
    [[ "$p" =~ -(dbg|dev|devel|debuginfo|debugsource|modules-source|pear|panel)$ ]] && continue
    if [[ $FAMILY == debian ]]; then dpkg -s "$p" >/dev/null 2>&1 && continue
    else rpm -q "$p" >/dev/null 2>&1 && continue; fi
    want+=("$p")
  done
  [[ ${#want[@]} -gt 0 ]] || return 0
  echo "Extensii PHP pentru site-uri: ${want[*]}"
  if [[ $FAMILY == rhel ]]; then
    dnf install -y -q --skip-broken "${want[@]}" || warn "unele extensii PHP nu s-au instalat"
  elif ! DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${want[@]}"; then
    for p in "${want[@]}"; do
      DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "$p" || warn "extensia $p nu s-a instalat"
    done
  fi
}
# lsphp recommends php-readline, which on Ubuntu 24.04 brings parts of PHP 8.3.
php_install() {
  if [[ $FAMILY == debian ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "$@"
  else
    pkg_install "$@"
  fi
}
PHP_REPO="$(repo_php || true)"
PHP_NEWEST="$(tail -1 <<<"$PHP_REPO")"
PHP_PKG="$PHP_NEWEST"
PHP_NOW="$(sed -n 's/.*"php": { "version": "\([0-9]\)\.\([0-9]*\)".*/lsphp\1\2/p' "$ETC/config.json" 2>/dev/null || true)"
if [[ -n "$PHP_NOW" && -x "$LSWS/$PHP_NOW/bin/lsphp" && $PHP_UPGRADE == 0 && "$PHP_NOW" != "$PHP_NEWEST" ]]; then
  if [[ -z "$PHP_REPO" ]] || grep -qx "$PHP_NOW" <<<"$PHP_REPO"; then
    PHP_PKG="$PHP_NOW"
    [[ -n "$PHP_NEWEST" ]] && echo "Există PHP mai nou (${PHP_NEWEST#lsphp}); treci la el cu: sudo ./install/install.sh --php-upgrade"
  else
    warn "${PHP_NOW} nu mai e în repo și nu mai primește patch-uri: trec la $PHP_NEWEST"
  fi
fi
[[ -n "$PHP_PKG" ]] || die "nu am găsit pachete lsphp în repo"
PHP_NUM="${PHP_PKG#lsphp}"                       # 85
PHP_VERSION="${PHP_NUM:0:1}.${PHP_NUM:1}"        # 8.5
EXTRA=()
for ext in "${EXTS[@]}"; do pkg_available "$PHP_PKG-$ext" && EXTRA+=("$PHP_PKG-$ext"); done
php_install "$PHP_PKG" "${EXTRA[@]}"
# dnf install leaves an installed package as it is; apt-get install updates it.
[[ $FAMILY == rhel ]] && { dnf upgrade -y -q "$PHP_PKG" "${EXTRA[@]}" || warn "patch-urile PHP nu s-au instalat acum; se reîncearcă noaptea"; }
php_extensions "$PHP_PKG"
PHP_BIN="$LSWS/$PHP_PKG/bin/lsphp"
[[ -x "$PHP_BIN" ]] || die "lipsește $PHP_BIN"
echo "PHP implicit: $PHP_VERSION ($PHP_BIN)"
# Other versions, selectable per site in the panel (the newest stays default).
if [[ -n "$PHP_EXTRA" ]]; then
  IFS=, read -ra PV <<<"$PHP_EXTRA"
  for v in "${PV[@]}"; do
    p="lsphp${v//./}"
    [[ "$p" == "$PHP_PKG" ]] && continue
    if pkg_available "$p"; then
      X=()
      for ext in "${EXTS[@]}"; do pkg_available "$p-$ext" && X+=("$p-$ext"); done
      php_install "$p" "${X[@]}"
      php_extensions "$p"
      echo "PHP suplimentar: $v"
    else
      warn "PHP $v ($p) nu există în repo, sărit"
    fi
  done
fi

log "OpenLiteSpeed (fără PHP-ul vechi din dependențele lui)"
PHP_PKG="$PHP_PKG" PHP_EXTRA="$PHP_EXTRA" FAMILY="$FAMILY" LSWS="$LSWS" bash "$REPO_DIR/install/php/ols-php.sh" prepare \
  || warn "OpenLiteSpeed va instala și versiunea de PHP din dependențele lui"
[[ -x "$LSWS/bin/lswsctrl" ]] || pkg_install openlitespeed
# The web filter (ModSecurity). Its version must be that of the web server:
# a newer one would upgrade OpenLiteSpeed too, past the update that keeps a
# way back. The panel works without it.
if [[ $FAMILY == debian ]]; then
  WAF_PKG="ols-modsecurity=$(dpkg-query -W -f '${Version}' openlitespeed 2>/dev/null || true)"
else
  WAF_PKG="ols-modsecurity-$(rpm -q --qf '%{VERSION}-%{RELEASE}' openlitespeed 2>/dev/null || true)"
fi
[[ -f "$LSWS/modules/mod_security.so" ]] || pkg_install "$WAF_PKG" || warn "filtrul web (ModSecurity) nu s-a instalat; se reîncearcă la următoarea actualizare"

# ------------------------------------------------------------------- users
log "Utilizatori fără privilegii"
NOLOGIN="$(command -v nologin || echo /sbin/nologin)"
getent group "$SITES_USER" >/dev/null || groupadd --system "$SITES_USER"
id "$SITES_USER" >/dev/null 2>&1 || useradd --system --gid "$SITES_USER" --home-dir "$SITES_ROOT" --no-create-home --shell "$NOLOGIN" "$SITES_USER"
getent group "$PANEL_USER" >/dev/null || groupadd --system "$PANEL_USER"
id "$PANEL_USER" >/dev/null 2>&1 || useradd --system --gid "$PANEL_USER" --home-dir "$DATA_DIR" --no-create-home --shell /bin/sh "$PANEL_USER"
usermod -aG "$SITES_USER" "$PANEL_USER"
# Group of the rootless Docker socket; exists even with --no-docker so the
# panel unit's SupplementaryGroups always resolves.
getent group "$APPS_USER" >/dev/null || groupadd --system "$APPS_USER"
usermod -aG "$APPS_USER" "$PANEL_USER"
# Mail groups exist even with --no-mail, for the same reason.
getent group hpmail >/dev/null || groupadd --system hpmail
getent group vmail >/dev/null || groupadd --system vmail
# hpanel must never be able to escalate: no sudo membership, no sudoers entry.
for g in sudo wheel adm; do gpasswd -d "$PANEL_USER" "$g" >/dev/null 2>&1 || true; done

# ------------------------------------------------------------- directories
log "Directoare"
install -d -o root -g "$PANEL_USER" -m 0750 "$ETC"
install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0700 "$DATA_DIR" "$DATA_DIR/run" "$OLS_CONF" "$OLS_CONF/vhosts" "$SSL_DIR"
install -d -o "$PANEL_USER" -g "$SITES_USER" -m 2750 "$SITES_ROOT"
install -d -o "$PANEL_USER" -g "$SITES_USER" -m 2750 "$SRV_DIR" "$SRV_DIR/acme" "$SRV_DIR/acme/.well-known" "$SRV_DIR/acme/.well-known/acme-challenge"
install -d -o "$PANEL_USER" -g "$SITES_USER" -m 2750 "$SRV_DIR/cron"
install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0755 "$PHP_INI_DIR"
install -d -o root -g root -m 0755 "$PAGE_CACHE_DIR"
install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0700 /var/backups/hpanel
install -d -o root -g root -m 0755 "$BIN_DIR"
install -d -o root -g "$PANEL_USER" -m 0750 /var/lib/hpanel-state   # root-written status, read by the panel
touch "$DATA_DIR/run/ols-reload"; chown "$PANEL_USER:$PANEL_USER" "$DATA_DIR/run/ols-reload"

build_panel

log "Certificat self-signed temporar pentru :443"
if [[ ! -f "$SSL_DIR/default.crt" ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=$HOSTNAME_PANEL" -keyout "$SSL_DIR/default.key" -out "$SSL_DIR/default.crt" 2>/dev/null
  chown "$PANEL_USER:$PANEL_USER" "$SSL_DIR/default.key" "$SSL_DIR/default.crt"
  chmod 0600 "$SSL_DIR/default.key"
fi

# --------------------------------------------------------------------- OLS
log "OpenLiteSpeed: utilizator $SITES_USER și include pentru configurația panelului"
HTTPD="$LSWS/conf/httpd_config.conf"
[[ -f "$HTTPD.hpanel-orig" ]] || cp "$HTTPD" "$HTTPD.hpanel-orig"
OLD_GROUP="$(awk '$1=="group"{print $2}' "$HTTPD")"
[[ -f "$OLS_CONF/main.conf" ]] || { echo "# rendered by hpanel" > "$OLS_CONF/main.conf"; chown "$PANEL_USER:$PANEL_USER" "$OLS_CONF/main.conf"; }
# Removes listeners already bound to :80/:443, sets user/group, adds the include.
"$BIN_DIR/hpanel" ols-prepare "$HTTPD" "$SITES_USER" "$OLS_CONF/main.conf"
# The stock config points at the PHP that came with OLS.
sed -i -E "s#^(\s*path\s+)(\\\$SERVER_ROOT/|$LSWS/)?lsphp[0-9]+/bin/lsphp\s*\$#\1$PHP_BIN#" "$HTTPD"
# OLS's own dirs (cgid socket dir, admin tmp/logs) were made for the old group.
if [[ -n "$OLD_GROUP" && "$OLD_GROUP" != "$SITES_USER" ]]; then
  find "$LSWS" -xdev -group "$OLD_GROUP" -exec chgrp -h "$SITES_USER" {} + 2>/dev/null || true
fi
# Newer OLS runs request workers as a separate account: it must read site files.
WORKER_USER="$(awk '$1=="workerUser"{print $2}' "$HTTPD")"
[[ -n "$WORKER_USER" ]] && id "$WORKER_USER" >/dev/null 2>&1 && usermod -aG "$SITES_USER" "$WORKER_USER"

# Web log of all sites for the attack protection: written by the OLS workers,
# readable only by the panel (sites cannot read or forge it).
WEB_LOG_DIR=/var/log/hpanel-web
LOG_OWNER="$SITES_USER"
[[ -n "$WORKER_USER" ]] && id "$WORKER_USER" >/dev/null 2>&1 && LOG_OWNER="$WORKER_USER"
install -d -o "$LOG_OWNER" -g "$PANEL_USER" -m 2750 "$WEB_LOG_DIR"

# ----------------------------------------------------------------- MariaDB
log "MariaDB: cont dedicat panelului (fără FILE/SUPER/SHUTDOWN/PROCESS)"
DB_PASS_FILE="$ETC/.mariadb"
if [[ ! -f "$DB_PASS_FILE" ]]; then
  DB_PASS="$(openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | head -c 32)"
  echo "$DB_PASS" > "$DB_PASS_FILE"; chmod 0600 "$DB_PASS_FILE"
else
  DB_PASS="$(cat "$DB_PASS_FILE")"
fi
# Rocky's package listens on every address (Ubuntu's only locally); the
# firewall closes the port, but nothing needs it open. Not changed on a
# server that had MariaDB before, or on updates.
if [[ $FAMILY == rhel && $INSTALLED == 0 && ! -e /etc/my.cnf.d/hpanel.cnf ]] && ! grep -qi '^pkg mariadb-server' "$ETC/preinstalled" 2>/dev/null; then
  printf '# hpanel: only programs on this server\n[mysqld]\nbind-address=127.0.0.1\n' >/etc/my.cnf.d/hpanel.cnf
fi
systemctl enable --now mariadb
DB_SOCK="$(mariadb -N -e 'SELECT @@socket')"
mariadb -e "CREATE USER IF NOT EXISTS 'hpanel'@'localhost' IDENTIFIED BY '$DB_PASS';
ALTER USER 'hpanel'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON *.* TO 'hpanel'@'localhost' WITH GRANT OPTION;
-- No server-level powers: FILE (read/write files as mysql), SUPER, SHUTDOWN, PROCESS.
REVOKE FILE, SUPER, SHUTDOWN, PROCESS ON *.* FROM 'hpanel'@'localhost';
DELETE FROM mysql.global_priv WHERE User='';
DROP DATABASE IF EXISTS test;
FLUSH PRIVILEGES;"
# The parts SUPER was split into (MariaDB 10.5+): the panel only needs
# database-level privileges, CREATE USER and SET USER (imports with DEFINER).
mariadb -e "REVOKE BINLOG ADMIN, BINLOG REPLAY, CONNECTION ADMIN, FEDERATED ADMIN, READ_ONLY ADMIN,
  REPLICATION MASTER ADMIN, REPLICATION SLAVE ADMIN, REPLICATION SLAVE, BINLOG MONITOR, SLAVE MONITOR,
  CREATE TABLESPACE, RELOAD ON *.* FROM 'hpanel'@'localhost'" 2>/dev/null \
  || warn "MariaDB veche: privilegiile administrative fine nu au putut fi revocate"

# -------------------------------------------------------------------- Mail
SMTP_ADDR="127.0.0.1:25"
EXIM_LOG=""
MAIL_PORTS=""
if [[ $WITH_MAIL == 1 ]]; then
  log "E-mail: Exim (SMTP, DKIM) + Dovecot (IMAP/POP3), căsuțe virtuale"
  if [[ $FAMILY == debian ]]; then
    pkg_install exim4-daemon-heavy dovecot-imapd dovecot-pop3d dovecot-lmtpd
    EXIM_SVC=exim4
  else
    pkg_install exim dovecot
    systemctl disable --now postfix 2>/dev/null || true
    alternatives --set mta /usr/sbin/sendmail.exim 2>/dev/null || true
    EXIM_SVC=exim
  fi
  ANTISPAM=0
  if [[ $WITH_ANTISPAM == 1 ]]; then
    log "Antispam: rspamd + Redis (doar pe 127.0.0.1)"
    if FAMILY="$FAMILY" bash "$REPO_DIR/install/mail/setup-antispam.sh"; then ANTISPAM=1
    else warn "rspamd nu a putut fi instalat: e-mailul merge fără antispam (vezi mesajele de mai sus)"; fi
  fi
  ANTISPAM="$ANTISPAM" HOSTNAME_PANEL="$HOSTNAME_PANEL" ADMIN_EMAIL="$EMAIL" PANEL_USER="$PANEL_USER" FAMILY="$FAMILY" \
    TLS_CERT="$SSL_DIR/default.crt" TLS_KEY="$SSL_DIR/default.key" MAIL_DIR="$MAIL_DIR" VMAIL_DIR="$VMAIL_DIR" \
    bash "$REPO_DIR/install/mail/setup-mail.sh"
  touch "$DATA_DIR/run/mail-reload"; chown "$PANEL_USER:$PANEL_USER" "$DATA_DIR/run/mail-reload"
  if command -v getenforce >/dev/null && [[ "$(getenforce)" != Disabled ]]; then
    # Exim and Dovecot are confined: label the panel-written files.
    semanage fcontext -a -t etc_t "$MAIL_DIR(/.*)?" 2>/dev/null || semanage fcontext -m -t etc_t "$MAIL_DIR(/.*)?"
    semanage fcontext -a -t cert_t "$MAIL_DIR/tls(/.*)?" 2>/dev/null || semanage fcontext -m -t cert_t "$MAIL_DIR/tls(/.*)?"
    semanage fcontext -a -t mail_spool_t "$VMAIL_DIR(/.*)?" 2>/dev/null || semanage fcontext -m -t mail_spool_t "$VMAIL_DIR(/.*)?"
    restorecon -R "$MAIL_DIR" "$VMAIL_DIR"
  fi
  # The attack protection reads Exim's log (failed logins, relay attempts).
  # An ACL, because on Debian the log belongs to the adm group.
  EXIM_LOG=/var/log/exim/main.log
  [[ $FAMILY == debian ]] && EXIM_LOG=/var/log/exim4/mainlog
  if [[ -d "$(dirname "$EXIM_LOG")" ]]; then
    setfacl -R -m "u:$PANEL_USER:rX" -m "d:u:$PANEL_USER:rX" "$(dirname "$EXIM_LOG")" || warn "jurnalul Exim nu poate fi citit de protecție"
  fi
  systemctl enable dovecot "$EXIM_SVC"
  # The panel of an older version may stop the unused Dovecot right now
  # ("Job canceled"): once more then.
  systemctl restart dovecot "$EXIM_SVC" || { sleep 3; systemctl restart dovecot "$EXIM_SVC"; }
  MAIL_PORTS="25,465,587,993,995"
  WEBMAIL=0
  if [[ $WITH_WEBMAIL == 1 ]]; then
    log "Webmail: SnappyMail (PHP ca utilizatorul $WEBMAIL_USER)"
    # gpgv checks the release's signature.
    command -v gpgv >/dev/null || { if [[ $FAMILY == debian ]]; then pkg_install gpgv; else pkg_install gnupg2; fi; } || true
    if PHP_BIN="$PHP_BIN" WEBMAIL_ROOT="$WEBMAIL_ROOT" WEBMAIL_DATA="$WEBMAIL_DATA" WEBMAIL_USER="$WEBMAIL_USER" \
       KEY_FILE="$ETC/webmail.key" DB_PASS_FILE="$ETC/webmail-db.pass" DB_SOCK="$DB_SOCK" \
       bash "$REPO_DIR/install/webmail/setup-webmail.sh"; then WEBMAIL=1
    elif [[ -L "$WEBMAIL_ROOT/snappymail" ]]; then
      WEBMAIL=1; warn "SnappyMail nu a putut fi actualizat: rămâne versiunea instalată (vezi mesajele de mai sus)"
    else warn "SnappyMail nu a putut fi instalat: e-mailul merge fără webmail (vezi mesajele de mai sus)"; fi
  fi
else
  log "Exim: SMTP local (doar 127.0.0.1 / ::1)"
  if [[ $FAMILY == debian ]]; then
    pkg_install exim4-daemon-light
    cat > /etc/exim4/update-exim4.conf.conf <<EXIM
dc_eximconfig_configtype='internet'
dc_other_hostnames='$HOSTNAME_PANEL'
dc_local_interfaces='127.0.0.1 ; ::1'
dc_readhost=''
dc_relay_domains=''
dc_minimaldns='false'
dc_relay_nets=''
dc_smarthost=''
CFILEMODE='644'
dc_use_split_config='false'
dc_hide_mailname=''
dc_mailname_in_oh='true'
dc_localdelivery='mail_spool'
EXIM
    echo "$HOSTNAME_PANEL" > /etc/mailname
    update-exim4.conf
    systemctl enable --now exim4 && systemctl restart exim4
  elif pkg_install exim; then
    systemctl disable --now postfix 2>/dev/null || true
    EXIM_CONF=/etc/exim/exim.conf
    sed -i -E 's/^(\s*)(primary_hostname|local_interfaces)(\s*=)/\1# hpanel: \2\3/' "$EXIM_CONF"
    sed -i "1i # hpanel: local SMTP only\nprimary_hostname = $HOSTNAME_PANEL\nlocal_interfaces = <; 127.0.0.1 ; ::1\n" "$EXIM_CONF"
    alternatives --set mta /usr/sbin/sendmail.exim 2>/dev/null || true
    systemctl enable --now exim && systemctl restart exim
  else
    warn "exim nu e disponibil (EPEL); notificările pe e-mail rămân dezactivate"
    SMTP_ADDR=""
  fi
fi

# ------------------------------------------------------------------ acme.sh
log "acme.sh (instalat și rulat ca $PANEL_USER)"
ACME_HOME="$DATA_DIR/acme"
as_panel() { runuser -u "$PANEL_USER" -- env HOME="$DATA_DIR" "$@"; }
if [[ ! -x "$ACME_HOME/acme.sh" ]]; then
  TMP="$(mktemp -d)"; chmod 0755 "$TMP"
  git clone --depth 1 https://github.com/acmesh-official/acme.sh.git "$TMP/acme.sh"
  chown -R "$PANEL_USER:$PANEL_USER" "$TMP"
  (cd "$TMP/acme.sh" && as_panel ./acme.sh --install --home "$ACME_HOME" --config-home "$ACME_HOME/data" --accountemail "$EMAIL")
  rm -rf "$TMP"
fi
as_panel "$ACME_HOME/acme.sh" --home "$ACME_HOME" --config-home "$ACME_HOME/data" --set-default-ca --server letsencrypt
as_panel "$ACME_HOME/acme.sh" --home "$ACME_HOME" --config-home "$ACME_HOME/data" --register-account -m "$EMAIL" || true

# ---------------------------------------------------- rootless Docker (apps)
# dockerd needs the iptables command and the kernel's xt modules. Rocky/RHEL 10
# installs neither by default: without them it exits with "failed to create NAT
# chain DOCKER". The modules must match the running kernel, and are loaded at
# boot because the rootless daemon can't load them.
docker_iptables() {
  local mods="nft_compat xt_addrtype xt_conntrack xt_MASQUERADE xt_nat xt_mark" pkg=iptables extra
  [[ $FAMILY == rhel ]] && pkg=iptables-nft
  if [[ $FAMILY == rhel ]] && ! modprobe -a $mods 2>/dev/null; then
    extra="kernel-modules-extra-$(uname -r)"
    if pkg_available "$extra"; then
      # Together: alone, iptables-nft pulls the modules of the newest kernel.
      pkg_install "$pkg" "$extra" || warn "$extra nu s-a instalat"
    elif pkg_available kernel-modules-extra; then
      pkg_install kernel kernel-modules-extra || warn "kernel-modules-extra nu s-a instalat"
    fi
    modprobe -a $mods 2>/dev/null || warn "Docker nu pornește fără modulele iptables ale kernelului $(uname -r): repornește serverul ca să ruleze kernelul nou"
  fi
  command -v iptables >/dev/null || pkg_install "$pkg" || warn "iptables nu s-a instalat: Docker nu va porni"
  if [[ $FAMILY == rhel ]]; then
    printf '%s\n' "# hpanel: iptables pentru Docker rootless" $mods > /etc/modules-load.d/hpanel-docker.conf
  fi
}
DOCKER_SOCK=""
if [[ $WITH_DOCKER == 1 ]]; then
  log "Docker rootless pentru aplicații Node.js/Docker (utilizator $APPS_USER)"
  if ! command -v dockerd-rootless.sh >/dev/null; then
    if [[ $FAMILY == debian ]]; then
      install -m 0755 -d /etc/apt/keyrings
      curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
      echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID ${VERSION_CODENAME} stable" \
        > /etc/apt/sources.list.d/docker.list
      apt-get update -q
    else
      dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo
    fi
    pkg_install docker-ce docker-ce-cli containerd.io docker-ce-rootless-extras
  fi
  docker_iptables
  # Compose and buildx: Docker sites built from Git (compose.yaml / Dockerfile).
  command -v docker >/dev/null && ! docker compose version >/dev/null 2>&1 && \
    { pkg_install docker-compose-plugin docker-buildx-plugin || warn "docker compose nu s-a instalat: site-urile Docker din Git cu compose nu vor merge"; }
  # The rootful daemon is not used by hpanel.
  systemctl disable --now docker.service docker.socket 2>/dev/null || true

  id "$APPS_USER" >/dev/null 2>&1 || useradd --system --gid "$APPS_USER" --home-dir "$APPS_HOME" --create-home --shell "$NOLOGIN" "$APPS_USER"
  # A directory that was there before the user (left by an older install) is
  # not taken over by useradd, and Docker could not start.
  chown "$APPS_USER:$APPS_USER" "$APPS_HOME"
  [[ -d "$APPS_HOME/docker" && ! -L "$APPS_HOME/docker" && $(stat -c %u "$APPS_HOME/docker") == 0 ]] && chown "$APPS_USER:$APPS_USER" "$APPS_HOME/docker"
  chmod 0700 "$APPS_HOME"
  # App containers bind-mount site dirs (group hpsites); the panel talks to
  # the rootless daemon socket (group hpapps).
  usermod -aG "$SITES_USER" "$APPS_USER"
  grep -q "^$APPS_USER:" /etc/subuid || echo "$APPS_USER:300000:65536" >> /etc/subuid
  grep -q "^$APPS_USER:" /etc/subgid || echo "$APPS_USER:300000:65536" >> /etc/subgid

  # With cgroup v2 rootless Docker asks systemd for each container's cgroup,
  # through the session bus of its user. hpapps never logs in, so without
  # lingering there is no such session and no container starts ("open
  # /sys/fs/cgroup/user.slice/user-N.slice/cgroup.controllers").
  loginctl enable-linger "$APPS_USER" || warn "loginctl enable-linger $APPS_USER a eșuat: aplicațiile Docker/Node.js nu vor porni"
  APPS_UID="$(id -u "$APPS_USER")"
  DOCKER_DROPIN=/etc/systemd/system/hpapps-docker.service.d/hpanel-session.conf
  install -d -m 0755 "$(dirname "$DOCKER_DROPIN")"
  cat > "$DOCKER_DROPIN.new" <<DROPIN
# Written by install.sh: the session of $APPS_USER, for the containers' cgroups.
[Unit]
Wants=user@$APPS_UID.service
After=user@$APPS_UID.service

[Service]
Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$APPS_UID/bus
DROPIN
  DOCKER_RESTART=0 SESSION_RESTART=0
  cmp -s "$DOCKER_DROPIN.new" "$DOCKER_DROPIN" || DOCKER_RESTART=1
  mv "$DOCKER_DROPIN.new" "$DOCKER_DROPIN"
  # The limits that a project asks for (cpus, memory) work only with the
  # cgroup controllers that systemd hands to that session; without "cpu",
  # Docker refuses the container. The weight makes systemd turn the controller
  # on for the session's slice before Docker looks; 100 is the default one.
  APPS_CGROUPS="$(
    printf '/etc/systemd/system/user@%s.service.d/hpanel-cgroups.conf\t[Service]\\nDelegate=cpu cpuset io memory pids\\n\n' "$APPS_UID"
    printf '/etc/systemd/system/user-%s.slice.d/hpanel-cgroups.conf\t[Slice]\\nCPUWeight=100\\n\n' "$APPS_UID")"
  while IFS=$'\t' read -r f text; do
    install -d -m 0755 "$(dirname "$f")"
    printf '%b' "$text" | cmp -s - "$f" && continue
    printf '%b' "$text" > "$f"
    DOCKER_RESTART=1 SESSION_RESTART=1
  done <<< "$APPS_CGROUPS"

  # Ubuntu 24.04+ restricts unprivileged user namespaces through AppArmor.
  if [[ -d /etc/apparmor.d ]] && [[ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == 1 ]]; then
    cat > /etc/apparmor.d/usr.bin.rootlesskit <<'AA'
abi <abi/4.0>,
include <tunables/global>

"/usr/bin/rootlesskit" flags=(unconfined) {
  userns,
  include if exists <local/usr.bin.rootlesskit>
}
AA
    systemctl restart apparmor.service || true
  fi
  DOCKER_SOCK=/run/hpapps/docker.sock
fi

# --------------------------------------------------------------- antivirus
CLAMD_ADDR=""
clam_rc=0
MALDET=0
if [[ $WITH_AV == 1 ]]; then
  MEM_MB="$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)"
  if (( MEM_MB < 1900 )); then
    warn "antivirus sărit: ClamAV are nevoie de ~1 GB RAM, serverul are ${MEM_MB} MB"
  else
    log "Antivirus: ClamAV pentru fișierele încărcate (prioritate minimă)"
    FAMILY="$FAMILY" bash "$REPO_DIR/install/antivirus/setup-clamav.sh" || clam_rc=$?
    case $clam_rc in
      0) CLAMD_ADDR="127.0.0.1:3310" ;;
      3) warn "semnăturile ClamAV nu s-au putut descărca acum (clamav.net limitează descărcările): scanarea încărcărilor pornește singură când ajung" ;;
      *) warn "ClamAV nu a putut fi instalat: încărcările nu sunt scanate" ;;
    esac
  fi
  # LMD after ClamAV: it links its signatures into ClamAV's database. It
  # needs little RAM, so it is installed on small servers too.
  log "Antivirus: Linux Malware Detect pentru fișierele site-urilor"
  if FAMILY="$FAMILY" PANEL_USER="$PANEL_USER" bash "$REPO_DIR/install/antivirus/setup-maldet.sh"; then MALDET=1
  else warn "Linux Malware Detect nu a putut fi instalat: site-urile nu sunt scanate periodic"; fi
fi

# --------------------------------------------------------------- postgresql
PG_DSN=""
if [[ $WITH_PG == 1 ]]; then
  log "PostgreSQL (doar localhost)"
  if FAMILY="$FAMILY" PASS_FILE="$ETC/.postgres" bash "$REPO_DIR/install/postgres/setup-postgres.sh"; then
    PG_DSN="postgres://hpanel:$(cat "$ETC/.postgres")@127.0.0.1:5432/postgres?sslmode=disable"
  else warn "PostgreSQL nu a putut fi instalat: site-urile au doar MariaDB"; fi
fi

# ----------------------------------------------- phpMyAdmin and pgAdmin
PMA_ON=""
PMA_SECRET=""
if [[ $WITH_PMA == 1 ]]; then
  log "phpMyAdmin (PHP ca utilizatorul $PMA_USER, doar prin panel)"
  if PHP_BIN="$PHP_BIN" PMA_ROOT="$PMA_ROOT" PMA_DATA="$PMA_DATA" PMA_USER="$PMA_USER" SECRET_FILE="$ETC/phpmyadmin.key" DB_SOCK="$DB_SOCK" \
     bash "$REPO_DIR/install/phpmyadmin/setup-phpmyadmin.sh"; then
    PMA_ON="$PMA_ROOT"; PMA_SECRET="$(cat "$ETC/phpmyadmin.key")"
  else warn "phpMyAdmin nu a putut fi instalat (vezi mesajele de mai sus)"; fi
fi
PGA_SOCK=""
PGA_FULL=""
if [[ $WITH_PGADMIN == 1 && -n "$PG_DSN" ]]; then
  log "pgAdmin 4 (doar prin panel; pornește la cerere)"
  if FAMILY="$FAMILY" REPO_DIR="$REPO_DIR" PGA_ROOT="$PGA_ROOT" PGA_DATA="$PGA_DATA" PGA_USER="$PGA_USER" \
     bash "$REPO_DIR/install/pgadmin/setup-pgadmin.sh"; then
    PGA_SOCK=/run/hpanel-pgadmin/pgadmin.sock
    # Temporary instances with all tools (10 minutes, one database each).
    PGA_FULL="$(printf ', "/run/hpanel-pgadmin/full-%s.sock"' 1 2 3 4)"; PGA_FULL="${PGA_FULL#, }"
  else warn "pgAdmin nu a putut fi instalat (vezi mesajele de mai sus)"; fi
fi

# ----------------------------------------------------------- Python sites
PY_ON=false
if [[ $WITH_PYTHON == 1 && $SITE_USERS == 1 ]]; then
  log "Python pentru site-uri (Django, Flask, FastAPI)"
  if FAMILY="$FAMILY" PY_ROOT="$PY_ROOT" PY_USER="$PY_USER" PY_VERSIONS="$PY_VERSIONS" bash "$REPO_DIR/install/python/setup-python.sh"; then PY_ON=true
  else warn "Python nu a putut fi instalat: site-urile Python nu sunt disponibile (vezi mesajele de mai sus)"; fi
elif [[ $WITH_PYTHON == 1 ]]; then
  warn "site-urile Python cer câte un utilizator Linux pe site: indisponibile cu --shared-sites-user"
fi

# ------------------------------------------------------------- Rust sites
RUST_ON=false
if [[ $WITH_RUST == 1 && $SITE_USERS == 1 ]]; then
  log "Rust pentru site-uri (Axum, Actix, Rocket)"
  if FAMILY="$FAMILY" RUST_ROOT="$RUST_ROOT" RUST_USER="$RUST_USER" bash "$REPO_DIR/install/rust/setup-rust.sh"; then RUST_ON=true
  else warn "Rust nu a putut fi instalat: site-urile Rust nu sunt disponibile (vezi mesajele de mai sus)"; fi
elif [[ $WITH_RUST == 1 ]]; then
  warn "site-urile Rust cer câte un utilizator Linux pe site: indisponibile cu --shared-sites-user"
fi
APPS_ON=false   # hpanel-python.service runs both kinds
[[ $PY_ON == true || $RUST_ON == true ]] && APPS_ON=true

# ---------------------------------------------------------------- local DNS
DNS_DIR=""
if [[ $WITH_DNS == 1 ]]; then
  log "DNS local (BIND, doar autoritar; pornește la prima zonă)"
  if FAMILY="$FAMILY" bash "$REPO_DIR/install/dns/setup-bind.sh"; then
    DNS_DIR="$DATA_DIR/dns"
    install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0750 "$DNS_DIR"
    touch "$DATA_DIR/run/dns-reload"; chown "$PANEL_USER:$PANEL_USER" "$DATA_DIR/run/dns-reload"
  else warn "BIND nu a putut fi instalat: DNS-ul domeniilor rămâne la furnizorul lor"; fi
fi

# -------------------------------------------------------------- config file
log "Configurație"
MAIL_CFG_DIR=""; [[ $WITH_MAIL == 1 ]] && MAIL_CFG_DIR="$MAIL_DIR"
WM_ROOT=""; [[ $WITH_MAIL == 1 && ${WEBMAIL:-0} == 1 ]] && WM_ROOT="$WEBMAIL_ROOT"
PUBLIC_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1)"
cat > "$ETC/config.json" <<JSON
{
  "listen": "127.0.0.1:8090",
  "hostname": "$HOSTNAME_PANEL",
  "public_ip": "$PUBLIC_IP",
  "data_dir": "$DATA_DIR",
  "sites_root": "$( [[ $SITE_USERS == 1 ]] && echo /home || echo "$SITES_ROOT" )",
  "site_users": $( [[ $SITE_USERS == 1 ]] && echo true || echo false ),
  "sites_group": "$SITES_USER",
  "ols": {
    "conf_dir": "$OLS_CONF",
    "reload_trigger": "$DATA_DIR/run/ols-reload",
    "challenge_dir": "$SRV_DIR/acme/.well-known/acme-challenge",
    "page_cache_dir": "$PAGE_CACHE_DIR",
    "ssl_dir": "$SSL_DIR",
    "default_cert": "$SSL_DIR/default.crt",
    "default_key": "$SSL_DIR/default.key"
  },
  "php": { "version": "$PHP_VERSION", "binary": "$PHP_BIN", "ini_dir": "$PHP_INI_DIR" },
  "mariadb": { "dsn": "hpanel:$DB_PASS@unix($DB_SOCK)/" },
  "acme": { "home": "$ACME_HOME", "email": "$EMAIL" },
  "smtp": { "addr": "$SMTP_ADDR", "from": "hpanel@$HOSTNAME_PANEL", "to": "$EMAIL" },
  "apps": { "docker_socket": "$DOCKER_SOCK" },
  "sftp": { "listen": ":$SFTP_PORT" },
  "cron": { "jobs_file": "$SRV_DIR/cron/jobs.json", "path_extra": "$(dirname "$PHP_BIN")" },
  "mail": { "dir": "$MAIL_CFG_DIR", "vmail_dir": "$VMAIL_DIR", "reload_trigger": "$DATA_DIR/run/mail-reload", "dkim_selector": "hpanel" },
  "webmail": { "root": "$WM_ROOT", "data": "$WEBMAIL_DATA", "user": "$WEBMAIL_USER" },
  "antivirus": { "clamd": "$CLAMD_ADDR" },
  "postgres": { "dsn": "$PG_DSN" },
  "dns": { "dir": "$DNS_DIR" },
  "python": { "enabled": $PY_ON },
  "rust": { "enabled": $RUST_ON },
  "phpmyadmin": { "root": "$PMA_ON", "data": "$PMA_DATA", "user": "$PMA_USER", "listen": "$PMA_LISTEN", "secret": "$PMA_SECRET" },
  "pgadmin": { "socket": "$PGA_SOCK", "full_sockets": [$PGA_FULL] },
  "shield": { "web_log": "$WEB_LOG_DIR/access.log", "exim_log": "$EXIM_LOG" }
}
JSON
chown root:"$PANEL_USER" "$ETC/config.json"; chmod 0640 "$ETC/config.json"

# Captcha keys for the login page (also editable in Settings). Kept on reinstall.
if [ ! -f "$ETC/hpanel.env" ]; then
  cat > "$ETC/hpanel.env" <<ENV
# Captcha la login: completează o pereche și repornește hpanel (systemctl restart hpanel).
# Turnstile are prioritate dacă ambele perechi sunt completate.
RECAPTCHA_SITE_KEY=${RECAPTCHA_SITE_KEY:-}
RECAPTCHA_SECRET=${RECAPTCHA_SECRET:-}
TURNSTILE_SITE_KEY=${TURNSTILE_SITE_KEY:-}
TURNSTILE_SECRET=${TURNSTILE_SECRET:-}
ENV
fi
chown root:"$PANEL_USER" "$ETC/hpanel.env"; chmod 0640 "$ETC/hpanel.env"

# ---------------------------------------------------------------- firewall
# Closed by default. Open to everyone: web (80, 443 + QUIC) and, with mail,
# the mail ports. SSH, SFTP and any other port: only from the IPs allowed in
# the panel (Firewall), applied by root through hpanel-firewall-apply.path.
log "Firewall"
SSH_P="${SSH_PORT:-$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | head -1 || true)}"   # fails without /run/sshd (Ubuntu's ssh.socket)
SSH_P="${SSH_P:-22}"
PUBLIC_TCP="80,443${MAIL_PORTS:+,$MAIL_PORTS}${OPEN_PORTS:+,$OPEN_PORTS}"
FW_PORTS="$PUBLIC_TCP (public), $SSH_P+$SFTP_PORT doar IP-uri permise"
if [[ $FIREWALL == auto ]]; then
  if systemctl is-active --quiet firewalld; then FIREWALL=firewalld; else FIREWALL=nftables; fi
fi
case "$FIREWALL" in
  firewalld|nftables)
    cat > "$ETC/firewall.json" <<FW
{"backend": "$FIREWALL", "public_tcp": [$PUBLIC_TCP], "public_udp": [443], "ssh_port": $SSH_P, "sftp_port": $SFTP_PORT}
FW
    chown root:"$PANEL_USER" "$ETC/firewall.json"; chmod 0640 "$ETC/firewall.json"
    install -m 0644 "$REPO_DIR/install/systemd/hpanel-firewall.service" "$REPO_DIR/install/systemd/hpanel-firewall-apply.service" \
      "$REPO_DIR/install/systemd/hpanel-firewall-apply.path" "$REPO_DIR/install/systemd/hpanel-shield.service" /etc/systemd/system/
    touch "$DATA_DIR/run/firewall-apply"; chown "$PANEL_USER:$PANEL_USER" "$DATA_DIR/run/firewall-apply" ;;
  none)
    warn "firewall neconfigurat (--firewall none)"
    rm -f "$ETC/firewall.json"
    systemctl disable --now hpanel-firewall-apply.path hpanel-firewall.service hpanel-shield.service 2>/dev/null || true
    nft delete table inet hpanel_shield 2>/dev/null || true ;;
  *) die "--firewall: auto|nftables|firewalld|none" ;;
esac

# ------------------------------------------------------------------ systemd
log "Unități systemd"
install -m 0644 "$REPO_DIR"/install/systemd/hpanel.service "$REPO_DIR"/install/systemd/hpanel-ols-reload.path \
  "$REPO_DIR"/install/systemd/hpanel-ols-reload.service "$REPO_DIR"/install/systemd/hpanel-cron.service \
  "$REPO_DIR"/install/systemd/hpanel-mail-reload.path "$REPO_DIR"/install/systemd/hpanel-mail-reload.service \
  "$REPO_DIR"/install/systemd/hpanel-services.path "$REPO_DIR"/install/systemd/hpanel-services.service \
  "$REPO_DIR"/install/systemd/hpanel-dns-apply.path "$REPO_DIR"/install/systemd/hpanel-dns-apply.service \
  "$REPO_DIR"/install/systemd/hpanel-siteusers.path "$REPO_DIR"/install/systemd/hpanel-siteusers.service \
  "$REPO_DIR"/install/systemd/hpanel-term.service /etc/systemd/system/
# Per-site users: root creates hp_<slug> and /home/<domain> on the panel's
# request (hpanel-siteusers.path); cron runs as root and starts each job as
# its site's user (never as root), so it gets only the capabilities for that.
install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0700 "$DATA_DIR/run/siteusers"
CRON_DROPIN=/etc/systemd/system/hpanel-cron.service.d/siteusers.conf
if [[ $SITE_USERS == 1 ]]; then
  install -d /etc/systemd/system/hpanel-cron.service.d
  cat >"$CRON_DROPIN" <<'UNIT'
[Service]
# Empty = root; a literal User=root makes systemd 255 (Ubuntu 24.04) drop CAP_SETUID.
User=
Group=
ExecStart=
ExecStart=/opt/hpanel/bin/hpanel cron-daemon -jobs /srv/hpanel/cron/jobs.json -root /home
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_KILL CAP_DAC_READ_SEARCH
ReadWritePaths=
ReadWritePaths=/home
UNIT
else
  rm -f "$CRON_DROPIN"
fi
# Service requests from the panel (Servicii page): written by the panel,
# read and emptied by root (hpanel-services.service).
install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0700 "$DATA_DIR/run/services"
# Antivirus requests (scan now, restore/delete from LMD's quarantine) and the
# hourly scan, both run by root (hpanel malware-apply / malware-scan).
if [[ $MALDET == 1 ]]; then
  install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0700 "$DATA_DIR/run/malware"
  install -m 0644 "$REPO_DIR"/install/systemd/hpanel-malware.path "$REPO_DIR"/install/systemd/hpanel-malware.service \
    "$REPO_DIR"/install/systemd/hpanel-malware-scan.service "$REPO_DIR"/install/systemd/hpanel-malware-scan.timer /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now hpanel-malware.path hpanel-malware-scan.timer
elif [[ -f /etc/systemd/system/hpanel-malware.path ]]; then
  systemctl disable --now hpanel-malware.path hpanel-malware-scan.timer 2>/dev/null || true
fi
# Docker turned off from the panel (or automatically, when no site uses it) is
# disabled: an update leaves it so. The panel starts it when a site needs it.
DOCKER_OFF=0
[[ $WITH_DOCKER == 1 && "$(systemctl is-enabled hpapps-docker.service 2>/dev/null || true)" == disabled ]] && DOCKER_OFF=1
if [[ $WITH_DOCKER == 1 ]]; then
  cmp -s "$REPO_DIR"/install/systemd/hpapps-docker.service /etc/systemd/system/hpapps-docker.service || DOCKER_RESTART=1
  install -m 0644 "$REPO_DIR"/install/systemd/hpapps-docker.service /etc/systemd/system/
fi
# The distributions leave these stopped after a crash or when the kernel kills
# them for memory. A stop from the panel stays a stop.
for u in exim exim4 dovecot postgresql postgresql@ valkey valkey-server redis redis-server mariadb; do
  [[ -f "/usr/lib/systemd/system/$u.service" ]] || continue
  [[ $u == postgresql && $FAMILY == debian ]] && continue   # only starts postgresql@
  install -d "/etc/systemd/system/$u.service.d"
  printf '# hpanel\n[Unit]\nStartLimitIntervalSec=0\n[Service]\nRestart=on-failure\nRestartSec=10\n' > "/etc/systemd/system/$u.service.d/hpanel-restart.conf"
done
systemctl daemon-reload
systemctl enable --now hpanel-ols-reload.path
systemctl enable --now hpanel-services.path
[[ $clam_rc != 3 ]] || systemctl start hpanel-clamav-late.path
if [[ $WITH_MAIL == 1 ]]; then
  systemctl enable --now hpanel-mail-reload.path
  systemctl start hpanel-mail-reload.service || true   # certificates of the mail domains
fi
[[ -n $DNS_DIR ]] && systemctl enable --now hpanel-dns-apply.path
if [[ -n $PGA_SOCK ]]; then
  install -m 0644 "$REPO_DIR"/install/systemd/hpanel-pgadmin.socket "$REPO_DIR"/install/systemd/hpanel-pgadmin.service \
    "$REPO_DIR"/install/systemd/hpanel-pgadmin-full@.socket "$REPO_DIR"/install/systemd/hpanel-pgadmin-full@.service /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now hpanel-pgadmin.socket hpanel-pgadmin-full@{1,2,3,4}.socket
elif [[ -f /etc/systemd/system/hpanel-pgadmin.socket ]]; then
  systemctl disable --now hpanel-pgadmin.socket hpanel-pgadmin.service hpanel-pgadmin-full@{1,2,3,4}.{socket,service} 2>/dev/null || true
fi
if [[ $APPS_ON == true ]]; then
  install -m 0644 "$REPO_DIR"/install/systemd/hpanel-python.service /etc/systemd/system/
  systemctl daemon-reload
elif [[ -f /etc/systemd/system/hpanel-python.service ]]; then
  systemctl disable --now hpanel-python.service 2>/dev/null || true
fi
if [[ $SITE_USERS == 1 ]]; then
  systemctl enable --now hpanel-siteusers.path
  systemctl enable hpanel-term.service; systemctl restart hpanel-term.service  # web terminal, new binary on update
else
  systemctl disable --now hpanel-siteusers.path hpanel-term.service 2>/dev/null || true
fi
if [[ $WITH_DOCKER == 1 && $DOCKER_OFF == 1 ]]; then
  log "Docker rootless e oprit din panel: rămâne oprit"
  if [[ $SESSION_RESTART == 1 ]]; then systemctl restart "user@$APPS_UID.service" || true; fi
elif [[ $WITH_DOCKER == 1 ]]; then
  systemctl daemon-reload
  # A daemon with older settings may be unable to start containers or refuse
  # the panel: restart it once (its containers come back by themselves).
  if [[ $DOCKER_RESTART == 1 ]]; then systemctl stop hpapps-docker.service 2>/dev/null || true; fi
  if [[ $SESSION_RESTART == 1 ]]; then systemctl restart "user@$APPS_UID.service" || true; fi
  systemctl enable --now hpapps-docker.service || true
  for _ in $(seq 1 30); do [[ -S $DOCKER_SOCK ]] && break; sleep 1; done
  [[ -S $DOCKER_SOCK ]] || warn "Docker rootless nu a pornit: journalctl -u hpapps-docker"
fi

# ------------------------------------------------------------- auto-update
log "Actualizare automată"
# Arguments for re-runs by install/update.sh (root only).
UPD_ARGS=(--hostname "$HOSTNAME_PANEL" --email "$EMAIL" --sftp-port "$SFTP_PORT" --firewall "$FIREWALL")
[[ -n "$SSH_PORT" ]] && UPD_ARGS+=(--ssh-port "$SSH_PORT")
[[ -n "$OPEN_PORTS" ]] && UPD_ARGS+=(--open-ports "$OPEN_PORTS")
[[ $WITH_DOCKER == 0 ]] && UPD_ARGS+=(--no-docker)
[[ $WITH_MAIL == 0 ]] && UPD_ARGS+=(--no-mail)
[[ $AUTO_UPDATE == 0 ]] && UPD_ARGS+=(--no-auto-update)
[[ -n "$UPDATE_REPO" ]] && UPD_ARGS+=(--update-repo "$UPDATE_REPO")
[[ -n "$PHP_EXTRA" ]] && UPD_ARGS+=(--php-extra "$PHP_EXTRA")
[[ $WITH_ANTISPAM == 0 ]] && UPD_ARGS+=(--no-antispam)
[[ $WITH_WEBMAIL == 0 ]] && UPD_ARGS+=(--no-webmail)
[[ $WITH_AV == 0 ]] && UPD_ARGS+=(--no-antivirus)
[[ $WITH_PG == 0 ]] && UPD_ARGS+=(--no-postgres)
[[ $WITH_DNS == 0 ]] && UPD_ARGS+=(--no-dns)
[[ $WITH_PMA == 0 ]] && UPD_ARGS+=(--no-phpmyadmin)
[[ $WITH_PGADMIN == 0 ]] && UPD_ARGS+=(--no-pgadmin)
[[ $WITH_PYTHON == 0 ]] && UPD_ARGS+=(--no-python)
[[ $WITH_RUST == 0 ]] && UPD_ARGS+=(--no-rust)
[[ -n "$PY_VERSIONS" ]] && UPD_ARGS+=(--python "$PY_VERSIONS")
[[ $SITE_USERS == 0 ]] && UPD_ARGS+=(--shared-sites-user)
( umask 077; printf 'ARGS=(%s)\n' "$(printf '%q ' "${UPD_ARGS[@]}")" > "$ETC/install.args" )
chown root:root "$ETC/install.args"; chmod 0600 "$ETC/install.args"

# Root-owned source clone the updater builds from (hpanel cannot write it).
if [[ "$REPO_DIR" != "$SRC_DIR" ]]; then
  URL="$UPDATE_REPO"
  [[ -z "$URL" ]] && URL="$(git -C "$REPO_DIR" remote get-url origin 2>/dev/null || true)"
  [[ -z "$URL" ]] && URL="https://github.com/vadikonline1/shared-hosting"
  install -d -o root -g root -m 0755 "$(dirname "$SRC_DIR")"
  if [[ -d "$SRC_DIR/.git" ]]; then
    git -C "$SRC_DIR" remote set-url origin "$URL"
  else
    rm -rf "$SRC_DIR"
    git clone -q --branch main "$URL" "$SRC_DIR" || warn "nu am putut clona $URL: actualizarea automată nu va merge"
  fi
  # Start from the commit being installed, so the first check sees what is new.
  HEAD_NOW="$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || true)"
  if [[ -n "$HEAD_NOW" && -d "$SRC_DIR/.git" ]] && git -C "$SRC_DIR" cat-file -e "$HEAD_NOW^{commit}" 2>/dev/null; then
    git -C "$SRC_DIR" reset -q --hard "$HEAD_NOW"
  fi
  chown -R root:root "$SRC_DIR" 2>/dev/null || true
  chmod -R go-w "$SRC_DIR" 2>/dev/null || true
fi
# Complete removal (Setări -> Ștergere), after a code sent by root.
install -o root -g root -m 0700 "$REPO_DIR/install/uninstall.sh" "$BIN_DIR/hpanel-uninstall"
install -d -o "$PANEL_USER" -g "$PANEL_USER" -m 0700 "$DATA_DIR/run/uninstall"
install -m 0644 "$REPO_DIR"/install/systemd/hpanel-uninstall-request.path "$REPO_DIR"/install/systemd/hpanel-uninstall-request.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now hpanel-uninstall-request.path
touch "$DATA_DIR/run/update-trigger"; chown "$PANEL_USER:$PANEL_USER" "$DATA_DIR/run/update-trigger"
install -m 0644 "$REPO_DIR"/install/systemd/hpanel-update.service "$REPO_DIR"/install/systemd/hpanel-update.timer \
  "$REPO_DIR"/install/systemd/hpanel-update.path /etc/systemd/system/
systemctl daemon-reload
if [[ $AUTO_UPDATE == 1 && -x "$SRC_DIR/install/update.sh" ]]; then
  systemctl enable --now hpanel-update.timer hpanel-update.path
  echo "verificare la fiecare oră din $(git -C "$SRC_DIR" remote get-url origin) (main)"
else
  systemctl disable --now hpanel-update.timer hpanel-update.path 2>/dev/null || true
  echo "dezactivată"
fi

# ------------------------------------------- certificates in the sites' files
[[ -f "$DATA_DIR/run/cert-scan-request" ]] || install -o "$PANEL_USER" -g "$PANEL_USER" -m 0640 /dev/null "$DATA_DIR/run/cert-scan-request"
install -m 0644 "$REPO_DIR"/install/systemd/hpanel-cert-scan.service "$REPO_DIR"/install/systemd/hpanel-cert-scan.timer \
  "$REPO_DIR"/install/systemd/hpanel-cert-scan.path /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now hpanel-cert-scan.timer hpanel-cert-scan.path
systemctl start --no-block hpanel-cert-scan.service   # first report

# ------------------------------------------------- security updates (system)
log "Actualizări de securitate ale sistemului"
if [[ $FAMILY == debian ]]; then
  pkg_install unattended-upgrades needrestart
  install -m 0644 "$REPO_DIR"/install/osupdate/99hpanel-os-update /etc/apt/apt.conf.d/99hpanel-os-update
fi
# Emptied by nobody: root only compares it with the last request it handled.
[[ -f "$DATA_DIR/run/os-update-request" ]] || install -o "$PANEL_USER" -g "$PANEL_USER" -m 0640 /dev/null "$DATA_DIR/run/os-update-request"
install -m 0644 "$REPO_DIR"/install/systemd/hpanel-os-update.service "$REPO_DIR"/install/systemd/hpanel-os-update.timer \
  "$REPO_DIR"/install/systemd/hpanel-os-update.path /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now hpanel-os-update.timer hpanel-os-update.path
systemctl start --no-block hpanel-os-update.service   # first report, so the panel shows the card
echo "noaptea; ora și repornirea se aleg în panel → Setări → Sistem"

# SELinux (Rocky/RHEL): OLS and the panel run unconfined; site files only
# need the default home/var labels. Allow OLS to reach app upstreams.
if command -v getenforce >/dev/null && [[ "$(getenforce)" != Disabled ]]; then
  setsebool -P httpd_can_network_connect 1 2>/dev/null || true
  restorecon -R "$SITES_ROOT" "$SRV_DIR" "$PHP_INI_DIR" "$DATA_DIR" "$BIN_DIR" 2>/dev/null || true
fi

log "Cont de administrator"
ADMIN_PASS=""
if [[ ! -f "$DATA_DIR/panel.db" ]]; then
  if [[ -n "$ADMIN_HASH" ]]; then
    printf '%s\n' "$ADMIN_HASH" | runuser -u "$PANEL_USER" -- "$BIN_DIR/hpanel" -config "$ETC/config.json" admin-hash admin
    ADMIN_PASS="cea aleasă în pagina de configurare"
  else
    ADMIN_PASS="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 20)"
    printf '%s\n' "$ADMIN_PASS" | runuser -u "$PANEL_USER" -- "$BIN_DIR/hpanel" -config "$ETC/config.json" admin admin
  fi
fi
rm -f "$ANSWERS"

if [[ -f "$ETC/firewall.json" ]]; then
  log "Firewall: IP-uri permise pentru SSH/SFTP"
  # Addresses the admin uses now: this SSH session, open SSH connections and
  # recent logins. Only on the first run; afterwards the panel decides.
  SEED_IPS="$( { SC="${SSH_CLIENT:-}"; echo "${SC%% *}"
                 ss -Htn state established "( sport = :$SSH_P )" 2>/dev/null | awk '{print $NF}' | sed -E 's/^\[?(.*)\]?:[0-9]+$/\1/; s/\]$//'
                 last -i -w -n 50 2>/dev/null | awk '$3 ~ /^[0-9a-fA-F.:]+$/ && $3 != "0.0.0.0" {print $3}'
               } | { grep -v '^$' || true; } | sort -u | head -20 | tr '\n' ' ')"
  # shellcheck disable=SC2086
  runuser -u "$PANEL_USER" -- "$BIN_DIR/hpanel" -config "$ETC/config.json" firewall-seed $SEED_IPS
  systemctl daemon-reload
  systemctl enable hpanel-firewall.service
  systemctl restart hpanel-firewall.service || warn "firewall: vezi journalctl -u hpanel-firewall"
  systemctl enable --now hpanel-firewall-apply.path
  systemctl enable hpanel-shield.service
  systemctl restart hpanel-shield.service || warn "protecție: vezi journalctl -u hpanel-shield"
  [[ -z "${SEED_IPS// /}" ]] && warn "nu am găsit IP-ul tău: SSH ($SSH_P) și SFTP ($SFTP_PORT) sunt închise pentru toți. Adaugă IP-ul din panel → Firewall."
fi

log "Pornire"
# Stop OLS before its directory goes: the PID file is in there, and without it
# an instance that was reloaded since its start would stay and hold the ports.
systemctl stop lsws 2>/dev/null || true
for _ in $(seq 1 10); do pgrep -x litespeed >/dev/null || break; sleep 1; done
pkill -x litespeed 2>/dev/null && sleep 1 || true
pkill -KILL -x litespeed 2>/dev/null || true
# PHP processes outlive the web server. The ones started by earlier versions of
# the panel never stopped by themselves, not even when no site used them any more.
for p in $(pgrep -x lsphp || true); do
  if grep -qz '^LSAPI_AVOID_FORK=' "/proc/$p/environ" 2>/dev/null; then kill "$p" 2>/dev/null || true; fi
done
rm -rf /tmp/lshttpd   # recreated by OLS for the new worker user
systemctl enable lsws 2>/dev/null || systemctl enable lshttpd   # lsws is an alias, which some systemd versions refuse
systemctl restart lsws
systemctl enable hpanel
systemctl restart hpanel   # also picks up a new binary when the installer is re-run to update
systemctl enable hpanel-cron
systemctl restart hpanel-cron
if [[ $APPS_ON == true ]]; then
  systemctl enable hpanel-python
  systemctl restart hpanel-python   # new binary on update; the sites restart with it
fi
sleep 2
# The panel wrote the OLS config at start. Its own reload request is lost when
# a daemon-reload (systemctl enable above) runs at the same moment.
systemctl start hpanel-ols-reload.service || warn "OpenLiteSpeed: vezi journalctl -u hpanel-ols-reload"
systemctl --no-pager --lines=0 status hpanel || die "hpanel nu a pornit: journalctl -u hpanel"

# The old PHP that earlier versions of this installer let OLS bring in.
if PHP_USED="$(runuser -u "$PANEL_USER" -- "$BIN_DIR/hpanel" -config "$ETC/config.json" php-in-use)"; then
  PHP_PKG="$PHP_PKG" PHP_EXTRA="$PHP_EXTRA" PHP_USED="$PHP_USED" FAMILY="$FAMILY" LSWS="$LSWS" \
    bash "$REPO_DIR/install/php/ols-php.sh" clean || warn "PHP-ul vechi nu a putut fi scos"
fi

cat <<DONE

============================================================
 hpanel instalat ($PRETTY_NAME).

 Panel:      https://$HOSTNAME_PANEL sau https://$PUBLIC_IP   (certificat self-signed până
             apeși "Emite SSL pentru panel" în dashboard)
 Utilizator: admin
 Parolă:     ${ADMIN_PASS:-<neschimbată>}
 PHP:        $PHP_VERSION (patch-urile se instalează automat; altă versiune: --php-upgrade)
 Firewall:   $FIREWALL ($FW_PORTS)
 Protecție:  $( [[ $FIREWALL != none ]] && echo "atacurile și scanările sunt blocate automat (panel → Protecție)" || echo "nu (cere firewall)" )
 SFTP:       port $SFTP_PORT (conturi create din panel, per site)
 Actualizare: $( [[ $AUTO_UPDATE == 1 ]] && echo "automată din main, la fiecare oră (log: /var/log/hpanel-update.log)" || echo "dezactivată (--no-auto-update)" )
 Sistem:     actualizările de securitate se instalează noaptea (panel → Setări → Sistem, log: /var/log/hpanel-os-update.log)
 Antispam:   $( [[ $WITH_MAIL == 1 && ${ANTISPAM:-0} == 1 ]] && echo "rspamd (respinge la scor 15, marchează X-Spam-Flag de la 6)" || echo "nu" )
 Site-uri:   $( [[ $SITE_USERS == 1 ]] && echo "/home/<domeniu>, câte un utilizator Linux hp_<slug> pe site" || echo "$SITES_ROOT/<domeniu>, utilizator comun $SITES_USER" )
 DNS local:  $( [[ -n "$DNS_DIR" ]] && echo "BIND (pornește la prima zonă; port 53 deschis doar atunci)" || echo "nu" )
 Python:     $( [[ $PY_ON == true ]] && echo "da (site nou → Python; versiuni: $(ls "$PY_ROOT" | grep -E '^3\.[0-9]+$' | sort -Vr | paste -sd, -) și cea a distribuției)" || echo "nu" )
 Rust:       $( [[ $RUST_ON == true ]] && echo "da (site nou → Rust; $("$RUST_ROOT/current/bin/rustc" -V | cut -d" " -f1,2))" || echo "nu" )
 PostgreSQL: $( [[ -n "$PG_DSN" ]] && echo "da (127.0.0.1:5432, baze per site din panel)" || echo "nu" )
 phpMyAdmin: $( [[ -n "$PMA_ON" ]] && echo "da (site → Baze de date → phpMyAdmin)" || echo "nu" )
 pgAdmin:    $( [[ -n "$PGA_SOCK" ]] && echo "da (site → Baze de date → pgAdmin; pornește la cerere)" || echo "nu" )
 Antivirus:  $( [[ -n "$CLAMD_ADDR" ]] && echo "ClamAV (scanează fișierele încărcate din panel și SFTP)" || echo "fără ClamAV" )$( [[ $MALDET == 1 ]] && echo " + Linux Malware Detect (site-urile, din oră în oră)" )
 Webmail:    $( [[ -n "$WM_ROOT" ]] && echo "https://webmail.$HOSTNAME_PANEL (și webmail.<domeniu> pentru site-urile cu alias de panel; DNS A spre server)" || echo "nu" )
 E-mail:     $( [[ $WITH_MAIL == 1 ]] && echo "IMAP 993, POP3 995, SMTP 587/465 la $HOSTNAME_PANEL (activare per site din panel)" || echo "doar SMTP local (--no-mail)" )
             Setează PTR (reverse DNS) pentru IP-ul serverului la $HOSTNAME_PANEL.

 Ștergere completă: panel → Setări → Ștergere sau sudo $BIN_DIR/hpanel-uninstall (cod pe e-mail).

 De aici încolo nimic din hpanel nu rulează ca root.
 Resetare parolă (și 2FA): echo 'parolanoua123' | sudo -u hpanel $BIN_DIR/hpanel admin admin
============================================================
DONE
