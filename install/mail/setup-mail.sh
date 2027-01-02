#!/usr/bin/env bash
# hpanel: e-mail server setup (Exim + Dovecot, virtual mailboxes). Run as root
# by install/install.sh; kept separate so it can be tested on its own.
#
# Required environment: HOSTNAME_PANEL ADMIN_EMAIL PANEL_USER FAMILY (debian|rhel)
#   TLS_CERT TLS_KEY (initial certificate: the panel's self-signed one)
# Optional: MAIL_DIR (/var/lib/hpanel-mail) VMAIL_DIR (/var/vmail) DKIM_SELECTOR (hpanel)
#   ANTISPAM (1: rspamd is installed and Exim should ask it; see setup-antispam.sh)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${HOSTNAME_PANEL:?}" "${ADMIN_EMAIL:?}" "${PANEL_USER:?}" "${FAMILY:?}" "${TLS_CERT:?}" "${TLS_KEY:?}"
MAIL_DIR="${MAIL_DIR:-/var/lib/hpanel-mail}"
VMAIL_DIR="${VMAIL_DIR:-/var/vmail}"
DKIM_SELECTOR="${DKIM_SELECTOR:-hpanel}"
ANTISPAM_LINE="# antispam dezactivat"
if [[ "${ANTISPAM:-0}" == 1 ]]; then
  if [[ "$(exim -bV 2>/dev/null)" == *Content_Scanning* ]]; then ANTISPAM_LINE="HP_ANTISPAM = yes"
  else echo "ATENȚIE: Exim fără Content_Scanning: antispam dezactivat" >&2; fi
fi
NOLOGIN="$(command -v nologin || echo /sbin/nologin)"

if [[ $FAMILY == debian ]]; then
  EXIM_USER=Debian-exim; EXIM_CONF=/etc/exim4/exim4.conf; EXIM_SVC=exim4
else
  EXIM_USER=exim; EXIM_CONF=/etc/exim/exim.conf; EXIM_SVC=exim
fi
id "$EXIM_USER" >/dev/null 2>&1 || { echo "lipsește utilizatorul $EXIM_USER (exim nu e instalat?)" >&2; exit 1; }

# hpmail: read access to the panel's lookup files, DKIM keys and TLS key.
getent group hpmail >/dev/null || groupadd --system hpmail
getent group vmail >/dev/null || groupadd --system vmail
id vmail >/dev/null 2>&1 || useradd --system --gid vmail --home-dir "$VMAIL_DIR" --no-create-home --shell "$NOLOGIN" vmail
usermod -aG hpmail "$EXIM_USER"
id dovecot >/dev/null 2>&1 && usermod -aG hpmail dovecot
# The panel writes the lookup files and removes deleted mailboxes. In Exim's
# group it is an Exim admin: it lists the queue and delivers or deletes the
# mail held for quarantined sites (exim -bp / -Mt / -Mrm), without root.
usermod -aG hpmail,vmail "$PANEL_USER"
usermod -aG "$(id -gn "$EXIM_USER")" "$PANEL_USER"
VMAIL_UID="$(id -u vmail)"

install -d -o "$PANEL_USER" -g hpmail -m 2750 "$MAIL_DIR" "$MAIL_DIR/dkim" "$MAIL_DIR/tls"
for f in domains mailboxes aliases dkim_domains passwd outsites sendonly copies_cc copies_bcc tls_names webmail; do
  [[ -f "$MAIL_DIR/$f" ]] || install -o "$PANEL_USER" -g hpmail -m 0640 /dev/null "$MAIL_DIR/$f"
done
# Who gets local mail sent without a login. Everyone ("all") until the panel
# that logs in itself has started once and writes the administrator's address.
if [[ ! -f "$MAIL_DIR/noauth_to" ]]; then
  echo "all:" > "$MAIL_DIR/noauth_to"
  chown "$PANEL_USER:hpmail" "$MAIL_DIR/noauth_to"; chmod 0640 "$MAIL_DIR/noauth_to"
fi
if [[ ! -f "$MAIL_DIR/tls/cert.pem" ]]; then
  install -o "$PANEL_USER" -g hpmail -m 0640 "$TLS_CERT" "$MAIL_DIR/tls/cert.pem"
  install -o "$PANEL_USER" -g hpmail -m 0640 "$TLS_KEY" "$MAIL_DIR/tls/key.pem"
fi
# Mail store: vmail owns it, the panel (group vmail) can remove mailboxes.
install -d -o vmail -g vmail -m 2770 "$VMAIL_DIR"

# IPv6 may be disabled; Dovecot refuses to start on an unsupported "::".
LISTEN="*"; [[ -s /proc/net/if_inet6 ]] && LISTEN="*, ::"

render() {
  sed -e "s|@HOSTNAME@|$HOSTNAME_PANEL|g" -e "s|@MAILDIR@|$MAIL_DIR|g" -e "s|@VMAIL@|$VMAIL_DIR|g" \
      -e "s|@VMAIL_UID@|$VMAIL_UID|g" -e "s|@EXIM_USER@|$EXIM_USER|g" -e "s|@ADMIN_EMAIL@|$ADMIN_EMAIL|g" \
      -e "s|@DKIM_SELECTOR@|$DKIM_SELECTOR|g" -e "s|@LISTEN@|$LISTEN|g" -e "s|@ANTISPAM@|$ANTISPAM_LINE|g" "$1"
}

# ----------------------------------------------------------------- Exim
[[ -f "$EXIM_CONF" && ! -f "$EXIM_CONF.hpanel-orig" ]] && cp -p "$EXIM_CONF" "$EXIM_CONF.hpanel-orig"
render "$HERE/exim.conf" > "$EXIM_CONF.hpanel-new"
chmod 0644 "$EXIM_CONF.hpanel-new"
exim -C "$EXIM_CONF.hpanel-new" -bV >/dev/null || { echo "configurația Exim nu e validă" >&2; exit 1; }
mv "$EXIM_CONF.hpanel-new" "$EXIM_CONF"
[[ $FAMILY == debian ]] && echo "$HOSTNAME_PANEL" > /etc/mailname

# -------------------------------------------------------------- Dovecot
DV="$(dovecot --version | awk '{print $1}')"
case "$DV" in
  2.3.*) TPL=dovecot-2.3.conf ;;
  2.4.*|2.5.*) TPL=dovecot-2.4.conf ;;
  *) echo "versiune Dovecot nesuportată: $DV" >&2; exit 1 ;;
esac
DC=/etc/dovecot/dovecot.conf
[[ -f "$DC.hpanel-orig" ]] || cp -p "$DC" "$DC.hpanel-orig"
render "$HERE/$TPL" > "$DC.hpanel-new"
doveconf -c "$DC.hpanel-new" -n >/dev/null || { echo "configurația Dovecot nu e validă" >&2; exit 1; }
mv "$DC.hpanel-new" "$DC"; chmod 0644 "$DC"
echo "$DV" > "$MAIL_DIR/dovecot-version"; chown "$PANEL_USER:hpmail" "$MAIL_DIR/dovecot-version"
echo "Exim: $EXIM_CONF, Dovecot $DV: $DC"
