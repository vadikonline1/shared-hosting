# Plan pe etape

Fiecare etapă se termină cu ceva utilizabil pe un server real.

## Etapa 1: site-uri PHP/HTML, SSL, baze de date, file manager (acest PR)

- [x] Instalator unic ca root: OLS, ultimul lsphp, MariaDB, Exim local, acme.sh, utilizatori, firewall
- [x] Panel ca `hpanel`, fără sudo; reload OLS prin unitate systemd `.path`
- [x] Panel pe 443 la hostname-ul principal și la `panel.` / `admin.<domeniu>` pentru fiecare site
- [x] Site-uri PHP (versiunea implicită a serverului) și HTML static
- [x] SSL Let's Encrypt per site și pentru panel, reînnoire automată
- [x] Baze MariaDB + utilizator per site
- [x] File manager: listare, încărcare, descărcare, editare, redenumire, ștergere, chmod, director/fișier nou
- [ ] Test complet pe un VPS curat (Ubuntu 24.04) și corecturile care rezultă

## Etapa 2: Docker / Node.js, reverse proxy, Cloudflare DNS

- Aplicații Node.js și containere Docker. Docker rootless sub un utilizator dedicat (`hpapps`), ca regula „fără root” să rămână valabilă
- Tip de site „reverse proxy” (OLS → `127.0.0.1:<port>`), port alocat de panel
- Cloudflare: token API per cont, creare zonă/înregistrări la crearea site-ului, proxy on/off
- SSL wildcard prin DNS-01 Cloudflare (acme.sh `dns_cf`)

## Etapa 3: backup, cron, loguri, SSH/FTP

- Backup cu restic: local, S3 și Google Drive (prin rclone), programat și cu restaurare testată
- Cron jobs per site (în crontab-ul `hpsites`, prin panel)
- Vizualizare loguri OLS (access/error) și loguri PHP
- SFTP chroot per site. Necesită utilizatori de sistem, deci depinde de decizia din etapa 5

## Etapa 4: e-mail complet

- Căsuțe poștale: Exim + Dovecot, domenii virtuale (fără utilizatori de sistem)
- DKIM, SPF, DMARC generate și publicate automat în Cloudflare
- Antispam (rspamd), webmail opțional
- Atenție: necesită IP cu reputație bună și PTR setat la furnizor

## Etapa 5: întărire și izolare

- Opțional: helper root minim (`hpanel-priv`, declanșat prin `.path`) pentru utilizatori Linux per site, cu regex strict și jurnal de audit
- Validarea `main.conf` generat înainte de reload
- Revocarea privilegiului `FILE` și `SUPER` pentru contul MariaDB al panelului
- 2FA (TOTP) pentru admin, mai mulți administratori, utilizatori-client cu acces doar la site-urile lor
- Versiuni PHP multiple per site, `disable_functions` configurabil
