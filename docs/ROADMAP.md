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
- [x] Verificat cu OpenLiteSpeed real (stiva locală `deploy/dev`)
- [ ] Test complet pe un VPS curat (Ubuntu 24.04 și Rocky 9)

## Etapa 2: Docker / Node.js, reverse proxy, Cloudflare DNS, Rocky Linux

- [x] Rocky/Alma/RHEL 9–10 în instalator, firewall nftables (sau firewalld)
- [x] Aplicații Node.js și containere Docker pe Docker rootless (`hpapps`)
- [x] Site de tip reverse proxy, port alocat de panel, WebSocket
- [x] Cloudflare: token în Setări, A/AAAA automat, proxy on/off, ștergere doar a înregistrărilor proprii
- [x] SSL prin DNS-01 Cloudflare pentru site-urile din Cloudflare
- [x] Loguri: aplicație, erori și acces OLS (vizualizare în panel)
- [ ] Certificate wildcard (opțiune în UI)

## Etapa 3: backup, cron, loguri, SSH/FTP

- Backup cu restic: local, S3 și Google Drive (prin rclone), programat și cu restaurare testată
- Cron jobs per site (în crontab-ul `hpsites`, prin panel)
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
