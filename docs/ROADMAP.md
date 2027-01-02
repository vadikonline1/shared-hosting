# Plan pe etape

Fiecare etapă se termină cu ceva utilizabil pe un server real.

## Etapa 1: site-uri PHP/HTML, SSL, baze de date, file manager

- [x] Instalator unic ca root: OLS, ultimul lsphp, MariaDB, Exim local, acme.sh, utilizatori, firewall
- [x] Panel ca `hpanel`, fără sudo; reload OLS prin unitate systemd `.path`
- [x] Panel pe 443 la hostname-ul principal și la `panel.` / `admin.<domeniu>` pentru fiecare site
- [x] Site-uri PHP (versiunea implicită a serverului) și HTML static
- [x] SSL Let's Encrypt per site și pentru panel, reînnoire automată
- [x] ZeroSSL ca autoritate de rezervă, emitere automată când DNS-ul e corect (Setări → SSL)
- [x] Baze MariaDB + utilizator per site
- [x] File manager: listare, încărcare, descărcare, editare, redenumire, ștergere, chmod, director/fișier nou
- [x] Verificat cu OpenLiteSpeed real (stiva locală `deploy/dev`)
- [ ] Test complet pe un VPS curat (Ubuntu 24.04 și Rocky 9)

## Etapa 2: Docker / Node.js, reverse proxy, Cloudflare DNS, Rocky Linux

- [x] Rocky/Alma/RHEL 9–10 în instalator, firewall nftables (sau firewalld)
- [x] Aplicații Node.js și containere Docker pe Docker rootless (`hpapps`)
- [x] Site-uri Python (Django, Flask, FastAPI) fără Docker, ca utilizatorul site-ului, versiune per site (`--python`, `--no-python`)
- [x] Site-uri Rust (Axum, Actix, Rocket sau orice program care ascultă pe `$PORT`), compilate pe server ca utilizatorul site-ului (`--no-rust`)
- [x] Site de tip reverse proxy, port alocat de panel, WebSocket
- [x] Cloudflare: token în Setări, A/AAAA automat, proxy on/off, ștergere doar a înregistrărilor proprii
- [x] Sincronizare DNS în ambele sensuri între panel (și BIND) și Cloudflare, cu „Sincronizează tot”
- [x] Toate înregistrările DNS se pot modifica din panel, și cele automate, cu revenire la varianta panelului
- [x] Importul domeniilor din contul Cloudflare, cu lista schimbărilor înainte de confirmare
- [x] Reguli de securitate, cache și redirecționare în Cloudflare, în limitele planului Free
- [x] SSL prin DNS-01 Cloudflare pentru site-urile din Cloudflare
- [x] Loguri: aplicație, erori și acces OLS (vizualizare în panel)
- [x] Subdomenii și certificate wildcard (`*.<domeniu>`, din pagina site-ului; cere DNS în Cloudflare: înregistrare `*` + certificat DNS-01)

## Etapa 3: backup, cron, loguri, SFTP

- [x] Backup cu restic: local, S3 și Google Drive (prin rclone), fișiere + dump MariaDB, programat zilnic, retenție
- [x] Restaurare într-un director nou al site-ului (`restore-<data>/`) și import SQL din panel
- [x] Cron jobs per site, rulate de `hpanel-cron` ca `hpsites` (fără crontab de sistem), log în `logs/cron.log`
- [x] SFTP integrat în panel (port 2222), conturi virtuale per site, închise în directorul site-ului, fără shell
- [x] Verificat pe stiva locală: cron, SFTP cu cheie, backup + restaurare + import SQL
- [ ] Test real cu S3 și Google Drive

## Etapa 4: e-mail complet

- [x] Căsuțe IMAP/POP3: Exim + Dovecot, domenii virtuale (fără utilizatori de sistem), cotă per căsuță
- [x] Aliasuri și redirecționări (și spre adrese din afara serverului)
- [x] Trimitere autentificată pe 587/465, doar ca propria adresă, limită 300 de destinatari/oră
- [x] DKIM per domeniu; MX, SPF, DKIM și DMARC publicate automat în Cloudflare (fără a atinge înregistrări existente)
- [x] Fără autentificare se poate scrie doar administratorului; portul 25 spre exterior doar pentru Exim
- [x] DKIM și SPF și pentru numele panelului, ca Gmail să nu refuze alertele
- [x] Respingere la primire prin Spamhaus ZEN, fără relay deschis
- [x] Dovecot 2.3 (Ubuntu 24.04, Debian 12, Rocky 9/10) și 2.4 (Debian 13, Ubuntu 26.04)
- [x] Verificat local: primire, alias, trimitere 587/465, IMAP/POP3, cotă, semnătură DKIM validă
- [x] Antispam rspamd (repo oficial, cu pachetul distribuției ca rezervă), cu Redis/Valkey local. Respinge la scor 15, greylisting de la 4 și marchează `X-Spam-Flag` de la 6. `--no-antispam` îl oprește.
- [x] phpMyAdmin și pgAdmin 4 deschise din panel, fără a doua autentificare (`--no-phpmyadmin`, `--no-pgadmin`); acces complet 10 minute în pgAdmin (backup, restore, import/export, PSQL) după reconfirmare
- [x] Webmail SnappyMail (`webmail.<hostname>` și `webmail.<domeniu>`, PHP rulat ca `hpwebmail`, `--no-webmail`)
- Atenție: necesită IP cu reputație bună, PTR setat la furnizor și port 25 deschis spre exterior

## Etapa 5: întărire și izolare

- [x] 2FA (TOTP) cu cod QR și 8 coduri de rezervă, fără reutilizarea unui cod; resetare din linia de comandă (`hpanel admin`)
- [x] Captcha la login: Turnstile sau reCAPTCHA v2, chei din Setări sau din `/etc/hpanel/hpanel.env`, dezactivare din CLI (`hpanel captcha-off`)
- [x] Actualizare automată din `main` (timer orar, rollback dacă panelul nu pornește, buton „Verifică acum”)
- [x] Actualizări de securitate automate ale sistemului, OpenLiteSpeed și PHP (noaptea, cu repornirea serviciilor afectate și revenire dacă OpenLiteSpeed nu mai pornește), din panel → Setări → Sistem
- [x] Firewall închis implicit: public doar web și mail; SSH, SFTP și alte porturi doar pentru IP-urile permise din panel
- [x] IP-uri confirmate: panelul, bazele de date, SSH și SFTP doar de pe adrese confirmate prin e-mail sau 2FA, cu vizualizare limitată de 30 de minute fără confirmare
- [x] Protecție automată: atacuri, scanări de porturi și de site-uri, flood și parole ghicite, blocate în nftables pe trepte (30 min, 4 h, 24 h, permanent), cu listă albă, liste publice actualizate și gestionare din panel → Protecție
- [x] Health check pentru fiecare domeniu: local, DNS și prin Cloudflare, cu locul unde se rupe traseul, ruta spre Cloudflare și notificări la cădere și revenire
- [x] Expirarea certificatelor SSL: ale panelului, cele primite de vizitatori și cele găsite în fișierele site-urilor (/home), cu notificări la 30, 15, 3, 2 și 1 zile
- [x] Folder propriu pentru fiecare domeniu (`public_html/<domeniu>`), subdomenii și domenii suplimentare în același site, cu DNS și SSL proprii
- [x] Pagina Instalare a site-ului: alegi domeniul sau subdomeniul și ce instalezi pe el (PHP, WordPress, Laravel, OpenCloud, Docker, Node.js, Python, Rust, proxy)
- [x] Un certificat pentru domeniu și toate subdomeniile lui: wildcard cu DNS în Cloudflare, altfel subdomeniul e adăugat și certificatul se emite din nou
- [x] La adăugarea unui domeniu din Cloudflare, certificatul wildcard și răspunsul pe orice subdomeniu pornesc singure
- [x] `private_html/` per site pentru fișiere secrete, nevăzut de serverul web; `.env`, cheile și copiile de baze de date ajunse în `public_html/` se mută automat acolo
- [x] Ștergerea completă a panelului de pe server (panel → Setări → Ștergere sau `hpanel-uninstall`), pornită doar cu un cod trimis de root pe e-mail
- [x] Mai mulți utilizatori: administratori și clienți care văd doar site-urile atribuite
- [x] Jurnal de acțiuni (cine, de pe ce IP, ce a modificat), fără valorile din formulare
- [x] Contul MariaDB al panelului fără `FILE`, `SUPER`, `SHUTDOWN`, `PROCESS` și fără privilegiile administrative fine
- [ ] Opțional: helper root minim (`hpanel-priv`, declanșat prin `.path`) pentru utilizatori Linux per site. Amânat: ar adăuga un punct cu privilegii root, contrar regulii de bază; izolarea rămâne `open_basedir` + permisiuni
- [x] Validarea configurației OLS generate înainte de scriere și reload. Se verifică structura, blocurile permise și referințele (vhost-uri, handlere, certificate). O configurație invalidă nu se scrie, iar un site cu certificat lipsă rămâne pe HTTP.
- [x] Extensii PHP pornite și oprite per site, extensii implicite pe server și php.ini per site (site → PHP, Setări → PHP)
- [x] Canale de notificare pentru fiecare utilizator (Telegram, e-mail, Slack, Discord), conectate doar cu codul din mesajul de test
- [x] Atacuri asupra site-urilor: notificare la început și la sfârșit pentru admin și proprietar, pagina Atacuri și avertizare în tot panelul
- [x] Vulnerabilități: scanare în fiecare noapte, versiunea curentă și cea necesară, notificări pentru admin și proprietar, blocarea site-urilor care pot fi preluate: 7 zile deschise doar pentru oameni, apoi oprite până la remedierea confirmată
- [x] Boți răi și crawlere AI refuzate după nume, cu alegere pe server și pe fiecare site, și lista roboților văzuți
- [x] Filtru web pentru site-uri: SQL injection, XSS și alte atacuri oprite înainte să ajungă la site, cu alegere pe server și pe site și excepții din panel
- [x] Logurile site-urilor: rotire pe zile și după mărime, ultimele 100/300/500 de rânduri în pagină, restul prin descărcare
- [x] Laravel: detectare, instalare, configurare, comenzi, programator și coadă, deploy din Git și import din backup FastPanel (site → Laravel)
- [x] WordPress gestionat din panel: pluginuri, teme, utilizatori, setări, actualizări cu revenire, întreținere și acces la login doar de la anumite IP-uri (site → WordPress)
- [x] OpenCloud (fișiere și partajare): instalat doar la cerere, toate setările din panel, preluarea unui `opencloud.env`, S3 sau disc local, actualizare automată cu revenire, parola admin, backup și restaurare (site → OpenCloud)
- [x] Cache de pagini per site, cu golire automată la modificări și măsurarea vitezei (site → Viteză); pornit implicit la WordPress nou
- [x] PHP fără memorie ocupată de site-urile nevizitate
- [x] Comparație OpenLiteSpeed cu NGINX + PHP-FPM: rămâne OpenLiteSpeed (măsurători în ARCHITECTURE.md)
- [x] Versiuni PHP multiple per site (`--php-extra` la instalare; cea mai nouă rămâne implicită), `disable_functions` configurabil per site (cu preset recomandat), cron-ul site-ului folosește aceeași versiune
