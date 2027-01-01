# hpanel

Panel de hosting propriu pe OpenLiteSpeed: site-uri PHP/HTML, Python (Django, Flask, FastAPI) și Rust (Axum, Actix, Rocket), aplicații Node.js și Docker, reverse proxy, SSL gratuit automat (Let's Encrypt, cu ZeroSSL de rezervă), DNS Cloudflare, MariaDB și PostgreSQL (cu phpMyAdmin și pgAdmin 4 deschise direct din panel), file manager, terminal în browser, cron, SFTP, backup (local/S3/Google Drive), e-mail (Exim + Dovecot, DKIM, antispam rspamd, webmail SnappyMail), utilizatori admin/client cu 2FA, captcha la login (Turnstile/reCAPTCHA), panel pe 443 la `panel.<domeniu>`.

Rulează ca root **doar la instalare**. După aceea panelul rulează ca utilizatorul `hpanel`, fără sudo, iar fiecare site are propriul utilizator Linux (`hp_<slug>`, director `/home/<domeniu>`). Terminalul din browser pornește un shell ca acel utilizator, în care se vede doar directorul site-ului.

- Arhitectură și model de securitate: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Plan pe etape: [docs/ROADMAP.md](docs/ROADMAP.md)

## Instalare (VPS curat: Ubuntu 22.04/24.04, Debian 12/13, Rocky/Alma 9/10)

```bash
git clone https://github.com/vadikonline1/shared-hosting.git
cd shared-hosting
sudo ./install/install.sh
```

Pe un server nou, instalatorul afișează un link de forma `https://IP-ul-serverului:8080/?cod=...`. Acolo completezi adresa panelului, e-mailul și parola contului `admin`. După ce trimiți formularul, pagina dispare, portul 8080 se închide și instalarea continuă în terminal. Dacă serverul e în spatele firewall-ului unui furnizor de cloud, deschide acolo portul 8080 până termini formularul (alt port: `--setup-port`).

Dacă panelul e deja instalat, aceeași comandă face doar actualizarea și nu mai întreabă nimic: panelul din `main`, plus patch-urile pentru PHP, OpenLiteSpeed și sistem.

Fără browser: `sudo ./install/install.sh --hostname panel.exemplu.ro --email tu@exemplu.ro`. Parola e generată și afișată la final.

Extensii PHP și php.ini: fiecare site le are pe ale lui, în tab-ul PHP al site-ului. Valorile implicite, pentru site-urile care nu au ales altceva, sunt în Setări → PHP.

Viteză: tab-ul Viteză al unui site PHP pornește cache-ul de pagini. Paginile gata făcute pleacă direct din serverul web, iar cache-ul se golește singur când modifici site-ul. La site-urile WordPress noi e pornit din start.

WordPress: pluginurile, temele, utilizatorii, setările și actualizările se gestionează din pagina WordPress a site-ului. Tot acolo alegi ce IP-uri pot deschide wp-login.php și wp-admin; implicit, toate în afară de cele blocate.

Laravel: la „Site nou” alegi Laravel și primești un proiect gata instalat. Un proiect urcat de tine sau adus din Git e găsit singur; îl configurezi din pagina Laravel a site-ului.

OpenCloud (fișiere și partajare, ca Google Drive): la „Site nou” sau în Dezvoltare → Instalare, pe un subdomeniu, alegi OpenCloud, completezi setările sau lipești un `opencloud.env` și apeși Instalează. Până atunci nu se descarcă și nu rulează nimic.

PHP: se instalează doar ultima versiune, iar patch-urile ei vin automat în fiecare noapte. Trecerea la o versiune nouă se face manual, cu `sudo ./install/install.sh --php-upgrade`. Se face singură doar dacă versiunea instalată dispare din repo și nu mai primește patch-uri.

Opțiuni (se păstrează la rulările următoare; `--with-X` anulează un `--no-X`): `--ssh-port 22`, `--sftp-port 2222`, `--open-ports 8080`, `--no-mail`, `--no-antispam`, `--no-webmail`, `--no-antivirus`, `--no-postgres`, `--no-phpmyadmin`, `--no-pgadmin`, `--python 3.14,3.13` (versiunile Python pentru site-uri; implicit cele mai noi două) sau `--no-python`, `--no-rust` (fără compilatorul Rust și site-urile Rust), `--no-dns`, `--shared-sites-user`, `--firewall auto|nftables|firewalld|none`, `--no-docker`, `--no-auto-update`, `--php-extra 8.5` (și alte versiuni PHP, alese per site din panel; doar dacă ai site-uri care nu merg pe ultima).

Firewall: public sunt doar 80/443 și porturile de e-mail. SSH și SFTP sunt permise doar pentru IP-ul de pe care instalezi. Alte IP-uri se adaugă din panel → Firewall.

IP-uri confirmate: după ce pornești confirmarea (panel → IP-uri confirmate), contul tău cere un cod de pe orice adresă nouă, iar SSH și SFTP se deschid doar pentru adresele confirmate și cele din Firewall. Dacă nu primești codul: `sudo -u hpanel /opt/hpanel/bin/hpanel confirm-ip admin <ip>`.

Protecție: atacurile, scanările și parolele ghicite sunt blocate automat, pe trepte (30 min, 4 h, 24 h, permanent). Lista albă, regulile, deblocarea și jurnalul sunt în panel → Protecție.

Filtru web: fiecare cerere către site-uri e verificată cu regulile OWASP înainte să ajungă la site (SQL injection, XSS, execuție de cod și altele). Se alege pe server în panel → Protecție → Filtru web și pe fiecare site, unde o cerere oprită din greșeală se permite cu un buton.

Când începe un atac mare asupra unui site, administratorul și proprietarul site-ului primesc mesaj, iar panelul arată atacul în pagina Atacuri.

Actualizări: panelul se actualizează singur din `main`, iar sistemul își instalează noaptea actualizările de securitate, inclusiv OpenLiteSpeed și PHP. Ora, starea și repornirea serverului sunt în panel → Setări → Sistem.

DNS-ul pentru `panel.exemplu.ro` trebuie să indice serverul înainte de emiterea certificatului.

## Ștergere completă

Panel → Setări → Ștergere, sau pe server:

```bash
sudo /opt/hpanel/bin/hpanel-uninstall            # --keep-backups păstrează backupurile locale
```

Șterge definitiv panelul, site-urile, bazele de date, căsuțele de e-mail și programele instalate de panel. Pornește doar cu un cod trimis la e-mailul dat la instalare. Dacă serverul nu poate trimite e-mail, `--no-otp` cere în loc adresa panelului. Programele care erau pe server înaintea panelului rămân. Detalii: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#ștergerea-completă).

## Rulare locală (Docker)

Stiva din `deploy/dev` pornește OpenLiteSpeed real + MariaDB, cu aceiași utilizatori și aceleași directoare ca pe un server:

```bash
docker compose -f deploy/dev/compose.yml up -d --build      # din rădăcina repo-ului
```

- Panel: <https://panel.localhost:8443> (`admin` / `admin-dev-123`, certificat self-signed)
- Site-uri: adaugă în `/etc/hosts` `127.0.0.1 exemplu.test`, apoi <http://exemplu.test:8080>
- SFTP: `sftp -P 2222 <utilizator>@localhost` (contul se creează din pagina site-ului)
- E-mail: SMTP pe 2525/5587, IMAPS pe 9993 (activare per site din panel)
- Dacă ai pornit stiva înainte de etapa 4: `docker compose -f deploy/dev/compose.yml down -v` o dată (ID-urile utilizatorilor s-au fixat)
- Aplicațiile Node.js/Docker folosesc daemonul Docker al mașinii tale (doar local; pe server e Docker rootless).

## Dezvoltare

```bash
go test ./...
go build -o bin/hpanel ./cmd/hpanel
```

Dacă `bin/hpanel` există, instalatorul îl folosește; altfel descarcă Go temporar și compilează.
