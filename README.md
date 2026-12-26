# hpanel

Panel de hosting propriu pe OpenLiteSpeed: site-uri PHP/HTML, Python (Django, Flask, FastAPI) și Rust (Axum, Actix, Rocket), aplicații Node.js și Docker, reverse proxy, SSL gratuit automat (Let's Encrypt, cu ZeroSSL de rezervă), DNS Cloudflare, MariaDB și PostgreSQL (cu phpMyAdmin și pgAdmin 4 deschise direct din panel), file manager, terminal în browser, cron, SFTP, backup (local/S3/Google Drive), e-mail (Exim + Dovecot, DKIM, antispam rspamd, webmail Roundcube), utilizatori admin/client cu 2FA, captcha la login (Turnstile/reCAPTCHA), panel pe 443 la `panel.<domeniu>`.

Rulează ca root **doar la instalare**. După aceea panelul rulează ca utilizatorul `hpanel`, fără sudo, iar fiecare site are propriul utilizator Linux (`hp_<slug>`, director `/home/<domeniu>`). Terminalul din browser pornește un shell ca acel utilizator, în care se vede doar directorul site-ului.

- Arhitectură și model de securitate: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Plan pe etape: [docs/ROADMAP.md](docs/ROADMAP.md)

## Instalare (VPS curat: Ubuntu 22.04/24.04, Debian 12/13, Rocky/Alma 9/10)

```bash
git clone https://github.com/vadikonline1/shared-hosting.git
cd shared-hosting
sudo ./install/install.sh --hostname panel.exemplu.ro --email tu@exemplu.ro
```

Opțiuni: `--ssh-port 22`, `--sftp-port 2222`, `--open-ports 8080`, `--no-mail`, `--no-antispam`, `--no-webmail`, `--no-antivirus`, `--no-postgres`, `--no-phpmyadmin`, `--no-pgadmin`, `--python 3.14,3.13` (versiunile Python pentru site-uri; implicit cele mai noi două) sau `--no-python`, `--no-rust` (fără compilatorul Rust și site-urile Rust), `--no-dns`, `--shared-sites-user`, `--firewall auto|nftables|firewalld|none`, `--no-docker`, `--no-auto-update`, `--php-extra 8.3,8.4` (alte versiuni PHP, alese per site din panel; cea mai nouă rămâne implicită).

Firewall: public sunt doar 80/443 și porturile de e-mail. SSH și SFTP sunt permise doar pentru IP-ul de pe care instalezi. Alte IP-uri se adaugă din panel → Firewall.

Protecție: atacurile, scanările și parolele ghicite sunt blocate automat, pe trepte (30 min, 4 h, 24 h, permanent). Lista albă, regulile, deblocarea și jurnalul sunt în panel → Protecție.

Actualizări: panelul se actualizează singur din `main`, iar sistemul își instalează noaptea actualizările de securitate, inclusiv OpenLiteSpeed și PHP. Ora, starea și repornirea serverului sunt în panel → Setări → Sistem.

DNS-ul pentru `panel.exemplu.ro` trebuie să indice serverul înainte de emiterea certificatului. Instalatorul afișează parola contului `admin` la final.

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
